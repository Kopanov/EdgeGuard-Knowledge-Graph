#!/usr/bin/env python3
"""
EdgeGuard — Post-Sync Enrichment Jobs
======================================
Five graph-quality jobs that run AFTER every MISP→Neo4j sync.
They are designed to be idempotent — safe to re-run at any time.

Jobs
----
1. decay_ioc_confidence   — The one aging rule for Indicator nodes, every supplier alike (2026-10-16,
                            indicator_aging): confidence by age since the last report, retirement
                            after 730 days without one
2. build_campaign_nodes   — Group ThreatActor / Malware / Indicator into Campaigns
3. merge_alias_duplicate_actors — Fold duplicate ThreatActors into their canonical actor (ATT&CK
   aliases and the canonical threat-actor reference, src/reference/canonical_threat_actors.json)
4. merge_malware_attack_twins — Fold Malware nodes named "<family> - S####" (the ATT&CK software id
   of the MISP galaxy naming) into the MITRE Malware node of that id, or, for software without one,
   into the node of the base name (2026-10)
5. enrich_cve_epss          — FIRST EPSS scores onto CVE nodes (cve_feed_enrichment.py; CISA's SSVC
                               comes with the NVD records, not from a job)
"""

import logging
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import campaign_evidence  # noqa: E402
import config  # noqa: E402
import indicator_seen_dates  # noqa: E402
import link_compiler  # noqa: E402  — 2026-12-19 (S2c): the compile after the alias and twin merges (S2-14)
import link_records  # noqa: E402  — 2026-12-20 (S2c follow-up): the entry form the merged edges fold from
import link_tlp  # noqa: E402  — 2026-11-29: the feed link types and their level rule
import node_view  # noqa: E402
import relationship_provenance as _rel_prov  # noqa: E402
import report_links  # noqa: E402
from attack_revoked import load_revoked_ids  # noqa: E402
from attack_software_names import (  # noqa: E402
    CYPHER_BASE_NODES_READ,
    CYPHER_SOFTWARE_ID_SUFFIX,
    CYPHER_SUFFIXED_NAME,
    attack_software_id,
    plan_twin_folds,
    twin_base_names,
)
from canonical_threat_actors import (  # noqa: E402
    CanonicalReference,
    MergePlan,
    ReferenceUnavailable,
    load_canonical_reference,
    plan_alias_merges,
    reference_merge_candidates,
)
from cve_feed_enrichment import enrich_cve_epss  # noqa: E402
from description_ranking import ranking_for_label  # noqa: E402
from indicator_aging import (  # noqa: E402
    AGING_BASES,
    DATABASE_TIME,
    EVALUATED_AT,
    AgingPolicy,
    aging_map,
    basis_expr,
    changed_predicate,
    evaluation_time,
    load_aging_policy,
)
from neo4j_client import (  # noqa: E402
    _CURATED_SOURCE_IDS_CYPHER,
    APOC_ITERATE_YIELD,
    NEO4J_READ_TIMEOUT,
    _facts_level,
    _log_if_timed_out,
    _sourced_entry_fold,
    _tlp_most_restrictive_clause,
    apoc_iterate_failures,
)
from node_identity import _REJECTED_PLACEHOLDER_NAMES, compute_node_uuid  # noqa: E402
from query_pause import query_pause
from relationship_provenance import aggregated_prov_set  # noqa: E402
from sector_labels import CAMPAIGN_SECTOR_LABELS_CYPHER, SECTOR_LABELS  # noqa: E402

try:
    from metrics_server import record_enrichment_duration

    _METRICS_AVAILABLE = True
except ImportError:
    _METRICS_AVAILABLE = False

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 1. IOC CONFIDENCE DECAY
# ---------------------------------------------------------------------------


# 2026-10-16: the time the aging job evaluates the rule at, before the per-node lift: the database's
# current time (``indicator_aging.DATABASE_TIME``; in ``apoc.periodic.iterate`` each batch reads it
# when its transaction starts). ``$as_of`` is null in production; a test may give a time.
AGING_JOB_TIME = f"coalesce(datetime($as_of), {DATABASE_TIME})"


def _aging_job_statements(policy: AgingPolicy) -> Tuple[str, str, str]:
    """The aging job's statements: the nodes whose aging changes (``outer``), the update applied to
    each (``inner``) and their count, at ``AGING_JOB_TIME``. Parameter: ``$as_of`` (ISO-8601, or
    null for the database's current time).

    2026-10-16: ``inner`` takes the node's write lock (``apoc.lock.nodes``) before it reads the node,
    then evaluates the rule again and writes only where a value still changes. A concurrent writer
    (the sync of another run, a baseline) either committed before the lock, and the rule reads what
    it wrote, ``aging_evaluated_at`` included, or waits for this batch: the job never writes values
    it computed from a node another transaction changed in between. ``outer`` reads without a lock
    and only selects the candidates, so unchanged nodes are neither locked nor written: a write that
    commits a newer report on a node ``outer`` did not select is evaluated by that write alone, at
    its statement's start, which can be earlier than this job's time (``indicator_aging``, *The time
    of an evaluation*)."""
    aged = aging_map("n", AGING_JOB_TIME, policy)
    changed = f"WITH n, {aged} AS aged WHERE {changed_predicate('n', 'aged')}"
    # 2026-12-24 (S5): a node no surface serves is not aged when the node compile removed its aging values with its others.
    # One that only its report keeps from view has them still (``node_view``, class G): a restricted campaign counts it by
    # ``active``, and it opens with them when the report does.
    aged_node = f"({link_tlp.node_open('n')} OR n.{EVALUATED_AT} IS NOT NULL)"
    # 2026-12-26: one retired by its age whose values are off (``node_view.reset_values_statement``) has no report time to
    # age from: it stays retired until its open records are written again.
    aged_node += f" AND NOT coalesce(n.retired_by = 'decay' AND n.{EVALUATED_AT} IS NULL, false)"
    select = f"MATCH (n:Indicator) WHERE {basis_expr('n')} IS NOT NULL AND {aged_node} {changed}"
    outer = f"{select} RETURN n"
    inner = f"CALL apoc.lock.nodes([n]) {changed} SET n += aged"
    count = f"{select} RETURN count(n) AS changed"
    return outer, inner, count


_AGING_ITERATE_CYPHER = (
    "CALL apoc.periodic.iterate($outer, $inner, "
    "{batchSize: 10000, parallel: false, retries: 2, params: {as_of: $as_of}}) "
    f"YIELD {APOC_ITERATE_YIELD} RETURN {APOC_ITERATE_YIELD}"
)

# What the job logs after it ran: Indicators per tier, retired, by basis, and those with no time.
_AGING_STATS_CYPHER = (
    "MATCH (n:Indicator) "
    "RETURN n.aging_tier AS tier, n.aging_basis AS basis, "
    "coalesce(n.retired_by = 'decay', false) AS retired, "
    "(n.last_reported_at IS NULL AND n.first_imported_at IS NULL) AS no_time, count(*) AS c"
)


def decay_ioc_confidence(neo4j_client, as_of=None) -> Dict:
    """Apply the one aging rule to every Indicator at ``as_of`` (2026-10-16, ``indicator_aging``).

    Threat intelligence has a shelf life, and an indicator is a time-bound claim. Each Indicator
    ages from ``coalesce(last_reported_at, first_imported_at)`` (the latest report of any source,
    dated by the source's own last-report date capped at the MISP record time; the time EdgeGuard
    created a node no MISP report dated), whichever supplier reported it and whoever created the
    node. With the defaults (``EDGEGUARD_AGING_TIER_DAYS``, ``EDGEGUARD_AGING_FACTORS``,
    ``EDGEGUARD_AGING_RETIRE_DAYS``):

      below 90 days   → confidence_score = source_confidence
      from 90 days    → × 0.85
      from 180 days   → × 0.70
      from 365 days   → × 0.55 (never below 0.10)
      from 730 days   → retired: active = false, retired_by = 'decay', retired_at = basis + 730 d

    The value is recomputed from ``source_confidence`` (not multiplied step by step), so a missed
    or repeated run gives the same graph, and a run in which no node's aging changes writes nothing.
    Only nodes whose aging changes are written (``apoc.periodic.iterate`` batches). Nothing is
    deleted; a manual decommission (``retired_at`` without the ``'decay'`` tag) is kept; a newer
    report reactivates a node in the sync's write. Every other label (CVE, CVSS, Vulnerability,
    Malware, ThreatActor, Technique, Tactic, Tool, Sector, Source, Alert) never ages. An Indicator
    with neither time (no EdgeGuard evidence) is counted and left untouched.

    The rule runs at the database's current time (``AGING_JOB_TIME``), lifted to a node's
    ``aging_evaluated_at`` when that is later, as in every Indicator write: a cleared or re-run task
    evaluates at the time it runs, and no evaluation moves a node backwards. The job locks a node
    before it evaluates and writes it (``_aging_job_statements``). ``as_of`` is for tests only (a
    datetime or an ISO-8601 string; None, as in production, means the database's current time); a
    time given there is lifted per node in the same way, so it can never move a node backwards.
    """
    if not neo4j_client.driver:
        logger.error("decay_ioc_confidence: no Neo4j connection")
        return {}

    policy = load_aging_policy()
    outer, inner, count = _aging_job_statements(policy)
    params = {"as_of": None if as_of is None else evaluation_time(as_of).isoformat()}
    results: Dict = {"as_of": params["as_of"]}

    try:
        with neo4j_client.driver.session() as session:
            record = session.run(count, timeout=NEO4J_READ_TIMEOUT, **params).single()
            results["changed"] = int(record["changed"]) if record else 0
            record = session.run(
                _AGING_ITERATE_CYPHER, outer=outer, inner=inner, timeout=NEO4J_READ_TIMEOUT, **params
            ).single()
            failures = apoc_iterate_failures(record) if record else []
            if failures:
                raise RuntimeError(f"[AGING] apoc.periodic.iterate batch failures: {failures}")
            tiers: Dict[str, int] = {f"tier_{t}": 0 for t in range(len(policy.tier_days) + 1)}
            by_basis: Dict[str, int] = {basis: 0 for basis in AGING_BASES}
            retired = no_time = 0
            for row in session.run(_AGING_STATS_CYPHER, timeout=NEO4J_READ_TIMEOUT):
                c = int(row["c"] or 0)
                if row["no_time"]:
                    no_time += c
                    continue
                if row["tier"] is not None:
                    tiers[f"tier_{int(row['tier'])}"] = tiers.get(f"tier_{int(row['tier'])}", 0) + c
                if row["basis"] is not None:
                    by_basis[str(row["basis"])] = by_basis.get(str(row["basis"]), 0) + c
                if row["retired"]:
                    retired += c
    except Exception as e:
        # PR-N21 BLOCKER: re-raise instead of silently returning zero
        # results. The pre-N21 ``except Exception: logger.error()`` (no
        # raise) swallowed real Cypher errors (timeouts, schema drift,
        # OOM) and returned ``{}`` — which the runner happily aggregated
        # and Airflow marked SUCCESS. Operators saw a green DAG with no
        # decay actually applied, identical to a "no work needed" run.
        # Fix: re-raise so the DAG task FAILS loudly and the operator
        # sees the actual exception in the Airflow log.
        logger.error(f"[DECAY] decay_ioc_confidence FAILED: {e}", exc_info=True)
        raise

    results.update({"tiers": tiers, "retired": retired, "by_basis": by_basis, "no_time": no_time})
    starts = (0,) + tuple(policy.tier_days)
    tier_text = ", ".join(
        f"tier {t} (from {starts[t]} d, x{policy.factor(t):.2f}): {tiers.get(f'tier_{t}', 0)}"
        for t in range(len(starts))
    )
    logger.info(
        "[AGING] at %s: %d Indicator(s) changed; %s; retired (from %d d): %d",
        params["as_of"] or "the database's current time",
        results["changed"],
        tier_text,
        policy.retire_days,
        retired,
    )
    logger.info("[AGING] by basis: %s", ", ".join(f"{basis}={count_}" for basis, count_ in sorted(by_basis.items())))
    if no_time:
        logger.warning(
            "[AGING] %d Indicator(s) have neither last_reported_at nor first_imported_at (no EdgeGuard "
            "time; expected 0): left untouched",
            no_time,
        )
    else:
        logger.info("[AGING] Indicators with no time at all: 0")
    return results


# ---------------------------------------------------------------------------
# 2. CAMPAIGN NODE BUILDER
# ---------------------------------------------------------------------------


# 2026-10 (explainability): a campaign is EdgeGuard's grouping of one actor's malware and those
# malware's active indicators, not a source's claim. Its links say so (``match_type``) and carry the
# confidence of the evidence they rest on: a malware link its strongest link to the actor (since
# 2026-10-16 ATTRIBUTED_TO or USES_MALWARE, ``campaign_evidence``); an indicator link its best path,
# each path as strong as its weaker link (INDICATES, then ATTRIBUTED_TO or USES_MALWARE); RUNS the
# actor's strongest link. ``r.evidence_types`` names the relationship types the link rests on.
# Recomputed on every run, like the links themselves.
CAMPAIGN_MATCH_TYPE = "campaign_grouping"


def _weaker(x: str, y: str) -> str:
    """Cypher: the smaller of two confidences, ignoring a missing one."""
    return f"CASE WHEN {x} IS NULL THEN {y} WHEN {y} IS NULL THEN {x} WHEN {x} < {y} THEN {x} ELSE {y} END"


def _strongest(values: str) -> str:
    """Cypher: the largest non-null value of a list (null when there is none)."""
    return (
        f"reduce(_best = null, _v IN {values} | "
        "CASE WHEN _v IS NOT NULL AND (_best IS NULL OR _v > _best) THEN _v ELSE _best END)"
    )


def _campaign_evidence(rel_var: str, confidence: str, types: str, quote: str = '"') -> str:
    """``SET`` items naming a campaign link's evidence: its kind, its confidence and (2026-10-16) the
    relationship types it rests on; ``quote`` is ``'`` inside a double-quoted ``apoc.periodic.iterate``
    statement."""
    return (
        f"{rel_var}.match_type = {quote}{CAMPAIGN_MATCH_TYPE}{quote}, {rel_var}.confidence_score = {confidence}, "
        f"{rel_var}.evidence_types = {types}"
    )


# Cypher clauses that end a statement: delete the member link ``r`` of each row and stamp the campaign ``c`` that lost
# it, if EdgeGuard's, so a delta export, which selects on ``last_updated``, holds the campaign (2026-12-24).
_DELETE_AND_STAMP = """WITH c, collect(DISTINCT r) AS gone
            FOREACH (_r IN gone | DELETE _r)
            FOREACH (_ IN CASE WHEN c.edgeguard_managed = true THEN [1] ELSE [] END | SET c.last_updated = datetime())
            RETURN sum(size(gone)) AS pruned"""


def _campaign_tlp(campaign: str, links: str) -> str:
    """``SET`` item: the campaign's ``tlp``, that of the links it rests on (``campaign_evidence.links_tlp``; null when none
    has one), replaced on every run, so it follows a claim that is withdrawn. 2026-10: a campaign and its links are as
    restricted as the links they rest on, or the STIX export would mark them with the deployment default while they cite
    a restricted record."""
    return f"{campaign}.tlp = {campaign_evidence.links_tlp(links)}"


def _links_evidence(rel_var: str, links: str, quote: str = '"') -> str:
    """``SET`` items for a campaign link resting on the list of links ``links`` (RUNS, a malware
    member): the strongest link's confidence, their types, their provenance and (2026-10) their most
    restrictive TLP, replaced on each run so the link names no evidence removed or trimmed since."""
    return (
        _campaign_evidence(
            rel_var,
            _strongest(f"[_e IN {links} | _e.confidence_score]"),
            campaign_evidence.evidence_types(links),
            quote,
        )
        + ", "
        + aggregated_prov_set(rel_var, f"_e IN {links}", "_e", replace=True, restricted=True)
        + f", {rel_var}.tlp = {campaign_evidence.links_tlp(links)}"
    )


def _shared_malware_summary(
    min_actors: int, shared: List[Dict[str, Any]], link_rows: List[Dict[str, Any]]
) -> Tuple[str, Dict[str, int]]:
    """The log line and the counts of the shared-malware rule of one run (2026-11-06,
    ``campaign_evidence``): ``shared`` is the row of ``SHARED_MALWARE_QUERY`` (``{name, names, actors}``,
    most shared first), ``link_rows`` those of ``SHARED_LINKS_QUERY`` (one per link type). Both lines start
    with ``[CAMPAIGN] shared malware:``. The actors are counted over open links between open
    nodes only (``campaign_evidence.open_tlp``); the link counts are over every link."""
    setting = campaign_evidence.SHARED_MALWARE_ACTORS_SETTING
    if min_actors <= 0:
        line = f"[CAMPAIGN] shared malware: rule off ({setting}=0): every linked malware counts for all its indicators"
        return line, {
            "shared_malware": 0,
            "shared_malware_names": 0,
            "shared_malware_links": 0,
            "report_scoped_links": 0,
        }
    names = campaign_evidence.shared_malware_names(shared)
    links = sum(int(r.get("links") or 0) for r in link_rows)
    shared_links = sum(int(r.get("shared_links") or 0) for r in link_rows)
    scoped_links = sum(int(r.get("report_scoped_links") or 0) for r in link_rows)
    per_type = [
        f"{r.get('link_type')} {int(r.get('shared_links') or 0)}, "
        + (f"{int(r.get('report_scoped_links') or 0)} with such indicators" if r.get("report_scoped_links") else "none")
        for r in link_rows
        if r.get("shared_links")
    ]
    line = (
        f"[CAMPAIGN] shared malware: {len(shared)} with {min_actors} or more actors on open links ({setting}; "
        f"{len(names)} names with their spellings); {shared_links} of {links} actor links are to one and count only "
        f"for the indicators of their own records"
    )
    if per_type:
        line += f" ({'; '.join(per_type)})"
    if shared:
        # Only the spellings open nodes have (an open actor counts by an open node, so each family has one).
        line += "; most shared: " + ", ".join(f"{'/'.join(m['open_names'])} ({m.get('actors')})" for m in shared[:10])
    return line, {
        "shared_malware": len(shared),
        "shared_malware_names": len(names),
        "shared_malware_links": shared_links,
        "report_scoped_links": scoped_links,
    }


# Step 4 of ``build_campaign_nodes`` (2026-10-16): the active campaigns this run stamped. Step 1 stamps
# ``c.last_updated`` with the database's clock, from which ``$run_start_at`` is read when the run
# starts. The condition was ``duration.between(c.last_updated, datetime()).minutes < 5``, and
# ``.minutes`` is a component of the duration, not its length: a campaign stamped two days before
# counted (its minutes component is 0), and one Step 1 stamped more than five minutes before Step 4
# ran did not. The count feeds a log line only.
_CAMPAIGNS_STAMPED_THIS_RUN_CYPHER = """
MATCH (c:Campaign)
WHERE c.active = true
  AND c.last_updated >= datetime($run_start_at)
RETURN count(c) as count
"""


# Step 5 of ``build_campaign_nodes`` (2026-11-06): the shared-malware rule of the run, on every campaign
# EdgeGuard created (``campaign_evidence.RECORDED_SHARED_MALWARE_QUERY`` reads it back).
_RECORD_SHARED_MALWARE_CYPHER = """
MATCH (c:Campaign)
WHERE c.edgeguard_managed = true
SET c.shared_malware_actors = $min_actors,
    c.shared_malware = $shared_malware
RETURN count(c) AS campaigns
"""


def build_campaign_nodes(neo4j_client) -> Dict:
    """
    Materialise Campaign nodes from the existing threat graph.

    A Campaign represents a coordinated set of threat activity by one actor.
    We infer campaigns from graph structure (``campaign_evidence``):
      ThreatActor <-[:ATTRIBUTED_TO]- Malware <-[:INDICATES]- Indicator
      ThreatActor -[:USES_MALWARE]->  Malware <-[:INDICATES]- Indicator   (2026-10-16)

    For each ThreatActor that has at least one malware attributed to it or used
    by it, and an active indicator of such a malware, we create a Campaign node and link:
      ThreatActor -[:RUNS]-> Campaign
      Malware     -[:PART_OF_CAMPAIGN]-> Campaign
      Indicator   -[:PART_OF_CAMPAIGN]-> Campaign  (sampled — up to 100 per campaign, the most
                                                     recently reported by the sources' own dates)

    A malware that many actors share (2026-11-06: at least ``EDGEGUARD_CAMPAIGN_SHARED_MALWARE_ACTORS``,
    default 7, distinct actors with either link, spellings of one name together; ``campaign_evidence``;
    only open links between open nodes, so a restricted record does not change the list; every node of a shared
    name's spellings is shared)
    is not evidence for all its indicators: an indicator a source tagged with it joins a campaign only
    through a link of the actor that a record reporting it cites (an OTX pulse that attributes the
    malware to the actor and lists the indicator), whichever member it reaches, and the shared malware
    is a member only while it has such an indicator. The list is read once per run, before Step 0, every
    step judges by it, and Step 5 records it on the campaigns for the acceptance checks; an ATT&CK
    ``uses`` or a curated claim of such a malware is no campaign evidence.

    A campaign rests on the least restricted of its actor's evidence links and on those only, and what it counts, dates
    and lists is within their level (2026-12-24, ``campaign_evidence``, "Levels"). A campaign a partner created is left
    as it is, and a partner's ``RUNS`` or ``PART_OF_CAMPAIGN`` is never written, doubled or deleted.

    The links follow the evidence (2026-10): a campaign whose actor has no campaign evidence left is
    deleted with its links (Step 0, 2026-10-16), a malware link that is no evidence is pruned
    (Step 0c), a RUNS whose actor is not the campaign's or has no evidence is removed (Step 0b), and
    every link's provenance is replaced on each run by that of the links it currently rests on;
    ``r.evidence_types`` names their relationship types. Every link and the campaign also carry the
    most restrictive ``tlp`` of the links they rest on (2026-10: a curated-package claim carries the
    package's level, so the campaign built on it is exported at that level, not at the default;
    recomputed on every run, ``_campaign_tlp``). A campaign whose evidence is less restricted than before is
    deleted too (Step 0) and built anew by Step 1. A campaign with evidence whose indicators
    all expired, or (2026-11-06) all belong to a shared malware no record of the actor's links reported,
    stays, inactive, with ``indicator_count`` 0 and no zone (Step 0d). A re-created campaign
    keeps its ``uuid``: it is computed from the actor's name (``compute_node_uuid``), never stored
    elsewhere.

    ``PART_OF_CAMPAIGN`` was ``PART_OF`` until 2026-10: ResilMesh uses ``PART_OF`` for its own
    asset model (IP → Subnet, the OrganizationUnit hierarchy), and in the shared database one
    relationship name must have one meaning.

    Campaign properties:
      name            — "{actor_name} Campaign"
      actor_name      — source actor name
      indicator_count — number of indicators at last update
      malware_count   — number of malware families at last update
      first_seen      — the earliest first seen date of its active indicators
                        (``indicator_seen_dates``: per source, the first-seen
                        claim, else the source's latest report; never later
                        than the indicator's first import); moves earlier
      last_seen       — the latest last seen date of its active indicators
                        (per source, the source's own date: the last-seen
                        claim, else the latest report when the source dated
                        it, else the first-seen claim, else the MISP record
                        time); moves later
                        (2026-12-24: an indicator that expires leaves its
                        dates on the campaign; a date no indicator of the
                        campaign gives any more goes, Steps 0d and 1)
      zone            — union of all indicator zones; each sector zone is also a label
                        (``:Finance`` …, Step 1b, ``sector_labels``)
      tag             — actor tag (for UNIQUE constraint key)
      shared_malware_actors, shared_malware
                      — the shared-malware rule the last run judged with (2026-11-06, Step 5):
                        the setting (0 = off) and the names of the shared malware
    """
    if not neo4j_client.driver:
        logger.error("build_campaign_nodes: no Neo4j connection")
        return {}

    results = {"campaigns_created": 0, "campaigns_updated": 0, "links_created": 0}

    # PR-M3d: capture the run's start time in ISO-8601 with UTC offset.
    # Passed to Step 3b's prune query (and the link count) as ``$run_start_at`` to distinguish
    # edges touched by THIS run (``r.updated_at >= $run_start_at``) from
    # stale edges left over from prior runs' non-deterministic top-100
    # (``r.updated_at < $run_start_at``).  Python-side capture is
    # sufficient because Neo4j server-side ``datetime()`` in Step 3a's
    # SET is monotonic — any value stamped in Step 3a is guaranteed
    # >= run_start_at (both read the same wall clock; Step 3a runs
    # after this line by definition).
    run_start_at = datetime.now(timezone.utc).isoformat()

    try:
        with neo4j_client.driver.session() as session:
            # 2026-10: Step 3b's prune and the link count compare ``r.updated_at``, which the server's
            # ``datetime()`` stamps, with ``run_start_at``: read it from the same clock, so a worker
            # clock ahead of the database's can never make this run's edges look stale. (Step 0c
            # judges the evidence itself since 2026-10-16, not the time.)
            now_record = session.run("RETURN toString(datetime()) AS now", timeout=NEO4J_READ_TIMEOUT).single()
            try:
                server_now = now_record["now"] if now_record is not None else None
            except (KeyError, TypeError):
                server_now = None
            if isinstance(server_now, str) and server_now:
                run_start_at = server_now
            # 2026-11-06: the shared malware (``campaign_evidence``), read once, so every step below
            # judges by one list. A link of an actor to a malware that many actors share made every
            # indicator of the family evidence of the actor's campaign: 30 ATT&CK groups that use
            # Cobalt Strike had its 2,238 active indicators as candidates (730-day graph of
            # 2026-11-03), and a curated claim that an actor uses such a malware gives its campaign the
            # family's dates and zones the same way. An indicator of such a malware now counts only
            # through a link of the actor that a record reporting it cites. 2026-11-28: the actors are
            # counted over open links only (``campaign_evidence.open_tlp``): the list
            # decides the members of the campaigns that carry no TLP, so an amber or red claim must not change it.
            min_actors = config.campaign_shared_malware_actors()
            shared_record = session.run(
                campaign_evidence.SHARED_MALWARE_QUERY, min_actors=min_actors, timeout=NEO4J_READ_TIMEOUT
            ).single()
            shared_rows = [dict(m) for m in ((shared_record["malware"] if shared_record else None) or [])]
            shared_malware = campaign_evidence.shared_malware_names(shared_rows)
            # 2026-12-24: the parameters of every statement that reads the definition (``campaign_evidence.params``).
            rules = campaign_evidence.params(shared_malware)
            link_rows = [
                dict(r) for r in session.run(campaign_evidence.SHARED_LINKS_QUERY, **rules, timeout=NEO4J_READ_TIMEOUT)
            ]
            shared_line, shared_counts = _shared_malware_summary(min_actors, shared_rows, link_rows)
            logger.info(shared_line)
            results.update(shared_counts)
            # Step 0 (2026-10-16): a campaign without evidence is deleted, not kept. When no
            # ThreatActor of the campaign's actor name has an ATTRIBUTED_TO or USES_MALWARE link left
            # that counts as evidence (build_relationships step 2d removed its same-pulse attributions,
            # the actor alias merge folded the actor into another, so no actor of that name remains,
            # or, since 2026-11-06, its links are to shared malware none of whose indicators their
            # records reported), the Campaign node goes with every link it has (RUNS, PART_OF_CAMPAIGN).
            # 2026-12-24: so does one whose evidence is less restricted than its level. Step 1 builds it anew, when an
            # active indicator counts at the new level: values, dates, labels and links of the restricted evidence would
            # otherwise stay on a campaign that is open now, or one exist that the open evidence does not give. Only
            # campaigns EdgeGuard created. A campaign with evidence whose indicators all expired stays (Step 0d marks it
            # inactive). A campaign built again has the same uuid (computed from the actor's name).
            delete_without_evidence = f"""
            MATCH (c:Campaign)
            WHERE c.edgeguard_managed = true
              AND NOT EXISTS {{
                MATCH (a:ThreatActor {{name: c.actor_name}})
                WHERE {campaign_evidence.has_evidence("a")}
                  // An open campaign cannot rest on less restricted evidence, so its links are not read.
                  AND CASE WHEN {campaign_evidence.level_of("c")} = {campaign_evidence.OPEN_RANK} THEN true
                      ELSE {campaign_evidence.links_level(campaign_evidence.campaign_links("a"))}
                           >= {campaign_evidence.level_of("c")} END
              }}
            WITH c, c.name AS name,
                 COUNT {{ (c)<-[:RUNS]-() }} AS runs,
                 COUNT {{ (c)<-[:PART_OF_CAMPAIGN]-() }} AS members,
                 COUNT {{ (c)-[_o]-() WHERE coalesce(_o.edgeguard_managed, false) <> true }} AS partner_links,
                 // The log names a campaign only when it is open and its actor is not restricted now.
                 {campaign_evidence.open_tlp("c")} AND NOT EXISTS {{
                    MATCH (_na:ThreatActor {{name: c.actor_name}}) WHERE NOT {campaign_evidence.open_tlp("_na")}
                 }} AS open
            ORDER BY name
            DETACH DELETE c
            RETURN count(*) AS deleted, sum(runs) AS runs_removed, sum(members) AS members_removed,
                   sum(partner_links) AS partner_links_removed,
                   collect(CASE WHEN open THEN name END)[0..20] AS names
            """
            deleted_record = session.run(delete_without_evidence, **rules, timeout=NEO4J_READ_TIMEOUT).single()
            campaigns_deleted = int((deleted_record["deleted"] if deleted_record else 0) or 0)
            if campaigns_deleted:
                logger.info(
                    "[CAMPAIGN] deleted %d campaigns whose actor has no campaign evidence left, or less restricted "
                    "evidence than before (built anew from it) (with %s RUNS and %s PART_OF_CAMPAIGN links, %s links "
                    "of a partner); first names of the open ones: %s",
                    campaigns_deleted,
                    deleted_record["runs_removed"],
                    deleted_record["members_removed"],
                    deleted_record["partner_links_removed"],
                    list(deleted_record["names"] or []),
                )
            results["campaigns_deleted"] = campaigns_deleted
            query_pause()

            # Steps 0b to 0d (2026-12-24): what the evidence no longer gives goes before anything is added, so a run that
            # stops leaves a campaign with no more than it had, and never with a restricted value on an open one that the
            # run added.
            #
            # Step 0b (2026-10): the levels and the RUNS follow the evidence. Step 1 rewrites RUNS only for actors
            # that still qualify (evidence and an active indicator); every RUNS is settled here:
            # removed when its actor is not the campaign's actor (the alias merge moved it onto another) or has no
            # campaign evidence left, or when a partner created the campaign; otherwise its evidence and provenance are
            # recomputed from the actor's current links. Either way RUNS names no link step 2d of the build removed or
            # trimmed. 2026-12-24: also from the
            # campaigns, not only through their RUNS: one with evidence and no active indicator gets the RUNS it lacks
            # (its actor's node was removed and came back, or a partner's RUNS was) and its level, with a partner's RUNS too.
            # The level can only become stricter here (Step 0), so a campaign that closes is closed first.
            settle_runs = f"""
            CALL {{
                MATCH (a:ThreatActor)-[r_runs:RUNS]->(c:Campaign) WHERE r_runs.edgeguard_managed = true
                RETURN a, c
                UNION
                MATCH (c:Campaign) WHERE c.edgeguard_managed = true
                MATCH (a:ThreatActor {{name: c.actor_name}})
                RETURN a, c
            }}
            WITH a, c, {campaign_evidence.campaign_links("a")} AS actor_evidence,
                 [(a)-[_or:RUNS]->(c) WHERE _or.edgeguard_managed = true | _or] AS own_runs,
                 {campaign_evidence.partner_holds("a", "RUNS", "c")} AS partner
            WITH a, c, actor_evidence, own_runs, partner,
                 {campaign_evidence.own_campaign_of("a", "c")} AND size(actor_evidence) > 0 AS evidenced
            FOREACH (r_runs IN CASE WHEN evidenced AND NOT partner THEN [] ELSE own_runs END | DELETE r_runs)
            FOREACH (_ IN CASE WHEN c.edgeguard_managed = true AND size(own_runs) > 0 AND NOT (evidenced AND NOT partner)
                               THEN [1] ELSE [] END | SET c.last_updated = datetime())
            // 2026-10: what changes here is stamped (the campaign's level by ``last_updated``, a value of RUNS by
            // ``updated_at``), because Step 1 does not reach a campaign without an active indicator and the delta
            // exports select on those times; the campaign's stamp comes first, so it compares the level before.
            FOREACH (_ IN CASE WHEN evidenced THEN [1] ELSE [] END |
                SET c.last_updated = CASE WHEN coalesce(c.tlp, '') <>
                                         coalesce({campaign_evidence.links_tlp("actor_evidence")}, '')
                                     THEN datetime() ELSE c.last_updated END,
                    {_campaign_tlp("c", "actor_evidence")})
            WITH *
            CALL (a, c, actor_evidence, evidenced, partner) {{
                WITH * WHERE evidenced AND NOT partner
                MERGE (a)-[r_runs:RUNS {{edgeguard_managed: true}}]->(c)
                ON CREATE SET r_runs.src_uuid = a.uuid, r_runs.trg_uuid = c.uuid, r_runs.created_at = datetime()
                WITH r_runs, actor_evidence, properties(r_runs) AS _before
                SET {_links_evidence("r_runs", "actor_evidence")}
                WITH r_runs, _before WHERE r_runs.updated_at IS NULL OR properties(r_runs) <> _before
                SET r_runs.updated_at = datetime()
            }}
            RETURN sum(CASE WHEN evidenced AND NOT partner THEN 0 ELSE size(own_runs) END) AS removed
            """
            runs_record = session.run(settle_runs, **rules, timeout=NEO4J_READ_TIMEOUT).single()
            runs_removed = runs_record["removed"] if runs_record else 0
            if runs_removed:
                logger.info(
                    "[CAMPAIGN] removed %d RUNS edges whose actor is not the campaign's or has no "
                    "campaign evidence left",
                    runs_removed,
                )
            results["runs_removed"] = runs_removed
            query_pause()

            # Step 0c (2026-10): prune the malware membership that no evidence supports any more: the
            # malware has neither an ATTRIBUTED_TO nor (2026-10-16) a USES_MALWARE link to the
            # campaign's actor (build_relationships step 2d removed a same-pulse attribution, or the
            # actor is gone), or (2026-11-06) it is shared and no indicator of it was reported in a
            # record its links cite. Judged by the same definition as Step 2 (``campaign_evidence``),
            # not by the time Step 2 last touched the link. 2026-12-24: also a member through a link more restricted than
            # the campaign's level.
            # 2026-12-24: only links EdgeGuard wrote (here, in Steps 0b and 3b); one a partner's link joins goes too, and
            # one to a campaign a partner created. The campaign that lost one is stamped (``_DELETE_AND_STAMP``): when
            # another malware joins in the same run and no indicator is active, no value of it changes, and a delta export
            # would leave the lost member on the copy.
            prune_malware = f"""
            MATCH (:Malware)-[_own:PART_OF_CAMPAIGN]->(c:Campaign) WHERE _own.edgeguard_managed = true
            WITH DISTINCT c
            OPTIONAL MATCH (a:ThreatActor {{name: c.actor_name}}) WHERE c.edgeguard_managed = true
            WITH c, CASE WHEN a IS NULL THEN []
                         ELSE {campaign_evidence.malware_of(campaign_evidence.campaign_links("a"))} END AS members
            MATCH (m:Malware)-[r:PART_OF_CAMPAIGN]->(c)
            WHERE r.edgeguard_managed = true
              AND ({campaign_evidence.partner_holds("m", "PART_OF_CAMPAIGN", "c")} OR NOT m IN members)
            {_DELETE_AND_STAMP}
            """
            prune_record = session.run(prune_malware, **rules, timeout=NEO4J_READ_TIMEOUT).single()
            malware_pruned = prune_record["pruned"] if prune_record else 0
            if malware_pruned:
                logger.info(
                    "[CAMPAIGN] pruned %d malware PART_OF_CAMPAIGN edges with no campaign evidence linking them "
                    "to the campaign's actor",
                    malware_pruned,
                )
            results["malware_links_pruned"] = malware_pruned
            # 2026-12-24: and the indicators no link the campaign rests on gives any more (``indicator_paths``, which
            # Step 3a reads). Step 3b then removes those that left the sample.
            prune_unsupported = f"""
            MATCH (:Indicator)-[r:PART_OF_CAMPAIGN]->(c:Campaign) WHERE r.edgeguard_managed = true
            WITH c, collect(r) AS rels
            OPTIONAL MATCH (a:ThreatActor {{name: c.actor_name}}) WHERE c.edgeguard_managed = true
            WITH c, a, rels, CASE WHEN a IS NULL THEN [] ELSE {campaign_evidence.campaign_links("a")} END AS _links
            WITH c, a, rels, _links, {campaign_evidence.links_level("_links")} AS _level
            UNWIND rels AS r
            WITH c, a, r, _links, _level, startNode(r) AS i
            WHERE CASE WHEN a IS NULL THEN true
                       ELSE {campaign_evidence.rank("i.tlp")} > _level
                            OR size({campaign_evidence.indicator_paths("i", "a", "_links", level="_level")}) = 0 END
            {_DELETE_AND_STAMP}
            """
            prune_record = session.run(prune_unsupported, **rules, timeout=NEO4J_READ_TIMEOUT).single()
            links_pruned = int((prune_record["pruned"] if prune_record else 0) or 0)
            if links_pruned:
                logger.info(
                    "[CAMPAIGN] pruned %d indicator PART_OF_CAMPAIGN edges with no campaign evidence linking them "
                    "to the campaign's actor",
                    links_pruned,
                )
            query_pause()

            # Step 0d (2026-11-06): a campaign EdgeGuard created whose actor has campaign evidence but no
            # active indicator that counts (all expired, or all of a shared malware that no record of
            # the actor's links reported) is not reached by Step 1, which writes the counts and zones
            # of campaigns with candidates only, so it kept those of the indicators it no longer counts
            # (on the 730-day graph of 2026-11-03, 19 campaigns that the rule leaves without candidates
            # kept up to 4,668 indicators and, all but two, all four zones). It gets ``indicator_count`` 0, the
            # ``malware_count`` of its members and no zone, so Step 1b removes its sector labels, and it is inactive
            # (2026-12-24: set here, with the count; a later step had judged it by its PART_OF_CAMPAIGN links, a
            # partner's among them). 2026-12-24: it keeps a date one of its indicators, all expired, gives, as in
            # Step 1, else it takes theirs; one without any indicator that ever counted keeps none. Its tags and aliases are the actor's.
            settle_without_candidates = f"""
            MATCH (c:Campaign)
            WHERE c.edgeguard_managed = true
            MATCH (a:ThreatActor {{name: c.actor_name}})
            WHERE {campaign_evidence.has_evidence("a")}
            WITH DISTINCT c, a
            WITH c, a, {campaign_evidence.campaign_links("a")} AS _links
            WITH c, a, _links, {campaign_evidence.malware_of("_links")} AS malware_list,
                 {campaign_evidence.links_level("_links")} AS _level
            WHERE NOT {campaign_evidence.has_active_candidate("malware_list", "_links", "_level")}
            {campaign_evidence.candidates("malware_list", "_links", "_level")}
            WITH DISTINCT c, a, malware_list, _level, i
            {campaign_evidence.dated("c, a, malware_list", "_level", "c")}
            WITH c, {campaign_evidence.actor_tags("a")} AS tags, {campaign_evidence.actor_aliases("a")} AS aliases,
                 size(malware_list) AS members,
                 {campaign_evidence.date_left("c", "first_seen", "i_first")} AS earliest,
                 {campaign_evidence.date_left("c", "last_seen", "i_last")} AS latest,
                 {campaign_evidence.date_given("c", "first_seen", "i_first")} AS first_given,
                 {campaign_evidence.date_given("c", "last_seen", "i_last")} AS last_given
            WITH c, tags, aliases, members,
                 CASE WHEN first_given THEN c.first_seen ELSE earliest END AS first_seen,
                 CASE WHEN last_given THEN c.last_seen ELSE latest END AS last_seen
            WITH c, tags, aliases, members, first_seen, last_seen, coalesce(c.active, true) AS deactivated,
                 NOT coalesce(c.active = false AND c.indicator_count = 0 AND c.malware_count = members AND c.zone = [], false)
                 OR NOT coalesce(c.tags = tags AND c.aliases = aliases, false)
                 OR NOT coalesce(c.first_seen = first_seen, c.first_seen IS NULL AND first_seen IS NULL)
                 OR NOT coalesce(c.last_seen = last_seen, c.last_seen IS NULL AND last_seen IS NULL) AS changed
            // The stamp comes first, so it compares the values before the change (delta exports select
            // on ``last_updated``).
            SET c.last_updated = CASE WHEN changed THEN datetime() ELSE c.last_updated END,
                c.active = false,
                c.indicator_count = 0,
                c.malware_count = members,
                c.first_seen = first_seen,
                c.last_seen = last_seen,
                c.tags = tags,
                c.aliases = aliases,
                c.zone = []
            RETURN count(c) AS campaigns, sum(CASE WHEN changed THEN 1 ELSE 0 END) AS changed,
                   sum(CASE WHEN deactivated THEN 1 ELSE 0 END) AS deactivated
            """
            settle_record = session.run(settle_without_candidates, **rules, timeout=NEO4J_READ_TIMEOUT).single()
            settled = int((settle_record["changed"] if settle_record else 0) or 0)
            if settled:
                logger.info(
                    "[CAMPAIGN] %d campaigns with campaign evidence and no active indicator that counts now have "
                    "indicator_count 0 and no zone",
                    settled,
                )
            results["campaigns_without_candidates"] = int((settle_record["campaigns"] if settle_record else 0) or 0)
            results["campaigns_deactivated"] = int((settle_record["deactivated"] if settle_record else 0) or 0)
            logger.info("  [OK] Deactivated %d campaigns with no active indicators", results["campaigns_deactivated"])
            query_pause()

            # Pre-fetch the names of every qualifying ThreatActor so we can
            # compute deterministic Campaign uuids in Python (Campaign name is
            # ``"<actor> Campaign"``). Without this, the MERGE below would
            # create Campaign nodes with NULL uuid — silently breaking the
            # cross-environment traceability contract this PR exists for.
            # Caught in the post-PR-#33 fresh-eyes audit.
            # 2026-10-16: an actor qualifies with either evidence link (ATTRIBUTED_TO or USES_MALWARE);
            # 2026-11-06: one that counts as campaign evidence (``campaign_evidence.has_evidence``);
            # 2026-12-24: not one whose campaign a partner created (``campaign_evidence.partner_campaign``).
            qualifying_actors_query = f"""
            MATCH (a:ThreatActor)
            WHERE {campaign_evidence.has_evidence("a")} AND NOT {campaign_evidence.partner_campaign("a")}
            RETURN a.name AS name
            """
            actor_names = [
                r["name"]
                for r in session.run(qualifying_actors_query, **rules, timeout=NEO4J_READ_TIMEOUT)
                if r["name"]
            ]
            campaign_uuids = {name: compute_node_uuid("Campaign", {"name": f"{name} Campaign"}) for name in actor_names}

            # Step 1: Materialise Campaign nodes (one per ThreatActor with evidence).
            # ``c.uuid`` is set from the precomputed map keyed by the actor's name;
            # the RUNS edge stamps src_uuid / trg_uuid from a.uuid / c.uuid (both
            # bound, both set in this query).
            #
            # PR #34 round 21 (bugbot LOW): added the
            # ``WHERE a.name IN keys($campaign_uuids)`` guard immediately after
            # the outer MATCH. Bugbot caught a TOCTOU race: if a NEW
            # ThreatActor gains an ATTRIBUTED_TO edge between the pre-fetch
            # (line ~169) and this MERGE, the new actor enters the MERGE
            # path but ``$campaign_uuids[a.name]`` returns NULL — the
            # Campaign would be created with ``uuid=null``, silently
            # breaking the cross-environment traceability contract until a
            # subsequent rerun. Filtering ensures we only MERGE actors
            # whose deterministic uuid was precomputed; new actors are
            # picked up on the next run when they're included in the
            # pre-fetch.
            #
            # 2026-10-16: the members are the malware with either evidence link to the actor
            # (``campaign_evidence``); an indicator counts through INDICATES to any member, once.
            # 2026-11-06: an indicator of a shared malware only when a link of the actor to the member
            # counts for it (``campaign_evidence.indicator_joins``), so the counts, dates and zones read
            # the indicators the sample (Step 3a) is taken from.
            # 2026-12-24 (levels, ``campaign_evidence``): an indicator counts only within the level of the actor's
            # evidence, and so do the records that date it (``campaign_evidence.dated``). The statement reads every indicator
            # of the members, expired ones too: the counts and zones are those of the active ones, and the dates of all
            # bound the stored ones (below).
            create_cypher = f"""
            MATCH (a:ThreatActor)
            WHERE {campaign_evidence.has_evidence("a")}
              AND a.name IN keys($campaign_uuids)
            WITH a, {campaign_evidence.campaign_links("a")} AS _links
            WITH a, _links, {campaign_evidence.malware_of("_links")} AS malware_list,
                 {campaign_evidence.links_level("_links")} AS _level
            OPTIONAL MATCH (_sc:Campaign {{name: a.name + ' Campaign'}})
            {campaign_evidence.candidates("malware_list", "_links", "_level")}
            WITH DISTINCT a, malware_list, _level, _sc, i
            // Per-source timestamps live on the SOURCED_FROM edges, not on the node: each indicator's dates are taken
            // over its records FIRST (a record without a claim never replaces another one's), then the node-level
            // fallback, then the campaign's (``campaign_evidence.dated``, shared with check 18d).
            // 2026-10-25: a record gives the source's claim, else the source's latest report; the first seen date
            // of an indicator is never later than its first import. 2026-11-02: its last date is the source's own
            // date first; the MISP record time (the time of the push) only when the source gave none.
            {campaign_evidence.dated("a, malware_list, _sc", "_level", "_sc")}
            WITH a, malware_list, _sc, i, i_first, i_last, coalesce(i.active = true, false) AS _active
            // PR-M3d §5-MD-C2 (CRITICAL): the zones come from the FULL active-indicator set, never from a slice of it:
            // a 100-sample in Neo4j's internal order made ``c.zone`` flap between runs.
            WITH a, malware_list, _sc,
                 count(DISTINCT CASE WHEN _active THEN i END) AS indicator_total,
                 collect(DISTINCT CASE WHEN _active THEN i END) AS all_indicators,
                 min(CASE WHEN _active THEN i_first END) AS first_seen,
                 max(CASE WHEN _active THEN i_last END)  AS last_seen,
                 {campaign_evidence.date_left("_sc", "first_seen", "i_first", "_active")} AS earliest,
                 {campaign_evidence.date_left("_sc", "last_seen", "i_last", "_active")} AS latest,
                 {campaign_evidence.date_given("_sc", "first_seen", "i_first")} AS first_given,
                 {campaign_evidence.date_given("_sc", "last_seen", "i_last")} AS last_given
            WHERE size(malware_list) > 0 AND indicator_total > 0
            // PR-N5 C5 (Devil's Advocate F3, audit 09): deterministic
            // zone ordering. ``apoc.coll.toSet()`` dedupes but preserves
            // the INSERTION order of its input, which here comes from
            // ``reduce()`` iterating ``all_indicators`` in the order
            // ``collect(DISTINCT i)`` returned them — a Neo4j-internal
            // iteration order that's non-deterministic across runs.
            // Net: ``c.zone`` on the same logical campaign would come
            // out ``["healthcare","energy"]`` one run and
            // ``["energy","healthcare"]`` the next — same set, different
            // list. Downstream diff tooling (Neo4j MERGE detect-change,
            // STIX/GraphQL serialization) would flag the node as "updated"
            // on every enrichment run even when nothing semantically changed,
            // and dashboards/queries doing ``c.zone[0]`` would see the
            // "primary" zone flicker. Wrapping in ``apoc.coll.sort()``
            // pins the list to a stable alphabetical order.
            WITH a, malware_list, indicator_total, first_seen, last_seen, earliest, latest, first_given, last_given,
                 apoc.coll.sort(
                     apoc.coll.toSet(
                         reduce(z=[], ind IN all_indicators | z + coalesce(ind.zone, []))
                     )
                 ) AS all_zones,
                 {campaign_evidence.campaign_links("a")} AS actor_evidence
            MERGE (c:Campaign {{name: a.name + ' Campaign'}})
            ON CREATE SET c.created_at = datetime(),
                          c.actor_name = a.name,
                          c.uuid = $campaign_uuids[a.name],
                          c.edgeguard_managed = true
            WITH a, c, malware_list, indicator_total, first_seen, last_seen, earliest, latest, first_given, last_given, all_zones, actor_evidence
            // 2026-12-24: one a partner created since the names were read is left as it is.
            WHERE c.edgeguard_managed = true
            // 2026-12-24: the tags are the actor's own now (they only grew, so a feed that left the actor stayed).
            SET c.tags             = {campaign_evidence.actor_tags("a")},
                c.aliases          = {campaign_evidence.actor_aliases("a")},
                c.active           = CASE WHEN indicator_total > 0 THEN true ELSE c.active END,
                c.last_updated     = datetime(),
                c.indicator_count  = indicator_total,
                c.malware_count    = size(malware_list),
                // The dates only widen, so an indicator that expires keeps its dates on the campaign, but only while
                // an indicator of the campaign, expired or not, gives them (2026-12-24, ``campaign_evidence.date_given``):
                // a date whose indicator is no longer one (its record was deleted or is now restricted, its link or its
                // malware is no evidence any more) goes (``campaign_evidence.date_left``).
                c.first_seen       = CASE WHEN c.first_seen IS NULL OR first_seen < c.first_seen THEN first_seen
                                       WHEN NOT first_given THEN earliest
                                       ELSE c.first_seen END,
                c.last_seen        = CASE WHEN c.last_seen IS NULL OR last_seen > c.last_seen THEN last_seen
                                       WHEN NOT last_given THEN latest
                                       ELSE c.last_seen END,
                c.zone             = all_zones,
                c.uuid             = coalesce(c.uuid, $campaign_uuids[a.name])
            WITH a, c, actor_evidence
            // 2026-10: the campaign is as restricted as the links it rests on (``_campaign_tlp``).
            SET {_campaign_tlp("c", "actor_evidence")}
            // 2026-12-24: a RUNS a partner wrote is left to the partner (``campaign_evidence.partner_holds``).
            FOREACH (_ IN CASE WHEN {campaign_evidence.partner_holds("a", "RUNS", "c")} THEN [] ELSE [1] END |
            MERGE (a)-[r_runs:RUNS {{edgeguard_managed: true}}]->(c)
            // PR-N8 HIGH (audit Cross-Checker, 2026-04-21): stamp
            // created_at / updated_at so this edge is visible to cloud
            // delta-sync + STIX incremental export (both filter by
            // r.updated_at >= cutoff — see docs/CLOUD_SYNC.md). Pre-fix
            // the RUNS edge was missing both timestamps, so every
            // re-run was invisible to delta consumers. Same omission
            // existed on PART_OF_CAMPAIGN(malware) and REFERS_TO — fixed below.
            ON CREATE SET r_runs.src_uuid = a.uuid, r_runs.trg_uuid = c.uuid,
                          r_runs.created_at = datetime()
            SET r_runs.src_uuid = coalesce(r_runs.src_uuid, a.uuid),
                r_runs.trg_uuid = coalesce(r_runs.trg_uuid, c.uuid),
                r_runs.updated_at = datetime(),
                r_runs.edgeguard_managed = true,
                // 2026-10 (explainability, relationship provenance): the campaign is built from
                // the actor's links to malware (ATTRIBUTED_TO and, since 2026-10-16, USES_MALWARE),
                // so RUNS carries the strongest link's confidence, their relationship types, and
                // their feeds, record ids and MISP events: those of the current links (replaced,
                // not added to, so RUNS names no pulse build_relationships step 2d removed or trimmed).
                {_links_evidence("r_runs", "actor_evidence")})
            RETURN count(DISTINCT c) AS campaigns
            """
            result = session.run(
                create_cypher,
                campaign_uuids=campaign_uuids,
                **rules,
                timeout=NEO4J_READ_TIMEOUT,
            )
            record = result.single()
            results["campaigns_created"] = record["campaigns"] if record else 0

            # Defense-in-depth: if any prior race wrote a Campaign with NULL
            # uuid (from before this guard landed), backfill it now using the
            # same precomputed dict. Costs one cheap query — covers historical
            # corruption + any rare leak we missed.
            backfill_cypher = """
            MATCH (c:Campaign)
            WHERE c.edgeguard_managed = true AND c.uuid IS NULL AND c.actor_name IN keys($campaign_uuids)
            SET c.uuid = $campaign_uuids[c.actor_name]
            RETURN count(c) AS backfilled
            """
            bf = session.run(backfill_cypher, campaign_uuids=campaign_uuids, timeout=NEO4J_READ_TIMEOUT).single()
            backfilled = bf["backfilled"] if bf else 0
            if backfilled:
                logger.info(
                    "[CAMPAIGN] backfilled c.uuid on %d pre-existing Campaign nodes (likely from a pre-round-21 race)",
                    backfilled,
                )
            query_pause()

            # Step 1b (2026-11-02): the campaigns' sector labels (:Finance, :Healthcare, :Energy) follow the
            # zones Steps 0d and 1 set. The sync labels nodes at its end, before this builder runs, so a campaign
            # had no label until the next sync (none after a fresh baseline), and kept a label its zones
            # no longer gave (``sector_labels``).
            record = session.run(
                CAMPAIGN_SECTOR_LABELS_CYPHER, sector_labels=list(SECTOR_LABELS), timeout=NEO4J_READ_TIMEOUT
            ).single()
            results["sector_labels_added"] = int((record["added"] if record else 0) or 0)
            results["sector_labels_removed"] = int((record["removed"] if record else 0) or 0)
            logger.info(
                "[CAMPAIGN] sector labels: %d added, %d removed on %d campaigns",
                results["sector_labels_added"],
                results["sector_labels_removed"],
                int((record["campaigns"] if record else 0) or 0),
            )
            query_pause()

            # Step 2: Link malware to their campaigns. Both endpoints have
            # n.uuid by now (Malware via merge_node_with_source, Campaign via
            # step 1 above) so the edge SET reads bound .uuid directly.
            # 2026-10-16: every malware with an evidence link to the campaign's actor (ATTRIBUTED_TO
            # or USES_MALWARE) is a member; the link rests on those links (one or both). 2026-11-06: a
            # shared malware only through a link that counts for one of its indicators, and the member
            # link rests on those links only. 2026-12-24: of those, the links the campaign rests on
            # (``campaign_evidence.campaign_links``), so an open campaign has no member only a restricted claim gives.
            link_malware = f"""
            MATCH (c:Campaign) WHERE c.edgeguard_managed = true
            MATCH (a:ThreatActor {{name: c.actor_name}})
            WITH c, {campaign_evidence.campaign_links("a")} AS _links
            UNWIND {campaign_evidence.malware_of("_links")} AS m
            WITH c, m, {campaign_evidence.links_of("_links", "m")} AS member_evidence
            WHERE NOT {campaign_evidence.partner_holds("m", "PART_OF_CAMPAIGN", "c")}
            MERGE (m)-[r:PART_OF_CAMPAIGN {{edgeguard_managed: true}}]->(c)
            // PR-N8 HIGH (audit Cross-Checker): stamp created_at /
            // updated_at so PART_OF_CAMPAIGN(malware) edges are visible to
            // cloud delta-sync. See RUNS comment above for rationale.
            ON CREATE SET r.src_uuid = m.uuid, r.trg_uuid = c.uuid,
                          r.created_at = datetime()
            SET r.src_uuid = coalesce(r.src_uuid, m.uuid),
                r.trg_uuid = coalesce(r.trg_uuid, c.uuid),
                r.updated_at = datetime(),
                r.edgeguard_managed = true,
                // 2026-10 (explainability, relationship provenance): the strongest of the links it
                // rests on, their relationship types, and their provenance (replaced, not added to:
                // it follows the links' removal and trimming).
                {_links_evidence("r", "member_evidence")}
            RETURN count(*) AS links
            """
            result = session.run(link_malware, **rules, timeout=NEO4J_READ_TIMEOUT)
            record = result.single()
            results["links_created"] += record["links"] if record else 0
            query_pause()

            # Step 3a: Link active indicators to their campaigns (top 100 per
            # campaign by recency).
            #
            # PR-M3d §8-RI-S3-Camp (CRITICAL): the old implementation used
            # ``collect(i)[0..100]`` which returns the first 100 in Neo4j's
            # internal iteration order — NOT a stable order across runs.
            # Combined with MERGE's no-delete semantic, PART_OF_CAMPAIGN edges
            # accumulated monotonically: run N attached {i1..i100}, run N+1
            # attached {i17..i116}, old 16 kept their edges forever. After
            # 730 daily runs, a ThreatActor with 10k active indicators had
            # EVERY single one wired via PART_OF_CAMPAIGN — defeating the 100-cap's
            # purpose and producing a non-deterministic graph where "is
            # indicator X PART_OF_CAMPAIGN campaign C?" depended on history, not
            # current state.
            #
            # Fix:
            # (a) Deterministic ordering via ``ORDER BY i.first_imported_at
            #     DESC, i.value ASC`` BEFORE the slice. Newest-first with a
            #     stable tiebreaker on value. Same input graph → same top-
            #     100 every run.
            # (b) ``r.updated_at = datetime()`` stamped unconditionally on
            #     every MERGE so Step 3b below can prune edges that WEREN'T
            #     touched this run (i.e., indicators that have fallen out
            #     of the top 100 since the last run).
            # (c) ``r.created_at`` on ON CREATE for audit-trail.
            #
            # Net: PART_OF_CAMPAIGN edges for each Campaign always equal the current
            # top-100 of active indicators. Reproducible, bounded, matches
            # the documented "sample: up to 100 per campaign" contract.
            #
            # 2026-10-16: the slice takes 100 distinct indicators (it took 100 paths, so an
            # indicator reached through two member malware, or through a malware that is both
            # attributed to and used by the actor, took two places), reached through INDICATES to
            # any member malware; the indicator type breaks a tie of date and value (the indicator
            # key is type and value), so the order is total.
            #
            # 2026-11-02: newest first by the sources' own dates, the latest last date of the
            # indicator's SOURCED_FROM edges (``indicator_seen_dates.edge_last``, the definition the
            # campaign's last_seen reads), or when EdgeGuard created the node when no edge dates it
            # (``indicator_seen_dates.sample_date``). The node's ``last_reported_at`` is the MISP
            # record time, the time of the push, for every item of a feed that sends no last-seen
            # date (MalwareBazaar, SSL Blacklist, often ThreatFox), so ordering by it put those items
            # above indicators their sources reported later (an OTX report carries OTX's own date).
            #
            # 2026-11-06: the candidates are those of Step 1: an indicator of a shared malware joins
            # only through a link of the actor that its record reported it with, whichever member it
            # reaches, and its paths (confidence, evidence types, provenance, TLP) are those links
            # only. The list of shared malware reaches the batches through ``params``. Without it a
            # Cobalt Strike family of 2,238 active indicators filled the 100 places of every campaign
            # whose actor ATT&CK says uses it, ahead of the actor's own indicators.
            #
            # PR-N21 (next-baseline robustness): wrap in
            # ``apoc.periodic.iterate`` with one Campaign per batch so the
            # cartesian explosion (Campaign × Malware × Indicator) doesn't
            # materialize in a single transaction. Pre-N21 the un-batched
            # version produced an intermediate row count of (n_campaigns ×
            # avg_malware × avg_indicators) ≈ 0.5–3M rows for the cloud
            # graph (156 campaigns × ~22 malware × ~159 indicators) — fine
            # at 1-year scale, fragile at 730-day scale. The
            # 2026-04-22 Campaign = 0 incident was almost certainly this
            # query timing out / OOMing inside a single TX, then the
            # broad ``except Exception`` (now removed) swallowing the
            # raise.
            link_indicators_batched = (
                """
            CALL apoc.periodic.iterate(
              "MATCH (c:Campaign) WHERE c.edgeguard_managed = true RETURN c",
              "MATCH (a:ThreatActor {name: c.actor_name})
               WITH c, a, __LINKS__ AS _links
               WITH c, a, _links, __MEMBERS__ AS _members, __LEVEL__ AS _level
               UNWIND _members AS m
               MATCH (m)<-[_ix:INDICATES]-(i:Indicator)
               WHERE i.active = true AND __WITHIN__ AND __JOINS__
               WITH DISTINCT c, a, _links, _level, i
               WITH c, a, _links, _level, i, apoc.coll.max([_d IN __SEEN_DATES__ WHERE __IS_DATE__ | _d.l]) AS _records_last
               WITH c, a, _links, _level, i, __SAMPLE_DATE__ AS _sample_date
               ORDER BY _sample_date IS NULL, _sample_date DESC, i.value ASC, i.indicator_type ASC
               WITH c, a, _links, _level, collect(i)[0..100] AS _top
               UNWIND _top AS i
               WITH c, a, i, __PATHS__ AS _paths
               WHERE NOT __PARTNER_HOLDS__
               MERGE (i)-[r:PART_OF_CAMPAIGN {edgeguard_managed: true}]->(c)
               ON CREATE SET r.created_at = datetime(),
                             r.src_uuid = i.uuid,
                             r.trg_uuid = c.uuid
               SET r.src_uuid = coalesce(r.src_uuid, i.uuid),
                   r.trg_uuid = coalesce(r.trg_uuid, c.uuid),
                   r.updated_at = datetime(),
                   r.edgeguard_managed = true,
                   __CAMPAIGN_EVIDENCE__,
                   __INHERITED_PROV__,
                   r.tlp = __TLP_OF_PATHS__",
              {batchSize: 25, parallel: false, retries: 2, params: {__PARAMS__}}
            )
            YIELD batches, total, errorMessages, failedBatches, failedOperations, wasTerminated,
                  batch, operations, updateStatistics
            RETURN batches, total, errorMessages, failedBatches, failedOperations, wasTerminated,
                   batch, operations, updateStatistics
            """.replace("__PARAMS__", ", ".join(f"{name}: ${name}" for name in rules))
                .replace(
                    # 2026-12-24: the links the campaign rests on and their level; its indicators, their
                    # ``INDICATES`` links and the records that date them are within it (``campaign_evidence``).
                    "__LINKS__",
                    campaign_evidence.campaign_links("a"),
                )
                .replace("__LEVEL__", campaign_evidence.links_level("_links"))
                .replace("__WITHIN__", campaign_evidence.indicator_within("i", "_ix", "_level"))
                .replace("__SEEN_DATES__", campaign_evidence.seen_dates("i", "_level"))
                .replace("__IS_DATE__", campaign_evidence.is_date("_d.l"))
                .replace("__PARTNER_HOLDS__", campaign_evidence.partner_holds("i", "PART_OF_CAMPAIGN", "c"))
                .replace(
                    # 2026-10-16: the campaign's members and the indicator's paths to the actor through
                    # them, each ``[INDICATES, ATTRIBUTED_TO or USES_MALWARE]`` (``campaign_evidence``).
                    "__MEMBERS__",
                    campaign_evidence.malware_of("_links"),
                )
                .replace(
                    # 2026-11-06: an indicator of a shared malware joins only through a link of the actor
                    # that counts for it, as in Step 1 (``campaign_evidence.indicator_joins``).
                    "__JOINS__",
                    campaign_evidence.indicator_joins("i", "m", "_links", level="_level"),
                )
                .replace(
                    # 2026-11-02: the sample's order, by the sources' own dates (``indicator_seen_dates``).
                    # 2026-12-24: one without a date comes last, and a text a partner stored is none.
                    "__SAMPLE_DATE__",
                    f"[_sd IN [{indicator_seen_dates.sample_date('_records_last', 'i')}] "
                    f"WHERE {campaign_evidence.is_date('_sd')}][0]",
                )
                .replace(
                    "__PATHS__",
                    campaign_evidence.indicator_paths("i", "a", "_links", level="_level"),
                )
                .replace(
                    # 2026-10 (relationship provenance): that of both links of every path from the
                    # indicator to the campaign's actor, replaced on each run.
                    "__INHERITED_PROV__",
                    campaign_evidence.single_quoted(
                        aggregated_prov_set("r", "_p IN _paths", ["_p[0]", "_p[1]"], replace=True, restricted=True)
                    ),
                )
                .replace(
                    # 2026-10: the most restrictive TLP of every link of every path (a curated
                    # USES_MALWARE claim carries the package's level).
                    "__TLP_OF_PATHS__",
                    campaign_evidence.links_tlp("reduce(_flat = [], _p IN _paths | _flat + _p)"),
                )
                .replace(
                    # 2026-10 (explainability): the indicator's best path to the campaign's actor, each
                    # path as strong as its weaker link; over every path, so the row order does not
                    # matter. The relationship types of every path (INDICATES and the actor's links).
                    "__CAMPAIGN_EVIDENCE__",
                    _campaign_evidence(
                        "r",
                        _strongest(
                            "[_p IN _paths | " + _weaker("_p[0].confidence_score", "_p[1].confidence_score") + "]"
                        ),
                        campaign_evidence.evidence_types("reduce(_flat = [], _p IN _paths | _flat + _p)"),
                        quote="'",
                    ),
                )
            )
            result = session.run(link_indicators_batched, **rules, timeout=NEO4J_READ_TIMEOUT)
            record = result.single()
            if record:
                # Fail loudly: any per-batch failure counts as a partial
                # data-loss event; we want the operator to see it. Every
                # APOC failure column is read, not only errorMessages: a
                # heap OOM inside a batch reports empty errorMessages with
                # failedBatches=1 and batch.errors set.
                failures = apoc_iterate_failures(record)
                if failures:
                    raise RuntimeError(f"[CAMPAIGNS] link_indicators apoc.periodic.iterate batch failures: {failures}")
            query_pause()

            # Bugbot round 1 (PR #105, MEDIUM): the pre-fix code used
            # ``record.get("committedOperations")`` as the PART_OF_CAMPAIGN link
            # count. Per APOC docs ``committedOperations`` is the number
            # of SUCCESSFUL INNER-STATEMENT EXECUTIONS — one per outer row
            # (i.e. one per Campaign) — NOT the number of MERGE rows
            # produced. Pre-N21 ``count(*) AS links`` returned ~15,600
            # for 156 campaigns × ~100 indicators; using
            # committedOperations would report ~156 instead → ~100× low.
            # The ``[CAMPAIGNS] Built N campaigns, M links`` log at the
            # end of build_campaign_nodes would show a misleading M.
            #
            # Fix: run a follow-up count query keyed on
            # ``r.updated_at >= $run_start_at`` — this gives the true
            # count of PART_OF_CAMPAIGN edges touched by THIS run's Step 3a
            # (same freshness marker Step 3b uses to prune).
            links_count_query = """
            MATCH (:Indicator)-[r:PART_OF_CAMPAIGN]->(:Campaign)
            WHERE r.edgeguard_managed = true AND r.updated_at >= datetime($run_start_at)
            RETURN count(r) AS links
            """
            links_result = session.run(
                links_count_query, run_start_at=run_start_at, timeout=NEO4J_READ_TIMEOUT
            ).single()
            results["links_created"] += int((links_result["links"] if links_result else 0) or 0)

            # Step 3b: Prune stale PART_OF_CAMPAIGN edges — indicators that WERE in a
            # prior run's top-100 but aren't in THIS run's (aged out, retired,
            # or displaced by newer active indicators).
            #
            # PR-M3d: without this prune, Step 3a's deterministic-top-100
            # still accumulates across runs (MERGE never removes). We use
            # ``r.updated_at`` as the freshness marker: every edge touched
            # by Step 3a above gets ``r.updated_at = datetime()`` (which is
            # always >= ``$run_start_at`` captured below). Any PART_OF_CAMPAIGN edge
            # with ``r.updated_at < $run_start_at`` OR ``r.updated_at IS
            # NULL`` (from pre-fix edges) is stale and gets deleted.
            #
            # Type note: ``$run_start_at`` is passed as an ISO-8601 string
            # from Python (``datetime.now(timezone.utc).isoformat()``).
            # Neo4j returns NULL when comparing a DateTime to a String, so
            # we parse it to a temporal via ``datetime($run_start_at)``.
            # Same pattern as merge_indicators_batch in neo4j_client.py.
            #
            # Edge case: if Step 3a failed mid-run (transaction abort), some
            # edges may have stale timestamps. Idempotent — next successful
            # run reconciles.
            prune_indicators = f"""
            MATCH (i:Indicator)-[r:PART_OF_CAMPAIGN]->(c:Campaign)
            WHERE r.edgeguard_managed = true
              AND (r.updated_at IS NULL OR r.updated_at < datetime($run_start_at))
            {_DELETE_AND_STAMP}
            """
            prune_result = session.run(
                prune_indicators,
                run_start_at=run_start_at,
                timeout=NEO4J_READ_TIMEOUT,
            )
            prune_record = prune_result.single()
            pruned = prune_record["pruned"] if prune_record else 0
            if pruned:
                logger.info(
                    "[CAMPAIGN] pruned %d stale PART_OF_CAMPAIGN edges (aged out of top-100 or pre-fix residue)",
                    pruned,
                )
            results["links_pruned"] = links_pruned + pruned
            query_pause()

            # Step 4: Count re-activated campaigns (updated in this run, now active)
            result = session.run(
                _CAMPAIGNS_STAMPED_THIS_RUN_CYPHER, run_start_at=run_start_at, timeout=NEO4J_READ_TIMEOUT
            )
            record = result.single()
            reactivated = record["count"] if record else 0
            if reactivated > 0:
                logger.info(f"  [OK] {reactivated} campaigns active (updated in this run)")
            query_pause()

            # Step 5 (2026-11-06): the campaigns record the shared-malware rule this run judged with
            # (``c.shared_malware_actors``, 0 = off, and ``c.shared_malware``, the names), last, so a
            # run that fails before leaves the previous run's. The acceptance checks judge each campaign
            # with the list on it, so a list that a later sync's links change (a seventh actor linked to
            # a malware) cannot fail a campaign built correctly.
            session.run(
                _RECORD_SHARED_MALWARE_CYPHER,
                min_actors=min_actors,
                shared_malware=shared_malware,
                timeout=NEO4J_READ_TIMEOUT,
            ).single()

    except Exception as e:
        # PR-N21 BLOCKER (root cause of 2026-04-22 cloud Campaign = 0):
        # the pre-N21 swallower ate exceptions and returned
        # ``{campaigns_created: 0, links_created: 0}``. Airflow saw a
        # clean dict, marked the task SUCCESS, and the operator
        # discovered Campaign = 0 only via post-baseline manual
        # inspection. With 156 qualifying ThreatActors in the cloud
        # graph, the expected output was ~156 Campaigns; the actual
        # output was 0 because the link_indicators step (likely
        # exception cause: Neo4j transaction memory / timeout on the
        # un-batched MATCH (c)<-[:RUNS]-(a)<-[:ATTRIBUTED_TO]-(m)<-
        # [:INDICATES]-(i) cartesian) raised mid-run.
        # Fix: re-raise. Airflow then marks task FAILED with the real
        # traceback, and the operator gets a 1-shot diagnostic instead
        # of a multi-day mystery. See also: ``link_indicators`` is now
        # wrapped in ``apoc.periodic.iterate`` (this PR) to reduce the
        # likelihood of the underlying timeout in the first place.
        logger.error(f"[CAMPAIGNS] build_campaign_nodes FAILED: {e}", exc_info=True)
        raise

    logger.info(f"[CAMPAIGNS] Built {results['campaigns_created']} campaigns, {results['links_created']} links")
    return results


# ---------------------------------------------------------------------------
# JOB 3: ThreatActor alias-duplicate merge
# ---------------------------------------------------------------------------
# OTX pulses and MISP galaxy tags name the same actor under several labels
# (``reddelta`` / ``twill typhoon`` / ``unc6384`` next to the MITRE node
# ``mustang panda`` whose ``aliases[]`` already lists all three). Each label
# became its own ThreatActor node, splitting the actor's Malware
# ATTRIBUTED_TO edges, Campaigns and technique links across N nodes.
# This job folds every NON-MITRE node whose name is an alias of exactly ONE
# MITRE-sourced actor into that canonical node with
# ``apoc.refactor.mergeNodes``. It runs BEFORE ``build_campaign_nodes`` so
# campaigns are materialised on the merged actor.
#
# 2026-10: the canonical threat-actor reference (``src/reference/
# canonical_threat_actors.json``, see ``src/canonical_threat_actors.py``) adds a
# second rule: a non-MITRE node whose name resolves there to another canonical
# actor that is a node on the graph folds into that node (``lazarus`` into
# ``lazarus group``, ``cl0p`` into ``clop``). A MITRE-sourced node is never a
# duplicate; a duplicate the two rules give different canonicals, and a node
# that would be both a canonical and a duplicate in one run, are skipped. When
# the file is missing, unreadable or inconsistent the job logs one warning and
# runs on ATT&CK aliases alone.
#
# String-level hygiene for the SAME problem at ingest (composite / generic
# names) lives in ``src/actor_name_hygiene.py``.
# ---------------------------------------------------------------------------

_ACTOR_ALIAS_MERGE_ENV_FLAG = "EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE"
_ACTOR_ALIAS_MERGE_BATCH_SIZE = 200  # (canonical, duplicate) pairs per transaction
_ACTOR_ALIAS_MERGE_MAX_PAIRS_PER_RUN = 2000  # hard cap; the rest waits for the next run
_ACTOR_ALIAS_MERGE_MITRE_SOURCE = "mitre_attck"  # SOURCE_TAGS["mitre"] — canonical actors

# ``apoc.refactor.mergeNodes`` property strategy. First node in the list is
# the canonical; ``"discard"`` keeps the canonical's value, ``"combine"``
# unions both values into a list. Every SCALAR the rest of the codebase
# reads as a scalar is listed explicitly as ``"discard"`` so it can never be
# silently turned into a list; every list-typed accumulator is
# ``"combine"``. ``".*"`` is APOC's catch-all — ``"discard"`` so an
# unforeseen scalar also stays scalar (the ``".*": "combine"`` wildcard is
# deliberately NOT used). The same map governs relationship properties when
# ``mergeRels: true`` collapses two parallel edges, hence the edge-side
# list props (``sources``, ``source_ids``) are included.
_ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY: Dict[str, str] = {
    # identity — canonical wins; the UNIQUE(name) constraint stays satisfied
    "name": "discard",
    "uuid": "discard",
    "mitre_id": "discard",
    # node scalars (merge_node_with_source / merge_actor / decay job). The merge statement sets
    # ``description`` and ``description_source`` afterwards to the pair the source ranking keeps
    # (2026-10-16, ``_alias_merge_apply_cypher``), so "discard" never splits them.
    "description": "discard",
    "description_source": "discard",
    # 2026-11-28: the description's flags, set afterwards with the description the ranking keeps.
    "description_truncated": "discard",
    "description_length": "discard",
    "confidence_score": "discard",
    "tag": "discard",
    "active": "discard",
    "first_imported_at": "discard",
    "last_updated": "discard",
    "last_imported_from": "discard",
    "edgeguard_managed": "discard",
    "retired_at": "discard",
    "retired_by": "discard",
    "sophistication": "discard",
    "primary_motivation": "discard",
    "resource_level": "discard",
    # ``discard`` keeps the canonical's value, which the merge statement first sets to the most
    # restrictive level of the group (2026-10): TLP is never loosened on a node by a merge. Parallel links that
    # collapse first take the most restrictive level of their group too (``_strongest_on_parallel_edges``).
    "tlp": "discard",
    "attribute_tlp": "discard",
    # node lists (accumulators)
    "aliases": "combine",
    "source": "combine",
    "zone": "combine",
    "tags": "combine",
    "uses_techniques": "combine",
    # 2026-11-30 (build spec L4-4): ``reported_techniques`` and ``pulse_ids`` hold open reports only (build step 1c),
    # so the union of two nodes' lists stays open-only; the next build writes the recompute, sorted
    "reported_techniques": "combine",
    # 2026-10: the software lists (ATT&CK ``uses`` and pulse families) were "discard" by the
    # wildcard, so a folded duplicate's claims were lost from the canonical node
    "uses_malware": "combine",
    "uses_tools": "combine",
    "misp_event_ids": "combine",
    "misp_attribute_ids": "combine",
    "pulse_ids": "combine",
    # 2026-10 (explainability): the names of the nodes folded into this one, kept across merges
    "merged_from": "combine",
    link_records.MERGED_FROM_RESTRICTED: "combine",
    # edge lists (only relevant when mergeRels collapses parallel edges);
    # ``misp_event_ids`` above covers edges too
    "sources": "combine",
    "source_refs": "combine",
    # 2026-10 (explainability): the revoked ATT&CK ids a technique link was cited by
    "cited_ids": "combine",
    # 2026-11-29 (feed-link levels, ``link_tlp``): the restricted assertions of a link and the level of each curated
    # claim; two parallel links that collapse keep the union (``attribute_tlp`` stays a scalar through the wildcard)
    "restricted_refs": "combine",
    "restricted_event_ids": "combine",
    "claim_tlps": "combine",
    # 2026-11-28 (report links): the names a report stated for a malware family or an actor, and the industries it
    # stated for a sector; two report links that collapse keep the union (``link_version`` and ``links_write_id``
    # stay scalars through the wildcard)
    "cited_names": "combine",
    "cited_industries": "combine",
    # 2026-10-16 (sector evidence): on a SOURCED_FROM edge, the zones the source's records gave the
    # node, those it stated itself and which record stated which; two edges of a folded node to one
    # Source keep the union, so a sector link still names that source and cites its records
    "zones": "combine",
    "stated_zones": "combine",
    "stated_refs": "combine",
    # 2026-12-19 (S1b, build spec S1-5): a SOURCED_FROM edge's record entries and link facts (0.2.2, 0.2.3); two
    # edges of a folded node to one Source keep both sets (the wildcard would drop the duplicate's), and the
    # normalise step sorts them and recomputes the edge's values from them (``_alias_merge_normalise_cypher``)
    "record_tlps": "combine",
    "link_facts": "combine",
    # everything else: keep the canonical's value, never listify
    ".*": "discard",
}

# Candidate pairs. ``d`` must NOT be MITRE-sourced, ``c`` MUST be, and
# ``toLower(trim(d.name))`` must equal ``toLower(trim(x))`` for some
# ``x IN c.aliases``. Placeholder names (``"unknown"``, ``"apt"`` …) are
# excluded on both sides — same ``_REJECTED_PLACEHOLDER_NAMES`` gate that
# ``build_relationships`` Q2 applies to alias matching. Grouped per
# duplicate so the caller can apply the ambiguity guard
# (``size(canonical_names) > 1`` → skip).
# 2026-12-24 (owner decision): a node another system created takes no part in a merge, neither as the kept node nor as
# a duplicate: EdgeGuard deletes no node it did not create and joins nothing into one. The reads and the merge
# statements of both jobs take EdgeGuard's own nodes only.
_ACTOR_ALIAS_MERGE_CANDIDATES_CYPHER = f"""
MATCH (d:ThreatActor)
WHERE d.edgeguard_managed = true
  AND d.name IS NOT NULL
  AND size(trim(d.name)) > 0
  AND NOT toLower(trim(d.name)) IN $placeholders
  AND NOT {link_records.cypher_fed_by("d", "$mitre_source")}
WITH d, toLower(trim(d.name)) AS dup_key
MATCH (c:ThreatActor)
WHERE c <> d
  AND c.edgeguard_managed = true
  AND {link_records.cypher_fed_by("c", "$mitre_source")}
  AND c.aliases IS NOT NULL
  AND dup_key IN [x IN c.aliases
                  WHERE x IS NOT NULL
                    AND size(trim(toString(x))) > 0
                    AND NOT toLower(trim(toString(x))) IN $placeholders
                  | toLower(trim(toString(x)))]
WITH d, collect(DISTINCT c.name) AS canonical_names
RETURN d.name AS duplicate_name, canonical_names
ORDER BY duplicate_name
"""

# One read of every ThreatActor node's name and sources: the reference rule's
# candidates are computed from it in Python (``reference_merge_candidates``).
_ACTOR_ALIAS_MERGE_ACTORS_CYPHER = f"""
MATCH (a:ThreatActor)
WHERE a.edgeguard_managed = true AND a.name IS NOT NULL
RETURN a.name AS name, {link_records.cypher_feeds("a")} AS source
"""

# APOC's ``combine`` keeps a list only when the merged values differ: when the canonical
# and a duplicate hold the same value (``zone = ["global"]`` on both, or
# ``r.sources = ["alienvault_otx"]`` on two parallel edges) it stores that one value as a
# plain string. Found on the 730-day graph (2026-10-14): the 11 MITRE actors that had
# absorbed an OTX duplicate held ``zone`` as a string, and 21 of their ATTRIBUTED_TO edges
# held ``r.sources`` as a string. Every ``combine`` property is a list by contract, so the
# canonical node is wrapped back into lists in the merge statement itself, and the node and
# all of its edges again after each merge batch.
# On edges only the provenance lists are lists: ``source`` on a SOURCED_FROM edge is the
# scalar source id (``combine`` of two parallel edges to the same Source keeps it scalar) and
# must stay one; the node keys (``zone``, ``aliases`` …) do not exist on edges. APOC's
# ``singleElementAsArray`` option is not used for that reason: it applies to edges too.
_ACTOR_ALIAS_MERGE_EDGE_LIST_PROPS: Tuple[str, ...] = (
    "cited_ids",
    "cited_industries",
    "cited_names",
    "claim_tlps",
    "link_facts",
    "misp_event_ids",
    "record_tlps",
    "restricted_event_ids",
    "restricted_refs",
    "source_refs",
    "sources",
    "stated_refs",
    "stated_zones",
    "zones",
)
# The ``combine`` lists that exist on edges only; every other ``combine`` key is a node list.
_ALIAS_MERGE_EDGE_ONLY_PROPS: Tuple[str, ...] = (
    "sources",
    "source_refs",
    "cited_ids",
    "cited_names",
    "cited_industries",
    "zones",
    "stated_zones",
    "stated_refs",
    "restricted_refs",
    "restricted_event_ids",
    "claim_tlps",
    "record_tlps",
    "link_facts",
)
_ACTOR_ALIAS_MERGE_LIST_PROPS: Tuple[str, ...] = tuple(
    sorted(
        k
        for k, v in _ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY.items()
        if v == "combine" and k not in _ALIAS_MERGE_EDGE_ONLY_PROPS
    )
)


def _list_or_wrapped(ref: str) -> str:
    """Cypher: ``ref`` as a de-duplicated list (``[x]`` for a scalar, null stays null).

    ``apoc.coll.toSet`` alone raises on a string (``Can't coerce String to List``)."""
    return (
        f"CASE WHEN {ref} IS NULL THEN NULL "
        f'WHEN apoc.meta.cypher.type({ref}) STARTS WITH "LIST" THEN apoc.coll.toSet({ref}) '
        f"ELSE [{ref}] END"
    )


# The report links an actor or malware merge moves (``report_links.MERGED_CITED_TYPES``).
_MERGED_REPORT_LINK_TYPES = _rel_prov._cy_list(tuple(report_links.MERGED_CITED_TYPES.values()))


def _merge_side(direction: str) -> str:
    """The pattern of the links ``r`` between a node ``n`` of a merge group and another node ``x``."""
    return "(n)-[r]->(x)" if direction == "out" else "(n)<-[r]-(x)"


def _report_link_deleted(rel_type: str) -> str:
    """Clauses of ``_partner_links_aside`` (2026-12-24): the counters of the report ``x`` whose own links of *rel_type* in
    ``group`` are about to go, as the link writer counts such a report: the links it has left, and the names stated for
    the deleted ones as unresolved. ``report_graph_checks`` holds the counters against the links."""
    kind = report_links.MEMBER_KINDS[rel_type]
    names = "reduce(_n = 0, _l IN own | _n + CASE WHEN size(coalesce(_l.cited_names, [])) > 0 THEN size(_l.cited_names) ELSE 1 END)"
    return (
        "    WITH x, rel_type, group, [_l IN group WHERE _l.edgeguard_managed = true] AS own\n"
        f"    FOREACH (_ IN CASE WHEN rel_type = '{rel_type}' AND size(own) > 0 THEN [1] ELSE [] END |\n"
        f"        SET x.{kind}_linked = CASE WHEN COUNT {{ MATCH (x)-[_o:{rel_type}]->() WHERE _o.edgeguard_managed = true }}\n"
        f"                <= size(own) THEN 0 ELSE x.{kind}_linked - size(own) END,\n"
        f"            x.unresolved_{kind} = coalesce(x.unresolved_{kind}, 0) + {names},\n"
        f"            x.unresolved_total = coalesce(x.unresolved_total, 0) + {names})\n"
        "    WITH x, rel_type, group\n"
    )


def _partner_links_aside(label: str, direction: str) -> str:
    """Cypher ``CALL`` block, before ``mergeNodes`` (2026-12-24, build spec P-1): a link another system wrote (no
    ``edgeguard_managed``) that the merge would collapse with another link of its type to the same node is taken out
    into ``partner_links_<direction>`` and deleted. ``_partner_links_back`` writes it again after the merge, every
    property as it was, so it is never combined with an EdgeGuard link or with another partner link. Every other partner
    link moves with its node, unchanged. EdgeGuard's own report link of such a pair is deleted: a pair a partner's
    link joins is left to the partner (``report_links``), and the report counts its names as unresolved, as the link
    writer does (``_report_link_deleted``); the own links of the compiled kinds are deleted by the close
    before (``link_compiler.merge_close_part``), a campaign's by the campaign build after the merge. The partner links
    between two nodes of *label* are taken by a statement of their own, because the other end may be merged in the same
    batch (``_partner_links_within_cypher``)."""
    recount = _report_link_deleted(report_links.MERGED_CITED_TYPES[label]) if direction == "in" else ""
    return (
        "CALL (c, dups) {\n"
        "    UNWIND [c] + dups AS n\n"
        f"    MATCH {_merge_side(direction)}\n"
        f"    WHERE NOT x:{label}\n"
        "    WITH x, type(r) AS rel_type, collect(r) AS group\n"
        "    WHERE size(group) > 1 AND any(_p IN group WHERE coalesce(_p.edgeguard_managed, false) <> true)\n"
        f"{recount}"
        "    UNWIND group AS r\n"
        "    WITH x, rel_type, r, coalesce(r.edgeguard_managed, false) <> true AS partner\n"
        f"    WHERE partner OR rel_type IN {_MERGED_REPORT_LINK_TYPES}\n"
        "    WITH collect(CASE WHEN partner THEN {x: x, type: rel_type, props: properties(r)} END)\n"
        f"             AS partner_links_{direction},\n"
        "         collect(r) AS taken\n"
        "    FOREACH (r IN taken | DELETE r)\n"
        f"    RETURN partner_links_{direction}\n"
        "}\n"
    )


def _partner_links_back(direction: str) -> str:
    """Cypher ``CALL`` block, after ``mergeNodes``: the links ``_partner_links_aside`` took, at the merged ``node``."""
    ends = ("node", "p.x") if direction == "out" else ("p.x", "node")
    return (
        f"CALL (node, partner_links_{direction}) {{\n"
        f"    UNWIND partner_links_{direction} AS p\n"
        f"    CALL apoc.create.relationship({ends[0]}, p.type, p.props, {ends[1]}) YIELD rel\n"
        f"    RETURN count(rel) AS partner_links_back_{direction}\n"
        "}\n"
    )


def _partner_links_within_cypher(label: str, canonical_guard: str, duplicate_guard: str = "") -> str:
    """Run in a merge batch's transaction before its merge statement (2026-12-24): takes out every partner link between a
    node of the batch's groups and a node of the same label (an actor's to an actor), and returns one row, ``links``:
    each link's type, the element ids its two ends have after the merge (a partner's node may have no name;
    ``mergeNodes`` keeps the canonical's id) and that of the node without a label its properties wait on. They stay in
    the database: the driver would give a UTC time back as another value and cannot carry every date.
    ``_partner_links_within_back_cypher``, in the same transaction, writes the links again and deletes those nodes. A
    link between a canonical and its duplicate becomes one of the kept node to itself."""

    def kept(end: str) -> str:
        return f"coalesce([_f IN folded WHERE _f.id = elementId({end}) | _f.into][0], elementId({end}))"

    return (
        _alias_merge_groups_cypher(label, canonical_guard, duplicate_guard) + "UNWIND [c] + dups AS n\n"
        "WITH collect(n) AS nodes, collect({id: elementId(n), into: elementId(c)}) AS folded\n"
        "UNWIND nodes AS n\n"
        f"MATCH (n)-[r]-(:{label})\n"
        "WHERE coalesce(r.edgeguard_managed, false) <> true\n"
        "WITH DISTINCT r, folded\n"
        "WITH r, folded, startNode(r) AS s, endNode(r) AS e\n"
        "CREATE (t)\n"
        "SET t = properties(r)\n"
        f"WITH collect({{type: type(r), kept: elementId(t), s: {kept('s')}, e: {kept('e')}}}) AS links, "
        "collect(r) AS taken\n"
        "FOREACH (r IN taken | DELETE r)\n"
        "RETURN links"
    )


def _partner_links_within_back_cypher(label: str) -> str:
    """The last statement of a merge batch: the ``$links`` that ``_partner_links_within_cypher`` took, every property as
    it was; returns how many."""
    return (
        "UNWIND $links AS l\n"
        "MATCH (t) WHERE elementId(t) = l.kept\n"
        f"MATCH (s:{label}) WHERE elementId(s) = l.s\n"
        f"MATCH (e:{label}) WHERE elementId(e) = l.e\n"
        "CALL apoc.create.relationship(s, l.type, properties(t), e) YIELD rel\n"
        "DELETE t\n"
        "RETURN count(rel) AS back"
    )


def _strongest_on_parallel_edges(direction: str) -> str:
    """Cypher ``CALL`` block: before ``mergeNodes`` collapses parallel edges (same type, same other
    node, same direction) of the canonical and its duplicates, every edge of a group takes the
    strongest evidence of the group: the highest ``confidence_score`` and its ``match_type`` (on a
    tie the alphabetically first label). ``mergeNodes`` keeps one edge's scalars ("discard"), so
    without this a weaker canonical edge would replace a stronger duplicate edge, against the rule
    every writer follows (the stronger evidence keeps the label and the confidence). The group takes the most
    restrictive ``tlp`` of its edges (2026-10), so a collapsed edge is never marked less restrictively than one of the
    edges it replaces.

    Only links EdgeGuard wrote are in a group here (2026-12-24): a partner's are lifted aside before
    (``_partner_links_aside``). An own link of a compiled kind (``link_compiler.own_compiled_link``) is in none either
    (2026-12-19, S2c, build spec S2-14): the merge's close (``link_compiler.merge_close_part``) has deleted or closed
    it, and the compile after the merge writes it from its inputs. So the groups are report links, campaign links and
    ``SOURCED_FROM`` edges (whose level the normalisation then takes from their record entries)."""
    return (
        "CALL (c, dups) {\n"
        "    UNWIND [c] + dups AS n\n"
        f"    MATCH {_merge_side(direction)}\n"
        "    WHERE NOT x IN [c] + dups\n"
        f"      AND NOT {link_compiler.own_compiled_link('r', 'n', 'x', direction)}\n"
        "    WITH x, type(r) AS rel_type, collect(r) AS group\n"
        "    WHERE size(group) > 1\n"
        "    UNWIND group AS e\n"
        "    WITH group, e\n"
        "    ORDER BY coalesce(e.confidence_score, -1.0) DESC,\n"
        "             CASE WHEN e.match_type IS NULL THEN 1 ELSE 0 END, e.match_type\n"
        "    WITH group, head(collect(e)) AS best\n"
        "    WITH group, best,\n"
        f"         reduce(_t = null, _e IN group | {_tlp_most_restrictive_clause('_t', '_e.tlp')}) AS tlp\n"
        "    FOREACH (e IN group | SET e.confidence_score = best.confidence_score, e.match_type = best.match_type,\n"
        "        e.tlp = tlp)\n"
        f"    RETURN count(*) AS parallel_groups_{direction}\n"
        "}\n"
    )


# 2026-11-28 (PR9-7 item 3): before ``mergeNodes`` moves the duplicates' edges to the canonical (and may collapse
# them, ``mergeRels``), every report that links a duplicate as its actor or malware family gets ``links_updated_at``:
# its links change (the edge now ends at another node, or two of them became one), so the report's STIX ``modified``
# must move. A unit subquery: it writes and returns nothing, and the merge's row stays one per canonical. Every writer
# of edges incident to a report label stamps ``links_updated_at`` (``.cursor/BUGBOT.md``).
_REPORT_LINKS_OF_DUPLICATES_STAMP = """CALL (dups) {
    UNWIND dups AS dup
    MATCH (rep:ThreatReport)-[:REPORTS_ACTOR|REPORTS_MALWARE]->(dup)
    SET rep.links_updated_at = datetime()
}
"""


# 2026-11-28 (D1 of the PR5 trial): before ``mergeNodes`` moves a duplicate's report links, each report link of the
# label's type (``report_links.MERGED_CITED_TYPES``) that goes to the duplicate or, from the same report, to the
# canonical gets the ``cited_names`` the link to the canonical has after the merge (``report_links.merged_cited_names``):
# on a rebuilt graph the link pass runs before this merge, so a name the report states resolved to the duplicate by its
# own key and was not cited. ``$report_citations``: canonical name -> ``[{id, names}]``, computed in Python from
# ``_alias_merge_report_citations_cypher`` in the batch's transaction (Python's NFC / strip / lower and sort order, as
# ``plan_links``, are not Cypher's). Every link of a collapsing group gets the same sorted list, so APOC's ``combine``
# keeps it as it is (a one-name list comes back as its name and is wrapped again, ``_alias_merge_normalise_cypher``).
# A unit subquery, like the stamp: the merge's row stays one per canonical.
def _report_links_of_duplicates_cite(rel_type: str) -> str:
    """The unit subquery that sets the planned ``cited_names`` on the *rel_type* report links of a group."""
    return (
        "CALL (c, dups) {\n"
        "    UNWIND coalesce($report_citations[c.name], []) AS cite\n"
        f"    MATCH (:ThreatReport)-[e:{rel_type}]->(t)\n"
        "    WHERE elementId(e) = cite.id AND (t = c OR t IN dups) AND e.edgeguard_managed = true\n"
        "    SET e.cited_names = cite.names\n"
        "}\n"
    )


def _alias_merge_groups_cypher(label: str, canonical_guard: str, duplicate_guard: str = "") -> str:
    """The first part of a merge batch's statements: per group, the canonical ``c`` (re-checked by
    ``canonical_guard``) and its duplicates ``dups`` (never MITRE-sourced, and meeting ``duplicate_guard`` when one is
    given), all of them nodes EdgeGuard created, one row per canonical with at least one duplicate."""
    duplicate_condition = f"\n  AND {duplicate_guard}" if duplicate_guard else ""
    return f"""
UNWIND $groups AS g
MATCH (c:{label} {{name: g.canonical}})
WHERE c.edgeguard_managed = true AND ({canonical_guard})
MATCH (d:{label})
WHERE d.name IN g.duplicates
  AND d <> c
  AND d.edgeguard_managed = true
  AND NOT {link_records.cypher_fed_by("d", "$mitre_source")}{duplicate_condition}
WITH c, collect(DISTINCT d) AS dups
WHERE size(dups) > 0
"""


def _alias_merge_report_citations_cypher(label: str, canonical_guard: str, duplicate_guard: str = "") -> str:
    """Read, in a merge batch's transaction before its merge statement: per group (the merge statement's own groups,
    ``_alias_merge_groups_cypher``) and per report with an EdgeGuard link of the label's type
    (``report_links.MERGED_CITED_TYPES``) to a duplicate, the names of the group's duplicates (every node the merge
    folds into the canonical), the report's TLP and stated names (``report_links.STATED_NAME_LISTS``) and its links of
    the type to the canonical and the duplicates (id, TLP, ``cited_names``): what ``report_links.merged_cited_names``
    needs. One row per (canonical, report); a report a partner's link of the type joins to the group has none, because
    the merge leaves the pair to the partner (``_partner_links_aside``)."""
    rel_type = report_links.MERGED_CITED_TYPES[label]
    stated = report_links.STATED_NAME_LISTS[rel_type]
    return (
        _alias_merge_groups_cypher(label, canonical_guard, duplicate_guard)
        + f"""UNWIND dups AS dup
MATCH (rep:ThreatReport)-[x:{rel_type}]->(dup)
WHERE x.edgeguard_managed = true
WITH DISTINCT c, dups, rep
MATCH (rep)-[e:{rel_type}]->(t)
WHERE t = c OR t IN dups
WITH c, dups, rep, collect(e) AS group
WHERE all(e IN group WHERE coalesce(e.edgeguard_managed, false) = true)
RETURN c.name AS canonical, elementId(rep) AS report, rep.tlp AS report_tlp, rep.{stated} AS stated,
       [d IN dups | d.name] AS duplicates,
       [e IN group | {{id: elementId(e), tlp: e.tlp, cited_names: e.cited_names}}] AS edges
"""
    )


# One ``mergeNodes`` call per canonical with ALL of its duplicates in the
# batch, so rows of the UNWIND never touch each other's nodes (a duplicate
# maps to exactly one canonical thanks to the ambiguity guard). The
# canonical must be MITRE-sourced or a canonical the reference named in this
# run (``$reference_canonicals``), and a duplicate is never MITRE-sourced:
# re-checked here so a stale candidate list can never merge two canonical
# actors. ``c.aliases`` gains the names of the duplicates EdgeGuard serves (2026-12-24: a name only
# restricted records report is no public alias) BEFORE the merge, as
# required, and so does ``c.merged_from`` (explainability, 2026-10: unlike
# ``aliases``, which also hold every source's aliases, it names only the
# nodes this job folded in; those not served go to ``merged_from_restricted``, which no surface shows), and ``c.tlp`` becomes the most restrictive level of the group (2026-10:
# ``"discard"`` alone kept the canonical's, so an amber duplicate folded into a white canonical
# would have been exported as white). Before the merge ``_duplicates_give_only`` takes from the duplicates what
# must not reach the kept node (2026-12-24): the values of one EdgeGuard does not serve. After the merge every list property of the node is wrapped back
# into a de-duplicated list (``_list_or_wrapped``): two nodes with the same
# single source (``["alienvault_otx"]`` on both, as for two OTX names of one
# actor) come out of ``"combine"`` with ``source`` as a string, and
# ``apoc.coll.toSet`` on that string would roll back the whole batch.
# Parallel edges that collapse keep the union of their provenance lists
# (``"combine"``) and, set on every edge of the group before the merge, the
# strongest evidence's label and confidence (``_strongest_on_parallel_edges``).
# 2026-10-16: the merged node keeps the description, with its ``description_source``, that the source
# ranking keeps among the group (``description_ranking.DescriptionRanking.best_of_cypher``): ``"discard"``
# kept the canonical's description and could take ``description_source`` from a duplicate where the
# canonical had none, so the node could name a source that did not write its text.
# 2026-10: the statements are built per label (``_alias_merge_statements``) so the Malware
# twin merge (JOB 5) runs the same merge; the actor statements are unchanged.
# What a duplicate EdgeGuard does not serve still gives the kept node: what the merge and the internal readers need. Its
# report lists hold open reports only.
_KEPT_OF_A_RESTRICTED_DUPLICATE = (
    "name",
    "edgeguard_managed",
    "active",
    "first_imported_at",
    link_records.MERGED_FROM_RESTRICTED,
    link_records.VALUES_STALE,
    "pulse_ids",
    "reported_techniques",
)


def _duplicates_give_only() -> str:
    """Cypher clause on ``dups`` before ``mergeNodes`` (2026-12-24): ``combine`` and ``discard`` give the kept node every
    value of a duplicate it lacks, so a duplicate EdgeGuard does not serve (``link_tlp.node_open``) keeps
    ``_KEPT_OF_A_RESTRICTED_DUPLICATE`` alone: it may hold the values its record states while only the report that
    record cites is restricted."""
    kept = ", ".join(f".{prop}" for prop in _KEPT_OF_A_RESTRICTED_DUPLICATE)
    return f"FOREACH (_d IN [d IN dups WHERE NOT {link_tlp.node_open('d')}] | SET _d = _d {{{kept}}})\n"


def _closed_canonical_gives_nothing(label: str) -> str:
    """Cypher clause on ``c`` and ``dups`` before the merge (2026-12-26): a canonical EdgeGuard does not serve gives up the
    values its records state, and the names folded into it, when a duplicate it serves joins it, since the merged node is
    open. They come back with those records (``MISPToNeo4jSync._rebuild_open_values``)."""
    held = f"_c.{link_records.MERGED_FROM_RESTRICTED}"
    names = f"[_l IN [apoc.coll.toSet({link_records.cypher_folded_names('_c')})] WHERE size(_l) > 0][0]"
    gone = f"{held} = {names}, _c.merged_from = null, "
    gone += ", ".join(f"_c.{prop} = null" for prop in node_view.GATED_PROPERTIES[label])
    joined = f"NOT {link_tlp.node_open('c')} AND any(d IN dups WHERE {link_tlp.node_open('d')})"
    return f"FOREACH (_c IN CASE WHEN {joined} THEN [c] ELSE [] END | SET {gone})\n"


def _values_left_out(label: str) -> str:
    """Cypher clause on ``c`` and ``dups`` before the merge (2026-12-26): the kept node lists every record of the group whose
    values it will not have (``link_records.VALUES_LEFT_OUT``): those each node left out, and all of a node that gives
    none, a duplicate EdgeGuard does not serve or such a canonical (``_closed_canonical_gives_nothing``). A kept node
    EdgeGuard did not create has no such list."""
    listed = link_records.VALUES_LEFT_OUT

    def of(node: str, gives_none: str) -> str:
        entries = f"[({node})-[_se:SOURCED_FROM]->(:Source) | coalesce(_se.{link_records.RECORD_TLPS}, [])]"
        keys = f"[_x IN apoc.coll.flatten({entries}) | coalesce({link_records.cypher_entry_text('_x', 'a')}, '')]"
        return f"CASE WHEN {gives_none} THEN {keys} ELSE coalesce({node}.{listed}, []) END"

    closed = f"NOT {link_tlp.node_open('c')} AND any(d IN dups WHERE {link_tlp.node_open('d')})"
    of_dups = f"reduce(_l = [], d IN dups | _l + {of('d', 'NOT ' + link_tlp.node_open('d'))})"
    return (
        f"SET c.{listed} = [_l IN [apoc.coll.sort(apoc.coll.toSet({of('c', closed)} + {of_dups}))] "
        "WHERE size(_l) > 0 AND c.edgeguard_managed = true][0]\n"
    )


def _alias_merge_apply_cypher(
    label: str, canonical_guard: str, list_props: Tuple[str, ...], duplicate_guard: str = ""
) -> str:
    """The merge statement for ``label``: every group's duplicates into its canonical (see above).

    ``canonical_guard`` is the ``WHERE`` that re-checks the canonical ``c`` at merge time; a duplicate
    is never MITRE-sourced, and also meets ``duplicate_guard`` when one is given (a condition on ``d``
    and ``c``; the actor merge has none). ``list_props`` are wrapped back into lists after the merge."""
    ranking = ranking_for_label(label)
    # 2026-11-28: the description's flags (``description_truncated``, ``description_length``) are those of the
    # description the ranking keeps, also when that description came from a duplicate.
    kept_description = (
        f",\n     {ranking.best_of_cypher('c', 'dups')} AS described\n"
        "WITH c, n_dups, dups, described.description AS kept_description,\n"
        "     described.description_source AS kept_description_source,\n"
        "     described.description_truncated AS kept_description_truncated,\n"
        "     described.description_length AS kept_description_length"
        if ranking is not None
        else ""
    )
    set_description = (
        "node.description = kept_description,\n    node.description_source = kept_description_source,\n    "
        "node.description_truncated = kept_description_truncated,\n    "
        "node.description_length = kept_description_length,\n    "
        if ranking is not None
        else ""
    )

    hidden = link_records.MERGED_FROM_RESTRICTED
    restricted = f"c.{hidden}"

    def folded(prop: str, names: str) -> str:
        """The list *prop* with *names* added; null while it is empty."""
        return f"[_l IN [apoc.coll.toSet(coalesce([] + {prop}, []) + {names})] WHERE size(_l) > 0][0]"

    def of_duplicates(which: str, names: str) -> str:
        return f"reduce(_fn = [], d IN [d IN dups WHERE {which}] | _fn + {names})"

    served = of_duplicates(link_tlp.node_open("d"), "d.name")
    # with the names folded into it before, which no surface shows either
    unserved = of_duplicates(f"NOT {link_tlp.node_open('d')}", "d.name + coalesce([] + d.merged_from, [])")
    return (
        _alias_merge_groups_cypher(label, canonical_guard, duplicate_guard)
        + _values_left_out(label)
        + _closed_canonical_gives_nothing(label)
        + """SET c.aliases = apoc.coll.toSet(coalesce(c.aliases, []) + [d IN dups WHERE """
        + link_tlp.node_open("d")
        + """ | d.name]),
    c.merged_from = """
        + folded("c.merged_from", served)
        + f""",
    {restricted} = """
        + folded(restricted, unserved)
        + """,
    c.tlp = reduce(_t = c.tlp, _d IN dups | """
        + _tlp_most_restrictive_clause("_t", "_d.tlp")
        + """)
"""
        + _duplicates_give_only()
        + """WITH c, size(dups) AS n_dups, dups"""
        + kept_description
        + "\n"
        # The stamp first: a report's only link to the duplicate may be a partner's, taken out next.
        + _REPORT_LINKS_OF_DUPLICATES_STAMP
        + _partner_links_aside(label, "out")
        + _partner_links_aside(label, "in")
        + _strongest_on_parallel_edges("out")
        + _strongest_on_parallel_edges("in")
        + _report_links_of_duplicates_cite(report_links.MERGED_CITED_TYPES[label])
        + """CALL apoc.refactor.mergeNodes([c] + dups, {
    properties: $strategy,
    mergeRels: true,
    produceSelfRel: false
})
YIELD node
"""
        + _partner_links_back("out")
        + _partner_links_back("in")
        + "SET "
        + set_description
        + ",\n    ".join(f"node.{p} = {_list_or_wrapped(f'node.{p}')}" for p in list_props)
        + """,
    node.last_updated = datetime()
"""
        # A folded name an open record gives is on the public list alone.
        + f"SET node.{hidden} = [_l IN [[_x IN node.{hidden} WHERE NOT _x IN coalesce(node.merged_from, [])]] "
        "WHERE size(_l) > 0][0]"
        + """
RETURN sum(n_dups) AS merged, count(node) AS canonicals
"""
    )


# The zone lists of a SOURCED_FROM edge (2026-10-16, ``Neo4jClient._sourced_zone_items``).
_SOURCED_FROM_ZONE_LISTS = frozenset({"zones", "stated_zones", "stated_refs"})


_RESTRICTED_ENTRY_LISTS = frozenset({"restricted_refs", "claim_tlps"})

# 2026-12-19 (S1b): the two lists of encoded entries on a SOURCED_FROM edge (build spec 0.2.2, 0.2.3).
_LINK_INPUT_LISTS = frozenset({"record_tlps", "link_facts"})


def _edge_list_normalised(prop: str) -> str:
    """Cypher: the edge list ``r.<prop>`` as a list after a merge. The zone lists of a ``SOURCED_FROM`` edge
    (2026-10-16) also get the writer's form back: sorted sets, and ``zones`` without ``global`` once a
    sector is present (``Neo4jClient._sourced_zone_items``), so a folded edge reads as one the sync wrote.
    The entry lists of a link (2026-11-29, ``restricted_refs`` and ``claim_tlps``) keep one entry per key, at the
    most restrictive level among the merged links', sorted; ``restricted_event_ids`` is capped by the fixed rule
    (``relationship_provenance.capped_event_ids``). The record entries and link facts of a ``SOURCED_FROM`` edge
    (2026-12-19, S1b) are sorted sets, so the entries of two collapsed edges read as one write's (0.2.2)."""
    ref = f"r.{prop}"
    wrapped = _list_or_wrapped(ref)
    if prop in _LINK_INPUT_LISTS:
        return f"CASE WHEN {ref} IS NULL THEN NULL ELSE apoc.coll.sort({wrapped}) END"
    if prop in _RESTRICTED_ENTRY_LISTS:
        return f"CASE WHEN {ref} IS NULL THEN NULL ELSE {_rel_prov._dedupe_entries(wrapped, '_ne')} END"
    if prop == "restricted_event_ids":
        return f"CASE WHEN {ref} IS NULL THEN NULL ELSE {_rel_prov.capped_event_ids(wrapped)} END"
    if prop not in _SOURCED_FROM_ZONE_LISTS:
        return wrapped
    if prop == "zones":
        specifics = f'[_z IN {wrapped} WHERE _z <> "global"]'
        return (
            f"CASE WHEN {ref} IS NULL THEN NULL WHEN size({specifics}) > 0 THEN apoc.coll.sort({specifics}) "
            f"ELSE apoc.coll.sort({wrapped}) END"
        )
    return f"CASE WHEN {ref} IS NULL THEN NULL ELSE apoc.coll.sort({wrapped}) END"


def _edge_values_from_inputs() -> str:
    """The ``SET`` item that recomputes a merged edge ``r`` from its link inputs (2026-12-19, S1b, build spec S1-5):
    an item edge with record entries takes ``tlp``, ``source_refs``, ``misp_event_ids``,
    ``zones``, ``stated_zones`` and ``stated_refs`` from them, as its writer does (0.2.2,
    ``neo4j_client._sourced_entry_fold``, the entries read once per edge); a curated claim edge (facts only, to a
    curated ``Source``) takes ``tlp`` from its facts (S1-4.3, ``neo4j_client._facts_level``). Every other edge keeps
    its values."""
    curated = (
        f'type(r) = "SOURCED_FROM" AND r.record_tlps IS NULL AND r.link_facts IS NOT NULL '
        f"AND endNode(r).source_id IN {_CURATED_SOURCE_IDS_CYPHER}"
    )
    return (
        f"r += CASE WHEN r.record_tlps IS NOT NULL THEN {_sourced_entry_fold('r')} "
        f"WHEN {curated} THEN {{tlp: {_facts_level('r')}}} ELSE {{}} END"
    )


def _alias_merge_normalise_cypher(label: str, list_props: Tuple[str, ...]) -> str:
    """Every list property of the canonicals, and the provenance lists of their edges, as lists. 2026-12-19 (S1b):
    then, in a ``SET`` of its own (it reads the sorted lists), each edge's values from its link inputs
    (``_edge_values_from_inputs``), so an edge the merge collapsed is the edge its writer would leave."""
    return (
        "UNWIND $canonicals AS cname\n"
        f"MATCH (c:{label} {{name: cname}})\n"
        "SET " + ",\n    ".join(f"c.{p} = {_list_or_wrapped(f'c.{p}')}" for p in list_props) + "\n"
        "WITH c\n"
        "MATCH (c)-[r]-()\n"
        "WHERE r.edgeguard_managed = true\n"
        "SET "
        + ",\n    ".join(f"r.{p} = {_edge_list_normalised(p)}" for p in _ACTOR_ALIAS_MERGE_EDGE_LIST_PROPS)
        + "\n"
        "SET " + _edge_values_from_inputs() + "\n"
        "RETURN count(r) AS normalised_edges"
    )


# Edges moved over from a duplicate still carry the DUPLICATE's uuid in
# ``r.src_uuid`` / ``r.trg_uuid`` (cross-environment traceability contract,
# see node_identity.py). Re-stamp them with the canonical's uuid.
def _alias_merge_restamp_cypher(label: str, direction: str) -> str:
    """Re-stamp ``r.src_uuid`` (``direction="out"``) or ``r.trg_uuid`` (``"in"``) of the canonicals' edges."""
    pattern, prop = ("-[r]->()", "src_uuid") if direction == "out" else ("<-[r]-()", "trg_uuid")
    return f"""
UNWIND $canonicals AS cname
MATCH (c:{label} {{name: cname}}){pattern}
WHERE r.edgeguard_managed = true AND r.{prop} IS NOT NULL AND r.{prop} <> c.uuid
SET r.{prop} = c.uuid
RETURN count(r) AS restamped
"""


class _AliasMergeStatements(NamedTuple):
    """The statements of one label's merge: the four a batch runs in this order, and, run before them, the read of
    the report links whose ``cited_names`` the merge statement sets (``report_citations``, of the link type
    ``report_link_type``; without them the batch reads and cites nothing) and (2026-12-19, S2c, build spec S2-14) the
    close of the own links of the compiled kinds at the group's nodes (``compiled_close``, of ``label``; without it
    nothing is closed or compiled). ``partner_within`` runs before the merge statement and ``partner_within_back`` after
    the four (2026-12-24): the partner links between two nodes of the label."""

    apply: str
    restamp_out: str
    restamp_in: str
    normalise: str
    report_citations: Optional[str] = None
    report_link_type: Optional[str] = None
    compiled_close: Optional[str] = None
    label: Optional[str] = None
    partner_within: Optional[str] = None
    partner_within_back: Optional[str] = None


def _alias_merge_compiled_close_cypher(label: str, canonical_guard: str, duplicate_guard: str = "") -> str:
    """Run in a merge batch's transaction before its merge statement (2026-12-19, S2c, build spec S2-14): per group
    (the merge statement's own groups, ``_alias_merge_groups_cypher``), the close of the own links of the compiled
    kinds at its nodes (``link_compiler.merge_close_part``); one row per group with its columns."""
    columns = ["_mc_id"] + [f"_mc_{x}{i}" for i in range(len(link_compiler.merged_kinds(label))) for x in "sdcy"]
    return (
        _alias_merge_groups_cypher(label, canonical_guard, duplicate_guard)
        + link_compiler.merge_close_part(label)
        + "RETURN "
        + ", ".join(columns)
    )


def _alias_merge_statements(
    label: str, canonical_guard: str, list_props: Tuple[str, ...], duplicate_guard: str = ""
) -> _AliasMergeStatements:
    """The merge statements for ``label`` (see ``_alias_merge_apply_cypher`` for the arguments)."""
    return _AliasMergeStatements(
        apply=_alias_merge_apply_cypher(label, canonical_guard, list_props, duplicate_guard),
        restamp_out=_alias_merge_restamp_cypher(label, "out"),
        restamp_in=_alias_merge_restamp_cypher(label, "in"),
        normalise=_alias_merge_normalise_cypher(label, list_props),
        report_citations=_alias_merge_report_citations_cypher(label, canonical_guard, duplicate_guard),
        report_link_type=report_links.MERGED_CITED_TYPES[label],
        compiled_close=_alias_merge_compiled_close_cypher(label, canonical_guard, duplicate_guard),
        label=label,
        partner_within=_partner_links_within_cypher(label, canonical_guard, duplicate_guard),
        partner_within_back=_partner_links_within_back_cypher(label),
    )


_ACTOR_ALIAS_MERGE_STATEMENTS = _alias_merge_statements(
    "ThreatActor",
    f"{link_records.cypher_fed_by('c', '$mitre_source')} OR c.name IN $reference_canonicals",
    _ACTOR_ALIAS_MERGE_LIST_PROPS,
)
_ACTOR_ALIAS_MERGE_APPLY_CYPHER = _ACTOR_ALIAS_MERGE_STATEMENTS.apply
_ACTOR_ALIAS_MERGE_NORMALISE_CYPHER = _ACTOR_ALIAS_MERGE_STATEMENTS.normalise
_ACTOR_ALIAS_MERGE_RESTAMP_OUT_CYPHER = _ACTOR_ALIAS_MERGE_STATEMENTS.restamp_out
_ACTOR_ALIAS_MERGE_RESTAMP_IN_CYPHER = _ACTOR_ALIAS_MERGE_STATEMENTS.restamp_in


def _actor_alias_merge_enabled() -> bool:
    """``EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE`` (default ``"true"``). Read at
    call time — not import time — so an operator can flip it between DAG
    runs without a restart (same truthy set as ``config._env_bool``)."""
    return _env_flag_enabled(_ACTOR_ALIAS_MERGE_ENV_FLAG)


def _load_actor_reference() -> Optional[CanonicalReference]:
    """The canonical threat-actor reference, or ``None`` (one warning) when it is unavailable.
    Never raises: the merge runs without it (on ATT&CK aliases alone). The link compile after a merge that
    merged anything then fails for the attribution kind (it needs the reference) and counts in ``errors``."""
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable as exc:
        reason = str(exc)
    except Exception as exc:  # any failure of the optional reference degrades the same way
        reason = f"{type(exc).__name__}: {exc}"
    else:
        logger.info(
            "[ACTOR-ALIAS-MERGE] canonical reference %s: %d actors (%s)",
            reference.version,
            reference.actor_count,
            reference.path,
        )
        return reference
    logger.warning("[ACTOR-ALIAS-MERGE] canonical reference unavailable (%s); merging by MITRE aliases only", reason)
    return None


def _is_apoc_missing_error(exc: BaseException) -> bool:
    """True when ``exc`` is Neo4j telling us an ``apoc.*`` procedure /
    function does not exist (APOC plugin not installed)."""
    code = str(getattr(exc, "code", "") or "")
    # The server's own message (2026-12-27): the text of the error leaves it out for some codes (``neo4j_error_text``).
    lowered = f"{exc} {getattr(exc, 'message', '') or ''}".lower()
    if code == "Neo.ClientError.Procedure.ProcedureNotFound":
        return True
    if "procedurenotfound" in lowered:
        return True
    if "apoc." in lowered and ("there is no procedure with the name" in lowered or "unknown function" in lowered):
        return True
    return False


def _env_flag_enabled(name: str) -> bool:
    """An enrichment job's on/off flag (default ``"true"``), read at call time — not import time — so
    an operator can flip it between DAG runs without a restart (same truthy set as ``config._env_bool``)."""
    raw = os.getenv(name, "true")
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _names_for_log(session: Any, label: str, found: Any) -> Callable[[Any], Any]:
    """How the log lines of a merge write the *label* nodes named in *found* (a name, or lists and tuples of names):
    a function that gives the name of an open node and only the uuid of any other (2026-12-24: no log line names what
    only restricted records give). Nothing named, nothing read."""

    def names(value: Any) -> Set[str]:
        return {value} if isinstance(value, str) else set().union(*map(names, value))

    wanted = sorted(names(found))
    read = (
        f"MATCH (n:{label}) WHERE n.name IN $names "
        f"RETURN n.name AS name, n.uuid AS uuid, {link_tlp.node_open('n')} AS open_node"
    )
    rows = session.run(read, names=wanted, timeout=NEO4J_READ_TIMEOUT) if wanted else []
    shown = {r["name"]: r["name"] if r["open_node"] else f"restricted node {r['uuid']}" for r in rows}

    def show(value: Any) -> Any:
        return shown.get(value, "a node that is gone") if isinstance(value, str) else type(value)(map(show, value))

    return show


def _cap_merge_pairs(pairs: List[Tuple[str, str]], cap: int, log_tag: str) -> List[Tuple[str, str]]:
    """The first ``cap`` pairs (the rest merge on the next run; every merge job is idempotent)."""
    if len(pairs) <= cap:
        return pairs
    logger.warning(
        "[%s] %d mergeable pairs exceed the per-run cap %d — merging the first %d, the rest on the next run",
        log_tag,
        len(pairs),
        cap,
        cap,
    )
    return pairs[:cap]


def _report_link_citations(
    tx, statements: _AliasMergeStatements, groups: List[Dict[str, Any]], apply_params: Dict
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, int]]:
    """In a merge batch's transaction, before its merge statement: the ``$report_citations`` of the merge statement
    (canonical name -> ``[{id, names}]``: each report link of the label's type whose ``cited_names`` differ from the
    list ``report_links.merged_cited_names`` gives the report's link to the canonical after the merge) and counts:
    ``links`` given names, the distinct ``reports`` they start at, and the distinct ``restricted`` reports of which a
    link to a group is left without names (§3.2: the report or one of its links of the type to the group is not
    white, clear or green). The read has one row per (canonical, report),
    so a report that links duplicates of two canonicals counts once per kind. Reads nothing when the statements have
    no citation read."""
    counts = {"links": 0, "reports": 0, "restricted": 0}
    rel_type = statements.report_link_type
    if not statements.report_citations or not rel_type:
        return {}, counts
    citations: Dict[str, List[Dict[str, Any]]] = {}
    cited_reports: Set[str] = set()
    restricted_reports: Set[str] = set()
    rows = [dict(r) for r in tx.run(statements.report_citations, groups=groups, **apply_params)]
    for row in rows:
        edges = [e for e in row.get("edges") or [] if isinstance(e, dict) and e.get("id")]
        if not report_links.merged_link_holds_stated_text(row.get("report_tlp"), edges):
            restricted_reports.add(str(row.get("report")))
            continue
        names = report_links.merged_cited_names(
            rel_type,
            report_tlp=row.get("report_tlp"),
            stated=row.get("stated"),
            duplicates=row.get("duplicates") or [],
            edges=edges,
            canonical=str(row.get("canonical")),
        )
        if names is None:
            continue
        changed = [{"id": e["id"], "names": names} for e in edges if e.get("cited_names") != names]
        if changed:
            citations.setdefault(str(row.get("canonical")), []).extend(changed)
            counts["links"] += len(changed)
            cited_reports.add(str(row.get("report")))
    counts["reports"] = len(cited_reports)
    counts["restricted"] = len(restricted_reports)
    return citations, counts


def _add_compiled_close(into: Dict[str, Any], batch: Mapping[str, Any]) -> None:
    """Add one committed batch's close (``link_compiler.merge_close_rows``) to the job's."""
    into.setdefault("canonicals", set()).update(batch["canonicals"])
    for key in ("starts",):
        for kind, ids in batch[key].items():
            into.setdefault(key, {}).setdefault(kind, set()).update(ids)
    for key in ("deleted", "closed", "canonical_deleted"):
        for kind, n in (batch.get(key) or {}).items():
            into.setdefault(key, {})[kind] = into.get(key, {}).get(kind, 0) + n


class LinkCompileFailed(RuntimeError):
    """The link compile after a merge job failed (2026-12-21): the links its close closed stay closed until a build
    compiles them. The merge is committed, so a second enrichment run finds no pair to merge, compiles nothing and
    succeeds: the DAG tasks fail without a retry on it (``AirflowFailException``)."""


_LINKS_STAY_CLOSED = (
    "the links it closed stay closed until the next build_relationships, a second enrichment run does not compile them"
)


def _raise_if_a_compile_is_owed(compiled: Mapping[str, Any], log_tag: str, exc: BaseException) -> None:
    """Raise ``LinkCompileFailed`` when *exc* ended a merge job from the first batch's commit on (``commit_started``):
    the merge may stand and its compile did not end. Before that nothing is merged, and *exc* stays what it is."""
    if compiled.get("commit_started"):
        raise LinkCompileFailed(
            f"the link compile after a merge was cut short ({log_tag}, {type(exc).__name__}); {_LINKS_STAY_CLOSED}"
        ) from exc


def _raise_link_compile_failure(summary: Mapping[str, Any], cause: Optional[BaseException] = None) -> None:
    """Raise ``LinkCompileFailed`` when a merge job of *summary* counts a failed compile (``link_compile_failed``).
    *cause*: what a later job raised, which must not hide it."""
    failed = {job: n for job, r in summary.items() if (n := _summary_number(r, "link_compile_failed"))}
    if not failed:
        return
    kinds = ", ".join(f"{job}: {n} kind(s)" for job, n in failed.items())
    later = f"; a later job failed too ({type(cause).__name__}: {cause})" if cause is not None else ""
    raise LinkCompileFailed(f"the link compile after a merge failed ({kinds}); {_LINKS_STAY_CLOSED}{later}") from cause


def _compile_after_merge(neo4j_client, label: str, compiled: Mapping[str, Any], results: Dict, log_tag: str) -> None:
    """After a merge job's last batch (2026-12-19, S2c, build spec S2-14, 0.8): the compiled kinds that start or end at
    *label* over the merged nodes and the start nodes of their former own links and, while a corrupt entry forces refs
    red, every kind over the own links citing one too (``link_compiler.compile_after_merge``; each kind logs its
    ``[LINK-COMPILE]`` line). A kind that fails leaves the links its close closed; the merged nodes compile at the next
    build. Counted in ``results["link_compile_failed"]`` (set once a batch committed) and in ``errors``, with one ERROR
    line (counts and kinds only). Nothing runs when no batch committed; a client without the compiler's reads counts as
    a failure."""
    canonicals = sorted(compiled.get("canonicals") or ())
    if not canonicals:
        return
    results.setdefault("link_compile_failed", 0)
    starts = compiled.get("starts") or {}
    logger.info(
        "[%s] own links of the compiled kinds before the merge: %s deleted (of them the canonical's: %s), %s closed; "
        "compiling %d merged node(s)",
        log_tag,
        dict(sorted((compiled.get("deleted") or {}).items())),
        dict(sorted((compiled.get("canonical_deleted") or {}).items())),
        dict(sorted((compiled.get("closed") or {}).items())),
        len(canonicals),
    )
    canonical_deleted = sum((compiled.get("canonical_deleted") or {}).values())
    if canonical_deleted:
        # 2026-12-19 (S2c review): a canonical's own link that a partner link would join after the merge, or a second
        # own link of its pair, is deleted whatever the removal share says (the merge would combine it); an owner
        # question. Counts only.
        logger.warning(
            "[%s] %d own link(s) of the canonical node(s) deleted before the merge (a partner link or a second own "
            "link would join them); deleted whatever EDGEGUARD_LINK_REMOVAL_MAX_SHARE says",
            log_tag,
            canonical_deleted,
        )
    results["link_canonical_deleted"] = results.get("link_canonical_deleted", 0) + canonical_deleted
    if not callable(getattr(neo4j_client, "run_strict", None)) or not callable(
        getattr(neo4j_client, "read_link_levels", None)
    ):
        logger.error(
            "[%s] the client cannot run the link compiler; the merged nodes compile at the next build", log_tag
        )
        results["link_compile_failed"] += 1
        results["errors"] += 1
        return
    failed = [r.kind for r in link_compiler.compile_after_merge(neo4j_client, label, canonicals, starts) if not r.ok]
    if failed:
        logger.error(
            "[%s] the compile after the merge failed for %d kind(s) (%s); their links stay closed and the merged "
            "nodes compile at the next build",
            log_tag,
            len(failed),
            ", ".join(failed),
        )
        results["link_compile_failed"] += len(failed)
        results["errors"] += len(failed)


def _run_alias_merge_batches(
    session,
    pairs: List[Tuple[str, str]],
    *,
    statements: _AliasMergeStatements,
    batch_size: int,
    apply_params: Dict,
    results: Dict,
    log_tag: str,
    canonical_noun: str,
    compiled: Optional[Dict[str, Any]] = None,
) -> bool:
    """Merge ``(canonical, duplicate)`` pairs in batches of ``batch_size`` with one label's
    ``statements`` (2026-10: shared by the actor alias merge and the Malware twin merge).

    Per batch, in one transaction (2026-10-16): the read of the report links the merge moves and the
    ``cited_names`` they carry after it (2026-11-28, ``_report_link_citations``), the merge statement (one
    ``mergeNodes`` call per canonical with all of its duplicates), then the uuid re-stamps and the list
    normalisation of the canonicals. Once the batch is committed, adds to ``results["merged"]`` and
    ``results["restamped_edges"]`` and logs the merge's counts with those of the report links given names
    (``_report_link_citations``: links, distinct reports, distinct restricted reports). A failed batch is
    rolled back whole (its duplicates stay and merge
    on a later run), logged, counted in ``results["errors"]``, and the next one proceeds; a batch that
    reaches its transaction timeout also logs ``[NEO4J-TIMEOUT]``. Returns False, with
    ``results["apoc_missing"] = 1``, when APOC is not installed (nothing more can merge in this run).

    2026-12-19 (S2c, build spec S2-14): before the merge statement, in the same transaction, the own links of the
    compiled kinds at the group's nodes are closed or deleted (``statements.compiled_close``,
    ``link_compiler.merge_close_part``); once the batch is committed, its merged nodes and the start nodes of those
    links are added to *compiled* (``link_compiler.merge_close_rows``), which the job compiles after its last batch
    (``_compile_after_merge``). *compiled* says ``commit_started`` from just before a batch's commit (2026-12-22): from
    then on the job owes that compile, whatever ends it.
    """
    batches = [pairs[i : i + batch_size] for i in range(0, len(pairs), batch_size)]
    for batch_no, batch in enumerate(batches, start=1):
        grouped: Dict[str, List[str]] = {}
        for canonical, dup in batch:
            grouped.setdefault(canonical, []).append(dup)
        groups: List[Dict[str, Any]] = [
            {"canonical": c, "duplicates": sorted(set(d))} for c, d in sorted(grouped.items())
        ]
        canonical_names = [g["canonical"] for g in groups]
        try:
            # 2026-10-16: the statements of a batch form one transaction (since 2026-11-28 five: the read
            # of the report links it moves, the merge, the two uuid re-stamps and the list
            # normalisation). Each was an auto-commit transaction of its own, so the merge, which deletes
            # the duplicates, was committed before the re-stamps and the normalisation ran: when one of
            # those failed, the log reported the batch as rolled back while the merge stood, and no later
            # run repaired the canonical's moved edges, because no pair named it again once its
            # duplicates were gone. Now a failure rolls the whole batch back and the next run merges its
            # pairs from the start. The timeout belongs to the transaction: ``timeout=`` on ``tx.run``
            # would only be a query parameter.
            with session.begin_transaction(timeout=float(NEO4J_READ_TIMEOUT)) as tx:
                citations, cited = _report_link_citations(tx, statements, groups, apply_params)
                closed_rows: List[Dict[str, Any]] = []
                if statements.compiled_close:
                    closed_rows = [dict(r) for r in tx.run(statements.compiled_close, groups=groups, **apply_params)]
                within: List[Any] = []
                if statements.partner_within and statements.partner_within_back:
                    taken = tx.run(statements.partner_within, groups=groups, **apply_params).single()
                    within = list((taken["links"] if taken else None) or [])
                rec = tx.run(statements.apply, groups=groups, report_citations=citations, **apply_params).single()
                merged = int((rec["merged"] if rec else 0) or 0)
                restamped = 0
                for restamp_cypher in (statements.restamp_out, statements.restamp_in):
                    rs = tx.run(restamp_cypher, canonicals=canonical_names).single()
                    restamped += int((rs["restamped"] if rs else 0) or 0)
                # Lists stay lists (see _ACTOR_ALIAS_MERGE_LIST_PROPS).
                tx.run(statements.normalise, canonicals=canonical_names, **link_records.ENTRY_PARAMS).consume()
                if within:
                    row = tx.run(str(statements.partner_within_back), links=within).single()
                    if not row or row["back"] != len(within):
                        raise RuntimeError(f"{len(within)} links of another system could not all be written again")
                if compiled is not None:
                    compiled["commit_started"] = True
                tx.commit()
            # Counted after the commit: a batch that rolled back merged and re-stamped nothing.
            results["merged"] += merged
            results["restamped_edges"] += restamped
            if compiled is not None and statements.label:
                _add_compiled_close(compiled, link_compiler.merge_close_rows(statements.label, closed_rows))
            logger.info(
                "[%s] batch %d/%d: merged %d duplicate(s) into %d %s; report links: %d link(s) of %d report(s) "
                "given the names stated for the folded nodes, %d restricted report(s) given none",
                log_tag,
                batch_no,
                len(batches),
                merged,
                len(groups),
                canonical_noun,
                cited["links"],
                cited["reports"],
                cited["restricted"],
            )
        except Exception as batch_err:
            # The session's proxy (``_TimeoutSession``) logs ``[NEO4J-TIMEOUT]`` for ``session.run``
            # only; the statements of this transaction reach the driver without it, so the batch
            # names its own timeout (2026-10-16), which covers its statements together.
            _log_if_timed_out(
                batch_err,
                float(NEO4J_READ_TIMEOUT),
                f"[{log_tag}] merge batch {batch_no}/{len(batches)} (report link read, merge, uuid re-stamps "
                "and list normalisation in one transaction)",
            )
            if _is_apoc_missing_error(batch_err):
                logger.warning(
                    "[%s] APOC unavailable (%s) — skipping the merge; install the APOC plugin to enable it. "
                    "%d pair(s) left untouched.",
                    log_tag,
                    batch_err,
                    len(pairs),
                )
                results["apoc_missing"] = 1
                return False
            results["errors"] += 1
            logger.error(
                "[%s] batch %d/%d FAILED (%d pairs rolled back): %s",
                log_tag,
                batch_no,
                len(batches),
                len(batch),
                batch_err,
                exc_info=True,
            )
        if batch_no < len(batches):
            query_pause()
    return True


def merge_alias_duplicate_actors(neo4j_client) -> Dict:
    """Fold duplicate ThreatActor nodes into their canonical node.

    Two rules propose (canonical ``c``, duplicate ``d``) pairs:

    * ATT&CK aliases (Cypher): ``"mitre_attck" IN c.source`` and NOT
      ``"mitre_attck" IN d.source`` (a MITRE-sourced node is never a duplicate
      — two canonical actors are never merged), ``toLower(trim(d.name)) =
      toLower(trim(x))`` for some ``x IN c.aliases``, and neither name is a
      placeholder (``_REJECTED_PLACEHOLDER_NAMES``). A duplicate whose name is
      an alias of MORE THAN ONE canonical actor is skipped and counted
      (``skipped_ambiguous``).
    * The canonical threat-actor reference (``src/canonical_threat_actors.py``,
      computed in Python from one read of the graph's actor names and
      sources): a node that is not MITRE-sourced and whose name resolves,
      unambiguously and not never_merge, to another canonical key that is a
      node on the graph (``reference_candidates``). The reference path can be
      overridden with ``EDGEGUARD_CANONICAL_THREAT_ACTORS``. When the file is
      missing, unreadable or inconsistent, or its data cannot be applied to
      the graph's names, the job logs ONE warning and runs on ATT&CK aliases
      alone.

    A duplicate the two rules give different canonicals is skipped
    (``skipped_conflict``), and so is a node that would be both a canonical
    and a duplicate in this run (``skipped_chain``): no chains, no cycles.
    With the reference loaded it also checks the ATT&CK-alias pairs, since a
    canonical's ``aliases`` include every name merged into it earlier: a
    duplicate the reference marks ambiguous or never_merge is skipped
    (``skipped_blocked``), and one it gives to another actor or keeps as an
    actor of its own is a conflict.

    Merge = ``SET c.aliases += d.name`` then
    ``apoc.refactor.mergeNodes([c, d], {properties: <explicit map>,
    mergeRels: true, produceSelfRel: false})`` — see
    ``_ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY`` for the per-property rules
    (scalars ``"discard"`` = canonical wins, lists ``"combine"``). The
    canonical keeps its ``name`` / ``uuid``; the duplicate node disappears,
    so the UNIQUE constraint on ``ThreatActor.name`` holds throughout. All
    of the duplicate's relationships move to the canonical; their
    ``src_uuid`` / ``trg_uuid`` are re-stamped with the canonical's uuid.

    Campaigns: a stale ``"<duplicate> Campaign"`` node (if any) is NOT
    touched here. ``build_campaign_nodes`` runs right after this job: no
    ThreatActor of the duplicate's name remains, so its Step 0 deletes that
    campaign with its links (2026-10-16; it was marked ``active = false`` and
    kept before), while the canonical's own campaign is (re)built with the
    merged aliases.

    Batching: ``_ACTOR_ALIAS_MERGE_BATCH_SIZE`` pairs per transaction,
    ``_ACTOR_ALIAS_MERGE_MAX_PAIRS_PER_RUN`` cap per run (idempotent —
    leftovers merge on the next run).

    Dry run: ``EDGEGUARD_ENABLE_ACTOR_ALIAS_MERGE=false`` logs the candidate
    count and the reference pairs, and merges nothing.

    APOC missing: logs a WARNING and returns (``apoc_missing = 1``) instead
    of failing the enrichment run. Any other per-batch failure rolls the
    whole batch back (2026-10-16: one transaction per batch, so its
    duplicates stay and merge on a later run), is logged, counted in
    ``errors`` and the next batch proceeds;
    whole-session failures re-raise per PR-N21.

    Returns ``{candidates, merged, skipped_ambiguous, errors,
    restamped_edges, apoc_missing, reference_candidates, skipped_conflict,
    skipped_chain, skipped_blocked}``.
    """
    if not neo4j_client.driver:
        logger.error("merge_alias_duplicate_actors: no Neo4j connection")
        return {}

    results: Dict = {
        "candidates": 0,
        "merged": 0,
        "skipped_ambiguous": 0,
        "errors": 0,
        "restamped_edges": 0,
        "apoc_missing": 0,
        "reference_candidates": 0,
        "skipped_conflict": 0,
        "skipped_chain": 0,
        "skipped_blocked": 0,
    }
    placeholders = sorted(_REJECTED_PLACEHOLDER_NAMES)
    reference = _load_actor_reference()
    compiled: Dict[str, Any] = {}

    try:
        with neo4j_client.driver.session() as session:
            attack_rows = [
                {"duplicate_name": row["duplicate_name"], "canonical_names": row["canonical_names"]}
                for row in session.run(
                    _ACTOR_ALIAS_MERGE_CANDIDATES_CYPHER,
                    placeholders=placeholders,
                    mitre_source=_ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                    timeout=NEO4J_READ_TIMEOUT,
                )
            ]
            reference_pairs: List[Tuple[str, str]] = []  # (duplicate_name, canonical_name)
            plan: Optional[MergePlan] = None
            if reference is not None:
                graph_actors = [
                    {"name": row["name"], "source": row["source"]}
                    for row in session.run(_ACTOR_ALIAS_MERGE_ACTORS_CYPHER, timeout=NEO4J_READ_TIMEOUT)
                ]
                try:
                    reference_pairs = reference_merge_candidates(
                        reference, graph_actors, mitre_source=_ACTOR_ALIAS_MERGE_MITRE_SOURCE
                    )
                    plan = plan_alias_merges(attack_rows, reference_pairs, reference=reference)
                except Exception as exc:  # the optional reference never fails enrichment
                    logger.warning(
                        "[ACTOR-ALIAS-MERGE] canonical reference unavailable (%s: %s); merging by MITRE aliases only",
                        type(exc).__name__,
                        exc,
                    )
                    reference_pairs, plan = [], None
            if plan is None:
                plan = plan_alias_merges(attack_rows, [])
            dry_run = not _actor_alias_merge_enabled()
            samples = [plan.pairs[:10], plan.reference_pairs] if dry_run else []
            skipped = [plan.ambiguous, plan.conflicts, plan.chains, plan.blocked]
            show = _names_for_log(session, "ThreatActor", skipped + samples)
            for dup_name, canonical_names in show(plan.ambiguous):
                logger.warning(
                    "[ACTOR-ALIAS-MERGE] skipping %r — alias of %d canonical actors %s (ambiguous)",
                    dup_name,
                    len(canonical_names),
                    canonical_names,
                )
            for dup_name, canonical_names in show(plan.conflicts):
                logger.warning(
                    "[ACTOR-ALIAS-MERGE] skipping %r — ATT&CK aliases and the canonical reference name "
                    "different canonical actors %s (conflict)",
                    dup_name,
                    canonical_names,
                )
            for dup_name, canonical in show(plan.chains):
                logger.warning(
                    "[ACTOR-ALIAS-MERGE] skipping %r -> %r — %r is also a canonical in this run (chain)",
                    dup_name,
                    canonical,
                    dup_name,
                )
            for dup_name, canonical in show(plan.blocked):
                logger.warning(
                    "[ACTOR-ALIAS-MERGE] skipping %r -> %r — the canonical reference marks %r ambiguous or "
                    "never_merge (blocked)",
                    dup_name,
                    canonical,
                    dup_name,
                )
            pairs = plan.pairs  # (canonical_name, duplicate_name)
            results["candidates"] = plan.candidates
            results["skipped_ambiguous"] = len(plan.ambiguous)
            results["reference_candidates"] = len(reference_pairs)
            results["skipped_conflict"] = len(plan.conflicts)
            results["skipped_chain"] = len(plan.chains)
            results["skipped_blocked"] = len(plan.blocked)
            reference_canonicals = plan.reference_canonicals

            if not pairs:
                logger.info(
                    "[ACTOR-ALIAS-MERGE] no alias-duplicate ThreatActor pairs (ambiguous skipped: %d, "
                    "conflicts: %d, chains: %d, blocked: %d)",
                    results["skipped_ambiguous"],
                    results["skipped_conflict"],
                    results["skipped_chain"],
                    results["skipped_blocked"],
                )
                return results

            if dry_run:
                logger.info(
                    "[ACTOR-ALIAS-MERGE] DRY RUN (%s=false): %d mergeable pair(s) (%d from ATT&CK aliases, %d "
                    "from the canonical reference), %d ambiguous, %d conflicts, %d chains, %d blocked skipped — "
                    "merging nothing. Sample: %s. Reference pairs (duplicate -> canonical): %s",
                    _ACTOR_ALIAS_MERGE_ENV_FLAG,
                    len(pairs),
                    plan.from_attack,
                    plan.from_reference,
                    results["skipped_ambiguous"],
                    results["skipped_conflict"],
                    results["skipped_chain"],
                    results["skipped_blocked"],
                    show(pairs[:10]),
                    show(plan.reference_pairs),
                )
                return results

            pairs = _cap_merge_pairs(pairs, _ACTOR_ALIAS_MERGE_MAX_PAIRS_PER_RUN, "ACTOR-ALIAS-MERGE")
            if not _run_alias_merge_batches(
                session,
                pairs,
                statements=_ACTOR_ALIAS_MERGE_STATEMENTS,
                batch_size=_ACTOR_ALIAS_MERGE_BATCH_SIZE,
                apply_params={
                    "strategy": _ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY,
                    "mitre_source": _ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                    "reference_canonicals": reference_canonicals,
                },
                results=results,
                log_tag="ACTOR-ALIAS-MERGE",
                canonical_noun="canonical actor(s)",
                compiled=compiled,
            ):
                return results
        _compile_after_merge(neo4j_client, "ThreatActor", compiled, results, "ACTOR-ALIAS-MERGE")
    except BaseException as e:  # BaseException: Airflow's task timeout is no Exception
        _raise_if_a_compile_is_owed(compiled, "ACTOR-ALIAS-MERGE", e)
        if not isinstance(e, Exception):
            raise
        # PR-N21: whole-session failures (driver dead, candidate query
        # broken) must fail loudly — only per-batch and APOC-missing
        # conditions are handled above.
        logger.error(f"[ACTOR-ALIAS-MERGE] merge_alias_duplicate_actors FAILED: {e}", exc_info=True)
        raise

    logger.info(
        "[ACTOR-ALIAS-MERGE] complete — candidates=%d (reference %d) merged=%d skipped_ambiguous=%d "
        "skipped_conflict=%d skipped_chain=%d skipped_blocked=%d errors=%d restamped_edges=%d",
        results["candidates"],
        results["reference_candidates"],
        results["merged"],
        results["skipped_ambiguous"],
        results["skipped_conflict"],
        results["skipped_chain"],
        results["skipped_blocked"],
        results["errors"],
        results["restamped_edges"],
    )
    return results


# ---------------------------------------------------------------------------
# JOB 4: Malware ATT&CK-id twin merge (2026-10)
# ---------------------------------------------------------------------------
# OTX pulses name malware families as the MISP ATT&CK galaxy does, with the ATT&CK software id as
# a suffix ("Cobalt Strike - S0154"). Until 2026-10 the collector passed such a name through and it
# became a Malware node of its own ("cobalt strike - s0154") beside the node ATT&CK delivered
# ("cobalt strike"): on the graph of 2026-10-14, 136 twins held 16,005 INDICATES links, and the
# ATT&CK Cobalt Strike node showed 55 indicators instead of about 2,078. The collectors and the sync
# now name the node by the base name (``attack_software_names.split_attack_software_id``); this job
# folds the twins a graph built before that already holds, so no new baseline is needed.
#
# A non-MITRE node whose name, or an alias of its own name, ends with " - S####" folds into the
# MITRE-sourced Malware node of that ATT&CK id. The MITRE node's id is its ``mitre_id``, else the
# ``mitre_id`` of the record MITRE delivered (the ``raw_data`` of its SOURCED_FROM edge to the ATT&CK
# source), else the link ATT&CK's description in that record opens with (an older record only; the sync
# strips the description's markup), as ``scripts/build_canonical_threat_actors.py`` reads group ids
# (``attack_software_names.attack_software_id``); when none gives it, the node of the same base name is
# the target. A revoked software id is translated to its
# successor first (``attack_revoked``). A twin whose id and name lead to two MITRE nodes is skipped
# (``skipped_ambiguous``). ATT&CK software without a MITRE Malware node (chiefly the ATT&CK tools,
# such as Mimikatz S0002, which are ``Tool`` nodes) has no merge target; since the collectors name a
# family by its base name, a later pulse creates the non-MITRE node "mimikatz" beside the twin
# "mimikatz - s0002", and steps 9b / 2d would link every indicator written before to both. Such a
# twin therefore folds into the non-MITRE node of its base name when that node states no other id
# (``base_name_targets``); without one it is left as it is and counted (``no_target``) until a later
# pulse creates it. The merge itself is the actor alias merge's (``_run_alias_merge_batches``), with
# ``malware_types`` combined too; it runs before ``build_campaign_nodes``.

_MALWARE_TWIN_MERGE_ENV_FLAG = "EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE"
_MALWARE_TWIN_MERGE_BATCH_SIZE = 200  # (target node, twin) pairs per transaction
_MALWARE_TWIN_MERGE_MAX_PAIRS_PER_RUN = 2000  # hard cap; the rest waits for the next run
# The actor merge's strategy plus the one list only Malware nodes carry. ``".*"`` stays the
# catch-all ("discard").
_MALWARE_TWIN_MERGE_PROPERTY_STRATEGY: Dict[str, str] = {
    **{k: v for k, v in _ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY.items() if k != ".*"},
    "malware_types": "combine",
    ".*": "discard",
}
_MALWARE_TWIN_MERGE_LIST_PROPS: Tuple[str, ...] = tuple(
    sorted(
        k
        for k, v in _MALWARE_TWIN_MERGE_PROPERTY_STRATEGY.items()
        if v == "combine" and k not in _ALIAS_MERGE_EDGE_ONLY_PROPS
    )
)

# Non-MITRE Malware nodes whose name or an alias carries an ATT&CK software id (``$suffixed``,
# ``attack_software_names.CYPHER_SUFFIXED_NAME``). A superset: ``plan_twin_folds`` decides.
_MALWARE_TWIN_CANDIDATES_CYPHER = (
    "MATCH (d:Malware)\n"
    "WHERE d.edgeguard_managed = true AND d.name IS NOT NULL\n"
    f"  AND NOT {link_records.cypher_fed_by('d', '$mitre_source')}\n"
    "WITH d, coalesce(" + _list_or_wrapped("d.aliases") + ", []) AS aliases\n"
    "WHERE d.name =~ $suffixed OR any(x IN aliases WHERE toString(x) =~ $suffixed)\n"
    "RETURN d.name AS name, aliases\n"
    "ORDER BY name"
)

# The MITRE-sourced Malware nodes, their ``mitre_id`` and the record MITRE delivered for each (the
# ATT&CK id is read from them in Python, ``attack_software_names.attack_software_id``).
_MALWARE_TWIN_ATTACK_NODES_CYPHER = f"""
MATCH (c:Malware)
WHERE c.edgeguard_managed = true AND {link_records.cypher_fed_by("c", "$mitre_source")}
OPTIONAL MATCH (c)-[sf:SOURCED_FROM]->(:Source {{source_id: $mitre_source}})
WITH c, head(collect(sf.raw_data)) AS attack_raw
RETURN c.name AS name, c.mitre_id AS attack_id, attack_raw
"""

# Re-checked at merge time, like the actor merge's guard: the canonical is MITRE-sourced, or a
# non-MITRE node the plan chose as the base-named target of a twin without a MITRE one
# (``$base_canonicals``); into such a node only a twin named "<its name> - s####" folds.
_MALWARE_TWIN_MERGE_STATEMENTS = _alias_merge_statements(
    "Malware",
    f"{link_records.cypher_fed_by('c', '$mitre_source')} OR c.name IN $base_canonicals",
    _MALWARE_TWIN_MERGE_LIST_PROPS,
    duplicate_guard=(
        f"({link_records.cypher_fed_by('c', '$mitre_source')} "
        'OR trim(apoc.text.replace(d.name, $software_id_suffix, "")) = c.name)'
    ),
)


def merge_malware_attack_twins(neo4j_client) -> Dict:
    """Fold Malware nodes named with an ATT&CK software id into the MITRE node of that id.

    Candidates: Malware nodes that are not MITRE-sourced and whose name, or an alias of their own
    name, ends with `` - S####`` (``attack_software_names.software_id_claims``). Target: the
    MITRE-sourced Malware node of that ATT&CK id (read from its ``SOURCED_FROM`` ``raw_data``; a revoked
    id is translated to its successor), or, when its id cannot be read, the one of the same base
    name; a twin with two such targets is skipped (``skipped_ambiguous``). A twin named with an id that
    has no MITRE target folds into the non-MITRE node of its base name when that node states no other
    id (``base_name_targets``); without one it is left unchanged and counted (``no_target``). The
    decision is ``plan_twin_folds``.

    The merge is the actor alias merge's: the twin's name joins the target's ``aliases`` and
    ``merged_from``, ``tlp`` becomes the most restrictive of the group, all relationships move
    (parallel ones collapse with the strongest evidence and the union of their provenance), their
    ``src_uuid`` / ``trg_uuid`` are re-stamped, and every list property stays a list. The target keeps
    its name and uuid. Batched (``_MALWARE_TWIN_MERGE_BATCH_SIZE`` pairs per transaction,
    ``_MALWARE_TWIN_MERGE_MAX_PAIRS_PER_RUN`` per run) and idempotent.

    Dry run: ``EDGEGUARD_ENABLE_MALWARE_TWIN_MERGE=false`` logs the pairs and merges nothing. APOC
    missing (the candidate read and the merge use it): a WARNING and ``apoc_missing = 1``; a failed
    batch is rolled back whole (one transaction, 2026-10-16) and counted in ``errors``; any other failed
    read re-raises (PR-N21), as in ``merge_alias_duplicate_actors``.

    Returns ``{candidates, merged, base_name_targets, no_target, skipped_ambiguous, errors,
    restamped_edges, apoc_missing}``.
    """
    if not neo4j_client.driver:
        logger.error("merge_malware_attack_twins: no Neo4j connection")
        return {}

    results: Dict = {
        "candidates": 0,
        "merged": 0,
        "base_name_targets": 0,
        "no_target": 0,
        "skipped_ambiguous": 0,
        "errors": 0,
        "restamped_edges": 0,
        "apoc_missing": 0,
    }
    compiled: Dict[str, Any] = {}
    try:
        with neo4j_client.driver.session() as session:
            twins = [
                {"name": row["name"], "aliases": row["aliases"]}
                for row in session.run(
                    _MALWARE_TWIN_CANDIDATES_CYPHER,
                    mitre_source=_ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                    suffixed=CYPHER_SUFFIXED_NAME,
                    timeout=NEO4J_READ_TIMEOUT,
                )
            ]
            if not twins:
                logger.info("[MALWARE-TWIN-MERGE] no Malware node carries an ATT&CK software id in its name")
                return results
            attack_ids = {
                row["name"]: attack_software_id(row["attack_raw"], row["name"], row.get("attack_id"))
                for row in session.run(
                    _MALWARE_TWIN_ATTACK_NODES_CYPHER,
                    mitre_source=_ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                    timeout=NEO4J_READ_TIMEOUT,
                )
                if row["name"]
            }
            bases = twin_base_names(twins)
            base_nodes = (
                {
                    row["name"]: row["aliases"]
                    for row in session.run(
                        CYPHER_BASE_NODES_READ,
                        bases=bases,
                        mitre_source=_ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    if row["name"]
                }
                if bases
                else {}
            )
            plan = plan_twin_folds(twins, attack_ids, load_revoked_ids().software, base_nodes)
            results["candidates"] = plan.candidates
            results["base_name_targets"] = len(plan.base_pairs)
            results["no_target"] = len(plan.no_target)
            results["skipped_ambiguous"] = len(plan.ambiguous)
            pairs = sorted(plan.pairs + plan.base_pairs)  # (target node name, twin name)
            dry_run = not _env_flag_enabled(_MALWARE_TWIN_MERGE_ENV_FLAG)
            samples = [plan.base_pairs[:10], plan.no_target[:10], pairs[:10] if dry_run else []]
            show = _names_for_log(session, "Malware", [*samples, plan.ambiguous])
            if plan.base_pairs:
                logger.info(
                    "[MALWARE-TWIN-MERGE] %d twin(s) without a MITRE Malware node fold into the node of their "
                    "base name. Sample (node, twin): %s",
                    len(plan.base_pairs),
                    show(plan.base_pairs[:10]),
                )
            if plan.no_target:
                logger.info(
                    "[MALWARE-TWIN-MERGE] %d node(s) name an ATT&CK software id no MITRE Malware node has, and "
                    "no node of their base name takes them (left as they are; ATT&CK tools are Tool nodes). "
                    "Sample: %s",
                    len(plan.no_target),
                    show(plan.no_target[:10]),
                )
            for twin, targets in show(plan.ambiguous):
                logger.warning(
                    "[MALWARE-TWIN-MERGE] skipping %r — its ATT&CK id and base name lead to %d MITRE nodes %s (ambiguous)",
                    twin,
                    len(targets),
                    targets,
                )
            if not pairs:
                logger.info(
                    "[MALWARE-TWIN-MERGE] no twin with a target (candidates: %d, no target: %d, ambiguous: %d)",
                    results["candidates"],
                    results["no_target"],
                    results["skipped_ambiguous"],
                )
                return results

            if dry_run:
                logger.info(
                    "[MALWARE-TWIN-MERGE] DRY RUN (%s=false): %d mergeable pair(s) (%d into a base-named node), "
                    "%d without a target, %d ambiguous — merging nothing. Sample (target node, twin): %s",
                    _MALWARE_TWIN_MERGE_ENV_FLAG,
                    len(pairs),
                    results["base_name_targets"],
                    results["no_target"],
                    results["skipped_ambiguous"],
                    show(pairs[:10]),
                )
                return results

            pairs = _cap_merge_pairs(pairs, _MALWARE_TWIN_MERGE_MAX_PAIRS_PER_RUN, "MALWARE-TWIN-MERGE")
            if not _run_alias_merge_batches(
                session,
                pairs,
                statements=_MALWARE_TWIN_MERGE_STATEMENTS,
                batch_size=_MALWARE_TWIN_MERGE_BATCH_SIZE,
                apply_params={
                    "strategy": _MALWARE_TWIN_MERGE_PROPERTY_STRATEGY,
                    "mitre_source": _ACTOR_ALIAS_MERGE_MITRE_SOURCE,
                    "base_canonicals": sorted({node for node, _twin in plan.base_pairs}),
                    "software_id_suffix": CYPHER_SOFTWARE_ID_SUFFIX,
                },
                results=results,
                log_tag="MALWARE-TWIN-MERGE",
                canonical_noun="target Malware node(s)",
                compiled=compiled,
            ):
                return results
        _compile_after_merge(neo4j_client, "Malware", compiled, results, "MALWARE-TWIN-MERGE")
    except BaseException as e:  # BaseException: Airflow's task timeout is no Exception
        _raise_if_a_compile_is_owed(compiled, "MALWARE-TWIN-MERGE", e)
        if not isinstance(e, Exception):
            raise
        # The candidate read lists aliases through APOC functions: without APOC it fails here, before
        # any merge, and the job reports it as the merge does (a WARNING, ``apoc_missing``).
        if _is_apoc_missing_error(e):
            logger.warning(
                "[MALWARE-TWIN-MERGE] APOC unavailable (%s) — skipping the merge; install the APOC plugin to enable it.",
                e,
            )
            results["apoc_missing"] = 1
            return results
        # PR-N21: any other failed read (driver dead, query broken) fails the task loudly; only per-batch
        # and APOC-missing conditions are handled.
        logger.error(f"[MALWARE-TWIN-MERGE] merge_malware_attack_twins FAILED: {e}", exc_info=True)
        raise

    logger.info(
        "[MALWARE-TWIN-MERGE] complete — candidates=%d merged=%d base_name_targets=%d no_target=%d "
        "skipped_ambiguous=%d errors=%d restamped_edges=%d",
        results["candidates"],
        results["merged"],
        results["base_name_targets"],
        results["no_target"],
        results["skipped_ambiguous"],
        results["errors"],
        results["restamped_edges"],
    )
    return results


# ---------------------------------------------------------------------------
# CONVENIENCE RUNNER
# ---------------------------------------------------------------------------


def run_all_enrichment_jobs(neo4j_client) -> Dict:
    """
    Run all five post-sync enrichment jobs in sequence.

    Order matters: ``merge_alias_duplicate_actors`` and ``merge_malware_attack_twins`` run
    BEFORE ``build_campaign_nodes`` so campaigns are built on merged actors and malware. Since
    2026-10-16 the aging job (``decay_ioc_confidence``) runs before the campaign builder too, so a
    campaign's indicators are those active after the aging. The aging runs at the database's
    current time, lifted to a node's ``aging_evaluated_at`` when that is later.

    Returns a summary dict for logging/metrics. Raises ``LinkCompileFailed`` when the link compile after a merge
    failed (2026-12-21): after the last job, or as soon as a later one raises.
    """
    summary: Dict[str, Any] = {}

    logger.info("=" * 55)
    logger.info("Running post-sync enrichment jobs")
    logger.info("=" * 55)

    def _timed(label, fn, *args):
        _t0 = time.monotonic()
        result = fn(*args)
        if _METRICS_AVAILABLE:
            try:
                record_enrichment_duration(label, time.monotonic() - _t0)
            except Exception:
                logger.debug("Metrics recording failed", exc_info=True)
        return result

    try:
        # Must precede build_campaign_nodes: campaigns are keyed on actor name.
        logger.info("\n[1/5] ThreatActor Alias-Duplicate Merge...")
        summary["actor_alias_merge"] = _timed("actor_alias_merge", merge_alias_duplicate_actors, neo4j_client)

        # 2026-10: also before build_campaign_nodes, so a campaign links the ATT&CK malware node, not a twin.
        logger.info("\n[2/5] Malware ATT&CK-id Twin Merge...")
        summary["malware_twin_merge"] = _timed("malware_twin_merge", merge_malware_attack_twins, neo4j_client)

        # 2026-10-16: before build_campaign_nodes, which links only active indicators.
        logger.info("\n[3/5] Indicator Aging...")
        summary["decay"] = _timed("decay", decay_ioc_confidence, neo4j_client)

        logger.info("\n[4/5] Campaign Node Builder...")
        summary["campaigns"] = _timed("campaigns", build_campaign_nodes, neo4j_client)

        # FIRST EPSS, the one feed written straight to Neo4j. Flag-off = INFO line, no network call.
        # A feed outage is logged and skipped inside the job (never raises).
        logger.info("\n[5/5] EPSS scores...")
        if config.ENABLE_EPSS:
            summary["epss"] = _timed("epss", enrich_cve_epss, neo4j_client)
        else:
            logger.info("EPSS enrichment disabled (EDGEGUARD_ENABLE_EPSS=false) — skipping")
            summary["epss"] = {"skipped": "disabled"}
    except BaseException as exc:  # BaseException: Airflow's task timeout is no Exception
        _raise_link_compile_failure(summary, exc)
        raise

    # PR #33 round 13: explicit aggregated summary so an operator scanning logs
    # sees totals from all 5 jobs without grepping each function's output.
    logger.info("[ENRICHMENT SUMMARY] %s", enrichment_summary_line(summary))
    _raise_link_compile_failure(summary)
    logger.info("[DONE] All enrichment jobs complete")
    return summary


# The numbers of the [ENRICHMENT SUMMARY] line, in order: (job, key of its result, name in the line).
# 2026-11-02: one named number per job (two for the campaign builder). Until then the line added up every
# number of a job's result for the alias merge and the campaign builder: the 730-day baseline
# of 2026-11-01 logged actor_alias_merge=2265 for 79 merges (candidates, merges, restamped edges and
# reference candidates added up) and campaigns=44595 for 533 campaigns and 44,062 links.
_SUMMARY_NUMBERS = (
    ("actor_alias_merge", "merged", "actor_alias_merged"),
    ("malware_twin_merge", "merged", "malware_twins_merged"),
    # ``campaigns_created`` counts every campaign the run built, new or existing.
    ("campaigns", "campaigns_created", "campaigns_built"),
    ("campaigns", "links_created", "campaign_links"),
    ("decay", "changed", "decay_changed"),
    ("epss", "cves_updated", "epss_cves_updated"),
)
_SUMMARY_JOBS = ("actor_alias_merge", "malware_twin_merge", "decay", "campaigns", "epss")


def _summary_number(result: Any, key: str) -> int:
    """``result[key]`` when the job's result is a dict holding an int there, else 0."""
    value = result.get(key) if isinstance(result, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def enrichment_summary_line(summary: Dict) -> str:
    """The text of the ``[ENRICHMENT SUMMARY]`` line: one named number per job (``_SUMMARY_NUMBERS``),
    then ``<job>_errors=N`` for each job whose result counts errors (only when N is not 0)."""
    parts = [f"{name}={_summary_number(summary.get(job), key)}" for job, key, name in _SUMMARY_NUMBERS]
    for job in _SUMMARY_JOBS:
        errors = _summary_number(summary.get(job), "errors")
        if errors:
            parts.append(f"{job}_errors={errors}")
    return " ".join(parts)


if __name__ == "__main__":
    from neo4j_client import Neo4jClient, connected

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    client = Neo4jClient()
    if not connected(client):
        raise SystemExit("cannot connect to Neo4j: no enrichment job ran")
    try:
        run_all_enrichment_jobs(client)
    finally:
        client.close()
