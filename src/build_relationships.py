#!/usr/bin/env python3
"""
EdgeGuard - Graph Relationship Builder
Creates edges between nodes in Neo4j

FIXED: Uses exact matching with confidence scoring instead of fuzzy CONTAINS matching
to prevent false positives (e.g., "APT" matching "AP").
"""

import os
import sys
from typing import Any, Dict, NamedTuple, Optional, Set, Tuple

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import logging

from config import VALID_ZONES
from neo4j_client import APOC_ITERATE_YIELD, Neo4jClient, apoc_iterate_failures
from node_identity import _REJECTED_PLACEHOLDER_NAMES, compute_node_uuid
from query_pause import query_pause


# PR-N10 (7-agent audit): defense-in-depth placeholder filter for Q2/Q9
# MATCH clauses. The merge-time reject in neo4j_client.merge_malware /
# merge_actor blocks the primary vector (feeds emitting "unknown" as a
# default name), but there may be PRE-EXISTING Malware/ThreatActor
# nodes in the graph from before PR-N10 that carry placeholder names.
# Embed the rejected set as a Cypher literal list so Q2/Q9 also filter
# at query time. Sorted for stable generated Cypher across Python runs
# (frozenset iteration order is implementation-defined). Since 2026-11-02 step 2
# (Q2) runs no query, and since 2026-12-19 (S2c) Q9 is compiled by the link compiler (``link_kinds``, which reads
# ``node_identity._REJECTED_PLACEHOLDER_NAMES`` as a parameter): no statement here reads the list; it stays for the
# tests that pin its escaping.
#
# PR-N10 follow-up (cursor-bugbot 2026-04-21, Low): escape ``"`` and
# ``\`` in each entry before embedding into the double-quoted Cypher
# literal. All current entries are safe, but future additions (e.g. a
# feed emitting ``unknown (vendor="n/a")`` as a placeholder) could
# otherwise produce malformed Cypher or, worse, unintended query
# behaviour — and this list is interpolated into security-critical
# WHERE clauses in Q2 + Q9. The escaping rule mirrors Neo4j's string-
# literal grammar: backslash → ``\\``, double quote → ``\"``. We can't
# use query parameters here because the list is part of the Cypher
# template string passed to apoc.periodic.iterate, which evaluates
# parameters per-row, not at template-substitution time.
def _escape_cypher_double_quoted(value: str) -> str:
    """Escape ``\\`` and ``"`` for embedding in a Cypher double-quoted
    string literal. Order matters: escape backslash FIRST, otherwise
    the replacement's ``\\"`` would itself be re-escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


_PLACEHOLDER_NAMES_CYPHER_LIST = (
    "[" + ", ".join(f'"{_escape_cypher_double_quoted(name)}"' for name in sorted(_REJECTED_PLACEHOLDER_NAMES)) + "]"
)


# Canonical cap on the per-edge ``r.misp_event_ids[]`` fan-out, applied symmetrically to every
# forward-write site (through ``relationship_provenance.MAX_EVENT_IDS_PER_EDGE``), so the same logical edge
# carries the same event list whichever step writes it.
# Referenced via f-string substitution rather than hardcoded, so a change needs one line.
CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200

# Relationship provenance (2026-10): every link built here names the feed(s) whose data it
# was built from (``r.sources``), their record ids (``r.source_refs``) and the MISP events
# that carried them (``r.misp_event_ids``), read from the subject node's per-source
# ``SOURCED_FROM`` edges. Contract and fragments: ``relationship_provenance``.
# Revoked ATT&CK technique ids (2026-10): every step that MATCHes a Technique by an id a feed names
# translates the id to its successor first, ``coalesce($revoked[toString(tid)], tid)`` — OTX pulses
# still cite ids ATT&CK has replaced (``T1086`` → ``T1059.001``). ``toString`` keeps a non-string
# list entry from failing the batch (a map lookup by a number raises). The map is read once per run
# and passed to those steps (and to their orphan counts) as the ``$revoked`` parameter; see
# ``attack_revoked``. The link compiler translates the ids of its technique links itself (``link_kinds``).
# Explainability (2026-10): a link reached through a translated id records the id the source cited,
# ``r.cited_ids`` (accumulating, de-duplicated); a link every source made to the technique's own id
# carries none. With ``r.sources`` / ``r.source_refs`` it answers "this pulse cited T1562, which ATT&CK
# revoked into T1685".


import link_tlp  # noqa: E402
from attack_revoked import load_revoked_ids as _load_revoked_ids  # noqa: E402
from attack_revoked import technique_successors as _technique_successors  # noqa: E402
from relationship_provenance import MITRE_FEEDS as _MITRE_FEEDS  # noqa: E402
from relationship_provenance import OTX_FEEDS as _OTX_FEEDS  # noqa: E402
from relationship_provenance import PROV_VARS as _PROV_VARS  # noqa: E402
from relationship_provenance import node_feeds as _node_feeds  # noqa: E402
from relationship_provenance import prov_set as _prov_set  # noqa: E402
from relationship_provenance import prov_with as _prov_with  # noqa: E402
from relationship_provenance import zone_prov_with as _zone_prov_with  # noqa: E402
from sector_evidence import cypher_params as _sector_cypher_params  # noqa: E402
from sector_evidence import label_set as _sector_label_set  # noqa: E402
from sector_evidence import label_with as _sector_label_with  # noqa: E402

# MITRE's feed id (the ``Source`` node of the ATT&CK records). The family-name lookups of the former steps 9b and 2d
# (an ATT&CK software id in a family name, the names the twin merge folded) moved to the link compiler with those
# steps (2026-12-19, S2c; ``link_kinds``).
_MITRE_SOURCE_ID = "mitre_attck"


# 2026-11-28: ``revoked_ids`` of MITRE's nodes, the ids ATT&CK revoked in favour of each node's id, from the pinned map
# (``attack_revoked.RevokedAttackIds.predecessors``): a step of its own before step 1, not a numbered link step. Per
# label, one statement sets the value on the successor nodes EdgeGuard manages from MITRE's record, one removes it
# where the node's id is no successor any more. Each runs through ``client.run`` and answers one row with ``c``; no
# row is a failed statement (``Neo4jClient.run`` answers ``[]`` on a terminal error).
_REVOKED_IDS_LABELS = (
    ("Technique", "techniques"),
    ("ThreatActor", "groups"),
    ("Malware", "software"),
    ("Tool", "software"),
)
# The most revoked ids a node holds (the map of 2026-10-15 gives at most 6 per successor) and the longest one.
_REVOKED_IDS_MAX_ITEMS = 16
_REVOKED_IDS_MAX_CHARS = 16


def _revoked_ids_set_query(label: str) -> str:
    return (
        f"UNWIND $pairs AS pair MATCH (n:{label}) "
        "WHERE n.mitre_id = pair.successor AND n.edgeguard_managed = true AND $mitre_source IN coalesce(n.source, []) "
        "SET n.revoked_ids = pair.ids "
        "RETURN count(n) AS c"
    )


def _revoked_ids_remove_query(label: str) -> str:
    return (
        f"MATCH (n:{label}) WHERE n.edgeguard_managed = true AND n.revoked_ids IS NOT NULL "
        "AND NOT coalesce(n.mitre_id, '') IN $successors "
        "REMOVE n.revoked_ids "
        "RETURN count(n) AS c"
    )


def _revoked_ids_step(client) -> str:
    """Write ``revoked_ids`` on MITRE's nodes from the pinned revoked-id map (2026-11-28): ``"ok"``, ``"failed"``
    (a statement answered no row or raised; logged at ERROR with its label) or ``"skipped"`` (the map is not
    loaded: nothing is set or removed, logged once). The link steps run whatever it returns."""
    revoked = _load_revoked_ids()
    if not revoked.loaded:
        logger.warning(
            "[ATTACK-REVOKED-IDS] the revoked-id map is not loaded (%s): revoked_ids left as they are", revoked.problem
        )
        return "skipped"
    set_total = removed_total = 0
    failed = False
    for label, section in _REVOKED_IDS_LABELS:
        predecessors = revoked.predecessors(section)
        pairs = []
        for successor, ids in predecessors.items():
            kept = [i for i in ids if len(i) <= _REVOKED_IDS_MAX_CHARS][:_REVOKED_IDS_MAX_ITEMS]
            if len(kept) < len(ids):
                logger.warning(
                    "[ATTACK-REVOKED-IDS] %s %s: %d of %d revoked ids kept (bound)",
                    label,
                    successor,
                    len(kept),
                    len(ids),
                )
            pairs.append({"successor": successor, "ids": kept})
        try:
            rows = client.run(
                _revoked_ids_set_query(label), parameters={"pairs": pairs, "mitre_source": _MITRE_SOURCE_ID}
            )
            if not rows:
                raise RuntimeError("the statement setting revoked_ids answered no row")
            set_total += int(rows[0].get("c") or 0)
            rows = client.run(_revoked_ids_remove_query(label), parameters={"successors": sorted(predecessors)})
            if not rows:
                raise RuntimeError("the statement removing revoked_ids answered no row")
            removed_total += int(rows[0].get("c") or 0)
        except Exception as e:  # noqa: BLE001 - logged with its label; the link steps still run
            logger.error("[ATTACK-REVOKED-IDS] %s: %s: %s", label, type(e).__name__, e)
            failed = True
    logger.info("[ATTACK-REVOKED-IDS] set %d, removed %d (map %s)", set_total, removed_total, revoked.version)
    return "failed" if failed else "ok"


def _cited_set(var: str) -> str:
    """``SET`` fragment: add the cited id (``_cited``) to ``r.cited_ids`` when the map moved it to ``var``
    (explainability, see the note above the imports)."""
    return (
        f", r.cited_ids = CASE WHEN {var} = _cited THEN r.cited_ids "
        "ELSE apoc.coll.toSet(coalesce(r.cited_ids, []) + [toString(_cited)]) END"
    )


def _read_link_levels(client) -> Optional[link_tlp.LinkLevels]:
    """The levels map of the build (build spec L2-1), read once before step 1 with the client's strict read
    (``Neo4jClient.read_link_levels``); None when it cannot be read (logged at ERROR with the error type): the run then
    fails before any link step."""
    try:
        levels = client.read_link_levels()
    except Exception as e:  # noqa: BLE001 - the caller fails the run
        logger.error("[LINK-TLP] levels not readable (%s): no link step runs", type(e).__name__)
        return None
    logger.info(
        "[LINK-TLP] levels map: %d report ref(s) above white; %d ref(s) without a report node; "
        "feeds without report nodes: %s",
        len(levels.levels),
        sum(len(refs) for refs in levels.missing.values()),
        ", ".join(levels.feeds_without_nodes) or "none",
    )
    return levels


# --------------------------------------------------------------------------- the OTX node lists (build spec L4)
# Step 1c (2026-11-30, build spec L4-1): a Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` come
# from the report links, and the build is their only writer (the sync no longer writes them). ``pulse_ids`` are the
# sorted distinct ids of the open ``alienvault_otx`` reports with an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR``
# to the node; ``reported_techniques`` the sorted distinct ids those reports state (per EdgeGuard ``REPORTS_TECHNIQUE``
# its ``cited_ids``, else its technique's id; plus each report's ``technique_ids`` no such link reaches), tactic and
# invalid ids left out. At most 512 each, null when there is none. A report is open by the levels map, as every link
# step reads it (``link_tlp.otx_node_open_reports``): a report that is not open adds nothing, so a node never names a
# restricted pulse or the techniques it states. One statement per label, on every node it judges. While the OTX feed has
# no report node
# (``link_tlp.OTX_NODE_LISTS_JUDGED``, build spec 0.1 and O-7: its refs keep their write level), the step writes no list:
# every node keeps the lists it has, and a WARNING counts them with up to 5 uuids (fix review, 2026-11-30). Only a node
# whose lists change is written, with ``last_updated`` (the cloud delta reads it). It runs before step 2d, whose
# ATTRIBUTED_TO pair table reads ``pulse_ids`` (``link_kinds``). Counts and node uuids only in the log.
_NODE_LIST_LABELS: Tuple[str, ...] = link_tlp.OTX_NODE_LIST_LABELS
_NODE_LIST_STEP: Dict[str, str] = {
    label: f"{label} node lists (pulse_ids, reported_techniques from the report links)" for label in _NODE_LIST_LABELS
}
_NODE_LIST_COUNT_KEYS: Tuple[str, ...] = ("nodes", "kept", "stale")
# The nodes of one batch of step 1c: a node reads each of its reports (one node has at most 1,102 report pairs on the
# iMac).
NODE_LIST_BATCH_SIZE = 500


def _node_list_values(carry: str) -> str:
    """Cypher ``WITH`` clauses on the node ``n`` (and *carry*): its recomputed lists ``_nl_pids`` and ``_nl_tids``,
    and ``_nl_same``, whether the stored lists equal them (``link_tlp.otx_node_list_values``, which check 19c reads
    too)."""
    return link_tlp.otx_node_list_values("n", carry)


def _node_list_count_query(label: str) -> str:
    """The counts of step 1c for *label*: the nodes it judges (``link_tlp.otx_node_list_candidate``), the ones whose
    lists it keeps because the OTX feed has no report node
    (``kept``) and the ones whose lists change (``stale``). It is check 19c's statement
    (``link_tlp.otx_node_lists_query``), so the check and the write judge the same nodes with the same lists. Reads
    ``$link_levels``."""
    return link_tlp.otx_node_lists_query(label)


def _node_list_outer(label: str) -> str:
    """The outer statement of step 1c: every node of *label* it judges; none while the OTX feed has no
    report node (``link_tlp.OTX_NODE_LISTS_JUDGED``)."""
    return (
        f"MATCH (n:{label}) WHERE {link_tlp.OTX_NODE_LISTS_JUDGED} AND {link_tlp.otx_node_list_candidate('n')} RETURN n"
    )


def _node_list_inner() -> str:
    """The inner statement of step 1c, one node ``$n`` per row: the recomputed lists, written only when they change."""
    return (
        "WITH $n AS n " + _node_list_values("") + "WITH n, _nl_pids, _nl_tids WHERE NOT _nl_same "
        "SET n.pulse_ids = _nl_pids, n.reported_techniques = _nl_tids, n.last_updated = datetime()"
    )


def _node_list_counts(client, label: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """The counts of step 1c for *label* (``_node_list_count_query``); raises when a count is missing."""
    rows = client.run(_node_list_count_query(label), params)
    if not rows:
        raise RuntimeError("no row")
    row = rows[0]
    for key in _NODE_LIST_COUNT_KEYS:
        value = row.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"no count {key}")
    return row


def _otx_node_lists_step(client, params: Dict[str, Any]) -> str:
    """Step 1c (see the note above ``_NODE_LIST_LABELS``): ``"ok"``, or ``"failed"`` when a count could not be read
    (the lists of that label are not written) or a write failed. The link steps run whatever it returns; the run then
    fails."""
    logger.info(
        "[OTX-NODE-LISTS] 1c ThreatActor / Malware pulse_ids and reported_techniques (from the report links)..."
    )
    failed = False
    for label in _NODE_LIST_LABELS:
        try:
            row = _node_list_counts(client, label, params)
        except Exception as e:  # noqa: BLE001 - the stored lists stay; the run fails
            logger.error("[OTX-NODE-LISTS] %s: lists not judged (%s): the stored lists stay", label, type(e).__name__)
            failed = True
            continue
        kept, stale = int(row["kept"]), int(row["stale"])
        if kept:
            logger.warning(
                "[OTX-NODE-LISTS] %s: %d node(s) keep their lists: the OTX feed has no report node: %s",
                label,
                kept,
                ", ".join(str(u) for u in (row.get("kept_examples") or [])[:5]) or "-",
            )
        else:
            logger.info(
                "[OTX-NODE-LISTS] %s: %d node(s) judged; %d take new lists from the report links",
                label,
                int(row["nodes"]),
                stale,
            )
        if stale and not _safe_run_batched(
            client,
            _NODE_LIST_STEP[label],
            _node_list_outer(label),
            _node_list_inner(),
            {},
            f"{label.lower()}_node_lists",
            batch_size=NODE_LIST_BATCH_SIZE,
            params=params,
        ):
            failed = True
    return "failed" if failed else "ok"


try:
    from metrics_server import record_neo4j_relationships

    _METRICS_AVAILABLE = True
except ImportError:
    _METRICS_AVAILABLE = False

# PR #40 (Performance Auditor Tier S S10): the previous hardcoded
# ``_INTER_QUERY_PAUSE = 3`` × 12 sites burned 36 seconds of pure idle
# time per build_relationships run, scheduler-blocking with no Neo4j
# work happening. Now env-gated to 0 by default via ``query_pause()``;
# operators on memory-constrained Neo4j who genuinely need pacing can
# set ``EDGEGUARD_QUERY_PAUSE_SECONDS=1`` (or whatever) without a code
# change. See ``src/query_pause.py`` for the rationale.

# Pre-computed Sector node uuids for the known zones — used in the TARGETS
# (7a) and AFFECTS (7b) queries below to stamp ``sec.uuid`` on Sector nodes
# auto-CREATEd by those MERGEs. Bugbot caught (PR #33 round 4) that without
# this stamp ``sec.uuid`` was NULL and downstream ``r.trg_uuid = sec.uuid``
# inherited NULL. APOC's apoc.create.uuid is random (v4) — no use for our
# deterministic UUIDv5 — so we precompute in Python and embed as a Cypher
# CASE expression literal in the query string.
#
# IMPORTANT (PR #33 round 6, bugbot HIGH): the CASE expression uses DOUBLE
# quotes for both the WHEN labels and the THEN literals. The 7a/7b queries
# are run via ``_safe_run_batched`` which wraps the inner query in SINGLE
# quotes inside ``apoc.periodic.iterate('outer', 'inner', ...)``. Single
# quotes inside the CASE would terminate the inner string early and break
# the rendered Cypher. Cypher accepts both ' and " as string delimiters.
#
# PR #34 round 24 (bugbot MED): derive the zone set from ``VALID_ZONES`` in
# ``config.py`` — the single source of truth for what counts as a valid
# EdgeGuard zone. Previously the tuple was hardcoded here; adding a 5th
# zone to ``VALID_ZONES`` without updating this file would silently drop
# the new zone from both the CASE expression (Sector uuid stamping) and
# the IN filter (zone-membership check in 7a/7b), producing Sector nodes
# with NULL uuid. ``sorted(VALID_ZONES)`` fixes the iteration order so
# the generated Cypher is stable across Python runs (frozenset iteration
# order is implementation-defined).
_SECTOR_UUIDS: dict = {z: compute_node_uuid("Sector", {"name": z}) for z in sorted(VALID_ZONES)}
_SECTOR_UUID_CASE = (
    "CASE zone_name " + " ".join(f'WHEN "{name}" THEN "{u}"' for name, u in _SECTOR_UUIDS.items()) + " END"
)
# PR #33 round 12: derive the zone IN list from _SECTOR_UUIDS keys so adding
# a 5th zone only requires updating VALID_ZONES (single source of truth).
# Same double-quote convention as the CASE expression.
_SECTOR_IN_LIST = "[" + ", ".join(f'"{name}"' for name in _SECTOR_UUIDS) + "]"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class _SectorLinkStatements(NamedTuple):
    """The statements of one step that links nodes to the Sector nodes (7a-7d)."""

    outer: str
    inner: str
    skip: str
    params: Dict[str, Any]


# What a step's [SKIP] count means (``_safe_run_batched``): by default input rows whose target node is
# missing; for the sector steps 7a-7d (2026-10-16) node sectors that no feed gave, which are not linked.
_DEFAULT_SKIP_REASON = "input rows had no matching target node (likely missing prerequisite ingestion)"
_SECTOR_SKIP_REASON = "(node, sector) pairs: a sector of the node's zone that no feed's SOURCED_FROM zones give"
_SKIP_REASONS: Dict[str, str] = {
    key: _SECTOR_SKIP_REASON
    for key in ("indicator_targets_sector", "vuln_affects_sector", "actor_targets_sector", "malware_targets_sector")
}


class _StepStats(dict):
    """What the steps of one run reported, for the summary line and the gauge.

    The dict holds, per step key, APOC's ``total``: the outer rows the step processed (the values of
    the gauge ``edgeguard_neo4j_relationships``). ``created`` holds, per step key, the relationships
    the step's statement created (APOC's ``updateStatistics.relationshipsCreated``); ``partial`` the
    step keys whose ``created`` count includes rolled-back batches (``[PARTIAL]``). A plain dict passed
    to ``_safe_run_batched`` (a test) records only the rows."""

    def __init__(self) -> None:
        super().__init__()
        self.created: Dict[str, int] = {}
        self.partial: Set[str] = set()


def _record_created(stats: dict, stat_key: str, created: Any, partial: bool) -> None:
    """Record a step's created-relationship count on a ``_StepStats`` (see there); a count APOC did not
    report (``None``, an older APOC) is left out."""
    if not isinstance(stats, _StepStats):
        return
    if isinstance(created, int) and not isinstance(created, bool):
        stats.created[stat_key] = created
    if partial:
        stats.partial.add(stat_key)


def _summary_counts(stats: dict) -> Tuple[int, int, str]:
    """``(relationships_created, outer_rows, per_query)`` of the ``[BUILD_RELATIONSHIPS SUMMARY]`` line.

    ``relationships_created`` adds up the relationships the steps' statements created; ``outer_rows``
    the outer rows of the link steps. ``per_query`` names each step as ``key=<outer rows>/<created>``, ``-`` for a
    created count APOC did not report, and ``[PARTIAL]`` after a step whose created count includes
    rolled-back batches."""
    created: Dict[str, int] = getattr(stats, "created", {})
    partial: Set[str] = getattr(stats, "partial", set())
    outer_rows = sum(stats.values())
    relationships_created = sum(created.values())
    per_query = ", ".join(
        f"{k}={v}/{created.get(k, '-')}{'[PARTIAL]' if k in partial else ''}" for k, v in sorted(stats.items())
    )
    return relationships_created, outer_rows, per_query


def _sector_link_statements(node_var: str, outer_match: str, rel_type: str) -> _SectorLinkStatements:
    """Steps 7a-7d (2026-10-16): link each node matched by ``outer_match`` (bound to ``node_var``) to the
    Sector of each of its zones by ``rel_type``.

    Per sector, only the feeds that gave it (``relationship_provenance.zone_prov_with``: the node's
    ``SOURCED_FROM`` edges whose ``zones`` contain it, plus the legacy cases) go into ``r.sources``,
    ``r.source_refs`` and ``r.misp_event_ids``, which accumulate (``prov_set``). Before 2026-10-16 every
    link took every feed of the node: 2,639 of the 6,506 AFFECTS links of the 2026-10-16 graph named a
    feed that never gave their sector. The label is the strongest statement label among the feeds that
    stated the sector, else ``zone_classification``; a stored stronger label and a label outside the
    table are kept, and the confidence is the table's value of the label kept (``sector_evidence``).
    The unconditional ``r.confidence_score = 0.5`` of before is gone: it reset a stated link to 0.5 on
    every run. ``global`` (the "no sector" marker) is never linked. A node sector no feed gave is not
    linked; ``skip`` counts those pairs. Double quotes only: the statements run inside
    ``apoc.periodic.iterate('outer', 'inner', ...)``.
    """
    n = node_var
    inner = (
        f"WITH ${n} AS {n} "
        + _zone_prov_with(n, _SECTOR_IN_LIST)
        + _sector_label_with(n)
        + "MERGE (sec:Sector {name: zone_name}) "
        # PR #37: ``edgeguard_managed`` on auto-created Sector nodes, or the STIX export (which reads
        # Sector nodes with ``s.edgeguard_managed = true`` only) drops the Sector SDO and the link.
        # 2026-10 shared-database contract: stamped on CREATE only; a Sector a partner created first
        # gets ``edgeguard_enriched`` on the MATCH path. The uuid is the deterministic UUIDv5 embedded
        # as a CASE literal (``_SECTOR_UUID_CASE``), so ``r.trg_uuid`` never inherits a NULL.
        f"  ON CREATE SET sec.uuid = {_SECTOR_UUID_CASE}, sec.edgeguard_managed = true, sec.first_imported_at = datetime() "
        "  ON MATCH SET sec.edgeguard_enriched = CASE WHEN sec.edgeguard_managed = true THEN sec.edgeguard_enriched ELSE true END "
        f"  SET sec.uuid = coalesce(sec.uuid, {_SECTOR_UUID_CASE}), "
        "      sec.last_updated = datetime() "
        f"MERGE ({n})-[r:{rel_type}]->(sec) "
        "ON CREATE SET r.created_at = datetime() "
        + _sector_label_set(f"{n}, sec, r, _feeds, _prov_refs, _prov_events")
        + ", r.updated_at = datetime(), r.edgeguard_managed = true, "
        + _prov_set()
        + f", r.src_uuid = coalesce(r.src_uuid, {n}.uuid), r.trg_uuid = coalesce(r.trg_uuid, sec.uuid)"
    )
    skip = f"{outer_match} " + _zone_prov_with(n, _SECTOR_IN_LIST, feeds_filter="= 0") + "RETURN count(*) AS c"
    return _SectorLinkStatements(
        outer=f"{outer_match} RETURN {n}", inner=inner, skip=skip, params=_sector_cypher_params(rel_type)
    )


_Q7A_STATEMENTS = _sector_link_statements("i", "MATCH (i:Indicator) WHERE size(coalesce(i.zone, [])) > 0", "TARGETS")
_Q7B_STATEMENTS = _sector_link_statements(
    "v", "MATCH (v) WHERE (v:Vulnerability OR v:CVE) AND size(coalesce(v.zone, [])) > 0", "AFFECTS"
)
# 7c / 7d (2026-10 sector-focus build): the sector was only a property of actors and malware, so
# "which actors target energy" had no path in the graph.
_Q7C_STATEMENTS = _sector_link_statements("a", "MATCH (a:ThreatActor) WHERE size(coalesce(a.zone, [])) > 0", "TARGETS")
_Q7D_STATEMENTS = _sector_link_statements("m", "MATCH (m:Malware) WHERE size(coalesce(m.zone, [])) > 0", "TARGETS")


def _assert_no_unsafe_empty_string_literal_in_outer_queries() -> None:
    """PR-N7 (2026-04-21 on-call from Bravo Vanko): module-load regression
    guard against the ``<> ''`` quote-escape bug.

    History: the ``_safe_run_batched`` helper wraps both outer_query and
    inner_query in SINGLE quotes for apoc.periodic.iterate:

        CALL apoc.periodic.iterate('<outer>', '<inner>', {...})

    If ``<outer>`` contains a Cypher single-quoted empty-string literal
    ``''`` (e.g. ``WHERE i.cve_id <> ''``), the literal's closing quote
    prematurely terminates the apoc wrapper's string → rendered Cypher
    becomes a syntax error (``Invalid input '' RETURN i'``) → the
    step fails silently in ``_safe_run_batched``'s try/except → zero
    edges created.

    Pre-fix 4 outer queries (steps 2, 3a, 3b, 9) had this pattern and
    were producing ZERO edges on every baseline run — discovered by
    Bravo Vanko's on-call investigation of a 2026-04-21 deadlocked
    pipeline. The fix replaces ``x <> ''`` with ``size(x) > 0`` (same
    semantics for strings, no quotes needed).

    This guard scans the module's own source at import time for
    ``<> ''`` inside a string literal and raises ``RuntimeError``.
    If a future maintainer re-introduces the pattern, the import
    fails loudly at CI startup instead of silently at production
    baseline time.

    The check uses AST walking so docstring comments that legitimately
    describe the old pattern (like this one, for breadcrumb purposes)
    don't false-match.
    """
    import ast
    import pathlib

    this_file = pathlib.Path(__file__).resolve()
    try:
        source = this_file.read_text()
        tree = ast.parse(source)
    except Exception:
        # Can't scan; log a soft warning and continue rather than hard-fail
        # (defensive — don't break the module on a filesystem edge case).
        logger.debug("PR-N7 regression guard: could not parse own source for <> '' scan")
        return

    findings: list = []
    for node in ast.walk(tree):
        # Only look inside string Constants that are assigned to a
        # variable whose name contains "outer" or "inner" (the two
        # args we wrap in apoc.periodic.iterate single quotes).
        if isinstance(node, ast.Assign):
            target_names = [
                t.id
                for t in node.targets
                if isinstance(t, ast.Name) and ("outer" in t.id.lower() or "inner" in t.id.lower())
            ]
            if not target_names:
                continue
            # Inspect the assigned value — handles both a direct string
            # Constant and the tuple-of-strings idiom used by some
            # multi-line inner-query assignments in this module.
            for const_node in ast.walk(node.value):
                if isinstance(const_node, ast.Constant) and isinstance(const_node.value, str):
                    if "<> ''" in const_node.value:
                        findings.append((target_names[0], node.lineno))

    if findings:
        raise RuntimeError(
            "PR-N7 regression guard triggered: outer/inner query variables "
            f"{findings!r} contain the dangerous `<> ''` pattern. This "
            "breaks apoc.periodic.iterate's single-quote wrapper and causes "
            "silent zero-edge failures. Replace with `size(x) > 0` (same "
            "semantics for strings, no quote conflict). See the "
            "_assert_no_unsafe_empty_string_literal_in_outer_queries "
            "docstring for the history."
        )


# Load-time check: if someone re-introduces the bug, module import fails
# in CI before the code ever ships. Cheap to run (one AST parse at import).
_assert_no_unsafe_empty_string_literal_in_outer_queries()


def _safe_run(client, label: str, query: str, stats: dict, stat_key: str) -> bool:
    """Run a single relationship query with fault tolerance.

    Returns True on success, False on failure (logged, not raised).
    """
    try:
        result = client.run(query)
        stats[stat_key] = result[0].get("count", 0) if result else 0
        logger.info(f"  [OK] {label}: {stats[stat_key]}")
        return True
    except Exception as e:
        logger.error(f"  [FAIL] {label}: {type(e).__name__}: {e}", exc_info=True)
        stats[stat_key] = 0
        return False


# Kept under the old name: callers and tests reference it here.
_apoc_iterate_failures = apoc_iterate_failures


def _safe_run_batched(
    client,
    label,
    outer_query,
    inner_query,
    stats,
    stat_key,
    batch_size=5000,
    skip_query=None,
    params=None,
):
    """Run a relationship query in batches using apoc.periodic.iterate.

    Splits the work into mini-transactions of batch_size to prevent OOM.
    Returns True on success, False on partial or full failure. Any APOC
    failure signal counts (see ``_apoc_iterate_failures``), not only
    ``errorMessages`` (PR #33 round 13 added errorMessages; the rest were added
    after a heap OOM on the 800-day local baseline was logged ``[OK]``).

    ``params`` (optional dict) is passed to ``apoc.periodic.iterate`` as its
    ``params`` config, so both the outer and inner query can read ``$<key>``.
    The pre-count and ``skip_query`` receive the same parameters (2026-10: the
    technique steps' orphan counts read ``$revoked`` like their inner queries).

    If ``skip_query`` is provided (a Cypher string returning a single
    column ``c``), it is run BEFORE the apoc batch and is expected to
    count input rows whose inner-MATCH target does NOT exist (the orphan
    rows that the inner action will silently drop). When > 0, an INFO
    ``[SKIP]`` log is emitted so the operator can see how many edges
    were silently lost. What the count means is ``_SKIP_REASONS[stat_key]`` (2026-10-16: the sector
    steps 7a-7d count the node sectors no feed gave), else a missing target node.

    PR #34 round 20: replaces the broken ``expected_query`` semantics from
    round 13 — that compared APOC ``total`` (count of outer-query rows
    that ran the inner action, regardless of inner success) against
    "rows where target exists" (a subset of outer rows). The comparison
    ``expected > count`` was always false (subset ≤ superset), so the
    skip-count log NEVER fired. The new ``skip_query`` semantics counts
    orphans directly, no comparison needed.
    """
    skip_count = None
    if skip_query is not None:
        try:
            skip_result = client.run(skip_query, params) if params is not None else client.run(skip_query)
            if skip_result:
                skip_count = skip_result[0].get("c", 0)
        except Exception as exp_err:
            # 2026-11-02: WARNING (it was DEBUG), so a [SKIP] line that is missing because its count
            # failed is visible.
            logger.warning(
                "  [SKIP] %s: the count of input rows without a target failed (%s: %s); no [SKIP] line for this step",
                label,
                type(exp_err).__name__,
                exp_err,
            )

    # PR-N7 (2026-04-21 on-call report): pre-log the outer
    # row count BEFORE starting apoc.periodic.iterate so operators
    # can see the scale of work. Pre-fix the pipeline sat silent for
    # 5+ hours during step 4 (144K-indicator co-occurrence); the
    # subprocess was found dead with no log breadcrumb explaining the
    # scale. ``apoc.periodic.iterate`` doesn't emit mid-flight
    # progress, but pre+post logs + elapsed time give operators a
    # "size-of-work" signal to compare against wall-clock.
    outer_count = None
    try:
        outer_count_query = f"CALL {{ {outer_query} }} RETURN count(*) AS c"
        count_result = client.run(outer_count_query, params) if params is not None else client.run(outer_count_query)
        if count_result:
            outer_count = count_result[0].get("c", 0)
            logger.info(
                "[LINK] %s: %s outer rows × batch_size %d = ~%d apoc batches expected",
                label,
                f"{outer_count:,}",
                batch_size,
                max(1, (outer_count + batch_size - 1) // batch_size),
            )
    except Exception as _count_err:
        # Count-preamble is best-effort; don't block the actual work
        # on a failed COUNT query (would be weird but possible on a
        # malformed outer).
        logger.debug("pre-count failed for %s: %s", label, _count_err)

    params_config = ", params: $iterate_params" if params is not None else ""
    query = f"""
    CALL apoc.periodic.iterate(
        '{outer_query}',
        '{inner_query}',
        {{batchSize: {batch_size}, parallel: false{params_config}}}
    )
    YIELD {APOC_ITERATE_YIELD}
    RETURN total AS count, batches, errorMessages, failedBatches, failedOperations, wasTerminated,
           batch, operations, updateStatistics
    """
    # Timing measurement + explicit start log so operators see the
    # apoc call boundary in logs (distinguishes "APOC running" from
    # "APOC never started" during multi-hour stalls).
    import time as _time

    _start = _time.time()
    logger.info("[LINK] %s: starting apoc.periodic.iterate (batch_size=%d)...", label, batch_size)
    try:
        result = client.run(query, {"iterate_params": params}) if params is not None else client.run(query)
        _elapsed = _time.time() - _start
        if result:
            row = result[0]
            count = row.get("count", 0)
            batches_n = row.get("batches", 0)
            errors = _apoc_iterate_failures(row)
            created = (row.get("updateStatistics") or {}).get("relationshipsCreated")
            stats[stat_key] = count
            _record_created(stats, stat_key, created, partial=bool(errors))
            if errors:
                logger.warning(
                    # updateStatistics also counts work done in failed (rolled-back)
                    # batches, so on failure it is not the number of edges kept.
                    f"  [PARTIAL] {label}: outer rows {count} in {batches_n} batches, "
                    f"relationships reported {created} (may include rolled-back batches), "
                    f"elapsed {_elapsed:.1f}s, failures: {errors[:3]}"
                    f"{' (+more)' if len(errors) > 3 else ''}"
                )
                # PR-N21 (operations follow-up): fire the partial-batch counter so the
                # ``EdgeGuardApocBatchPartial`` P2 alert can catch mid-run
                # Neo4j OOM / MemoryLimitExceededException inside the APOC
                # transaction (which the streaming helper from PR-K3
                # CANNOT protect against — it only bounds Python-side
                # subprocess buffering, not Neo4j-side TX memory). Any
                # occurrence = partial data loss for this step → operator
                # should re-run the specific step before downstream
                # analysis runs.
                if _METRICS_AVAILABLE:
                    try:
                        from metrics_server import record_apoc_batch_partial

                        record_apoc_batch_partial(step=stat_key)
                    except Exception:
                        logger.debug("APOC partial counter failed", exc_info=True)
            else:
                logger.info(
                    f"  [OK] {label}: outer rows {count} in {batches_n} batches, "
                    f"relationships created {created}, elapsed {_elapsed:.1f}s"
                )
            # PR #34 round 20: orphan-count log when skip_query was provided.
            # No comparison needed — skip_count IS the count of input rows
            # whose target doesn't exist.
            if skip_count is not None and skip_count > 0:
                logger.info("  [SKIP] %s: %d %s", label, skip_count, _SKIP_REASONS.get(stat_key, _DEFAULT_SKIP_REASON))
            # PR #33 round 13: errorMessages now flips return value to False so
            # the caller's failures counter reflects partial APOC errors.
            return not errors
        else:
            # apoc.periodic.iterate always returns one row, even for an
            # empty outer query (total=0). No row means Neo4jClient.run returned []
            # after a swallowed syntax or terminal database error, or with no driver.
            stats[stat_key] = 0
            logger.error(
                f"  [FAIL] {label}: apoc.periodic.iterate returned no result row "
                f"(query error logged by neo4j_client), elapsed {_elapsed:.1f}s"
            )
            return False
    except Exception as e:
        _elapsed = _time.time() - _start
        # PR-N8 HIGH (audit Bug Hunter H3, 2026-04-21): narrow the
        # exception catch. Pre-fix, a blanket ``except Exception``
        # swallowed Neo4j transient failures
        # (``ServiceUnavailable``, ``SessionExpired``,
        # ``TransientError``) and counted them as the step "failing"
        # once, then the pipeline moved on. A 30-second Neo4j restart
        # mid-pipeline silently zeroed a step's edge count instead of
        # retrying. Operator sees "11/12 succeeded" in the SUMMARY and
        # misses the real failure.
        #
        # Post-fix: re-raise transient classes so the outer layer
        # (Airflow retry policy, or a future @retry_with_backoff
        # wrapper) can decide to retry the whole step. Keep the
        # catch-and-continue behaviour ONLY for non-transient Cypher
        # errors (syntax errors, constraint violations, write
        # conflicts) where retrying the SAME query won't help.
        try:
            from neo4j import exceptions as _neo4j_exc

            _transient_classes: tuple = (
                _neo4j_exc.ServiceUnavailable,
                _neo4j_exc.SessionExpired,
                _neo4j_exc.TransientError,
            )
        except ImportError:
            # If neo4j package isn't available (test shell, dry-run),
            # fall back to the old catch-everything behaviour — this
            # branch doesn't matter in production where neo4j is
            # always installed.
            _transient_classes = ()
        if _transient_classes and isinstance(e, _transient_classes):
            logger.error(
                "  [FAIL-TRANSIENT] %s after %.1fs: %s: %s — re-raising so caller can retry",
                label,
                _elapsed,
                type(e).__name__,
                e,
                exc_info=True,
            )
            raise
        logger.error(
            "  [FAIL] %s after %.1fs: %s: %s",
            label,
            _elapsed,
            type(e).__name__,
            e,
            exc_info=True,
        )
        stats[stat_key] = 0
        return False


def _compile_kinds_step(client, link_levels: link_tlp.LinkLevels, stats: dict) -> int:
    """Step 2d (2026-12-19, S2c, build spec S2-9): ``link_compiler.compile_kind`` for each kind of
    ``link_tlp.COMPILED_KINDS``, in its order, over every start node, with the levels map; input health comes from the graph (the
    last report phase's result). The outer rows and created links go to *stats* under the kind's key
    (``link_compiler.record_step_stats``). Returns the kinds that failed (a refused removal, a failed batch, plan or
    close); a kind that fails does not stop the next. A client without strict reads (``run_strict``: a test double of
    ``Neo4jClient``) compiles nothing, as the sync's settle skips it."""
    import link_compiler

    if not callable(getattr(client, "run_strict", None)):
        logger.info("[LINK] 2d/20 the link compiler's kinds: the client has no strict reads; not compiled")
        return 0
    failed = 0
    for kind in link_tlp.COMPILED_KINDS:
        label = link_tlp.kind_label(kind)
        logger.info("[LINK] 2d/20 %s (link compiler)...", label)
        try:
            spec = link_compiler.get_kind(kind)
            result = link_compiler.compile_kind(client, spec, {"link_levels": link_levels}, pass_name="build")
        except Exception as e:  # noqa: BLE001 - named by its type; the next kind still runs
            logger.error("  [FAIL] %s: %s", label, type(e).__name__)
            failed += 1
            continue
        link_compiler.record_step_stats(stats, spec, result)
        if not result.ok:
            failed += 1
    return failed


def build_relationships():
    """Build relationships between nodes using exact matching with confidence scoring."""
    client = Neo4jClient()

    if not client.connect():
        logger.error("Failed to connect to Neo4j")
        return False

    stats = _StepStats()
    failures = 0
    # 2026-11-30 (build spec L2-1): the levels map of feed links (``link_tlp.load_link_levels``), read once before
    # step 1 and passed to every step as ``$link_levels``. Without it no link step runs: a link written without the
    # map would read every report record as white.
    link_levels = _read_link_levels(client)
    if link_levels is None:
        client.close()
        return False
    link_params = {"link_levels": link_levels.as_param()}
    # 2026-10: ``$revoked`` for the step that MATCHes a Technique by id (8).
    # A missing or invalid map is an empty map there: ids are matched as given (the link compiler's technique links of
    # actors, malware and tools fail instead and none is deleted, ``link_kinds``).
    revoked_params = {**link_params, "revoked": _technique_successors()}
    # 2026-11-28: MITRE's nodes name the ids ATT&CK revoked in favour of theirs (``revoked_ids``), from the same map.
    try:
        revoked_ids_status = _revoked_ids_step(client)
    except Exception as e:  # noqa: BLE001 - the link steps still run; the run is not a success
        logger.error("[ATTACK-REVOKED-IDS] failed: %s: %s", type(e).__name__, e)
        revoked_ids_status = "failed"

    try:
        # 1 / 1b. Technique → Tactic (IN_TACTIC) and Technique → Technique (SUBTECHNIQUE_OF): 2026-12-23 (slice S3),
        # compiled in step 2d (``link_kinds``, from the technique's own ATT&CK records). The slots keep their numbers so
        # the other steps and the /20 count stay as they are.
        logger.info(
            "[LINK] 1/20 and 1b/20 Technique → Tactic, Technique → Technique: compiled in step 2d (link compiler)"
        )

        # 1c. The OTX node lists (2026-11-30, build spec L4-1): ``pulse_ids`` and ``reported_techniques`` of every
        # Malware and ThreatActor node it judges, from the report links; none while the OTX feed has no report node
        # (O-7: every node keeps its lists). No link writer reads the lists. Not a numbered
        # link step (it writes node lists, not links): a failure fails the run, the link steps run.
        node_lists_status = _otx_node_lists_step(client, link_params)
        query_pause()

        # 2. Malware → ThreatActor (ATTRIBUTED_TO) by the malware's own ``attributed_to`` claim, matched
        # exactly to an actor's name or alias (``match_type = "exact"``, 1.0). 2026-11-02: no query runs.
        # No collector, sync path or merge writes ``Malware.attributed_to``: ``merge_malware`` keeps no
        # such property, the sync sets ``attributed_to`` only on indicator items (OTX_META / TF_META),
        # and no collector fills it there. On the 730-day baseline of 2026-11-01 the database had no
        # such property key; the step matched 0 rows and Neo4j logged 3 UnknownPropertyKeyWarnings on
        # every run. The slot keeps its number so the other steps and the /20 count stay as they are;
        # the attributions EdgeGuard writes come from the link compiler (step 2d and the sync's settle: the
        # report links, the OTX records' pairs, the attribute tags). Branch 3 of the former statement (an actor's name among the malware's aliases) was
        # removed in 2026-06 (Red-Team BLOCK #19) as an attribution-forgery vector once aliases
        # round-trip from MISP; a statement for this step must not bring it back.
        logger.info(
            "[LINK] 2/20 Malware → ThreatActor (exact name match): [SKIP] no writer produces "
            "Malware.attributed_to; no query runs"
        )

        # 2b / 2c. ThreatActor → Malware (USES_MALWARE), ThreatActor → Tool (USES_TOOL) — 2026-10 R6.
        # MITRE's explicit STIX ``uses`` relationships from a group to software, carried on the
        # actor node as ``uses_malware`` (names) / ``uses_tools`` (ATT&CK S-ids). The precise
        # replacement for the legacy CLI inference "actor uses malware ⇒ malware ATTRIBUTED_TO
        # actor" (``mitre_derived``): the claim MITRE makes is *uses*, so that is the edge.
        logger.info("[LINK] 2b/20 ThreatActor → Malware (USES_MALWARE, MITRE explicit)...")
        _q2b_outer = "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_malware, [])) > 0 RETURN a"
        _q2b_inner = (
            "WITH $a AS a "
            + _prov_with("a", _MITRE_FEEDS)
            + "UNWIND a.uses_malware AS mname WITH a, mname, "
            + _PROV_VARS
            + " "
            # Name only, canonical lower-case (PR #37 keys Malware on the canonicalised name) —
            # never m.aliases: they are rehydrated from untrusted MISP alias tags, and alias
            # matching under a mitre_explicit label is exactly the forgery vector Q2 branch 3
            # was removed for (PR-N14).
            "MATCH (m:Malware {name: toLower(trim(mname))}) "
            "MERGE (a)-[r:USES_MALWARE]->(m) "
            "ON CREATE SET r.created_at = datetime() "
            'SET r.confidence_score = 0.95, r.match_type = "mitre_explicit", r.updated_at = datetime(), '
            "    r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, a.uuid), r.trg_uuid = coalesce(r.trg_uuid, m.uuid)"
        )
        _q2b_skip = (
            "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_malware, [])) > 0 "
            "UNWIND a.uses_malware AS mname WITH mname "
            "WHERE NOT EXISTS { MATCH (m:Malware {name: toLower(trim(mname))}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "ThreatActor → Malware (USES_MALWARE)",
            _q2b_outer,
            _q2b_inner,
            stats,
            "uses_malware",
            skip_query=_q2b_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 2c/20 ThreatActor → Tool (USES_TOOL, MITRE explicit)...")
        _q2c_outer = "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_tools, [])) > 0 RETURN a"
        _q2c_inner = (
            "WITH $a AS a "
            + _prov_with("a", _MITRE_FEEDS)
            + "UNWIND a.uses_tools AS tid WITH a, tid, "
            + _PROV_VARS
            + " "
            "MATCH (t:Tool {mitre_id: tid}) "
            "MERGE (a)-[r:USES_TOOL]->(t) "
            "ON CREATE SET r.created_at = datetime() "
            'SET r.confidence_score = 0.95, r.match_type = "mitre_explicit", r.updated_at = datetime(), '
            "    r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, a.uuid), r.trg_uuid = coalesce(r.trg_uuid, t.uuid)"
        )
        _q2c_skip = (
            "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_tools, [])) > 0 "
            "UNWIND a.uses_tools AS tid WITH tid "
            "WHERE NOT EXISTS { MATCH (t:Tool {mitre_id: tid}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "ThreatActor → Tool (USES_TOOL)",
            _q2c_outer,
            _q2c_inner,
            stats,
            "uses_tool",
            skip_query=_q2c_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 2d. The kinds of the link compiler (2026-12-19, S2c, build spec S2-9), in the order of
        # ``link_tlp.COMPILED_KINDS``: Malware → ThreatActor (ATTRIBUTED_TO), Indicator → Malware and Indicator → CVE
        # (INDICATES), Technique → Tactic (IN_TACTIC), Technique → Technique (SUBTECHNIQUE_OF), Tool → Technique
        # (IMPLEMENTS_TECHNIQUE), ThreatActor → Technique (EMPLOYS_TECHNIQUE) and Malware → Technique
        # (IMPLEMENTS_TECHNIQUE), after step 1c (the OTX node lists the pair table reads). Each is compiled over every
        # start node from the report links, the records on the items' edges to their feeds and the facts
        # (``link_kinds``), with the levels
        # map; the compiler writes only what changed, deletes or closes what no longer holds (with the partner and
        # removal guards) and logs one ``[LINK-COMPILE]`` line per kind. They replace the former step 2d (with its
        # removal and trim of the attributions of pulses naming several actors), step 9 (the family label),
        # step 9b (the pulse's families), ATT&CK's steps 1, 1b and 10, and the technique steps 5, 5b, 6 and 6b. Each
        # kind that fails counts once in ``failures``.
        failures += _compile_kinds_step(client, link_levels, stats)
        query_pause()

        # 3a. Indicator → Vulnerability (EXPLOITS) — exact CVE match (indexed)
        logger.info("[LINK] 3a/20 Indicator → Vulnerability (exact CVE match)...")
        _q3a_outer = "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 RETURN i"
        # Provenance accumulates (``_prov_set``): a later step that MERGEs the same edge adds its
        # feeds, record ids and MISP events and never replaces those already recorded.
        _q3a_inner = (
            "WITH $i AS i "
            + _prov_with("i", _node_feeds("i"))
            + "MATCH (v:Vulnerability {cve_id: i.cve_id}) MERGE (i)-[r:EXPLOITS]->(v) "
            'ON CREATE SET r.confidence_score = 1.0, r.match_type = "cve_tag", r.created_at = datetime() '
            "SET r.updated_at = datetime(), "
            "    r.edgeguard_managed = true, "
            # PR-N26 (cloud-Neo4j audit 2026-04-23): propagate the originating
            # MISP event ids from the indicator onto the EXPLOITS edge so
            # backwards-traceability ("which MISP event(s) led EdgeGuard to
            # assert this indicator exploits this CVE?") works for edges
            # produced by build_relationships, not just edges produced by
            # ``Neo4jClient.create_misp_relationships_batch``. Pre-N26 cloud
            # showed 0% misp_event_ids coverage on 26,730 EXPLOITS edges
            # (all from this Q3a/Q3b path) despite the cve_tag itself being
            # MISP-derived. Propagating the indicator's full event list is a
            # SUPERSET of the true provenance (the edge will carry every
            # MISP event the indicator was seen in, not just the one that
            # contributed the cve_tag) — acceptable for traceability and
            # consistent with how Path A's _set_clause helper handles
            # multi-event indicators.
            # PR-N30 Cross-Checker H-2 + M-1 (2026-04-24): filter nulls/
            # empty strings (matches Path A's require_nonempty_string guard
            # in neo4j_client.create_misp_relationships_batch) AND cap
            # fan-out via CRITICAL_MAX_EVENT_IDS_PER_EDGE for symmetric
            # semantics across the forward-write sites.
             + _prov_set() + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, v.uuid)"
        )
        # PR #34 round 20: count Indicator orphans (cve_id set but no
        # matching Vulnerability) — directly the skip count, no comparison.
        _q3a_skip = (
            "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 "
            "AND NOT EXISTS { MATCH (v:Vulnerability {cve_id: i.cve_id}) } "
            "RETURN count(i) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → Vulnerability (EXPLOITS)",
            _q3a_outer,
            _q3a_inner,
            stats,
            "exploits_vuln",
            skip_query=_q3a_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 3b. Indicator → CVE (EXPLOITS) — exact CVE match (indexed)
        logger.info("[LINK] 3b/20 Indicator → CVE (exact CVE match)...")
        _q3b_outer = "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 RETURN i"
        # PR-M3c: see Q3a above for rationale — same accumulate-source_ids
        # pattern applied uniformly to every site that sets ``r.source_id``.
        _q3b_inner = (
            "WITH $i AS i "
            + _prov_with("i", _node_feeds("i"))
            + "MATCH (c:CVE {cve_id: i.cve_id}) MERGE (i)-[r:EXPLOITS]->(c) "
            'ON CREATE SET r.confidence_score = 1.0, r.match_type = "cve_tag", r.created_at = datetime() '
            "SET r.updated_at = datetime(), "
            "    r.edgeguard_managed = true, "
            # PR-N26 (cloud-Neo4j audit 2026-04-23): see Q3a above — same fix
            # for the CVE-typed EXPLOITS edge variant. Q3a/Q3b share semantics
            # (Indicator's cve_tag → either Vulnerability or CVE node), so the
            # SET clause shape stays uniform.
            # PR-N30 Cross-Checker H-2 + M-1 (2026-04-24): filter nulls/
            # empty strings (matches Path A's require_nonempty_string guard
            # in neo4j_client.create_misp_relationships_batch) AND cap
            # fan-out via CRITICAL_MAX_EVENT_IDS_PER_EDGE for symmetric
            # semantics across the forward-write sites.
             + _prov_set() + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, c.uuid)"
        )
        _q3b_skip = (
            "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 "
            "AND NOT EXISTS { MATCH (c:CVE {cve_id: i.cve_id}) } "
            "RETURN count(i) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → CVE (EXPLOITS)",
            _q3b_outer,
            _q3b_inner,
            stats,
            "exploits_cve",
            skip_query=_q3b_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 4. (removed 2026-10, fresh-baseline PR — ResilMesh conformance finding F1)
        # Indicator → Malware "co-occurrence" by shared ``misp_event_ids`` is gone.
        # EdgeGuard MISP events are per-source, per-day buckets, so sharing an
        # event id never meant the source asserted a link: it produced 158,823
        # INDICATES edges at confidence 0.5 (96% of all INDICATES) with some
        # indicators "indicating" 700+ malware. INDICATES edges are written by the
        # link compiler (2026-12-19, S2c: step 2d and the sync's settle, from the report links,
        # the records and the facts). Do not re-add an event-level pairing here.

        # 5 / 5b / 6 / 6b. ThreatActor → Technique (EMPLOYS_TECHNIQUE: who uses the technique) and Malware → Technique
        # (IMPLEMENTS_TECHNIQUE: what the code can do): 2026-12-23 (slice S3), compiled in step 2d (``link_kinds``, from
        # ATT&CK's records, the OTX reports' links and the nodes' facts). The slots keep their numbers so the other steps
        # and the /20 count stay as they are.
        logger.info(
            "[LINK] 5/20, 5b/20, 6/20 and 6b/20 ThreatActor → Technique, Malware → Technique: compiled in step 2d "
            "(link compiler)"
        )

        # 7a-7d. Links to the Sector nodes from each node's zones: Indicator, ThreatActor and Malware
        # TARGETS (7a, 7c, 7d), Vulnerability / CVE AFFECTS (7b). 2026-10-16: one builder,
        # ``_sector_link_statements``. Each link names only the feeds that gave its sector, carries the
        # strongest evidence label among them and the confidence the label table gives it
        # (``sector_evidence``); a sector no feed gave is counted ([SKIP]), not linked.
        logger.info("[LINK] 7a/20 Indicator → Sector (TARGETS)...")
        _q7a_outer = _Q7A_STATEMENTS.outer
        _q7a_inner = _Q7A_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Indicator -> Sector (TARGETS)",
            _q7a_outer,
            _q7a_inner,
            stats,
            "indicator_targets_sector",
            skip_query=_Q7A_STATEMENTS.skip,
            params={**link_params, **_Q7A_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7b/20 Vulnerability/CVE → Sector (AFFECTS)...")
        _q7b_outer = _Q7B_STATEMENTS.outer
        _q7b_inner = _Q7B_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Vulnerability/CVE -> Sector (AFFECTS)",
            _q7b_outer,
            _q7b_inner,
            stats,
            "vuln_affects_sector",
            skip_query=_Q7B_STATEMENTS.skip,
            params={**link_params, **_Q7B_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7c/20 ThreatActor → Sector (TARGETS)...")
        _q7c_outer = _Q7C_STATEMENTS.outer
        _q7c_inner = _Q7C_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "ThreatActor -> Sector (TARGETS)",
            _q7c_outer,
            _q7c_inner,
            stats,
            "actor_targets_sector",
            skip_query=_Q7C_STATEMENTS.skip,
            params={**link_params, **_Q7C_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7d/20 Malware → Sector (TARGETS)...")
        _q7d_outer = _Q7D_STATEMENTS.outer
        _q7d_inner = _Q7D_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Malware -> Sector (TARGETS)",
            _q7d_outer,
            _q7d_inner,
            stats,
            "malware_targets_sector",
            skip_query=_Q7D_STATEMENTS.skip,
            params={**link_params, **_Q7D_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        # 8. Indicator → Technique (USES_TECHNIQUE) — OTX attack_ids
        # The ids are the pulse's, inherited by each of its indicators: a report-level association,
        # created at 0.6 as the compiler's links from a report (``otx_pulse``), with its own
        # evidence label ``otx_attack_ids``. ON CREATE only, like the other report-scoped links.
        # PR #34 round 20: skip_query counts orphan (indicator, attack_id)
        # pairs whose Technique node does NOT exist — direct skip count.
        logger.info("[LINK] 8/20 Indicator → Technique (OTX attack_ids)...")
        _q8_outer = "MATCH (i:Indicator) WHERE size(coalesce(i.attack_ids, [])) > 0 RETURN i"
        _q8_inner = (
            "WITH $i AS i "
            + _prov_with("i", _OTX_FEEDS)
            + "UNWIND i.attack_ids AS _cited WITH i, _cited, coalesce($revoked[toString(_cited)], _cited) AS tech_id, "
            + _PROV_VARS
            + ' MATCH (t:Technique {mitre_id: tech_id}) MERGE (i)-[r:USES_TECHNIQUE]->(t) ON CREATE SET r.confidence_score = 0.6, r.match_type = "otx_attack_ids", r.created_at = datetime() SET r.updated_at = datetime(), r.edgeguard_managed = true, '
            + _prov_set()
            + _cited_set("tech_id")
            + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, t.uuid)"
        )
        _q8_skip = (
            "MATCH (i:Indicator) WHERE size(coalesce(i.attack_ids, [])) > 0 "
            "UNWIND i.attack_ids AS _cited "
            "WITH coalesce($revoked[toString(_cited)], _cited) AS tech_id "
            "WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tech_id}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → Technique (attack_ids)",
            _q8_outer,
            _q8_inner,
            stats,
            "indicator_uses_technique",
            skip_query=_q8_skip,
            params=revoked_params,
        ):
            failures += 1
        query_pause()

        # 9 / 9b. Indicator → Malware (INDICATES): 2026-12-19 (S2c), compiled in step 2d (``link_kinds``, the family
        # label ``mf`` and the pulse's families ``pf`` of the indicators' records). The slots keep their numbers so
        # the other steps and the /20 count stay as they are.
        logger.info("[LINK] 9/20 and 9b/20 Indicator → Malware: compiled in step 2d (link compiler)")

        # 10. Tool → Technique (IMPLEMENTS_TECHNIQUE): 2026-12-23 (slice S3), compiled in step 2d (``link_kinds``, the
        # tool's ``uses_techniques`` with its own ATT&CK records). The techniques a tool names that are no node are
        # counted by the completeness check (``graph_shape_checks``, ``target_missing``).
        logger.info("[LINK] 10/20 Tool → Technique: compiled in step 2d (link compiler)")

        # Cross-source dedup is handled at ingest time via single-key MERGE
        # (name for Malware/ThreatActor, cve_id for CVE/Vulnerability, mitre_id
        # for Technique/Tactic/Tool). Source provenance tracked via `source`/`tags` arrays.

        # Get final stats
        try:
            logger.info("\n[STATS] Final Graph Statistics:")
            result = client.run("""
                MATCH (a)-[r]->(b)
                RETURN type(r) as relationship, count(*) as count,
                       avg(r.confidence_score) as avg_confidence
                ORDER BY count DESC
            """)
            for row in result:
                avg_conf = row.get("avg_confidence")
                if avg_conf is not None:
                    avg_conf = f"{float(avg_conf):.2f}"
                else:
                    avg_conf = "N/A"
                logger.info(f"   {row['relationship']}: {row['count']} (avg confidence: {avg_conf})")
        except Exception as e:
            logger.error(f"Failed to fetch final stats: {e}")

        # PR #33 round 13: explicit summary line that an operator can grep.
        # Always emitted (even on full success) so absence in logs is a clear
        # "build_relationships didn't reach the end" signal rather than just
        # "no failures, must have worked."
        # 2026-11-02: ``relationships_created`` is what the steps' statements created (APOC's
        # updateStatistics); ``outer_rows`` the input rows the link steps processed (logged as
        # ``total_edges`` until then, which a step like 8, 130,419 rows and 1,565,094 links on the
        # 730-day baseline, does not measure). A step marked [PARTIAL] counts rolled-back batches too.
        relationships_created, outer_rows, per_query = _summary_counts(stats)
        logger.info(
            "[BUILD_RELATIONSHIPS SUMMARY] relationships_created=%d outer_rows=%d failures=%d/20 "
            "per_query=[%s] (per step: outer rows/relationships created) node_lists=%s revoked_ids=%s",
            relationships_created,
            outer_rows,
            failures,
            per_query,
            node_lists_status,
            revoked_ids_status,
        )
        if stats.partial:
            logger.warning(
                "relationships_created includes rolled-back batches of the [PARTIAL] step(s): %s",
                ", ".join(sorted(stats.partial)),
            )
        if failures:
            logger.warning("Relationship types failed: %d/20 — partial success", failures)

        if _METRICS_AVAILABLE:
            try:
                record_neo4j_relationships(stats)
            except Exception:
                logger.debug("Metrics recording failed", exc_info=True)
            # PR-N21 (operations follow-up): fire the completion counter so the Prometheus
            # ``EdgeGuardBuildRelationshipsSilentDeath`` alert can detect a
            # silent subprocess death (exit 137 OOM, SIGKILL). The counter is
            # incremented ONLY if we reach this line — i.e. the summary log
            # line was emitted AND the stats query succeeded. Absence of this
            # counter for 6h+ after baseline_start = silent failure.
            try:
                from metrics_server import record_build_relationships_completion

                record_build_relationships_completion()
            except Exception:
                logger.debug("Completion counter failed", exc_info=True)

        return failures == 0 and revoked_ids_status != "failed" and node_lists_status != "failed"

    except Exception as e:
        logger.error(f"Error building relationships: {e}")
        import traceback

        traceback.print_exc()
        return False

    finally:
        client.close()


if __name__ == "__main__":
    # 2026-11-02: the line format the parent reads each record's level from (``subprocess_streaming``),
    # set here whatever an imported module configured first (``metrics_server`` sets the same format at
    # import; without it the default ``LEVEL:name:message`` format applied).
    from subprocess_streaming import CHILD_LOG_FORMAT

    logging.basicConfig(level=logging.INFO, format=CHILD_LOG_FORMAT, force=True)
    print("=" * 50)
    print("EdgeGuard - Building Graph Relationships")
    print("=" * 50)
    print("\nUsing EXACT matching with confidence scoring...")
    print()

    if build_relationships():
        print("\n✅ Relationships built successfully!")
    else:
        print("\n❌ Failed to build relationships")
        sys.exit(1)
