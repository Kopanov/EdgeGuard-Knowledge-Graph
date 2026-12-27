#!/usr/bin/env python3
"""
EdgeGuard - Graph Relationship Builder
Creates edges between nodes in Neo4j

FIXED: Uses exact matching with confidence scoring instead of fuzzy CONTAINS matching
to prevent false positives (e.g., "APT" matching "AP").
"""

import os
import sys
from typing import Any, Dict, Optional, Set, Tuple

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import logging

from neo4j_client import APOC_ITERATE_YIELD, Neo4jClient, apoc_iterate_failures, connected
from neo4j_error_text import error_for_log
from query_pause import query_pause

# Canonical cap on the per-edge ``r.misp_event_ids[]`` fan-out, applied symmetrically to every
# forward-write site (through ``relationship_provenance.MAX_EVENT_IDS_PER_EDGE``), so the same logical edge
# carries the same event list whichever step writes it.
# Referenced via f-string substitution rather than hardcoded, so a change needs one line.
CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200

# Relationship provenance (2026-10): every link built here names the feed(s) whose data it
# was built from (``r.sources``), their record ids (``r.source_refs``) and the MISP events
# that carried them (``r.misp_event_ids``), read from the subject node's per-source
# ``SOURCED_FROM`` edges. Contract and fragments: ``relationship_provenance``.
# Revoked ATT&CK technique ids: no step here matches a Technique by an id a feed names. The link compiler does, reads a
# revoked id as its successor and keeps the cited id in ``r.cited_ids`` (``link_kinds``).


import link_records  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402
from attack_revoked import load_revoked_ids as _load_revoked_ids  # noqa: E402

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
        "WHERE n.mitre_id = pair.successor AND n.edgeguard_managed = true "
        f"AND {link_records.cypher_fed_by('n', '$mitre_source')} "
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


def _read_link_levels(client) -> Optional[link_tlp.LinkLevels]:
    """The levels map of the build (build spec L2-1), read once before step 1 with the client's strict read
    (``Neo4jClient.read_link_levels``); None when it cannot be read (logged at ERROR with the error type): the run then
    fails before any link step."""
    try:
        levels = client.read_link_levels()
    except Exception as e:  # noqa: BLE001 - the caller fails the run
        logger.error("[LINK-TLP] levels not readable (%s): no link step runs", error_for_log(e))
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
            logger.error("[OTX-NODE-LISTS] %s: lists not judged (%s): the stored lists stay", label, error_for_log(e))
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

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# What a step's [SKIP] count means (``_safe_run_batched``).
_SKIP_REASON = "input rows had no matching target node (likely missing prerequisite ingestion)"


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
    The pre-count and ``skip_query`` receive the same parameters.

    If ``skip_query`` is provided (a Cypher string returning a single
    column ``c``), it is run BEFORE the apoc batch and is expected to
    count input rows whose inner-MATCH target does NOT exist (the orphan
    rows that the inner action will silently drop). When > 0, an INFO
    ``[SKIP]`` log is emitted so the operator can see how many edges
    were silently lost.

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
                logger.info("  [SKIP] %s: %d %s", label, skip_count, _SKIP_REASON)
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
        logger.info("[LINK] 2d the link compiler's kinds: the client has no strict reads; not compiled")
        return 0
    failed = 0
    for number, kind in enumerate(link_tlp.COMPILED_KINDS, start=1):
        label = link_tlp.kind_label(kind)
        logger.info("[LINK] 2d %s (link compiler, %d of %d)...", label, number, len(link_tlp.COMPILED_KINDS))
        try:
            spec = link_compiler.get_kind(kind)
            result = link_compiler.compile_kind(client, spec, {"link_levels": link_levels}, pass_name="build")
        except Exception as e:  # noqa: BLE001 - named by its type; the next kind still runs
            logger.error("  [FAIL] %s: %s", label, error_for_log(e))
            failed += 1
            continue
        link_compiler.record_step_stats(stats, spec, result)
        if not result.ok:
            failed += 1
    return failed


def _compile_nodes_step(client, link_levels: link_tlp.LinkLevels) -> str:
    """The fields of every node from its open records (2026-12-24, ``node_view.compile_nodes``): ``ok``, or ``failed`` when
    a batch or a read failed (``[NODE-VIEW-FAILED]``; the nodes of a failed batch are closed). ``skipped`` for a client
    without strict reads, as in ``_compile_kinds_step``."""
    if not callable(getattr(client, "run_strict", None)):
        return "skipped"
    return "ok" if node_view.compile_nodes(client, link_levels).ok else "failed"


def build_relationships():
    """Build relationships between nodes using exact matching with confidence scoring."""
    client = Neo4jClient()

    if not connected(client):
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
    # 2026-11-28: MITRE's nodes name the ids ATT&CK revoked in favour of theirs (``revoked_ids``), from the same map.
    try:
        revoked_ids_status = _revoked_ids_step(client)
    except Exception as e:  # noqa: BLE001 - the link steps still run; the run is not a success
        logger.error("[ATTACK-REVOKED-IDS] failed: %s: %s", type(e).__name__, e)
        revoked_ids_status = "failed"

    try:
        # Two steps, named 1c and 2d since the days when each link type had a step of its own; every other link step is a
        # kind of the link compiler now.
        # 1c. The OTX node lists (2026-11-30, build spec L4-1): ``pulse_ids`` and ``reported_techniques`` of every
        # Malware and ThreatActor node it judges, from the report links; none while the OTX feed has no report node
        # (O-7: every node keeps its lists). No link writer reads the lists. It
        # writes node lists, not links: a failure fails the run, the link steps run.
        node_lists_status = _otx_node_lists_step(client, link_params)
        # ... and every node's fields from its open records (2026-12-24, ``node_view``), before the link kinds.
        # Like step 1c it writes no link: a failure fails the run, the link steps run.
        node_view_status = _compile_nodes_step(client, link_levels)
        query_pause()

        # 2d. The kinds of the link compiler (2026-12-19, S2c, build spec S2-9), in the order of
        # ``link_tlp.COMPILED_KINDS``: Malware → ThreatActor (ATTRIBUTED_TO), Indicator → Malware and Indicator → CVE
        # (INDICATES), Technique → Tactic (IN_TACTIC), Technique → Technique (SUBTECHNIQUE_OF), Tool → Technique
        # (IMPLEMENTS_TECHNIQUE), ThreatActor → Technique (EMPLOYS_TECHNIQUE), Malware → Technique
        # (IMPLEMENTS_TECHNIQUE), Indicator → Technique (USES_TECHNIQUE), ThreatActor → Malware (USES_MALWARE),
        # ThreatActor → Tool (USES_TOOL), ThreatActor → CVE, Malware → CVE, Indicator → Vulnerability and Indicator → CVE
        # (EXPLOITS), the links to the sectors (TARGETS from Indicator, ThreatActor and Malware, AFFECTS from CVE and
        # Vulnerability), and Vulnerability → CVE and CVE → Vulnerability (REFERS_TO). Each is compiled over every start node from
        # the report links, the records on the items' edges to their feeds and the facts (``link_kinds``), with the
        # levels map; the compiler writes only what changed, deletes or closes what no longer holds (with the partner and
        # removal guards) and logs one ``[LINK-COMPILE]`` line per kind. Each kind that fails counts once in ``failures``.
        failures += _compile_kinds_step(client, link_levels, stats)
        query_pause()

        # Two rules for a kind's inputs. An actor's name among a malware's aliases is no attribution (Red-Team BLOCK #19,
        # removed 2026-06: an attribution-forgery vector once aliases round-trip from MISP).
        # Sharing a MISP event is no evidence of a link either (removed 2026-10): EdgeGuard's events are per-source, per-day
        # buckets, and the pairing gave 158,823 INDICATES links at 0.5, some indicators "indicating" 700+ malware.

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
        # updateStatistics); ``outer_rows`` the input rows the link steps processed. A step marked [PARTIAL] counts rolled-back batches too.
        relationships_created, outer_rows, per_query = _summary_counts(stats)
        logger.info(
            "[BUILD_RELATIONSHIPS SUMMARY] relationships_created=%d outer_rows=%d failures=%d/%d "
            "per_query=[%s] (per step: outer rows/relationships created) node_lists=%s node_view=%s revoked_ids=%s",
            relationships_created,
            outer_rows,
            failures,
            len(link_tlp.COMPILED_KINDS),  # 2026-12-23: every link step is a compiled kind; each that fails counts once
            per_query,
            node_lists_status,
            node_view_status,
            revoked_ids_status,
        )
        if stats.partial:
            logger.warning(
                "relationships_created includes rolled-back batches of the [PARTIAL] step(s): %s",
                ", ".join(sorted(stats.partial)),
            )
        if failures:
            logger.warning("Relationship types failed: %d/%d — partial success", failures, len(link_tlp.COMPILED_KINDS))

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

        return failures == 0 and "failed" not in (revoked_ids_status, node_lists_status, node_view_status)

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
