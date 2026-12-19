#!/usr/bin/env python3
"""
EdgeGuard - Neo4j Client with Source Tracking
Handles connection, graph operations, and source tracking with data quality

Production-ready features:
- Connection retry logic with exponential backoff
- Comprehensive error handling and logging
- Batch processing for bulk inserts
- Health checks
- Timeouts for all operations
"""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union
from uuid import uuid4 as _uuid4

# Add src to path if needed
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from neo4j import READ_ACCESS, GraphDatabase, NotificationDisabledCategory, Query
    from neo4j import exceptions as neo4j_exceptions
except ImportError:
    raise ImportError("neo4j package not installed. Run: pip install neo4j")

# Deterministic per-node UUIDs for cross-environment traceability — see
# src/node_identity.py for the namespace, canonicalization rules, and the
# per-label natural-key map.
import constraint_shapes  # noqa: E402  — 2026-11-28: the constraints EdgeGuard no longer declares (stdlib)
import cwe_names as _cwe_names  # noqa: E402  — 2026-11-28: a partner write's CWE names (``merge_resilmesh_cve``)
import feed_facts  # noqa: E402  — 2026-11-28: the list-source facts of the Indicator batch
import link_records  # noqa: E402  — 2026-12-19 (S1b): the record entries of SOURCED_FROM (stdlib)
import link_tlp  # noqa: E402  — 2026-11-29: the level model of feed links (stdlib at import)
import relationship_provenance as _rel_prov  # noqa: E402  — 2026-11-29: the split and level fragments
import report_links  # noqa: E402  — 2026-11-28: the report link rules and the link context reads
import report_nodes  # noqa: E402  — 2026-11-28: the closed schema of the report nodes (stdlib at import)
import report_records  # noqa: E402  — 2026-11-28: report sources and labels (stdlib at import)
import source_registry  # noqa: E402  — single-source-of-truth for SOURCES dict (chip 5a refactor)
import text_search  # noqa: E402  — 2026-11-28: the full-text index names and definitions (stdlib)
from attack_urls import ATTACK_URL_MAX_CHARS, attack_page_url  # noqa: E402  — 2026-11-28: ``attack_url``
from cve_source_facts import CVE_SOURCE_FACT_KEYS  # noqa: E402  — 2026-11-28: kept out of ``raw_data`` (B59)
from cvss_selection import (  # noqa: E402
    ATTACK_VECTOR_SPELLINGS,
    CVSS_VERSIONS,
    QUALITATIVE_SEVERITIES,
    UNKNOWN_SEVERITY,
)
from cvss_selection import clamp_cvss_score as clamp_cvss_score  # noqa: E402  — re-export (moved 2026-10)
from description_ranking import (  # noqa: E402  — 2026-10-16: whose text a node's description is
    CVE_DESCRIPTIONS,
    ENTITY_DESCRIPTIONS,
    RESILMESH_NATIVE_SOURCE,
    RankedDescription,
    ranking_for_label,
)
from indicator_aging import (  # noqa: E402  — 2026-10-16: one aging rule for every Indicator
    aging_set_clause,
    edge_report_items,
    node_report_items,
    report_row,
    source_confidence_item,
)
from ioc_normalize import (
    canonicalize_lookup,  # noqa: E402  — alert-path (type, value) parity with the sync vocabulary (post-#126 hardening)
)
from node_identity import (  # noqa: E402
    canonicalize_merge_key,
    compute_node_uuid,
    edge_endpoint_uuids,
    is_placeholder_name,
)
from sector_evidence import link_evidence as sector_link_evidence  # noqa: E402  — 2026-10-18
from sector_labels import SECTOR_LABELLED_NODE_LABELS, SECTOR_LABELS  # noqa: E402  — 2026-11-02

try:
    from destructive_ops_audit import record_destructive_op
except ImportError:  # pragma: no cover — embedding without src/ on sys.path

    def record_destructive_op(*_args: Any, **_kwargs: Any) -> None:
        return None


from query_pause import query_pause  # noqa: E402

# Configure logging
logger = logging.getLogger(__name__)


def _log_merge_counter_inspection_kill_switch_once() -> None:
    """PR-N11 follow-up (cursor-bugbot 2026-04-21, Medium): emit ONE
    WARN log at module import when ``EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION``
    is set to a truthy value. Promised by the docstring on
    ``_record_batch_counters`` — without this, an on-call operator who
    flips the kill-switch has no log confirmation that the flag took
    effect. In a production incident that's exactly when you need the
    signal most.

    Called unconditionally at module import; short-circuits (no log)
    when the switch is disabled (the default). When enabled, emits
    at WARNING so the line survives the default operator log filter
    but doesn't escalate to ERROR for what is a deliberate ops choice.
    """
    import os as _os

    _val = _os.environ.get("EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION", "").strip().lower()
    if _val in ("1", "true", "yes", "on"):
        logger.warning(
            "[KILL-SWITCH-ACTIVE] EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION=%r — "
            "_record_batch_counters will short-circuit to no-op. "
            "Ineffective-batch detection (PR-N9 B6) is DISABLED for this process. "
            "This is an ops escape hatch; unset the env var and restart to re-enable.",
            _val,
        )


_log_merge_counter_inspection_kill_switch_once()

# Prometheus metrics (optional – gracefully degrade when metrics_server is not importable)
try:
    from metrics_server import NEO4J_QUERIES, NEO4J_QUERY_DURATION

    # PR-N9 B6 (audit 09 Prod Readiness #2): ineffective-batch counter —
    # increments when a batch of N items produces ZERO
    # nodes_created/updated. See ``_record_batch_counters`` below.
    try:
        from metrics_server import (
            NEO4J_MERGE_INEFFECTIVE_BATCH as _NEO4J_MERGE_INEFFECTIVE_BATCH,
        )
    except ImportError:
        # Older metrics_server without the PR-N9 counter — keep the
        # rest of the metrics bundle working (PR-N5 C7 established the
        # nested-import graceful-degradation pattern).
        _NEO4J_MERGE_INEFFECTIVE_BATCH = None  # type: ignore[assignment]

    # PR-N15 Fix #2 + #3: batch-permanent-failure counter — increments
    # when a merge batch fails permanently (retries exhausted on
    # transient, or non-retryable exception).
    try:
        from metrics_server import (
            NEO4J_BATCH_PERMANENT_FAILURES as _NEO4J_BATCH_PERMANENT_FAILURES,
        )
    except ImportError:
        _NEO4J_BATCH_PERMANENT_FAILURES = None  # type: ignore[assignment]

    # PR-N18 (2026-04-22): placeholder-reject counter — emits when
    # merge_malware / merge_actor rejects a MERGE because the name
    # matched a placeholder sentinel. Closes the promise PR-N11 made
    # but deferred.
    try:
        from metrics_server import (
            MERGE_REJECT_PLACEHOLDER as _MERGE_REJECT_PLACEHOLDER,
        )
    except ImportError:
        _MERGE_REJECT_PLACEHOLDER = None  # type: ignore[assignment]

    # 2026-11: CVE batches written one CVE at a time after their batched write failed
    # (``Neo4jClient._merge_cve_batch``).
    try:
        from metrics_server import record_cve_batch_fallback as _record_cve_batch_fallback
    except ImportError:
        _record_cve_batch_fallback = None  # type: ignore[assignment]

    # 2026-12-19 (S1b): SOURCED_FROM record or fact lists a write left above their bound (build spec 0.2.4).
    try:
        from metrics_server import record_link_inputs_oversize as _record_link_inputs_oversize
    except ImportError:
        _record_link_inputs_oversize = None  # type: ignore[assignment]

    _METRICS_AVAILABLE = True
except ImportError:
    _METRICS_AVAILABLE = False
    _NEO4J_MERGE_INEFFECTIVE_BATCH = None  # type: ignore[assignment]
    _NEO4J_BATCH_PERMANENT_FAILURES = None  # type: ignore[assignment]
    _MERGE_REJECT_PLACEHOLDER = None  # type: ignore[assignment]
    _record_cve_batch_fallback = None  # type: ignore[assignment]
    _record_link_inputs_oversize = None  # type: ignore[assignment]


def _record_batch_counters(
    *, label: str, source_id: str, batch_len: int, result: Any = None, summary: Any = None
) -> None:
    """PR-N9 B6 (audit 09 Prod Readiness #2, 2026-04-21): inspect Neo4j
    result counters to detect silent-write failures.

    PR-N11 (2026-04-21 pre-baseline ops readiness): honor the
    ``EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION`` env var. Pre-PR-N11
    there was no way to disable this helper without a code revert — if
    the inspection itself turned out to have a bug mid-baseline
    (double-consume, API drift, etc.) on-call would be helpless. Set
    env to any truthy value (``1``, ``true``, ``yes``) to short-circuit
    the helper into a no-op. A module-load WARN log (see
    ``_log_merge_counter_inspection_kill_switch_once`` below) emits
    ONE line at startup when the kill-switch is active, so on-call
    can confirm the flag took effect without reading every per-batch
    DEBUG line.

    **The bug this closes:** ``merge_indicators_batch`` and the
    Vulnerability batch writer (removed 2026-11-28) historically used ``len(batch)``
    as the success_count regardless of what Neo4j actually wrote. If
    the MATCH-into-SOURCED_FROM silently failed (e.g. Source node
    missing, constraint violation, schema mismatch), the outer
    success_count lied and operators had no signal — the batch
    silently produced zero edges.

    **What this helper does:** reads
    ``summary.counters.nodes_created +
    nodes_updated + relationships_created + properties_set``. If ALL
    four are zero on a non-empty batch, emits:

      - ERROR log with label, source, batch size, and counter values
        (so operators see exactly which batch went silent)
      - Increments ``edgeguard_neo4j_merge_ineffective_batch_total``
        Prometheus counter (so Grafana can alert on a non-zero rate)

    A non-empty batch producing zero writes is almost always a bug
    (missing prerequisite nodes, broken schema, constraint violation).
    The rare legitimate case — every item already MERGEd with
    identical properties — still increments ``properties_set`` at
    least via the ``r.updated_at = datetime()`` clauses every batch
    sets, so the all-zero check is a strong signal.

    **Never raises:** defensive wrapped in try/except so a counter
    bug can't break production writes. The metric increment itself
    is None-guarded (PR-N5 R1 pattern).

    2026-10-16: takes the ``summary`` the batch writer read. The server reports an error it meets
    while executing or committing the batch (deadlock, lock or transaction timeout, constraint
    violation) with the result; read here, inside this helper's ``except Exception``, that error was
    logged at DEBUG and the batch counted as written, without retry. ``_execute_batch_with_retry``
    now reads the result inside its retry ``try`` and passes the summary, so the kill switch above
    skips only this inspection, never the read. ``result`` (read here when no summary is given)
    serves callers that pass an unread result.
    """
    # PR-N11 kill-switch: if the helper itself turns out to have a bug
    # mid-baseline (driver API drift, double-consume, etc.) the
    # operator sets EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION=1 and
    # restarts the task. Checked every call (cheap env read) so the
    # toggle takes effect on the next batch without a code change.
    import os as _os  # local import to avoid polluting module-level os reuse

    if _os.environ.get("EDGEGUARD_DISABLE_MERGE_COUNTER_INSPECTION", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    ):
        return
    try:
        if summary is None:
            summary = result.consume()
        counters = summary.counters
        # ``counters`` exposes attributes as ints; absent attrs default
        # to 0 via getattr.
        nodes_created = getattr(counters, "nodes_created", 0)
        nodes_updated = getattr(counters, "nodes_updated", 0) if hasattr(counters, "nodes_updated") else 0
        # Neo4j 5.x uses ``properties_set``; 4.x/5.0 naming is consistent.
        properties_set = getattr(counters, "properties_set", 0)
        rels_created = getattr(counters, "relationships_created", 0)
        rels_updated = (
            getattr(counters, "relationships_updated", 0) if hasattr(counters, "relationships_updated") else 0
        )

        total_touched = nodes_created + nodes_updated + properties_set + rels_created + rels_updated

        if batch_len > 0 and total_touched == 0:
            logger.error(
                "[MERGE-INEFFECTIVE] label=%s source=%s batch_len=%d — Neo4j counters "
                "all zero (nodes_created=%d, nodes_updated=%d, properties_set=%d, "
                "rels_created=%d, rels_updated=%d). The batch silently produced zero "
                "writes. Likely cause: missing prerequisite node (e.g. Source), "
                "constraint violation, or schema mismatch. Operator action: check the "
                "current Source nodes via ``MATCH (s:Source {source_id: '%s'}) RETURN s`` "
                "and re-run ``ensure_sources()`` if missing.",
                label,
                source_id,
                batch_len,
                nodes_created,
                nodes_updated,
                properties_set,
                rels_created,
                rels_updated,
                source_id,
            )
            if _NEO4J_MERGE_INEFFECTIVE_BATCH is not None:
                try:
                    _NEO4J_MERGE_INEFFECTIVE_BATCH.labels(label=label, source=source_id).inc()
                except Exception as _metric_err:
                    # Same non-silent pattern as other metric guards.
                    logger.debug(
                        "ineffective-batch metric increment failed: %s",
                        _metric_err,
                        exc_info=True,
                    )
    except Exception as _inspect_err:
        # Counter inspection itself failed (e.g. driver API change,
        # result already consumed). Log at DEBUG and continue — don't
        # let observability code break a production write.
        logger.debug(
            "result-counter inspection failed for label=%s source=%s: %s",
            label,
            source_id,
            _inspect_err,
            exc_info=True,
        )


def _result_rows(result: Any) -> List[Dict[str, Any]]:
    """The rows of a driver result as dicts (2026-12-19, S1b): ``[]`` for a result that yields none or is not
    iterable."""
    rows: List[Dict[str, Any]] = []
    try:
        for record in result:
            data = record.data() if hasattr(record, "data") else record
            if isinstance(data, dict):
                rows.append(dict(data))
    except TypeError:
        return []
    return rows


def _execute_batch_with_retry(
    driver,
    query: str,
    *,
    label: str,
    source_id: str,
    batch_len: int,
    query_kwargs: dict,
    max_retries: int = 3,
    base_delay: float = 2.0,
    rows_out: Optional[List[Dict[str, Any]]] = None,
):
    """PR-N15 (2026-04-21 pre-baseline audit Fix #2 + #3): run a batch
    MERGE with retry-on-transient semantics, inspect result counters,
    and emit a Prometheus counter on permanent failure.

    Pre-PR-N15, ``merge_indicators_batch`` and the Vulnerability batch writer (removed 2026-11-28)
    both had a bare ``except Exception: error_count += len(batch)`` that
    logged an ERROR and silently counted the entire batch as failed.
    A 5-second Neo4j GC pause or a brief deadlock dropped 1000 nodes
    per batch with no retry, no dedicated counter, and no operator
    signal beyond one WARN log line. Over a 730d baseline with ~30
    sync cycles, thousands of nodes were silently lost.

    This helper:

    1. Retries on transient Neo4j errors (``ServiceUnavailable`` /
       ``TransientError`` / ``DatabaseError`` with a retryable ``.code`` —
       via the same classifier used by the ``retry_with_backoff``
       decorator) with exponential backoff (2s, 4s, 8s).
    2. Reads the result inside the retry ``try`` (2026-10-16: an execution
       or commit error arrives with it), then runs ``_record_batch_counters``
       on its summary to catch silent-write failures (PR-N9 B6).
    3. On PERMANENT failure (retries exhausted, or non-retryable
       exception), emits ``edgeguard_neo4j_batch_permanent_failure_total``
       so operators can alert on silent data loss.

    Returns: ``(ok: bool, rows_attempted: int)``. On success ``ok=True``
    and ``rows_attempted = batch_len``. On permanent failure ``ok=False``
    and the caller counts ``batch_len`` as errors.

    ``rows_out`` (2026-12-19, S1b): a list that receives the rows the statement returns (as dicts) on the attempt
    that succeeded (``_link_input_sizes_return``).
    """
    last_exc: Optional[BaseException] = None
    for attempt in range(max_retries + 1):
        try:
            with driver.session() as session:
                result = session.run(query, timeout=NEO4J_READ_TIMEOUT, **query_kwargs)
                # 2026-10-16: the server reports an error it meets while executing or committing
                # the batch (deadlock, lock or transaction timeout, constraint violation) with the
                # result, not when run() returns: read it here, inside this try, so the retry
                # classifier below sees it (an unread result is read by Session.close, which only
                # logs the error).
                rows = _result_rows(result) if rows_out is not None else []
                summary = result.consume()
            if rows_out is not None:
                rows_out[:] = rows
            # B6 counter inspection (PR-N9) on the summary already read; never raises.
            _record_batch_counters(
                label=label,
                source_id=source_id,
                batch_len=batch_len,
                summary=summary,
            )
            return True, batch_len
        except Exception as e:  # noqa: BLE001 — retry classifier below
            last_exc = e
            if not _is_retryable_neo4j_error(e):
                # Non-retryable — log + emit permanent-failure counter + stop retrying.
                logger.error(
                    "[BATCH-PERMANENT-FAILURE] label=%s source=%s batch_len=%d — non-retryable error %s: %s",
                    label,
                    source_id,
                    batch_len,
                    type(e).__name__,
                    e,
                )
                _emit_batch_permanent_failure(label=label, source_id=source_id, reason="non_retryable")
                return False, batch_len
            if attempt >= max_retries:
                break
            delay = base_delay * (2**attempt)
            code = getattr(e, "code", "")
            logger.warning(
                "[BATCH-RETRY] label=%s source=%s batch_len=%d attempt=%d/%d: %s%s — retrying in %.1fs",
                label,
                source_id,
                batch_len,
                attempt + 1,
                max_retries + 1,
                type(e).__name__,
                f" [{code}]" if code else "",
                delay,
            )
            time.sleep(delay)
    # Retries exhausted.
    logger.error(
        "[BATCH-PERMANENT-FAILURE] label=%s source=%s batch_len=%d — "
        "transient error persisted after %d retries: %s: %s",
        label,
        source_id,
        batch_len,
        max_retries,
        type(last_exc).__name__ if last_exc else "UNKNOWN",
        last_exc,
    )
    _emit_batch_permanent_failure(label=label, source_id=source_id, reason="retries_exhausted")
    return False, batch_len


class BatchRowsOutcome(NamedTuple):
    """What ``_execute_batch_with_retry_rows`` reports of one batch statement."""

    ok: bool
    # The values of the statement's one result column (``refs``), as the server returned them; empty on failure.
    values: List[Any]
    # On failure: ``non_retryable`` or ``retries_exhausted``, then the exception type (never its message).
    reason: str = ""
    # On failure after the retries: the last error says the database cannot be reached (``_neo4j_unreachable``), as
    # opposed to an error of the statement or its rows (a lock timeout, a deadlock) that the next statement may not
    # meet (2026-11-28).
    unavailable: bool = False


def _neo4j_unreachable(exc: Optional[BaseException]) -> bool:
    """Whether *exc* says the database cannot be reached at all (2026-11-28): the driver's ``ServiceUnavailable``
    (``IncompleteCommit`` and the routing and write-service variants included), a connection or socket error, or a
    Neo4j code naming an unavailable database or a member that is not the leader. A ``TransientError`` such as a lock
    timeout or a deadlock is retryable but not this: it belongs to one statement and its rows."""
    if exc is None:
        return False
    if isinstance(exc, (neo4j_exceptions.ServiceUnavailable, ConnectionError, OSError)):
        return True
    code = getattr(exc, "code", None) or ""
    return isinstance(code, str) and ("General.DatabaseUnavailable" in code or "Cluster.NotALeader" in code)


def _execute_batch_with_retry_rows(
    driver,
    query: str,
    *,
    label: str,
    source_id: str,
    batch_len: int,
    query_kwargs: dict,
    column: str = "refs",
    max_retries: int = 3,
    base_delay: float = 2.0,
) -> BatchRowsOutcome:
    """``_execute_batch_with_retry`` for a statement that returns one row naming what it wrote (2026-11-28, the
    report nodes): the same retry on transient errors, counter inspection and permanent-failure counter, and it
    returns the list in the result column *column* (``RETURN collect(...) AS refs``), so the caller can tell a row
    that was sent but not written.

    Unlike ``_execute_batch_with_retry`` it never logs an exception's message, only its type and Neo4j code: a
    report statement's error can quote a property value, and report text must not reach the logs (build spec
    PR4-14)."""
    last_exc: Optional[BaseException] = None
    for attempt in range(max_retries + 1):
        try:
            with driver.session() as session:
                result = session.run(query, timeout=NEO4J_READ_TIMEOUT, **query_kwargs)
                # Read inside the try: the server reports an execution or commit error with the result.
                record = result.single()
                summary = result.consume()
            _record_batch_counters(label=label, source_id=source_id, batch_len=batch_len, summary=summary)
            values = record[column] if record is not None else None
            return BatchRowsOutcome(True, list(values) if isinstance(values, (list, tuple)) else [])
        except Exception as e:  # noqa: BLE001 — retry classifier below
            last_exc = e
            code = getattr(e, "code", "") or ""
            if not _is_retryable_neo4j_error(e):
                logger.error(
                    "[BATCH-PERMANENT-FAILURE] label=%s source=%s batch_len=%d — non-retryable error %s%s",
                    label,
                    source_id,
                    batch_len,
                    type(e).__name__,
                    f" [{code}]" if code else "",
                )
                _emit_batch_permanent_failure(label=label, source_id=source_id, reason="non_retryable")
                return BatchRowsOutcome(False, [], f"non_retryable {type(e).__name__}")
            if attempt >= max_retries:
                break
            delay = base_delay * (2**attempt)
            logger.warning(
                "[BATCH-RETRY] label=%s source=%s batch_len=%d attempt=%d/%d: %s%s — retrying in %.1fs",
                label,
                source_id,
                batch_len,
                attempt + 1,
                max_retries + 1,
                type(e).__name__,
                f" [{code}]" if code else "",
                delay,
            )
            time.sleep(delay)
    name = type(last_exc).__name__ if last_exc else "UNKNOWN"
    logger.error(
        "[BATCH-PERMANENT-FAILURE] label=%s source=%s batch_len=%d — transient error persisted after %d retries: %s",
        label,
        source_id,
        batch_len,
        max_retries,
        name,
    )
    _emit_batch_permanent_failure(label=label, source_id=source_id, reason="retries_exhausted")
    return BatchRowsOutcome(False, [], f"retries_exhausted {name}", _neo4j_unreachable(last_exc))


def _emit_batch_permanent_failure(*, label: str, source_id: str, reason: str) -> None:
    """PR-N15: emit the permanent-failure counter. None-guarded
    (mirrors PR-N5 R1 pattern). Reason is a bounded enum
    (``non_retryable`` / ``retries_exhausted``)."""
    if _NEO4J_BATCH_PERMANENT_FAILURES is None:
        return
    try:
        _NEO4J_BATCH_PERMANENT_FAILURES.labels(
            label=label,
            source=source_id,
            reason=reason,
        ).inc()
    except Exception as _metric_err:
        logger.debug(
            "batch-permanent-failure metric increment failed: %s",
            _metric_err,
            exc_info=True,
        )


def _emit_cve_batch_fallback(reason: str) -> None:
    """2026-11: count a CVE batch written one CVE at a time after its batched write failed
    (``edgeguard_neo4j_cve_batch_fallback_total``). None-guarded like ``_emit_batch_permanent_failure``;
    ``reason`` is ``non_retryable``, ``retries_exhausted`` or ``batch_writer_error``."""
    if _record_cve_batch_fallback is None:
        return
    try:
        _record_cve_batch_fallback(reason)
    except Exception as _metric_err:
        logger.debug("cve-batch-fallback metric increment failed: %s", _metric_err, exc_info=True)


# Configuration constants
NEO4J_CONNECTION_TIMEOUT = 60  # seconds
# seconds; 120 s was too low for a 441K-node graph and 300 s for the 730-day "Indicator -> Malware
# (family match)" link query (289 s on 2026-10-13, 316 s with MalwareBazaar and ATT&CK for ICS added).
# 2026-10: 3600 s (was 900). The timeouts are protection against a statement that hangs, not a
# budget: loose enough that a slow statement on the graph of a 730-day baseline never reaches them,
# well inside the Airflow task limits (5–6 h). A statement aborted at its timeout is logged as
# ``[NEO4J-TIMEOUT]`` (``_TimeoutSession``).
NEO4J_READ_TIMEOUT = int(os.getenv("EDGEGUARD_NEO4J_READ_TIMEOUT", "3600"))
# Relationship UNWIND batches (2026-10: 600 s, was 60): a batch takes seconds; the limit only stops one that
# hangs. Deadlocks are reported by Neo4j at once and retried by the batch writer.
_REL_QUERY_TIMEOUT = 600  # seconds

# Every column ``apoc.periodic.iterate`` yields that a caller needs to judge a batched step.
# ``errorMessages`` alone is not enough: a Neo4j heap OOM inside a batch came back with an
# empty ``errorMessages`` and only ``failedBatches`` / ``batch.errors`` set (local 800-day
# baseline, 2026-09-16).
APOC_ITERATE_YIELD = (
    "batches, total, errorMessages, failedBatches, failedOperations, wasTerminated, batch, operations, updateStatistics"
)


def apoc_iterate_failures(row) -> list:
    """Return the failure signals in an ``apoc.periodic.iterate`` result row.

    ``row`` is a ``neo4j.Record`` or a dict with the ``APOC_ITERATE_YIELD`` columns.
    Columns missing from the row (older callers, mocks) count as clean. ``errorMessages``
    is a map ``{message: count}``, so the result is a list of strings, never the map.
    """
    failures = []
    if row.get("errorMessages"):
        failures.append(f"errorMessages={row['errorMessages']}")
    if row.get("failedBatches"):
        failures.append(f"failedBatches={row['failedBatches']}")
    if row.get("failedOperations"):
        failures.append(f"failedOperations={row['failedOperations']}")
    if row.get("wasTerminated"):
        failures.append("wasTerminated=true")
    for column in ("batch", "operations"):
        errors = (row.get(column) or {}).get("errors")
        if errors:
            failures.append(f"{column}.errors={errors}")
    return failures


class LinkTlpSettleResult(NamedTuple):
    """What ``Neo4jClient.settle_link_tlp`` did (2026-11-29): the links visited by type, the refs moved to the
    restricted list and back to the open list, the visited links of a ``STATING_JOIN`` kind whose R level failed
    closed (no stating report among their cited refs), and the types that failed as ``(type, error type)``."""

    settled: Dict[str, int]
    refs_restricted: int
    refs_opened: int
    unjoined: int
    failed: List[Tuple[str, str]]


class RelationshipBatchResult(int):
    """Return value of ``Neo4jClient.create_misp_relationships_batch``.

    An ``int`` equal to the number of relationship rows written, so callers that add or
    compare the return value keep working unchanged. ``failed`` additionally carries the
    number of rows dropped by batches that failed permanently (non-retryable Neo4j error
    or retries exhausted), so callers can account for the loss instead of treating the
    attempted row count as the written count.

    2026-10 (curated packages): the curated templates MATCH both ends, so a claim whose
    subject or object is not in the graph writes nothing. ``curated_sent`` counts the curated
    rows of the batches that ran, ``curated_matched`` those that found both ends (the
    templates' ``count(r)``), and only the matched ones count in the ``int`` value.
    ``curated_missing`` is a bounded sample of the ends that were not found, as
    ``"<Label> '<name or id>'"``.

    2026-11-02: rows replayed against two labels (``AFFECTS`` and an indicator's ``EXPLOITS``,
    to ``Vulnerability`` and to ``CVE``) count once, in the ``int`` value when both statements
    were written and in ``failed`` when either failed (they counted once per statement, so a
    batch of AFFECTS rows reported twice its rows). ``created`` is what Neo4j reports the
    groups' statements created (``relationships_created`` of each result's counters), every
    group included: a row whose edge already existed, or whose end is missing, creates none.

    2026-11-28: ``unknown_type`` counts the rows of a relationship type (or of a type and end) that no group
    writes; they are dropped and logged ``[REL-UNKNOWN-TYPE]`` (ERROR), never sent.
    """

    failed: int
    curated_sent: int
    curated_matched: int
    curated_missing: Tuple[str, ...]
    created: int
    unknown_type: int

    def __new__(
        cls,
        written: int,
        failed: int = 0,
        curated_sent: int = 0,
        curated_matched: int = 0,
        curated_missing: Sequence[str] = (),
        created: int = 0,
        unknown_type: int = 0,
    ) -> "RelationshipBatchResult":
        obj = super().__new__(cls, int(written))
        obj.failed = int(failed)
        obj.curated_sent = int(curated_sent)
        obj.curated_matched = int(curated_matched)
        obj.curated_missing = tuple(curated_missing)
        obj.created = int(created)
        obj.unknown_type = int(unknown_type)
        return obj


# 2026-10 (curated packages): how many names of missing ends one batch reports.
CURATED_MISSING_SAMPLE = 20


def _relationships_created(summary: Any) -> int:
    """``relationships_created`` of a result summary's counters (2026-11-02); 0 when the summary carries
    no such count (a test double)."""
    value = getattr(getattr(summary, "counters", None), "relationships_created", None)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _curated_matched_count(result: Any, sent: int) -> int:
    """The ``count(r) AS matched`` a curated template returns, at most ``sent`` (2026-10).

    A driver result always carries it; a result without one (a test double) keeps the earlier
    reading, every row sent counts as written.
    """
    record = result.single() if hasattr(result, "single") else None
    try:
        value = record["matched"] if record is not None else None
    except (KeyError, IndexError, TypeError):
        value = None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return min(value, sent)
    return sent


# ``(label, key, row field)`` of the subject and the object a curated template MATCHes.
_CuratedEnds = Tuple[Tuple[str, str, str], Tuple[str, str, str]]


def _curated_missing_query(subject: Tuple[str, str, str], obj: Tuple[str, str, str]) -> str:
    """Read-only Cypher naming the ends a curated template's rows did not find (2026-10).

    ``subject`` / ``obj`` are ``(label, key, row field)`` of the template's two MATCHes. Each
    returned row has the missing subject and / or object (the other column is null), bounded
    by ``$limit``.
    """
    (s_label, s_key, s_field), (o_label, o_key, o_field) = subject, obj
    _validate_label(s_label)
    _validate_label(o_label)
    return (
        "UNWIND $rows AS row "
        f"OPTIONAL MATCH (s:{s_label} {{{s_key}: row.{s_field}}}) "
        f"OPTIONAL MATCH (o:{o_label} {{{o_key}: row.{o_field}}}) "
        "WITH row, s, o WHERE s IS NULL OR o IS NULL "
        f"RETURN CASE WHEN s IS NULL THEN row.{s_field} END AS subject, "
        f"CASE WHEN o IS NULL THEN row.{o_field} END AS object "
        "LIMIT $limit"
    )


MAX_RETRIES = 5
RETRY_DELAY_BASE = 2  # seconds (exponential backoff base)
BATCH_SIZE = 1000  # Maximum items per batch

# Whitelist of node labels that may be used in dynamic Cypher queries.
# If new labels are added to the data model they must also be listed here.
#
# Keep in sync with ResilMesh model CSVs (monorepo):
#   ../data model - general/Neo4j/neo4j_nodes_properties.csv
#   ../data model - general/Neo4j/neo4j_relationships_properties.csv
# CI: ``tests/test_neo4j_csv_model_alignment.py`` (skipped if CSV path missing).
#
# Covers: (1) merge_node_with_source / _merge_cvss_node / apply_sector_labels / get_stats,
# (2) every MERGE/MATCH primary label in this module (ResilMesh topology + alerts).
_ALLOWED_NODE_LABELS: frozenset = frozenset(
    {
        # Threat intel — MISP / NVD / MITRE / enrichment
        "Alert",
        "Campaign",
        "CVE",
        "Indicator",
        "Malware",
        "Sector",
        "Source",
        "Tactic",
        "Technique",
        "ThreatActor",
        "Tool",
        "Vulnerability",
        # Report records (2026-11-28): one node per OTX pulse and per CISA ICS advisory (``report_nodes``).
        # Listed here before ``_STATS_NODE_LABELS`` and ``SECTOR_LABELLED_NODE_LABELS`` name them: a label
        # those lists name and this one does not makes ``count_nodes_by_label`` raise (no node gauge at all)
        # and ``apply_sector_labels`` stop at it (pinned in ``tests/test_round26_invariants.py``).
        "ThreatReport",
        "VulnerabilityAdvisory",
        # CVSS sub-nodes on CVE (ResilMesh / ISIM)
        "CVSSv2",
        "CVSSv30",
        "CVSSv31",
        "CVSSv40",
        # ResilMesh topology (process_resilmesh_alert / merge_* helpers below)
        "Application",
        "Component",
        "Device",
        "Host",
        "IP",
        "Mission",
        "MissionDependency",
        "NetworkService",
        "Node",
        "OrganizationUnit",
        "Role",
        "SoftwareVersion",
        "Subnet",
        "User",
    }
)


def _validate_label(label: str) -> str:
    """Raise ValueError if *label* is not in the allowed set, else return it."""
    if label not in _ALLOWED_NODE_LABELS:
        raise ValueError(
            f"Cypher injection guard: '{label}' is not an allowed node label. Allowed: {sorted(_ALLOWED_NODE_LABELS)}"
        )
    return label


def _clear_scope_pattern(label: Optional[str]) -> str:
    """Node pattern of the edgeguard-only clear (2026-10): ``(n)``, or ``(n:<label>)`` when one
    allow-listed label narrows it (``scripts/clear_neo4j.py --label``); raises ValueError otherwise."""
    return "(n)" if label is None else f"(n:{_validate_label(label)})"


class _ClearProgress:
    """What one attempt of ``clear_all`` / ``clear_edgeguard_managed`` has deleted so far, counted
    batch by batch, so the audit line of an attempt that fails part-way names it (2026-10-23)."""

    __slots__ = ("nodes", "relationships")

    def __init__(self) -> None:
        self.nodes = 0
        self.relationships = 0


# The errors on which the two clears re-raise to ``@retry_with_backoff``; any other error makes them
# return False.
_CLEAR_RETRYABLE_ERRORS: Tuple[type, ...] = (
    neo4j_exceptions.ServiceUnavailable,
    neo4j_exceptions.TransientError,
    ConnectionError,
    TimeoutError,
)


# The threat-intelligence labels, counted by ``get_stats`` (one count each) and, with ``Source``, by
# ``count_nodes_by_label`` for the ``edgeguard_neo4j_nodes`` gauge (2026-10). EdgeGuard writes every one but
# ``Vulnerability``, ResilMesh's scanner finding (2026-11-28), whose count shows the findings in a shared graph.
# The ResilMesh topology labels in _ALLOWED_NODE_LABELS belong to the shared graph and are not
# counted here.
_STATS_NODE_LABELS: Tuple[str, ...] = (
    "Vulnerability",
    "Indicator",
    "CVE",
    "Malware",
    "ThreatActor",
    "Technique",
    "Tactic",
    "Campaign",
    "Tool",
    "Sector",
    "CVSSv2",
    "CVSSv30",
    "CVSSv31",
    "CVSSv40",
    "Alert",
    # 2026-11-28: the report nodes (``report_nodes.REPORT_NODE_LABELS``).
    "ThreatReport",
    "VulnerabilityAdvisory",
)
NODE_COUNT_LABELS: Tuple[str, ...] = _STATS_NODE_LABELS + ("Source",)
# The report labels (2026-11-28); ``get_stats``' per-source and per-zone counts leave them out.
REPORT_NODE_LABELS: Tuple[str, ...] = report_nodes.REPORT_NODE_LABELS
assert set(REPORT_NODE_LABELS) <= _ALLOWED_NODE_LABELS and set(REPORT_NODE_LABELS) <= set(_STATS_NODE_LABELS)
# Server-side limit of the node count query (one count per label, no property access).
_NODE_COUNT_TIMEOUT_SEC = 60


# Compiled regex for validating Cypher property/relationship names.
# Allows only identifiers: letter or underscore, followed by letters/digits/underscores. ``\Z`` ends the
# match at the end of the string: ``$`` also matches before a final newline, so "baseScore\n" passed
# (2026-11). Every caller uses ``.match``.
_PROP_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")


def _validate_rel_type(name: str) -> str:
    """Raise ValueError if *name* is not a safe Cypher relationship-type identifier."""
    if not _PROP_NAME_RE.match(name):
        raise ValueError(
            f"Cypher injection guard: '{name}' is not a valid relationship type name. "
            "Only alphanumeric characters and underscores are allowed."
        )
    return name


def _mark_deprecated(data: Dict[str, Any], extra_props: Dict[str, Any], source_id: str) -> None:
    """``n.deprecated`` from an item's ATT&CK status (2026-10; cleared since 2026-11).

    ATT&CK retires an object without a successor with ``x_mitre_deprecated: true``. The node and
    its links stay; the flag lets consumers filter (``WHERE coalesce(n.deprecated, false) = false``).
    An ATT&CK record that states the status (``deprecated`` True or False) sets it either way, so
    an active object clears a flag a deprecated record of the same name left: the deprecated ICS
    ``Killdisk`` marked the active ``KillDisk`` node, and the flag was never cleared. Another
    source's item says nothing about ATT&CK's status: it can set the flag, never clear it.
    """
    deprecated = data.get("deprecated")
    if deprecated is True:
        extra_props["deprecated"] = True
    elif deprecated is False and source_registry.canonical_source_id(source_id) == "mitre_attck":
        extra_props["deprecated"] = False


# 2026-11-28: the bounds of the ATT&CK node properties (B52): MISPWriter's for the platforms, ATT&CK's three domains.
_ATTACK_PLATFORMS_MAX_ITEMS = 32
_ATTACK_PLATFORM_MAX_CHARS = 64
_ATTACK_DOMAIN_NAMES = ("enterprise", "ics", "mobile")
# ``merge_node_with_source``'s bounds of an accumulating list per write (PR-N14 Fix #3): the items kept of an incoming
# list (``aliases`` and the lists without their own ``_ARRAY_ITEM_CAPS`` ceiling) and the characters kept of an item.
_MAX_ARRAY_ITEMS = 50
_MAX_ARRAY_ITEM_LEN = 200  # chars per individual entry


def _mark_attack_properties(
    data: Dict[str, Any], extra_props: Dict[str, Any], source_id: str, *, platforms: bool, domains: bool
) -> None:
    """ATT&CK's own facts of a MITRE record on its node (2026-11-28): ``platforms`` (Technique, Malware, Tool; ATT&CK's
    ``x_mitre_platforms``), ``attack_domains`` (ThreatActor, Malware, Tool; ``x_mitre_domains``) and ``attack_url``
    (every ATT&CK label; the object's attack.mitre.org page, ``attack_urls``). Only a ``mitre_attck`` record sets
    them, and only with a value: each MITRE write replaces the list (they do not accumulate), another source's record
    never touches them, and an empty list is never written. MISP is an input boundary, so each value is re-checked:
    the platforms within MISPWriter's bounds, the domains ATT&CK's three, the URL one ``attack_page_url`` gives."""
    if source_registry.canonical_source_id(source_id) != "mitre_attck":
        return
    if platforms:
        values = data.get("platforms")
        kept: List[str] = []
        for value in values if isinstance(values, list) else []:
            if isinstance(value, str) and value.strip() and len(value.strip()) <= _ATTACK_PLATFORM_MAX_CHARS:
                if value.strip() not in kept and value.strip() != "None":
                    kept.append(value.strip())
        if kept:
            extra_props["platforms"] = kept[:_ATTACK_PLATFORMS_MAX_ITEMS]
    if domains:
        values = data.get("attack_domains")
        kept = []
        for value in values if isinstance(values, list) else []:
            if (
                isinstance(value, str)
                and value.strip().lower() in _ATTACK_DOMAIN_NAMES
                and value.strip().lower() not in kept
            ):
                kept.append(value.strip().lower())
        if kept:
            extra_props["attack_domains"] = kept
    url = data.get("attack_url")
    if isinstance(url, str) and len(url) <= ATTACK_URL_MAX_CHARS and url == attack_page_url(data.get("mitre_id")):
        extra_props["attack_url"] = url


def _validate_prop_name(name: str) -> str:
    """Raise ValueError if *name* is not a safe Cypher property identifier."""
    if not _PROP_NAME_RE.match(name):
        raise ValueError(
            f"Cypher injection guard: '{name}' is not a valid property name. "
            "Only alphanumeric characters and underscores are allowed."
        )
    return name


# --------------------------------------------------------------------------- #
# Zone accumulation — override 'global' if any specific sector exists
# --------------------------------------------------------------------------- #
#
# PR #34 round 24: the per-text/per-item zone detection in ``config.py`` and
# the MISP writer enforce the rule "if a specific sector matches, drop
# 'global' from the zone list." But the Neo4j MERGE layer used to accumulate
# zones with a plain APOC set union — so an Indicator first ingested from a
# healthcare-specific feed (zone=["healthcare"]) and later seen by a generic
# feed (zone=["global"]) would accumulate to ``n.zone = ["healthcare",
# "global"]`` after the second MERGE. That re-introduced "global" alongside
# the specific sector and broke filtering / RAG semantics ("WHERE 'global'
# IN n.zone" started matching healthcare nodes).
#
# This helper builds the canonical "drop-global-if-specifics-exist"
# accumulator clause — one source of truth used by every node MERGE that
# accumulates zones. The CASE expression is small enough that re-evaluating
# the union twice is negligible vs the readability win.
def _zone_override_global_clause(node_var: str, source_expr: str, prop: str = "zone") -> str:
    """Return a Cypher SET-clause fragment that accumulates zones with the
    "specifics-override-global" rule applied at write time.

    Args:
        node_var: the bound node variable in the MERGE (e.g. ``"n"`` or ``"i"``), or (2026-10-16) the
            ``SOURCED_FROM`` relationship variable (``"r"``).
        source_expr: the Cypher expression yielding the new zones to merge in
            (e.g. ``"$zone"`` or ``"item.zone"``). Must already be a list.
        prop: the property that accumulates (``zone`` on a node; ``zones`` on a ``SOURCED_FROM`` edge,
            the zones one source's records gave the node, 2026-10-16).

    Returns:
        A string suitable for splicing into a ``SET ...`` clause, e.g.::

            f"SET {node_var}.score = 1, {_zone_override_global_clause('n', '$zone')}, ..."

    Result semantics (for any ingestion):
        - if union(existing, new) contains any sector other than 'global'
          → store only the specifics (drop 'global')
        - else (only 'global' or empty) → store the union as-is
    """
    # Validate the variable name to prevent Cypher injection via caller bug.
    # (Both inputs are constructed by EdgeGuard code, never by user input —
    # but a typo could still produce broken Cypher; better to fail loudly.)
    if not _PROP_NAME_RE.match(node_var):
        raise ValueError(f"_zone_override_global_clause: invalid node_var {node_var!r}")
    if not _PROP_NAME_RE.match(prop):
        raise ValueError(f"_zone_override_global_clause: invalid prop {prop!r}")
    # Route through the canonical dedup helper so the eventual native-Cypher
    # flip (Phase 3 of the apoc.coll.toSet migration plan) changes one function
    # instead of 47+ sites. The literal substring
    # "apoc.coll.toSet(coalesce(n.zone, []) + $zone)" is still produced — see
    # ``_dedup_concat_clause`` and tests/test_pr33_bugbot_fixes.py:2430.
    union = _dedup_concat_clause(f"{node_var}.{prop}", source_expr)
    # PR-N19 Fix #2 (post-baseline 2026-04-22, from Bravo's baseline-run
    # audit): wrap the final zone expression in ``apoc.coll.sort`` to
    # guarantee canonical ordering across writes. Pre-PR-N19,
    # ``apoc.coll.toSet`` dedup'd exact-string entries but did NOT
    # sort, so two nodes seeing the same zones in different ingest
    # order produced different ``n.zone`` arrays:
    #   Node A: ["healthcare", "energy"]  (count=1)
    #   Node B: ["energy", "healthcare"]  (count=448)
    # ``MATCH (n) RETURN n.zone, count(n)`` groups by exact array
    # equality → fragmented sector stats + unstable STIX export
    # (any consumer hashing the zone array saw duplicate "sectors").
    #
    # Fix: canonical alphabetic sort at write time. Existing legacy
    # nodes can be repaired with one-shot Cypher migration:
    #   MATCH (n) WHERE n.zone IS NOT NULL
    #   SET n.zone = apoc.coll.sort(apoc.coll.toSet(n.zone))
    # documented in docs/RUNBOOK.md.
    return f"{node_var}.{prop} = {_zone_override_global_expr(union)}"


def _zone_override_global_expr(union: str) -> str:
    """The zones of the list expression ``union`` with the "specifics-override-global" rule, sorted: the
    right-hand side of ``_zone_override_global_clause`` (2026-10-16: also of a ``SOURCED_FROM`` edge's
    ``zones``, ``_sourced_zone_items``)."""
    specifics = f"[z IN {union} WHERE z <> 'global']"
    return f"CASE WHEN size({specifics}) > 0 THEN apoc.coll.sort({specifics}) ELSE apoc.coll.sort({union}) END"


def _sourced_zone_rules(rel_var: str, zones_expr: str, stated_expr: str, stated_refs_expr: str) -> Dict[str, str]:
    """The right-hand sides of ``_sourced_zone_items`` by property (``zones``, ``stated_zones``, ``stated_refs``)."""
    if not _PROP_NAME_RE.match(rel_var):
        raise ValueError(f"_sourced_zone_items: invalid rel_var {rel_var!r}")
    zone_rule = _zone_override_global_expr(_dedup_concat_clause(f"{rel_var}.zones", zones_expr))

    def _growing_set(prop: str, expr: str) -> str:
        return (
            f"CASE WHEN size(coalesce({expr}, [])) = 0 THEN {rel_var}.{prop} "
            f"ELSE apoc.coll.sort({_dedup_concat_clause(f'{rel_var}.{prop}', expr)}) END"
        )

    return {
        "zones": f"CASE WHEN {zones_expr} IS NULL THEN {rel_var}.zones ELSE {zone_rule} END",
        "stated_zones": _growing_set("stated_zones", stated_expr),
        "stated_refs": _growing_set("stated_refs", stated_refs_expr),
    }


def _sourced_zone_items(rel_var: str, zones_expr: str, stated_expr: str, stated_refs_expr: str) -> str:
    """``SET`` items of a ``SOURCED_FROM`` edge (2026-10-16): the zones this source's records gave the
    node (``zones``), the part of them the source stated itself (``stated_zones``,
    ``sector_evidence.stated_zones``) and which of the source's records stated which zone
    (``stated_refs``, ``"<zone>|<source ref>"``, ``sector_evidence.stated_refs``).

    ``zones`` accumulates with the node's rule (``global`` dropped once a sector is present, sorted),
    so ``build_relationships`` steps 7a-7d name on a link to a Sector only the feeds that gave that
    sector; a write without zones (``zones_expr`` null) leaves it as it is. ``stated_zones`` and
    ``stated_refs`` are written only when the record states a zone, as sorted sets that only grow; with
    ``stated_refs`` a sector link cites only the records that gave its sector, not every record of the
    source (a CVE that an ICS advisory names for Energy and a medical advisory for Healthcare). All three
    are read back by ``relationship_provenance.zone_prov_with``.

    2026-12-19 (S1b): the rule of an edge without record entries (``_sourced_value_items``); an edge with entries
    takes the three from them (``_sourced_entry_values``), so they shrink when a record drops a zone.
    """
    rules = _sourced_zone_rules(rel_var, zones_expr, stated_expr, stated_refs_expr)
    return (
        f"{rel_var}.zones = {rules['zones']},\n"
        f"            {rel_var}.stated_zones = {rules['stated_zones']},\n"
        f"            {rel_var}.stated_refs = {rules['stated_refs']}"
    )


# 2026-12-19 (S1b, build spec 0.2.2): the levels from the most restrictive down, in the total order of
# ``link_tlp`` (rank, then position: clear above white), so the first level an edge's entries hold is their strictest.
_LEVELS_STRICTEST_FIRST = sorted(
    link_tlp.TLP_LEVELS, key=lambda lvl: (link_tlp.TLP_RANK[lvl], link_tlp.TLP_LEVELS.index(lvl)), reverse=True
)
# The SOURCED_FROM properties an item edge computes from its record entries (build spec 0.2.2), in write order.
SOURCED_ENTRY_PROPS: Tuple[str, ...] = ("misp_event_ids", "source_refs", "zones", "stated_zones", "stated_refs", "tlp")


def _from_entries(rel_var: str, body: str) -> str:
    """Cypher: ``body`` with ``_rm`` bound to the entries of ``<rel_var>.record_tlps`` read as maps
    (``apoc.convert.fromJsonMap``; 2026-12-19, S1b)."""
    return f"[_rm IN [[_re IN coalesce({rel_var}.record_tlps, []) | apoc.convert.fromJsonMap(_re)]] | {body}][0]"


def _entry_union(key: str) -> str:
    """Cypher: the distinct values of the list key ``key`` over the entries ``_rm`` (2026-12-19, S1b)."""
    return f"apoc.coll.toSet(reduce(_ru = [], _m IN _rm | _ru + coalesce(_m.{key}, [])))"


def _sourced_entry_values(rel_var: str) -> Dict[str, str]:
    """Cypher of each ``SOURCED_FROM`` value an item edge ``rel_var`` computes from its record entries (2026-12-19,
    S1b, build spec 0.2.2), so the edge is a function of its records: ``misp_event_ids`` the entries' ``e`` by the cap
    rule (``relationship_provenance.capped_event_ids``, 0.4.6); ``source_refs`` the sorted union of their ``r``;
    ``zones`` the union of their ``z`` with the node's rule (``global`` dropped once a sector is present, sorted);
    ``stated_zones`` and ``stated_refs`` the sorted unions of their ``sz`` and ``sr``; ``tlp`` the strictest ``l``
    (an unknown level read as amber). A list with no value is null, never ``[]`` (``source_refs`` and
    ``misp_event_ids`` excepted: ``[]``, as checks 8 and 12b read them). The other keys (``mf``, ``pf``, ``pp``, ``sa``,
    ``fs``, ``ls``) feed no edge property."""
    _validate_prop_name(rel_var)
    events = _rel_prov.capped_event_ids('[_m IN _rm WHERE _m.e IS NOT NULL AND toString(_m.e) <> "" | toString(_m.e)]')

    def _sorted_or_null(key: str) -> str:
        union = _entry_union(key)
        return f"CASE WHEN size({union}) = 0 THEN null ELSE apoc.coll.sort({union}) END"

    zones = _entry_union("z")
    levels = "[" + ", ".join(f'"{lvl}"' for lvl in _LEVELS_STRICTEST_FIRST) + "]"
    return {
        "misp_event_ids": _from_entries(rel_var, events),
        "source_refs": _from_entries(rel_var, f"apoc.coll.sort({_entry_union('r')})"),
        "zones": _from_entries(
            rel_var, f"CASE WHEN size({zones}) = 0 THEN null ELSE {_zone_override_global_expr(zones)} END"
        ),
        "stated_zones": _from_entries(rel_var, _sorted_or_null("sz")),
        "stated_refs": _from_entries(rel_var, _sorted_or_null("sr")),
        "tlp": _from_entries(rel_var, f"[_lv IN {levels} WHERE _lv IN [_m IN _rm | {_rel_prov.level_of('_m.l')}]][0]"),
    }


def _record_tlps_item(rel_var: str, recs_expr: str, prefixes_expr: str) -> str:
    """The ``SET`` item of ``SOURCED_FROM.record_tlps`` (2026-12-19, S1b, build spec 0.2.2 "Write rule"): the stored
    entries without those of the records the row writes (each entry that starts with one of ``prefixes_expr``,
    ``link_records.record_prefix``), plus the row's entries (``recs_expr``), sorted; null, never ``[]``, when none is
    left. In a ``SET`` clause of its own, before the edge values read it: rows of one edge in one batch each see the
    entries the row before wrote (no projection between the read and the write)."""
    _validate_prop_name(rel_var)
    kept = (
        f"[_x IN coalesce({rel_var}.record_tlps, []) "
        f"WHERE NONE(_p IN coalesce({prefixes_expr}, []) WHERE _x STARTS WITH _p)]"
    )
    return (
        f"{rel_var}.record_tlps = [_rt IN [apoc.coll.sort({kept} + coalesce({recs_expr}, []))] | "
        "CASE WHEN size(_rt) = 0 THEN null ELSE _rt END][0]"
    )


def _sourced_value_items(
    rel_var: str,
    event_expr: str,
    refs_expr: str,
    zones_expr: str,
    stated_expr: str,
    stated_refs_expr: str,
    tlp_expr: str,
) -> str:
    """The ``SET`` items of a ``SOURCED_FROM`` edge's values (2026-12-19, S1b, build spec 0.2.2): an edge with record
    entries takes each value from them (``_sourced_entry_values``; the row's own values are in its entry); an edge
    without (written before S1b, or only by writes that carry no record) keeps the rule it had: the row's MISP event
    and refs added, the zone items of ``_sourced_zone_items``, and ``tlp`` the most restrictive item level (a null
    ``tlp_expr`` leaves it). Comma-separated, no trailing comma."""
    entries = _sourced_entry_values(rel_var)
    r = rel_var
    has_entries = f"{r}.record_tlps IS NOT NULL"
    old = {
        "misp_event_ids": _dedup_concat_optional_clause(
            f"{r}.misp_event_ids", event_expr, require_nonempty_string=True
        ),
        "source_refs": _dedup_concat_clause(f"{r}.source_refs", f"coalesce({refs_expr}, [])"),
        "tlp": f"CASE WHEN {tlp_expr} IS NULL THEN {r}.tlp ELSE {_tlp_most_restrictive_clause(f'{r}.tlp', tlp_expr)} END",
    }
    old.update(_sourced_zone_rules(r, zones_expr, stated_expr, stated_refs_expr))
    return ",\n            ".join(
        f"{r}.{prop} = CASE WHEN {has_entries} THEN {entries[prop]} ELSE {old[prop]} END"
        for prop in SOURCED_ENTRY_PROPS
    )


def _strip_other_item_edges(node_var: str, rel_var: str, prefixes_expr: str, carry: str = "") -> str:
    """The end of a ``SOURCED_FROM`` write (2026-12-19, S1b, build spec 0.2.2 "Strip from every item edge of the
    node"): in the same statement, each other item edge of the node that holds an entry of a record the row writes
    (an entry starting with one of ``prefixes_expr``) loses it and recomputes its values from the entries left
    (``_sourced_entry_values``); one left with no entry and no fact is deleted. So a record whose feed changed (a
    ``source:`` tag edit) leaves nothing on the old feed's edge. Report-node and curated claim edges hold no entries,
    so they are never touched. ``carry`` names further variables the statement keeps (``", item"``, ``", row"``)."""
    _validate_prop_name(node_var)
    _validate_prop_name(rel_var)
    o = "_o"
    values = _sourced_entry_values(o)
    has_prefix = f"any(_x IN {o}.record_tlps WHERE any(_p IN coalesce({prefixes_expr}, []) WHERE _x STARTS WITH _p))"
    kept = f"[_x IN {o}.record_tlps WHERE NONE(_p IN coalesce({prefixes_expr}, []) WHERE _x STARTS WITH _p)]"
    recomputed = ",\n                ".join(
        f"{o}.{prop} = CASE WHEN {o}.record_tlps IS NULL THEN {o}.{prop} ELSE {values[prop]} END"
        for prop in SOURCED_ENTRY_PROPS
    )
    scope = f"{node_var}, {rel_var}{carry}"
    return f"""
        WITH {scope}
        CALL ({scope}) {{
            MATCH ({node_var})-[{o}:SOURCED_FROM]->(:Source)
            WHERE {o} <> {rel_var} AND {o}.record_tlps IS NOT NULL AND {has_prefix}
            SET {o}.record_tlps = [_rt IN [{kept}] | CASE WHEN size(_rt) = 0 THEN null ELSE _rt END][0]
            SET {recomputed},
                {o}.updated_at = datetime()
            WITH {o} WHERE {o}.record_tlps IS NULL AND {o}.link_facts IS NULL
            DELETE {o}
        }}"""


# 2026-12-19 (S1b, build spec 0.2.1, S1-4.3): the curated sources, whose ``Source`` nodes the curated claim edges reach
# (``Neo4jClient.merge_curated_claim_facts``), as a Cypher list. Such an edge holds facts only, and its ``tlp`` is the
# strictest level of its facts (``_facts_level``).
_CURATED_SOURCE_IDS_CYPHER = "[" + ", ".join(f'"{sid}"' for sid in source_registry.curated_source_ids()) + "]"


def _link_facts_item(rel_var: str, facts_expr: str, prefixes_expr: str) -> str:
    """The ``SET`` item of ``SOURCED_FROM.link_facts`` (2026-12-19, S1b, build spec 0.2.3 "Write rule"): the stored
    facts without those of the attributes the row writes (each fact that starts with one of ``prefixes_expr``,
    ``link_records.fact_prefix``), plus the row's facts (``facts_expr``), sorted; null, never ``[]``, when none is
    left. A re-read of an attribute so replaces all its facts, and one with no fact left removes them."""
    _validate_prop_name(rel_var)
    kept = (
        f"[_x IN coalesce({rel_var}.link_facts, []) "
        f"WHERE NONE(_p IN coalesce({prefixes_expr}, []) WHERE _x STARTS WITH _p)]"
    )
    return (
        f"{rel_var}.link_facts = [_lf IN [apoc.coll.sort({kept} + coalesce({facts_expr}, []))] | "
        "CASE WHEN size(_lf) = 0 THEN null ELSE _lf END][0]"
    )


def _facts_level(rel_var: str) -> str:
    """Cypher: the strictest level ``l`` of the facts of ``<rel_var>.link_facts`` (2026-12-19, S1b, build spec
    S1-4.3), by the rule an item edge's ``tlp`` takes from its record entries (``_sourced_entry_values``: an unknown
    level read as amber); null for no fact. The ``tlp`` of a curated claim edge."""
    _validate_prop_name(rel_var)
    levels = "[" + ", ".join(f'"{lvl}"' for lvl in _LEVELS_STRICTEST_FIRST) + "]"
    fact_levels = (
        f"[_fx IN coalesce({rel_var}.link_facts, []) | {_rel_prov.level_of('apoc.convert.fromJsonMap(_fx).l')}]"
    )
    return f"[_lv IN {levels} WHERE _lv IN {fact_levels}][0]"


def _strip_other_fact_edges(node_var: str, rel_var: str, prefixes_expr: str, carry: str = "") -> str:
    """The fact strip of a node write (2026-12-19, S1b, build spec 0.2.3 "One attribute, several edges"): in the same
    statement, every other ``SOURCED_FROM`` edge of the node (item edges and curated claim edges alike) that holds a
    fact of an attribute the row writes (a fact starting with one of ``prefixes_expr``) loses it; a curated claim edge
    recomputes its ``tlp`` from the facts left (``_facts_level``); an edge left with no fact and no record entry is
    deleted. With the row's own ``SET`` (``_link_facts_item``) a re-read of an attribute so leaves its facts on one
    edge only, the one to its current feed."""
    _validate_prop_name(node_var)
    _validate_prop_name(rel_var)
    f = "_fo"
    match = f"any(_p IN coalesce({prefixes_expr}, []) WHERE _x STARTS WITH _p)"
    scope = f"{node_var}, {rel_var}{carry}"
    return f"""
        WITH {scope}
        CALL ({scope}) {{
            MATCH ({node_var})-[{f}:SOURCED_FROM]->(_fsrc:Source)
            WHERE {f} <> {rel_var} AND {f}.link_facts IS NOT NULL AND any(_x IN {f}.link_facts WHERE {match})
            SET {f}.link_facts = [_lf IN [[_x IN {f}.link_facts WHERE NOT ({match})]] |
                CASE WHEN size(_lf) = 0 THEN null ELSE _lf END][0]
            SET {f}.tlp = CASE WHEN {f}.record_tlps IS NULL AND _fsrc.source_id IN {_CURATED_SOURCE_IDS_CYPHER}
                    THEN {_facts_level(f)} ELSE {f}.tlp END,
                {f}.updated_at = datetime()
            WITH {f} WHERE {f}.record_tlps IS NULL AND {f}.link_facts IS NULL
            DELETE {f}
        }}"""


def _strip_other_edges(
    node_var: str, rel_var: str, rec_prefixes_expr: str, fact_prefixes_expr: str, carry: str = ""
) -> str:
    """The end of a ``SOURCED_FROM`` node write (2026-12-19, S1b): the fact strip (``_strip_other_fact_edges``), then
    the record strip (``_strip_other_item_edges``), each deleting an edge it leaves with neither list."""
    return _strip_other_fact_edges(node_var, rel_var, fact_prefixes_expr, carry) + _strip_other_item_edges(
        node_var, rel_var, rec_prefixes_expr, carry
    )


def _curated_claim_facts_query(label: str, key: str) -> str:
    """The statement of ``Neo4jClient.merge_curated_claim_facts`` for subjects of ``label`` keyed by ``key``
    (2026-12-19, S1b, build spec 0.2.3, S1-4.3): per row the strip of the attribute's facts (``row.prefix``) from
    every ``SOURCED_FROM`` edge of the subject, then the add of each group's facts on the subject's edge to its
    curated source, then the size of those edges' lists (0.2.4). One row back per subject found."""
    _validate_label(label)
    _validate_prop_name(key)
    sizes = (
        f"size(_l) > {link_records.LARGE_LIST_ENTRIES} OR reduce(_b = 0, _x IN _l | _b + size(_x)) > "
        f"{link_records.MAX_LIST_BYTES} OR any(_x IN _l WHERE size(_x) > {link_records.MAX_ENTRY_BYTES})"
    )
    return f"""
UNWIND $rows AS row
MATCH (n:{label} {{{key}: row.key}})
CALL (n, row) {{
    MATCH (n)-[_fo:SOURCED_FROM]->(_fsrc:Source)
    WHERE _fo.link_facts IS NOT NULL AND any(_x IN _fo.link_facts WHERE _x STARTS WITH row.prefix)
    SET _fo.link_facts = [_lf IN [[_x IN _fo.link_facts WHERE NOT _x STARTS WITH row.prefix]] |
        CASE WHEN size(_lf) = 0 THEN null ELSE _lf END][0]
    SET _fo.tlp = CASE WHEN _fo.record_tlps IS NULL AND _fsrc.source_id IN {_CURATED_SOURCE_IDS_CYPHER}
            THEN {_facts_level("_fo")} ELSE _fo.tlp END,
        _fo.updated_at = datetime()
    WITH _fo, _fsrc
    WHERE _fo.record_tlps IS NULL AND _fo.link_facts IS NULL AND NOT _fsrc.source_id IN [_g IN row.groups | _g.source]
    DELETE _fo
}}
CALL (n, row) {{
    UNWIND row.groups AS _g
    MATCH (s:Source {{source_id: _g.source}})
    MERGE (n)-[sf:SOURCED_FROM]->(s)
    SET sf.link_facts = apoc.coll.sort([_x IN coalesce(sf.link_facts, []) WHERE NOT _x STARTS WITH row.prefix] + _g.facts)
    SET sf.tlp = {_facts_level("sf")},
        sf.edgeguard_managed = true,
        sf.source = _g.source,
        sf.source_refs = [],
        sf.misp_event_ids = [],
        sf.updated_at = datetime(),
        sf.src_uuid = _g.src_uuid,
        sf.trg_uuid = _g.trg_uuid
}}
CALL (n, row) {{
    MATCH (n)-[_c:SOURCED_FROM]->(_cs:Source)
    WHERE _cs.source_id IN [_g IN row.groups | _g.source] AND _c.link_facts IS NOT NULL
    WITH _c, _c.link_facts AS _l
    WHERE {sizes}
    RETURN collect({{src_uuid: _c.src_uuid, list: "link_facts", entries: size(_l),
        bytes: reduce(_b = 0, _x IN _l | _b + size(_x)),
        largest: reduce(_m = 0, _x IN _l | CASE WHEN size(_x) > _m THEN size(_x) ELSE _m END)}}) AS _sizes
}}
RETURN row.idx AS idx, _sizes AS sizes"""


def _link_input_sizes_return(rel_var: str) -> str:
    """The ``RETURN`` of a ``SOURCED_FROM`` write (2026-12-19, S1b, build spec 0.2.4): one row per list of the
    written edge ``rel_var`` (``record_tlps``, ``link_facts``) above ``link_records.LARGE_LIST_ENTRIES`` entries,
    ``MAX_LIST_BYTES`` of text or with an entry above ``MAX_ENTRY_BYTES`` (``Neo4jClient._note_link_input_sizes``
    logs and counts it); none otherwise. Entries are ASCII (``link_records.encode``), so a size in characters is a
    size in bytes."""
    _validate_prop_name(rel_var)
    r = rel_var
    lists = ", ".join(f'["{name}", coalesce({r}.{name}, [])]' for name in link_records.LIST_NAMES)
    return f"""
        WITH DISTINCT {r}
        UNWIND [{lists}] AS _li
        WITH {r}, _li[0] AS _list, size(_li[1]) AS _entries,
             reduce(_b = 0, _x IN _li[1] | _b + size(_x)) AS _bytes,
             reduce(_m = 0, _x IN _li[1] | CASE WHEN size(_x) > _m THEN size(_x) ELSE _m END) AS _largest
        WHERE _entries > {link_records.LARGE_LIST_ENTRIES} OR _bytes > {link_records.MAX_LIST_BYTES}
            OR _largest > {link_records.MAX_ENTRY_BYTES}
        RETURN {r}.src_uuid AS src_uuid, _list AS list, _entries AS entries, _bytes AS bytes, _largest AS largest"""


def _record_params(data: Mapping[str, Any]) -> Dict[str, List[str]]:
    """The record parameters of one write row (2026-12-19, S1b, build spec 0.2.2-0.2.3): ``recs``, the entries of the
    item's records, and ``rec_prefixes``, their prefixes (``link_records.record_inputs``); ``facts``, the entries of
    the facts of those records' tag rows, and ``fact_prefixes``, the prefixes of every record the row writes, with or
    without a fact (``link_records.fact_inputs``). All ``[]`` for no record."""
    records = list(data.get("records") or ())
    recs, rec_prefixes = link_records.record_inputs(records)
    facts, fact_prefixes = link_records.fact_inputs(data.get("facts") or (), [r.get("a") for r in records])
    return {"recs": recs, "rec_prefixes": rec_prefixes, "facts": facts, "fact_prefixes": fact_prefixes}


def _single_link_write(
    src: str,
    trg: str,
    *,
    label: str,
    confidence: str,
    mode: str,
    kind: Optional[Tuple[str, str, str]] = None,
) -> str:
    """The write of a link by one of the single-item writers (2026-11-29; ``create_indicator_vulnerability_relationship``,
    ``create_indicator_sector_relationship``, ``create_vulnerability_sector_relationship``): the batch writer's
    clause (``relationship_provenance.split_with`` and its ``SET`` items) for one assertion of ``$source_id``
    without a ref, at ``$tlp`` and of kind ``$kind``; the label and confidence under the open-view rule in ``mode``.
    Its parameters: ``$source_id``, ``$tlp``, ``$kind``, ``$link_levels`` and those ``label`` / ``confidence``
    name."""
    candidates = "[{feed: $source_id, refs: [], events: [], kind: $kind, level: $tlp}]"
    return (
        _rel_prov.split_with(candidates, "r", f"{src}, {trg}")
        + "\n        SET "
        + _rel_prov.open_view_set("r", label, confidence, mode, times=("imported_at",))
        + ",\n            "
        + _rel_prov.split_prov_set("r")
        + ",\n            "
        + _rel_prov.attribute_tlp_set("r")
        + ",\n            r.edgeguard_managed = true,\n"
        "            r.updated_at = datetime(),\n"
        f"            r.src_uuid = coalesce(r.src_uuid, {src}.uuid),\n"
        f"            r.trg_uuid = coalesce(r.trg_uuid, {trg}.uuid)\n"
        "        SET " + _rel_prov.link_tlp_set("r", kind, src, trg)
    )


def _single_link_params(source_id: str, tlp: Optional[str], link_levels: Mapping[str, str]) -> Dict[str, Any]:
    """The level parameters of a single-item link write: the row's level (``EDGEGUARD_DEFAULT_TLP`` when
    none), its kind (``link_tlp.row_kind`` of a row without a ref) and the levels map (``$link_levels``), so the
    link's ``tlp`` reads the report refs it already cites at their levels, as the batch writer does."""
    return {"tlp": _row_link_tlp(tlp), "kind": link_tlp.row_kind(source_id, []), "link_levels": dict(link_levels)}


def _zone_param(zones: Any) -> Optional[List[str]]:
    """Zones, or ``stated_refs`` entries, as a parameter list (2026-10-16): ``None`` stays ``None``, a single
    string becomes a list."""
    if zones is None:
        return None
    if isinstance(zones, str):
        return [zones] if zones else []
    return [str(z) for z in zones if z is not None and str(z) != ""]


# --------------------------------------------------------------------------- #
# Canonical dedup-concat helpers
# --------------------------------------------------------------------------- #
#
# The codebase has 47+ ``SET <prop> = apoc.coll.toSet(coalesce(<prop>, []) + …)``
# fragments scattered across MERGE/SET clauses. Two problems:
#
#   1. ``apoc.coll.toSet`` is deprecated in Neo4j 2026.x (warns; will be
#      removed in a future major). When we eventually have to flip every
#      site to native Cypher, doing it in 47 places is a recipe for
#      partial-rollout bugs (a single missed site = silent unbounded list
#      growth, since Cypher does NOT auto-dedupe on SET despite a recent
#      reviewer claim to the contrary — verified, see the migration audit
#      in PR description).
#   2. There is currently no single place to instrument list sizes. The
#      worst-case lists in production (``n.misp_event_ids``,
#      ``r.misp_event_ids``) accumulate to 100–500+ entries on hot OTX
#      indicators across the 2-year baseline. We need observability before
#      we can decide whether the eventual replacement (``reduce()`` is
#      O(n²) and would add ~22 min to ``build_relationships`` at p99=500
#      per the perf audit; ``CASE WHEN $x IN coalesce(…)`` is O(n) but
#      semantically equivalent ONLY for append-of-one) is safe.
#
# These two helpers are the chokepoint for both concerns. Phase 2 of the
# migration (this PR): all 47+ sites route through these helpers, but the
# helpers internally still emit ``apoc.coll.toSet(...)`` — zero behavior
# change. Phase 3 (a follow-up PR, gated on the integration tests landed
# alongside these helpers): change ONLY the helper internals to native
# Cypher; every callsite picks up the new pattern automatically.
def _dedup_concat_clause(prop_ref: str, addition_expr: str) -> str:
    """Return the canonical Cypher fragment for dedup-concatenating *addition_expr* into *prop_ref*.

    Emits::

        apoc.coll.toSet(coalesce(<prop_ref>, []) + <addition_expr>)

    Used by every list-accumulator SET clause that adds new elements to an
    existing list property (``n.source[]``, ``r.sources[]``, ``n.tags[]``,
    ``r.misp_event_ids[]``, …).

    Args:
        prop_ref: A dotted property reference of the form ``<var>.<name>``
            (e.g. ``"n.source"``, ``"r.sources"``). Both halves are validated
            with ``_PROP_NAME_RE`` to defend against Cypher-injection via
            caller bugs (the inputs are always constructed by EdgeGuard code,
            never from user input — this is belt-and-braces).
        addition_expr: ANY Cypher expression that evaluates to a list to
            merge into ``prop_ref``. Examples::

                "$source_array"
                "[$id]"
                "[item.tag]"
                "coalesce(item.tags, [])"

            Validation is the caller's responsibility; this helper just
            splices it verbatim.

    Returns:
        The set-union Cypher fragment, suitable for use as the right-hand
        side of a ``SET <prop_ref> = ...`` clause.

    Raises:
        ValueError: if ``prop_ref`` is not a well-formed ``<var>.<name>`` pair.
    """
    var, sep, name = prop_ref.partition(".")
    if not sep or not var or not name or "." in name:
        raise ValueError(f"_dedup_concat_clause: prop_ref must be of the form '<var>.<name>', got {prop_ref!r}")
    if not _PROP_NAME_RE.match(var):
        raise ValueError(f"_dedup_concat_clause: invalid var {var!r} in prop_ref {prop_ref!r}")
    if not _PROP_NAME_RE.match(name):
        raise ValueError(f"_dedup_concat_clause: invalid prop name {name!r} in prop_ref {prop_ref!r}")
    return f"apoc.coll.toSet(coalesce({prop_ref}, []) + {addition_expr})"


def _tlp_rank_case(expr: str) -> str:
    """Cypher CASE ranking a TLP label (NULL / unknown → 0) so merges can keep the most restrictive."""
    return (
        f"CASE toLower(toString({expr})) WHEN 'red' THEN 5 WHEN 'amber+strict' THEN 4 WHEN 'amber' THEN 3 "
        f"WHEN 'green' THEN 2 WHEN 'white' THEN 1 WHEN 'clear' THEN 1 ELSE 0 END"
    )


def _tlp_most_restrictive_clause(existing: str, incoming: str) -> str:
    """2026-10 review fix: TLP is not last-writer-wins. If any source rated an entity
    ``amber`` it stays ``amber`` when an open feed (default ``white``) touches it next."""
    return f"CASE WHEN {_tlp_rank_case(incoming)} > {_tlp_rank_case(existing)} THEN {incoming} ELSE {existing} END"


def _set_if_absent_clause(existing: str, incoming: str) -> str:
    """2026-10: keep ``existing`` when it holds a value, else take ``incoming`` (an empty string
    counts as no value). For values a record may supply but must not replace: a CVE's dates from any
    record but NVD's (``_CVE_RECORD_DATE_PROPS``). A description follows the source ranking instead
    (``description_ranking``, 2026-10-16)."""
    return f"CASE WHEN {existing} IS NULL OR {existing} = '' THEN {incoming} ELSE {existing} END"


def _dedup_concat_optional_clause(
    prop_ref: str,
    value_expr: str,
    *,
    require_nonempty_string: bool = False,
) -> str:
    """Return the dedup-concat fragment that appends ``value_expr`` only when non-null.

    Emits (with ``require_nonempty_string=False``)::

        apoc.coll.toSet(coalesce(<prop_ref>, []) + CASE WHEN <value_expr> IS NOT NULL THEN [<value_expr>] ELSE [] END)

    Or, with ``require_nonempty_string=True``::

        apoc.coll.toSet(coalesce(<prop_ref>, []) + CASE WHEN <value_expr> IS NOT NULL AND <value_expr> <> '' THEN [<value_expr>] ELSE [] END)

    This is the "Pattern B" CASE-gated variant used by every
    ``r.misp_event_ids`` / ``n.misp_event_ids`` SET clause where the
    incoming row may legitimately omit the field (UNWIND batch rows where
    not every row carries a MISP event id). Sharing one helper guarantees
    the gating predicate stays in lockstep across all 11 batch-relationship
    queries.

    Args:
        prop_ref: dotted property reference (see ``_dedup_concat_clause``).
        value_expr: scalar Cypher expression to append when the predicate
            holds (e.g. ``"row.misp_event_id"``, ``"$misp_event_id"``,
            ``"item.misp_attribute_id"``). Spliced verbatim into the
            predicate and the array-of-one literal — no validation.
        require_nonempty_string: if True, the predicate also requires
            ``value_expr <> ''``. The original batch-relationship templates
            in ``create_misp_relationships_batch`` used this guard for
            ``row.misp_event_id`` because some upstream paths produced
            empty strings rather than nulls; the node-side templates do
            not (those paths pre-filter to non-empty). Defaults to False.

    Returns:
        The set-union Cypher fragment as a single line (no embedded
        newlines), suitable for use as the right-hand side of a
        ``SET <prop_ref> = ...`` clause.
    """
    if require_nonempty_string:
        guard = f"{value_expr} IS NOT NULL AND {value_expr} <> ''"
    else:
        guard = f"{value_expr} IS NOT NULL"
    case_expr = f"CASE WHEN {guard} THEN [{value_expr}] ELSE [] END"
    return _dedup_concat_clause(prop_ref, case_expr)


def nonempty_graph_string(value: Any) -> Optional[str]:
    """
    Normalize a generic string used as a graph relationship endpoint (names, ids, values).

    Returns None for null, empty, or whitespace-only — callers must not create edges on unknowns.
    """
    if value is None:
        return None
    s = str(value).strip()
    return s if s else None


def _cve_cvss_selection_cypher(var: str = "c") -> str:
    """Cypher binding ``best`` to ``[sub-node, version]`` for the CVE in ``var``: its first CVSS
    sub-node, in the order of ``cvss_selection.CVSS_VERSIONS``, whose ``base_score`` is a number
    in [0, 10] (non-numeric or out-of-range values are skipped, like ``clamp_cvss_score``);
    ``best`` is null when the CVE has none."""
    candidates = ",\n            ".join(
        f"[head([({var})-[:{v.rel_type}]->(x:{v.label}) WHERE x.base_score >= 0.0 AND x.base_score <= 10.0 | x]), "
        f"'{v.version}']"
        for v in CVSS_VERSIONS
    )
    return f"WITH {var}, head([p IN [\n            {candidates}\n        ] WHERE p[0] IS NOT NULL]) AS best"


def _cve_severity_from_best_cypher() -> str:
    """Cypher expression for the rating of ``best`` (see ``_cve_cvss_selection_cypher``); mirrors
    ``cvss_selection.select_cvss``: the sub-node's own ``base_severity`` when it is a CVSS rating,
    else the rating of the score (NVD's CVSS 2 scale for version 2.0), ``UNKNOWN`` without CVSS."""
    ratings = ", ".join(f"'{s}'" for s in QUALITATIVE_SEVERITIES)
    stated = "toUpper(coalesce(toStringOrNull(best[0].base_severity), ''))"
    score = "best[0].base_score"
    return (
        f"CASE WHEN best IS NULL THEN '{UNKNOWN_SEVERITY}' "
        f"WHEN {stated} IN [{ratings}] THEN {stated} "
        f"WHEN best[1] = '2.0' THEN CASE WHEN {score} >= 7.0 THEN 'HIGH' WHEN {score} >= 4.0 THEN 'MEDIUM' ELSE 'LOW' END "
        f"WHEN {score} = 0.0 THEN 'NONE' WHEN {score} >= 9.0 THEN 'CRITICAL' WHEN {score} >= 7.0 THEN 'HIGH' "
        f"WHEN {score} >= 4.0 THEN 'MEDIUM' ELSE 'LOW' END"
    )


def _attack_vector_word_cypher(expr: str) -> str:
    """Cypher expression for NVD's word of the attack-vector spelling in ``expr``
    (``cvss_selection.ATTACK_VECTOR_SPELLINGS``, any case); null for any other value."""
    whens = " ".join(f"WHEN '{spelling}' THEN '{word}'" for spelling, word in ATTACK_VECTOR_SPELLINGS.items())
    return f"CASE toUpper(trim(toStringOrNull({expr}))) {whens} ELSE null END"


def _cve_attack_vector_from_best_cypher() -> str:
    """Cypher expression for the attack vector of ``best`` (see ``_cve_cvss_selection_cypher``);
    mirrors ``cvss_selection.payload_attack_vector``: the field of best's version (``attack_vector``
    of CVSS 3.x, ``access_vector`` of CVSS 2), else the ``AV`` metric of its ``vector_string`` (a
    CVSS 4.0 sub-node stores only the vector string), as NVD's word; null without CVSS."""
    fields = " ".join(f"WHEN '{v.version}' THEN best[0].{v.vector_field}" for v in CVSS_VERSIONS if v.vector_field)
    stated = _attack_vector_word_cypher(f"CASE best[1] {fields} END")
    metric = (
        "head([m IN split(trim(toStringOrNull(best[0].vector_string)), '/') "
        "WHERE m STARTS WITH 'AV:' | substring(m, 3)])"
    )
    return f"CASE WHEN best IS NULL THEN null ELSE coalesce({stated}, {_attack_vector_word_cypher(metric)}) END"


# 2026-10: a CVE node's ``cvss_score`` / ``severity`` / ``cvss_version`` / ``attack_vector`` come
# from its CVSS sub-nodes, never from the record being merged (see ``cvss_selection``). Derived
# after every ``merge_cve``, so the result does not depend on which source's record arrives last,
# and a CVE without CVSS loses any score or attack vector an older run stored (null score and
# attack vector, severity UNKNOWN).
def _cve_score_from_cvss_query(cve_id: str) -> str:
    """The score derivation for the CVE whose id the Cypher expression ``cve_id`` gives: ``$cve_id`` for
    one CVE, the UNWIND variable of a batch (``Neo4jClient.merge_cves_batch``, 2026-11)."""
    return (
        f"MATCH (c:CVE {{cve_id: {cve_id}}})\n"
        f"{_cve_cvss_selection_cypher('c')}\n"
        "SET c.cvss_score = best[0].base_score,\n"
        # 2026-11-28: who scored the CVSS metric that gives ``cvss_score`` (the sub-node's ``scored_by``), set with it
        "    c.cvss_scored_by = best[0].scored_by,\n"
        "    c.cvss_version = best[1],\n"
        f"    c.severity = {_cve_severity_from_best_cypher()},\n"
        f"    c.attack_vector = {_cve_attack_vector_from_best_cypher()}"
    )


_CVE_SCORE_FROM_CVSS_QUERY = _cve_score_from_cvss_query("$cve_id")


# 2026-10: what NVD's record supplies on a CVE node (``Neo4jClient._replace_nvd_owned_cve_data``):
# its list properties, and its CVSS sub-nodes by relationship type and NVD_META key.
_NVD_OWNED_CVE_LISTS = ("cwe", "ref_tags", "cpe_type", "result_impacts", "reference_urls", "affected_products")
_NVD_CVSS_VERSIONS = (
    ("HAS_CVSS_v40", "cvss_v40_data"),
    ("HAS_CVSS_v31", "cvss_v31_data"),
    ("HAS_CVSS_v30", "cvss_v30_data"),
    ("HAS_CVSS_v2", "cvss_v2_data"),
)

# 2026-10: the CVE record's dates. NVD's record (``nvd_record``) sets them; any other record fills them
# only where the node has none (``_set_if_absent_clause``), so NVD's dates win whatever the order in which
# records are merged. Until 2026-10 the record merged last set them (a CISA ICS record the advisory's
# dates). The dates stay outside the description's source ranking (2026-10-16): another record's dates
# are not the CVE's (a CISA ICS record gives the advisory's release dates; KEV and OTX give none), and
# CISA ICS is the only other source in MISP that gives them, one attribute per CVE (MISPWriter
# skips an advisory's CVE that MISP already holds), so the first record that fills them is the same in
# any order. The description and its source: ``description_ranking``.
_CVE_RECORD_DATE_PROPS = ("published", "last_modified")
# 2026-10: the CVE properties a CISA KEV record sets and any other record only fills (``merge_cve``).
_KEV_OWNED_CVE_PROPS = ("cisa_exploit_add", "cisa_action_due", "cisa_required_action", "cisa_vulnerability_name")
# 2026-11: every property ``_cve_node_props`` may return, which the batched CVE write sets or fills per row
# (``Neo4jClient.merge_cves_batch``); a record with any other property is written by ``merge_cve``.
_CVE_NODE_PROPS = (
    _KEV_OWNED_CVE_PROPS + ("known_ransomware_use",) + _CVE_RECORD_DATE_PROPS + _NVD_OWNED_CVE_LISTS + ("status",)
)
# 2026-11-28: the facts only NVD's record gives (``cve_source_facts``, B51): set from NVD's record on any CVE node, a
# null removing the property (the NVD statement, ``_nvd_owned_cve_statement``), as the SSVC decision points are.
_NVD_ONLY_CVE_LISTS = ("exploit_urls", "patch_urls", "advisory_urls", "cna_vendors", "cna_products")
_NVD_ONLY_CVE_PROPS = (
    ("nvd_vuln_status",)
    + _NVD_ONLY_CVE_LISTS
    + (
        "exploit_urls_truncated",
        "patch_urls_truncated",
        "advisory_urls_truncated",
        "reference_urls_truncated",
    )
)
# The list a ``_truncated`` flag of ``_NVD_ONLY_CVE_PROPS`` belongs to (``reference_urls`` is an NVD-owned list).
_NVD_ONLY_FLAG_LISTS = {
    "exploit_urls_truncated": "exploit_urls",
    "patch_urls_truncated": "patch_urls",
    "advisory_urls_truncated": "advisory_urls",
    "reference_urls_truncated": "reference_urls",
}
# 2026-11-28: the facts only CISA KEV's record gives: set from KEV's record on any CVE node, a null removing the
# property (the KEV statement, ``_kev_only_cve_statement``). The four ``_KEV_OWNED_CVE_PROPS`` keep their fill rule.
_KEV_ONLY_CVE_TEXTS = ("cisa_short_description", "cisa_notes")
_KEV_ONLY_CVE_PROPS = (
    "cisa_short_description",
    "cisa_short_description_truncated",
    "cisa_notes",
    "cisa_notes_truncated",
    "cisa_cwes",
    "cisa_forensic_triage",
    "cisa_vendor_project",
    "cisa_product",
)


def _cve_node_props(data: Dict, source_id: str) -> Tuple[Dict, Dict]:
    """The properties a CVE record sets on its node (``extra_props`` of ``merge_node_with_source``) and
    those it only fills where the node has none (``fill_props``), for ``Neo4jClient.merge_cve`` and the
    batched CVE write (``Neo4jClient.merge_cves_batch``, 2026-11). Every property it returns is in
    ``_CVE_NODE_PROPS``."""
    # Promote CISA KEV fields to queryable node properties so analysts
    # can filter on e.g. "all CVEs on the CISA KEV list".
    #
    # PR #34 round 18: deleted ``reference_urls`` from extra_props.
    # The NVD collector parses up to 10 advisory URLs per CVE and
    # forwards them here, but ZERO consumers downstream
    # (no GraphQL field, no STIX export, no Cypher query). Same
    # dead-write pattern as round-17's ``original_*_date`` cleanup.
    extra_props: Dict = {}
    fill_props: Dict = {}
    # 2026-10: the KEV record owns its four fields. A CISA KEV record sets them; any other record
    # (NVD's carries the same four from its own KEV enrichment) only fills them where the node has
    # none. Before, the record merged last set them, and NVD's copy can hold an older value: NVD did
    # not move ``lastModified`` when CISA moved the due date of CVE-2022-0995 (2026-10-08), so NVD's
    # MISP copy kept the old date and a sync that read it after the KEV record wrote it back.
    kev_owned = extra_props if source_registry.canonical_source_id(source_id) == "cisa_kev" else fill_props
    for prop in _KEV_OWNED_CVE_PROPS:
        if data.get(prop):
            kev_owned[prop] = data[prop]
    # 2026-10: CISA's ``knownRansomwareCampaignUse`` ("Known" / "Unknown"), carried by the KEV
    # collector's records only, so an NVD record never overwrites it.
    if data.get("known_ransomware_use"):
        extra_props["known_ransomware_use"] = str(data["known_ransomware_use"])
    # 2026-10: ``cvss_score``, ``severity`` and ``attack_vector`` are not taken from the record —
    # they are derived from the CVSS sub-nodes after the node (``_set_cve_score_from_cvss``). The record's
    # values were whatever its source sent: a 0.0 placeholder read back as 3.0 / LOW, a
    # ransomware-derived KEV value, "UNKNOWN" from a source without scores, a vector-string
    # letter ("N") from NVD or an invented "NETWORK" from KEV and OTX, and the last record merged won.
    # PR-N19 Fix #1 (post-baseline 2026-04-22, from Bravo's
    # baseline-run audit): promote NVD ``published`` +
    # ``last_modified`` to node properties. Pre-PR-N19 the data
    # was correctly rehydrated from NVD_META into
    # ``item["published"]`` / ``item["last_modified"]``
    # (``run_misp_to_neo4j.py:2487-2488``) but this extra_props
    # builder never included them — so ``c.published`` and
    # ``c.last_modified`` stayed NULL on every NVD CVE. Only
    # ``c.first_imported_at`` (the EdgeGuard DB-local fact) had
    # a date. The ResilMesh-native ``merge_resilmesh_cve`` at
    # L5051 correctly writes both; the MISP-sourced path (the
    # one used for the 99,664 CVEs in the 2026-04-22 baseline)
    # did not. Fixes the gap Bravo caught.
    # 2026-10: ``published`` and ``last_modified`` are set by NVD's record only (``nvd_record``, set
    # by the sync for an NVD attribute with NVD_META); any other record fills them where the node has
    # none (``_CVE_RECORD_DATE_PROPS``). Before, the record merged last set them, and the description
    # with them, so a CVE showed OTX's raw pulse JSON, a pulse name or CISA's short text instead of
    # NVD's description depending on the order of the events in the sync. 2026-10-16: the description
    # follows the source ranking (``description_ranking``), so on a CVE without NVD's record the
    # KEV's text wins over CISA ICS's, and CISA ICS's over any other, in any order.
    record_dates = extra_props if data.get("nvd_record") else fill_props
    for prop in _CVE_RECORD_DATE_PROPS:
        if data.get(prop):
            record_dates[prop] = data[prop]
    # 2026-10 (fresh-baseline PR, ResilMesh conformance finding F2): the four
    # ResilMesh CVE properties ``cwe``, ``ref_tags``, ``cpe_type`` and
    # ``result_impacts`` were rehydrated from NVD_META into the item but never
    # promoted to the node by this path (only the batch Vulnerability path and
    # ``merge_resilmesh_cve`` wrote them), so every CVE in the 2026-09 baseline
    # had them only inside ``SOURCED_FROM.raw_data``. ``reference_urls`` and
    # ``affected_products`` ride along for parity with the batch path (CPE
    # strings are what a vendor/product sector rule needs).
    # 2026-10: like the dates, NVD's record sets the lists and any other record only fills a list the
    # node does not have. Before, the record merged last set them, so a CISA ICS record merged after
    # NVD's replaced NVD's CPE strings with product names, NVD's references with the advisory's URL
    # and NVD's CWE with CISA's. Of the other records only CISA ICS gives these lists, from one
    # attribute per CVE in MISP, so the result does not depend on the order. An item of the NVD
    # source without ``nvd_record`` counts as NVD's record (the lists come only with ``NVD_META``).
    from_nvd = bool(data.get("nvd_record")) or source_registry.canonical_source_id(source_id) == "nvd"
    record_lists = extra_props if from_nvd else fill_props
    for _list_prop in ("cwe", "ref_tags", "cpe_type", "result_impacts", "reference_urls", "affected_products"):
        # 2026-11-28 (O9): ``affected_products`` holds NVD's CPE strings only; any other record (CISA ICS's product
        # names) never writes it, not even where the node has none. The advisory's products are on its
        # ``ADVISES_ON_CVE`` link (``affected_product_names``); MISP keeps them in the attribute.
        if _list_prop == "affected_products" and not from_nvd:
            continue
        _val = data.get(_list_prop)
        if isinstance(_val, list) and _val:
            _clean = [str(x) for x in _val if x is not None and str(x) != ""]
            if _clean:  # never overwrite an existing list with an empty one
                record_lists[_list_prop] = _clean
    # 2026-10: NVD's record status (``["rejected"]`` or ``["active"]``, from ``NVD_META``) on the
    # node, replaced on every write so a rejection that arrives with an update reaches the graph.
    # Before, it stayed in ``SOURCED_FROM.raw_data`` only (0 of 141,730 CVE nodes had it on
    # 2026-10-14; 3,963 were rejected). Written only when the item carries one: CISA and OTX CVE
    # items do not, so they cannot reset it.
    _status = data.get("status")
    if isinstance(_status, list):
        _status_clean = [str(x) for x in _status if x is not None and str(x) != ""]
        if _status_clean:
            extra_props["status"] = _status_clean
    return extra_props, fill_props


# 2026-10-16: properties written only through the description's source ranking (``description_ranking``),
# never as extra or fill properties of ``merge_node_with_source``; 2026-11-28 also the description's flags, which
# move only with the winning text.
_RANKED_DESCRIPTION_PROPS = frozenset(
    {"description", "description_source", "description_truncated", "description_length"}
)

# 2026-10: CISA's SSVC decision points, which only NVD's record supplies (``nvd_collector.cisa_ssvc``):
# the record's key -> (node property, allowed values; None = a bounded string).
_NVD_SSVC_PROPERTIES: Dict[str, Tuple[str, Optional[FrozenSet[str]]]] = {
    "exploitation": ("ssvc_exploitation", frozenset({"none", "poc", "active"})),
    "automatable": ("ssvc_automatable", frozenset({"yes", "no"})),
    "technical_impact": ("ssvc_technical_impact", frozenset({"partial", "total"})),
    "version": ("ssvc_version", None),
    "timestamp": ("ssvc_timestamp", None),
}


def _nvd_ssvc_values(ssvc: Any) -> Dict[str, Optional[str]]:
    """The SSVC node properties of an NVD record's ``ssvc`` (validated; None removes a property).

    MISP is an input boundary, so a value outside the allowed set, a non-string or an overlong
    string is dropped. Without any decision point the record has no SSVC and every property is None.
    """
    values: Dict[str, Optional[str]] = {prop: None for prop, _ in _NVD_SSVC_PROPERTIES.values()}
    if not isinstance(ssvc, dict):
        return values
    for key, (prop, allowed) in _NVD_SSVC_PROPERTIES.items():
        value = ssvc.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 64:
            continue
        value = value.strip().lower() if allowed is not None else value.strip()
        if allowed is None or value in allowed:
            values[prop] = value
    if not any(values[_NVD_SSVC_PROPERTIES[k][0]] for k in ("exploitation", "automatable", "technical_impact")):
        return {prop: None for prop in values}
    return values


def clamp_confidence_score(value: Any) -> Optional[float]:
    """PR-N14 (pre-baseline audit Fix #2, 2026-04-21): clamp
    confidence_score to [0.0, 1.0] + reject non-finite.

    Pre-PR-N14, the max-wins CASE in every ``_upsert_sourced_relationship``
    and batched UNWIND happily accepted ``$confidence = inf`` from a
    compromised feed and pinned ``r.confidence_score = Infinity``
    forever, corrupting every query that sorts or filters on
    confidence.

    Returns None for unparseable / non-finite / out-of-range so callers
    can fall back to the documented default (0.5 at most sites).
    """
    import math

    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    if f < 0.0 or f > 1.0:
        return None
    return f


def _clamp_confidence_with_log(raw: Any, label: str, source_id: str, default: float = 0.5) -> float:
    """PR-N14 follow-up (cursor-bugbot 2026-04-21 Medium):
    single evaluation of ``clamp_confidence_score`` + WARN-on-reject,
    so the batch path in ``merge_indicators_batch`` doesn't (a) call the clamp twice per
    row in the hot loop, and (b) silently swallow rejects — the
    single-item ``merge_node_with_source`` path emits a WARN and the
    batch paths MUST emit the same signal so operators can identify
    the offending feed uniformly.

    Returns ``clamped`` on success, ``default`` (0.5) on reject.
    Never returns None — callers use the return value as a Cypher
    param.
    """
    if raw is None:
        return default
    clamped = clamp_confidence_score(raw)
    if clamped is None:
        logger.warning(
            "confidence_score rejected by clamp for %s/%s (claimed=%r) — falling back to %.2f. Compromised feed?",
            label,
            source_id,
            raw,
            default,
        )
        return default
    return clamped


def normalize_cve_id_for_graph(value: Any) -> Optional[str]:
    """
    Return a canonical CVE id string for graph keys/relationships, or None if unknown.

    Never returns blank/whitespace — callers must not MERGE or link on null/empty data.
    """
    s = nonempty_graph_string(value)
    return s.upper() if s else None


def resolve_vulnerability_cve_id(item: Dict[str, Any]) -> Optional[str]:
    """
    Resolve CVE identifier for CVE MERGE keys and cross-item relationships.

    MISP vulnerability attributes often carry the CVE only in ``value``; some ingestion
    paths omit ``cve_id``. Returns an uppercase string (e.g. CVE-2025-32432) or None.
    """
    cid = normalize_cve_id_for_graph(item.get("cve_id"))
    if cid:
        return cid
    if item.get("type") == "vulnerability":
        return normalize_cve_id_for_graph(item.get("value"))
    return None


# Source definitions, derived from ``src/source_registry.py``: one entry per registered source,
# keyed by its canonical id. ``ensure_sources`` creates one ``Source`` node per entry. The
# ``SOURCED_FROM`` writers (``_upsert_sourced_relationship``, ``merge_indicators_batch``,
# ``link_to_source``) MATCH the ``Source`` node and never create
# it, so each resolves the id it is given with ``source_registry.canonical_source_id`` first: an
# alias (``otx``, ``cisa``, ``feodo``, ``sslbl``, ...) writes to the canonical node, and an id the
# registry does not know matches no node (the batch writers refuse it).
SOURCES = source_registry.to_neo4j_sources_dict()


def _canonical_source_list(names: Any) -> List[str]:
    """A node's ``source`` list as the writers store it: each name resolved with
    ``source_registry.canonical_source_id`` (a variant to its canonical id; a name the registry does
    not know lowercased and stripped, as in ``r.sources``), blanks dropped, duplicates removed in
    order. A single string counts as a one-item list. The REST ``source`` filter resolves its value
    the same way, so ``otx`` finds the nodes whose list holds ``alienvault_otx``."""
    if isinstance(names, str):
        names = [names]
    out: List[str] = []
    for name in names or ():
        sid = source_registry.canonical_source_id(name)
        if sid and sid not in out:
            out.append(sid)
    return out


# 2026-11-28: the keys of an Indicator sync item that never go into its SOURCED_FROM edge's ``raw_data``: the
# node key and the tag, the list-source facts the batch writes as properties (``feed_facts``) and the ThreatFox
# record ids, which reach ``source_refs``; 2026-11-29: the item's F level (``link_tlp.F_TLP_KEY``), which is the edge's
# ``tlp``.
_INDICATOR_RAW_DATA_EXCLUDED = (
    "indicator_type",
    "value",
    "tag",
    "feed_facts",
    "file_facts",
    "ioc_ids",
    link_tlp.F_TLP_KEY,
    # 2026-12-19 (S1b): the item's records, which the edge holds as its record entries
    "records",
    # 2026-12-19 (S1b): the facts of its tag rows, which the edge holds as its facts
    "facts",
)

# 2026-12-19 (S1b, build spec 0.2.2): the record entries of an Indicator batch row (``item``): their ``SET`` item, and
# the end of the statement (the strip from the node's other item edges, and the bound check of the written lists).
_INDICATOR_RECORD_ENTRIES_ITEM = _record_tlps_item("r", "item.recs", "item.rec_prefixes")
_INDICATOR_LINK_FACTS_ITEM = _link_facts_item("r", "item.facts", "item.fact_prefixes")
_INDICATOR_RECORD_ENTRIES_END = _strip_other_edges(
    "n", "r", "item.rec_prefixes", "item.fact_prefixes", ", item"
) + _link_input_sizes_return("r")


def _feed_fact_name(prop: str) -> str:
    if not _PROP_NAME_RE.match(prop):
        raise ValueError(f"feed fact property name {prop!r} is not a Cypher identifier")
    return prop


def _feed_fact_node_items(source_id: str) -> str:
    """``SET`` items of the file facts of ``source_id`` (``feed_facts``, place ``node``), each set when the row
    carries it: ``n.<p> = CASE WHEN item.file_facts.<p> IS NULL THEN n.<p> ELSE item.file_facts.<p> END``, each
    followed by a comma (empty for a source without file facts)."""
    items = []
    for fact in feed_facts.facts_for(source_id, feed_facts.PLACE_NODE):
        p = _feed_fact_name(fact.prop)
        items.append(f"n.{p} = CASE WHEN item.file_facts.{p} IS NULL THEN n.{p} ELSE item.file_facts.{p} END,\n")
    return "".join(items)


def _feed_fact_edge_items(source_id: str) -> str:
    """``SET`` items of the static and list facts of ``source_id`` on its ``SOURCED_FROM`` edge ``r``, each led
    by a comma (empty without any): set_when_present keeps the stored value when the row has none;
    union_when_present adds the row's entries to the stored list (no cap on the union of several copies,
    each copy holds at most its fact's cap)."""
    items = []
    for fact in feed_facts.facts_for(source_id, feed_facts.PLACE_EDGE):
        p = _feed_fact_name(fact.prop)
        if fact.rule == feed_facts.RULE_SET_WHEN_PRESENT:
            items.append(f"r.{p} = CASE WHEN item.feed_facts.{p} IS NULL THEN r.{p} ELSE item.feed_facts.{p} END")
        elif fact.rule == feed_facts.RULE_UNION_WHEN_PRESENT:
            union = _dedup_concat_clause(f"r.{p}", f"item.feed_facts.{p}")
            items.append(f"r.{p} = CASE WHEN item.feed_facts.{p} IS NULL THEN r.{p} ELSE {union} END")
    return "".join(f",\n    {item}" for item in items)


def _feed_fact_time_variant_clauses(source_id: str) -> str:
    """The time-variant group of ``source_id`` on its ``SOURCED_FROM`` edge (empty for a source without one).

    One decision per row, in a ``WITH`` before any value of the group is written (nested CASE: Cypher's
    AND / OR do not short-circuit): a dated row whose date (``feed_facts.VALUES_AS_OF``) is newer than or equal
    to the edge's, or any dated row on an undated edge, replaces the whole group (a fact the row lacks is
    removed); an undated row (a copy written before the writer dated its values) fills an undated edge per fact;
    else the edge keeps its group. Then the node takes the edge's value of each fact in
    ``feed_facts.NODE_FOLLOWS_EDGE``. Neo4j takes every row's decision against the edge as stored before the
    statement (an Eager between the decision and its writes), so the batch sends its rows in date order
    (``_time_variant_row_order``)."""
    group = feed_facts.time_variant_props(source_id)
    if not group:
        return ""
    dated = feed_facts.VALUES_AS_OF
    decision = (
        "WITH n, r, item, CASE\n"
        f"    WHEN item.feed_facts.{dated} IS NULL THEN CASE WHEN r.{dated} IS NULL THEN 'fill' ELSE 'keep' END\n"
        f"    WHEN r.{dated} IS NULL THEN 'replace'\n"
        f"    WHEN datetime(item.feed_facts.{dated}) >= r.{dated} THEN 'replace'\n"
        "    ELSE 'keep' END AS _tv"
    )
    items = []
    for prop in group:
        p = _feed_fact_name(prop)
        if p == dated:
            continue
        items.append(
            f"r.{p} = CASE _tv WHEN 'replace' THEN item.feed_facts.{p} "
            f"WHEN 'fill' THEN coalesce(r.{p}, item.feed_facts.{p}) ELSE r.{p} END"
        )
    items.append(f"r.{dated} = CASE _tv WHEN 'replace' THEN datetime(item.feed_facts.{dated}) ELSE r.{dated} END")
    clauses = decision + "\nSET " + ",\n    ".join(items)
    follows = [_feed_fact_name(p) for p in feed_facts.NODE_FOLLOWS_EDGE if p in group]
    if follows:
        clauses += "\nSET " + ", ".join(f"n.{p} = r.{p}" for p in follows)
    return clauses


def _time_variant_row_order(row: Dict[str, Any]) -> Tuple[int, str]:
    """Sort key of a batch row of a source with a time-variant group (2026-11-28): undated rows first, then the
    dated ones by ``values_as_of`` (UTC ISO strings to the second, ``feed_facts.parse``), so two rows of one edge
    in one statement (an ``ip-src`` and an ``ip-dst`` copy, URLs whose host differs only in case) end as if written
    one after the other in that order: the newest dated group wins and an undated row fills only an undated edge,
    whatever their order in the event. The sort is stable, so rows of one date keep their order."""
    dated = (row.get("feed_facts") or {}).get(feed_facts.VALUES_AS_OF)
    return (0, "") if dated is None else (1, str(dated))


# PR-N15 (2026-04-21 pre-baseline audit Fix #1): Neo4j error codes that
# the server reports as TransientError OR as DatabaseError-wrapped
# transient conditions. The driver classifies most `Neo.TransientError.*`
# into the ``neo4j_exceptions.TransientError`` Python class, BUT some
# deadlock / lock-acquisition scenarios surface as
# ``neo4j_exceptions.DatabaseError`` with a Neo.TransientError.* code,
# because the server wraps the transient error into
# ``Neo.DatabaseError.Statement.ExecutionFailed``.
#
# Pre-PR-N15, every ``DatabaseError`` was treated as terminal (returned
# ``[]`` in ``run()``; counted as error_count in merge batches). Those
# write paths silently dropped rows on every Neo4j GC pause >5s or
# concurrent writer deadlock. Post-PR-N15 the decorator below matches
# on ``.code`` substrings so the retry path catches them.
#
# Reference: https://neo4j.com/docs/status-codes/current/errors/
_RETRYABLE_NEO4J_CODE_SUBSTRINGS = (
    "Neo.TransientError",  # Any transient — lock timeout, deadlock, memory pool exhausted
    "Neo.ClientError.Transaction.DeadlockDetected",  # Some drivers surface as ClientError
    "Transaction.LockClientStopped",
    "Transaction.LockAcquisitionTimeout",
    "Transaction.Terminated",
    "General.DatabaseUnavailable",
    "Cluster.NotALeader",
)


def _is_retryable_neo4j_error(exc: BaseException) -> bool:
    """PR-N15 Fix #1: classify a Neo4j exception as retryable or
    terminal by inspecting its ``.code`` attribute.

    Returns True for retryable conditions (deadlocks, lock-acquisition
    timeouts, cluster failover, temporary memory exhaustion). False
    for truly terminal errors (schema / constraint / syntax).

    Used by the retry decorator AND by the merge-batch exception
    handlers — same classification both places so the retry decision
    is consistent across layers.
    """
    # Transient classes are always retryable.
    if isinstance(exc, (neo4j_exceptions.ServiceUnavailable, neo4j_exceptions.TransientError)):
        return True
    if isinstance(exc, (ConnectionError, TimeoutError)):
        return True
    # DatabaseError / ClientError subclasses: inspect the .code attribute.
    code = getattr(exc, "code", None) or ""
    if not code:
        return False
    for marker in _RETRYABLE_NEO4J_CODE_SUBSTRINGS:
        if marker in code:
            return True
    return False


def retry_with_backoff(max_retries: int = MAX_RETRIES, base_delay: float = RETRY_DELAY_BASE):
    """Decorator for retry logic with exponential backoff.

    PR-N15 (2026-04-21 pre-baseline audit Fix #1): also retries
    ``DatabaseError``-wrapped transient errors via the
    ``_is_retryable_neo4j_error`` classifier. Pre-PR-N15 a
    ``Neo.DatabaseError.Statement.ExecutionFailed`` wrapping a deadlock
    hit the generic ``except Exception`` and re-raised as terminal —
    no retry, caller saw a failure it should have retried.

    TODO (post-baseline, tracked in the 7-agent audit's "execute_write
    migration" item): every write path in this module uses the
    auto-commit ``session.run`` API. Neo4j's official Python driver
    recommends the ``session.execute_write`` managed-transaction API
    for mutating queries — it provides AUTOMATIC retry on transient
    errors + atomic rollback on mid-statement failure. This decorator
    partially closes the gap (retry) but does NOT give atomicity —
    an exception mid-UNWIND can commit partial state. Full migration
    is ~40 call sites; deferred
    pending post-baseline stability validation. Not a baseline
    blocker because the batched paths (``merge_indicators_batch``,
    ``_execute_batch_with_retry``,
    ``_run_rows``) now retry and PR-N9 B6 + PR-N15 permanent-failure
    counter detect silent-write failures. But for max safety the
    ``execute_write`` migration should land in a post-baseline PR.
    """

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            last_exception = None
            for attempt in range(max_retries + 1):  # +1: first attempt + max_retries retries (matches collector_utils)
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    # PR-N15: classify retryable vs terminal uniformly
                    # via ``_is_retryable_neo4j_error``. Covers
                    # ServiceUnavailable / TransientError / ConnectionError /
                    # TimeoutError (pre-PR-N15 behaviour) AND
                    # DatabaseError-wrapped transient errors via .code
                    # inspection (new in PR-N15).
                    if _is_retryable_neo4j_error(e):
                        last_exception = e
                        if attempt >= max_retries:
                            break  # exhausted all retries
                        delay = base_delay * (2**attempt)
                        code = getattr(e, "code", "")
                        logger.warning(
                            f"{func.__name__} failed (attempt {attempt + 1}/{max_retries + 1}): "
                            f"{type(e).__name__}{f' [{code}]' if code else ''}: {e}. "
                            f"Retrying in {delay}s..."
                        )
                        time.sleep(delay)
                        continue
                    # Non-retryable.
                    logger.error(f"{func.__name__} failed with non-retryable error: {type(e).__name__}: {e}")
                    raise

            logger.error(f"{func.__name__} failed after {max_retries + 1} attempts")
            raise last_exception

        return wrapper

    return decorator


# 2026-10: names a CVSS payload entry cannot have (``run_misp_to_neo4j._meta_cvss_payload`` drops them).
# ``Neo4jClient._merge_cvss_node`` sets the sub-node's identity and bookkeeping itself, passes its own
# statement parameters beside the payload's, and gives ``session.run`` its query, parameters and timeout,
# so such an entry replaced the sub-node's ``uuid`` or made the write fail. No collector writes one.
# 2026-11: ``self`` too, the first argument of ``_TimeoutSession.run``: ``merge_cve`` failed on it, while the
# batched write (``merge_cves_batch``), which nests the payload in its rows, wrote it.
CVSS_PAYLOAD_RESERVED_NAMES = frozenset(
    {
        "self",
        "cve_id",
        "uuid",
        "tag",
        "last_updated",
        "edgeguard_managed",
        "edgeguard_enriched",
        "created",
        "cve_uuid",
        "cvss_uuid",
        "feed",
        "misp_event_id",
        "query",
        "parameters",
        "timeout",
        # 2026-11-28: who scored the payload travels beside it (``_cvss_scorer_items``), never inside it.
        "scored_by",
        "score_type",
    }
)


def _cvss_legacy_sources_cypher(node: str) -> str:
    """2026-10: the feeds a ``HAS_CVSS_*`` edge without ``sources`` (written before relationship
    provenance) counts as asserted by: the CVSS sub-node's ``tag``, the feed that first wrote it, named as
    ``Neo4jClient._merge_cvss_node`` names a feed (``default``, the tag of an item without one, is
    ``misp``); none when the sub-node has no tag. ``_merge_cvss_node`` reads it in its NVD guard and seeds
    such an edge's ``sources`` with it before adding its own feed, so a later write still sees that feed."""
    return (
        f"CASE WHEN {node}.tag IS NULL OR {node}.tag = '' THEN [] "
        f"WHEN {node}.tag = 'default' THEN ['misp'] ELSE [{node}.tag] END"
    )


def _statement_param(name: str) -> str:
    """A statement parameter (``$name``): how a single-item write reads a value in the statement
    builders shared with ``Neo4jClient.merge_cves_batch`` (2026-11)."""
    return f"${name}"


def _batch_row_param(name: str) -> str:
    """A field of the UNWIND row (``row.name``): how ``Neo4jClient.merge_cves_batch`` reads a value in the
    statement builders it shares with the single-item writes (2026-11)."""
    return f"row.{name}"


def _sourced_from_upsert_clauses(p: Callable[[str], str], *, refresh_raw_data: bool) -> str:
    """The ``MERGE`` of the ``SOURCED_FROM`` edge ``r`` from ``n`` to ``s`` and its ``SET`` items, reading
    each value through ``p`` (``_statement_param`` or ``_batch_row_param``): the statement of
    ``Neo4jClient._upsert_sourced_relationship`` after its two ``MATCH`` clauses, and of the batched CVE
    write (``merge_cves_batch``, 2026-11), so the two cannot differ. ``refresh_raw_data`` appends the
    replacement of ``r.raw_data``; the caller may append further items after a comma, then ends the statement with
    ``_strip_other_item_edges`` and ``_link_input_sizes_return``. ``tlp`` is the item's F level
    (``_sourced_tlp_param``; 2026-11-29).

    2026-12-19 (S1b, build spec 0.2.2): the row's record entries (``recs``) replace the entries of the records it
    writes (``rec_prefixes``) in ``r.record_tlps``, in a ``SET`` clause of its own (``_record_tlps_item``); then the
    edge's events, refs, zones and ``tlp`` are computed from its entries (``_sourced_value_items``), so ``tlp`` may
    loosen and the lists shrink when a record drops a value. An edge without entries keeps the rule it had."""
    first, last = p("source_reported_first_at"), p("source_reported_last_at")
    clauses = f"""MERGE (n)-[r:SOURCED_FROM]->(s)
        ON CREATE SET r.imported_at = datetime(),
            r.raw_data = {p("raw_data")},
            r.src_uuid = {p("src_uuid")},
            r.trg_uuid = {p("trg_uuid")},
            r.source_reported_first_at = CASE WHEN {first} IS NULL THEN NULL ELSE datetime({first}) END,
            r.source_reported_last_at = CASE WHEN {last} IS NULL THEN NULL ELSE datetime({last}) END
        SET {_record_tlps_item("r", p("recs"), p("rec_prefixes"))}
        SET {_link_facts_item("r", p("facts"), p("fact_prefixes"))}
        SET r.confidence = {p("confidence")},
            r.source = {p("source_id")},
            {_sourced_value_items("r", p("misp_event_id"), p("source_refs"), p("zones"), p("stated_zones"), p("stated_refs"), p("tlp"))},
            r.updated_at = datetime(),
            r.edgeguard_managed = true,
            r.src_uuid = coalesce(r.src_uuid, {p("src_uuid")}),
            r.trg_uuid = coalesce(r.trg_uuid, {p("trg_uuid")}),
            // PR (S5) (Red Team v2 M3 + Bug Hunter v2 #10):
            // use NESTED CASE rather than ``AND``-combined predicate.
            // Cypher's AND is a value operator, not short-circuit
            // control flow — so ``$X IS NOT NULL AND datetime($X) < r.X``
            // may evaluate ``datetime(NULL)`` (which returns NULL and
            // makes the AND falsy, so behavior is correct today —
            // but it's working by accident). Nested CASE makes the
            // short-circuit explicit and survives future Cypher
            // parser / optimizer changes.
            r.source_reported_first_at = CASE
                WHEN {first} IS NULL THEN r.source_reported_first_at
                WHEN r.source_reported_first_at IS NULL THEN datetime({first})
                WHEN datetime({first}) < r.source_reported_first_at
                    THEN datetime({first})
                ELSE r.source_reported_first_at
            END,
            r.source_reported_last_at = CASE
                WHEN {last} IS NULL THEN r.source_reported_last_at
                WHEN r.source_reported_last_at IS NULL THEN datetime({last})
                WHEN datetime({last}) > r.source_reported_last_at
                    THEN datetime({last})
                ELSE r.source_reported_last_at
            END"""
    if refresh_raw_data:
        clauses += f""",
            r.raw_data = {p("raw_data")}"""
    return clauses


def _cvss_sub_node_statement(
    label: str, rel_type: str, set_items: str, p: Callable[[str], str], *, carry: str = ""
) -> str:
    """The statement of one CVSS sub-node write (``Neo4jClient._merge_cvss_node``; 2026-11 also the batched
    CVE write, ``merge_cves_batch``): the sub-node ``label`` of the CVE, its payload ``set_items`` (the
    caller's, for the payload it has) and both ``rel_type`` edges, each value read through ``p``. ``carry``
    names further variables the ``WITH`` clauses keep (``", row"`` in an UNWIND batch)."""
    _validate_label(label)
    _validate_rel_type(rel_type)
    feed, misp_event_id = p("feed"), p("misp_event_id")
    cve_uuid, cvss_uuid = p("cve_uuid"), p("cvss_uuid")
    return f"""
            MATCH (cve:CVE {{cve_id: {p("cve_id")}}})
            MERGE (n:{label} {{cve_id: {p("cve_id")}}})
            ON CREATE SET n.uuid = {cvss_uuid}, n.edgeguard_managed = true
            ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
            WITH cve, n{carry}, {_cvss_legacy_sources_cypher("n")} AS legacy_sources
            WITH cve, n{carry}, legacy_sources, ({feed} <> 'nvd' AND EXISTS {{
                MATCH (cve)-[x:{rel_type}]->(n) WHERE 'nvd' IN coalesce(x.sources, legacy_sources)
            }}) AS nvd_owned
            SET {set_items},
                n.tag = coalesce(n.tag, {p("tag")}),
                n.last_updated = datetime(),
                n.uuid = coalesce(n.uuid, {cvss_uuid})
            MERGE (cve)-[r1:{rel_type}]->(n)
                ON CREATE SET r1.src_uuid = {cve_uuid}, r1.trg_uuid = {cvss_uuid}
                ON MATCH SET r1.sources = coalesce(r1.sources, legacy_sources)
            SET r1.src_uuid = coalesce(r1.src_uuid, {cve_uuid}),
                r1.trg_uuid = coalesce(r1.trg_uuid, {cvss_uuid}),
                r1.edgeguard_managed = true,
                r1.sources = {_dedup_concat_clause("r1.sources", f"[{feed}]")},
                r1.misp_event_ids = {_dedup_concat_optional_clause("r1.misp_event_ids", misp_event_id, require_nonempty_string=True)}
            MERGE (n)-[r2:{rel_type}]->(cve)
                ON CREATE SET r2.src_uuid = {cvss_uuid}, r2.trg_uuid = {cve_uuid}
                ON MATCH SET r2.sources = coalesce(r2.sources, legacy_sources)
            SET r2.src_uuid = coalesce(r2.src_uuid, {cvss_uuid}),
                r2.trg_uuid = coalesce(r2.trg_uuid, {cve_uuid}),
                r2.edgeguard_managed = true,
                r2.sources = {_dedup_concat_clause("r2.sources", f"[{feed}]")},
                r2.misp_event_ids = {_dedup_concat_optional_clause("r2.misp_event_ids", misp_event_id, require_nonempty_string=True)}
            """


def _cvss_payload_item(prop: str, value: str, *, may_be_absent: bool = False) -> str:
    """The ``SET`` item of one CVSS payload property (``_merge_cvss_node``): set from ``value``, or only
    filled where the sub-node lacks it once NVD has asserted the sub-node (``nvd_owned``). With
    ``may_be_absent`` (a batch row whose payload lacks the property, 2026-11) a null ``value`` leaves the
    property as it is, as a single write leaves a property its payload does not have."""
    _validate_prop_name(prop)
    absent = f"WHEN {value} IS NULL THEN n.{prop} " if may_be_absent else ""
    return f"n.{prop} = CASE {absent}WHEN nvd_owned THEN {_set_if_absent_clause(f'n.{prop}', value)} ELSE {value} END"


def _nvd_owned_cve_statement(p: Callable[[str], str], *, carry: str = "") -> str:
    """The statement of ``Neo4jClient._replace_nvd_owned_cve_data`` (2026-11 also of the batched CVE
    write, ``merge_cves_batch``), each value read through ``p``; ``carry`` as for
    ``_cvss_sub_node_statement``."""
    set_clause = ", ".join(
        [f"c.{prop} = CASE WHEN nvd_only THEN {p(prop)} ELSE c.{prop} END" for prop in _NVD_OWNED_CVE_LISTS]
        # 2026-11-28: on a node only NVD names, the names of the record's CWE ids go with its ``cwe`` (B50).
        + [f"c.cwe_names = CASE WHEN nvd_only THEN {p('cwe_names')} ELSE c.cwe_names END"]
        + [f"c.{prop} = {p(prop)}" for prop, _ in _NVD_SSVC_PROPERTIES.values()]
        # 2026-11-28: the facts only NVD gives, set on any node, a null removing them (B51).
        + [f"c.{prop} = {p(prop)}" for prop in _NVD_ONLY_CVE_PROPS]
    )
    cve_id, absent = p("cve_id"), p("absent_rel_types")
    return f"""
        MATCH (c:CVE {{cve_id: {cve_id}}})
        WITH c{carry}, (c.edgeguard_managed = true AND coalesce(c.source, []) = ['nvd']) AS nvd_only
        SET {set_clause}
        WITH c{carry}
        OPTIONAL MATCH (c)-[r:HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2]->(s)
        WHERE type(r) IN {absent} AND s.cve_id = {cve_id} AND s.edgeguard_managed = true
          AND coalesce(r.sources, [s.tag]) = ['nvd']
        DETACH DELETE s
        WITH DISTINCT c{carry}
        OPTIONAL MATCH (c)-[r:HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2]-(s)
        WHERE type(r) IN {absent} AND s.cve_id = {cve_id}
          AND 'nvd' IN r.sources AND any(feed IN r.sources WHERE feed <> 'nvd')
        SET r.sources = [feed IN r.sources WHERE feed <> 'nvd'],
            r.misp_event_ids = [event IN r.misp_event_ids WHERE event <> {p("nvd_event_id")}]
        """


def _clean_string_list(value: Any) -> List[str]:
    """Every entry of a list but None and ``""`` as a string, in order (the form ``_cve_node_props`` writes a list
    in); ``[]`` for anything that is not a list."""
    return [str(x) for x in value if x is not None and str(x) != ""] if isinstance(value, list) else []


def _nvd_only_values(data: Dict) -> Dict[str, Any]:
    """The ``_NVD_ONLY_CVE_PROPS`` of NVD's record (2026-11-28) as the NVD statement's parameters: a list as strings
    (an empty one None, which removes the property), the analysis state as a string, and each ``_truncated`` flag
    the record's boolean when its list is present, else None. A flag the record does not know (None: an NVD copy
    written before 2026-11-07 that holds the collector's first 10 URLs) stays None, which removes the property; it
    never becomes false, which would claim the list is whole."""
    values: Dict[str, Any] = {}
    for prop in _NVD_ONLY_CVE_LISTS:
        values[prop] = _clean_string_list(data.get(prop)) or None
    status = data.get("nvd_vuln_status")
    values["nvd_vuln_status"] = status.strip() if isinstance(status, str) and status.strip() else None
    for flag, list_prop in _NVD_ONLY_FLAG_LISTS.items():
        present = values.get(list_prop) if list_prop in values else (_clean_string_list(data.get(list_prop)) or None)
        stated = data.get(flag)
        values[flag] = stated if present and isinstance(stated, bool) else None
    return values


def _kev_only_values(data: Dict) -> Dict[str, Any]:
    """The ``_KEV_ONLY_CVE_PROPS`` of KEV's record (2026-11-28) as the KEV statement's parameters: the texts, names and
    flag as strings (``""`` None), ``cisa_cwes`` as strings (an empty list None), each text's ``_truncated`` a
    boolean or None. A null removes the property."""
    values: Dict[str, Any] = {}
    for prop in ("cisa_short_description", "cisa_notes", "cisa_forensic_triage", "cisa_vendor_project", "cisa_product"):
        value = data.get(prop)
        values[prop] = value if isinstance(value, str) and value.strip() else None
    for prop in _KEV_ONLY_CVE_TEXTS:
        flag = data.get(f"{prop}_truncated")
        values[f"{prop}_truncated"] = flag if isinstance(flag, bool) else None
    values["cisa_cwes"] = _clean_string_list(data.get("cisa_cwes")) or None
    return values


def _kev_only_cve_statement(p: Callable[[str], str], *, carry: str = "") -> str:
    """The statement of ``Neo4jClient._replace_kev_only_cve_data`` and of the batched CVE write (2026-11-28): the
    ``_KEV_ONLY_CVE_PROPS`` from KEV's record on any CVE node, a null removing the property (B51). The marker
    ``AS kev_only`` names the statement; ``carry`` as for ``_cvss_sub_node_statement``."""
    set_clause = ",\n            ".join(f"c.{prop} = {p(prop)}" for prop in _KEV_ONLY_CVE_PROPS)
    return f"""
        MATCH (c:CVE {{cve_id: {p("cve_id")}}})
        WITH c{carry}, true AS kev_only
        SET {set_clause}
        """


def _cve_cwe_names_statement(p: Callable[[str], str], *, carry: str = "") -> str:
    """The statement that writes a record's CWE names where they name the node's ``cwe`` (2026-11-28, B50): the
    record's names (null: none) when the node's ``cwe``, after the record's node write, equals the record's
    ``cwe``, else the names stay. Whatever the order of the records, ``cwe_names`` names ``cwe``. Run for every
    record with a ``cwe`` (``Neo4jClient._replace_cve_cwe_names``; the batched write). The marker
    ``AS cwe_names_follow`` names the statement."""
    return f"""
        MATCH (c:CVE {{cve_id: {p("cve_id")}}})
        WITH c{carry}, true AS cwe_names_follow
        SET c.cwe_names = CASE WHEN c.cwe = {p("cwe")} THEN {p("cwe_names")} ELSE c.cwe_names END
        """


def _cwe_names_row(data: Dict, cve_id: str) -> Optional[Dict[str, Any]]:
    """The parameters of ``_cve_cwe_names_statement`` for a record (``cve_id``, its ``cwe`` as the node write writes
    it, its ``cwe_names``), or None for a record without a ``cwe``."""
    cwe = _clean_string_list(data.get("cwe"))
    if not cwe:
        return None
    return {"cve_id": cve_id, "cwe": cwe, "cwe_names": _clean_string_list(data.get("cwe_names")) or None}


def _cvss_scorer_values(scorer: Any) -> Dict[str, Optional[str]]:
    """``scored_by`` (at most 128 characters) and ``score_type`` (at most 32) of a CVSS payload's scorer
    (``cvss_scorers``, 2026-11-28, B56), each None when absent or malformed."""
    scorer = scorer if isinstance(scorer, dict) else {}
    out: Dict[str, Optional[str]] = {}
    for name, bound in (("scored_by", 128), ("score_type", 32)):
        value = scorer.get(name)
        out[name] = value.strip() if isinstance(value, str) and value.strip() and len(value.strip()) <= bound else None
    return out


def _cvss_scorer_items(scored_by: str, score_type: str) -> List[str]:
    """The ``SET`` items of a CVSS sub-node's scorer (2026-11-28, B56): set from the writing record, except on a
    sub-node NVD has asserted when another feed writes (``nvd_owned``), which keeps NVD's scorer. NVD's own write
    sets or clears it; another feed's write on a sub-node NVD has left clears it."""
    return [
        f"n.scored_by = CASE WHEN nvd_owned THEN n.scored_by ELSE {scored_by} END",
        f"n.score_type = CASE WHEN nvd_owned THEN n.score_type ELSE {score_type} END",
    ]


def _cve_sub_write_failed(exc: Exception, what: str) -> bool:
    """The error handling of ``merge_cve``'s sub-writes: the CVSS sub-nodes, the NVD-owned data and
    the CVE score (2026-10). A retryable error (``_is_retryable_neo4j_error``) is raised again, so the
    method's ``@retry_with_backoff`` retries it and raises it once the retries are spent, as for
    ``merge_node_with_source``; a terminal error is logged at ERROR and returned as False, which
    ``merge_cve`` returns, so the sync counts the CVE as an error. Until 2026-10 these writes logged
    every error at WARNING, retryable ones included, and the CVE counted as synced."""
    if _is_retryable_neo4j_error(exc):
        raise exc
    logger.error("%s (terminal): %s: %s", what, type(exc).__name__, exc)
    return False


def _alert_default_tlp() -> str:
    """TLP stamped on alert-created indicators: ``config.EDGEGUARD_DEFAULT_TLP`` (``white`` when
    config is unavailable, e.g. in a bare unit test)."""
    try:
        from config import EDGEGUARD_DEFAULT_TLP

        return str(EDGEGUARD_DEFAULT_TLP or "white")
    except Exception:  # noqa: BLE001 - never let a config import problem break an alert write
        return "white"


def _row_link_tlp(value: Any) -> str:
    """The level of a link row (2026-11-29, ``link_tlp``): a row without one is at the deployment default
    (``EDGEGUARD_DEFAULT_TLP``, the level an attribute without a ``tlp:`` tag gets); a value of no known level
    counts as amber."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return link_tlp.level_of(_alert_default_tlp())
    return link_tlp.level_of(value)


def _sourced_tlp_param(value: Any) -> Optional[str]:
    """The item level a ``SOURCED_FROM`` edge takes (2026-11-29): None leaves ``r.tlp`` as it is; a value of no
    known level counts as amber."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return link_tlp.level_of(value)


# 2026-10 shared-database contract. ``edgeguard_managed = true`` means EdgeGuard CREATED the
# node, so every node MERGE stamps it on the create path only. When EdgeGuard writes onto a node
# another system created first (ResilMesh topology, a CRUSOE scanner's CVE), the
# MATCH path stamps ``edgeguard_enriched = true`` instead. ``clear_edgeguard_managed`` deletes the
# first set and never the second; the REST / GraphQL / STIX readers expose both. The clause is
# spliced literally into each query (same convention as ``indicator_aging``); this helper is
# the single definition the tests compare every splice against.
def _enriched_on_match_clause(var: str) -> str:
    """``ON MATCH`` sub-clause marking a node EdgeGuard wrote to but did not create."""
    return (
        f"ON MATCH SET {var}.edgeguard_enriched = CASE WHEN {var}.edgeguard_managed = true "
        f"THEN {var}.edgeguard_enriched ELSE true END"
    )


# UNIQUE constraints EdgeGuard deliberately does NOT declare (2026-10, shared-database contract).
# These labels belong to the ResilMesh / CRUSOE data model and their natural keys recur
# legitimately there (the same SoftwareVersion.version per product, the same NetworkService
# port/protocol per host, …); CRUSOE's own client refuses a UNIQUE on SoftwareVersion.version.
# A constraint created by EdgeGuard made the partner's scanner writes fail with
# ConstraintValidationFailed. ``node_identity._NATURAL_KEYS`` keeps an entry for each;
# ``create_constraints`` drops any instance an older EdgeGuard build created. EdgeGuard's own
# writers of the six labels (``merge_device`` and the others) have no caller in the pipeline.
# 2026-11-28: ``Vulnerability`` is the ResilMesh scanner finding. A scanner reports the same CVE on
# several hosts or software versions, each a finding of its own, so ``cve_id`` recurs; ResilMesh
# sets and declares the key of its findings. EdgeGuard writes no finding and indexes ``cve_id``
# (``vulnerability_cve``); its old key ``vulnerability_key`` is dropped by shape
# (``constraint_shapes.OBSOLETE_CONSTRAINT_SHAPES``).
SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT = frozenset(
    {"Device", "NetworkService", "SoftwareVersion", "Application", "Role", "User", "Vulnerability"}
)


def _normalise_zone_list(value: Any) -> List[str]:
    """``Alert.zone`` is a list of EdgeGuard zone names, like every other ``zone`` property.

    Accepts the scalar NATS form, lower-cases and strips each entry, keeps only names in
    ``config.VALID_ZONES`` (a partner's unknown or mis-cased sector strings are logged and
    dropped, never stored) and falls back to ``["global"]`` so an alert never lacks a zone.
    """
    from config import VALID_ZONES  # local import: config needs the runtime environment

    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = []
    cleaned: List[str] = []
    unknown: List[str] = []
    for raw in items:
        if not isinstance(raw, str) or not raw.strip():
            continue
        name = raw.strip().lower()
        if name not in VALID_ZONES:
            unknown.append(name)
        elif name not in cleaned:
            cleaned.append(name)
    if unknown:
        # Partner-supplied strings: strip line breaks before logging (log injection) and log at
        # DEBUG, as the project rule for zone parameters requires.
        shown = ", ".join(sorted(set(unknown)))[:200].replace("\n", " ").replace("\r", " ")
        logger.debug("Alert zone(s) outside EdgeGuard's vocabulary dropped: %s", shown)
    return cleaned or ["global"]


# 2026-10-16: lifecycle writes by label (``indicator_aging``). Before, every node write reactivated
# a decay-retired node (``active = true``, ``retired_at`` / ``retired_by`` cleared,
# ``last_decayed_tier = null``) whatever its label and restored a decayed confidence by max-wins, so
# a full sync undid the decay. Now only an Indicator ages: its writes record the report
# (``indicator_aging.node_report_items``), then apply the one rule in a SET clause of its own
# (``indicator_aging.aging_set_clause``) at the database's current time, lifted to the node's
# ``aging_evaluated_at`` when that is later; it reactivates a node only when a newer report moves its
# basis. The batch and single-item writes read the node for the rule after a clause that set its
# properties, under the node's write lock; the alert path applies the rule in a second statement of
# its transaction (``create_indicator_from_alert``). Every other label is set ``active = true`` when
# EdgeGuard creates it (``_create_active``) and gets no ``active``, ``retired_*`` or decay property
# when EdgeGuard matches it, so a node another system created (CASM CVE / CVSS, ISIM assets) never
# receives an EdgeGuard lifecycle property and a manual decommission is never touched.
def _create_active(var: str) -> str:
    """``ON CREATE`` item of a node that does not age: active from its creation, never changed by a
    later EdgeGuard write."""
    return f"{var}.active = true"


# --------------------------------------------------------------------------- #
# Batched CVE writes (2026-11, ``Neo4jClient.merge_cves_batch``)
# --------------------------------------------------------------------------- #
#
# ``merge_cve`` writes one CVE in five to nine auto-commit statements (the node with a read before it, its
# ``SOURCED_FROM`` edge, each CVSS sub-node, NVD's data, the score). Written that way, NVD CVEs were synced at
# about 8 per second in the 7-day baseline of 2026-11-01 on the test instance (about 35 per second on a local
# Neo4j), which put the full sync of a 730-day MISP (about 151,000 NVD CVEs) at about 5.7 h against the 6 h
# limit of ``full_neo4j_sync``; the duration of that full sync with the batch is to be measured on the next
# 730-day run. The batch runs the same writes for up to ``CVE_BATCH_SIZE`` CVEs as one UNWIND statement
# each, in one transaction. Each row gives the statement the values ``merge_cve`` gives its statements, so a
# CVE ends up as ``merge_cve`` leaves it; the SOURCED_FROM, CVSS, NVD-data and score statements are built by
# the builders above that ``merge_cve``'s helpers use. A batch holds each CVE at most once, so its rows touch
# different nodes and their order within it does not matter; a record whose CVE the batch already holds
# starts the next batch. A batch whose transaction fails is written one CVE at a time by ``merge_cve``
# ([CVE-BATCH-FALLBACK], ``edgeguard_neo4j_cve_batch_fallback_total``), at the per-CVE rate.

# 2026-11: CVEs per batched write (one transaction). The sync passes at most a chunk's CVEs
# (``EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE``, 500 by default).
CVE_BATCH_SIZE = 500

_CVE_BATCH_AUDIT_QUERY = """
UNWIND $cve_ids AS cve_id
MATCH (n:CVE {cve_id: cve_id})
RETURN cve_id, n.confidence_score AS existing_confidence, n.source AS existing_source,
       n.retired_at AS retired_at, n.retired_by AS retired_by
"""


def _cve_batch_node_prop_item(prop: str) -> str:
    """The ``SET`` item of one ``_CVE_NODE_PROPS`` property in the batched CVE node write: the row sets it
    (``set_props``, ``extra_props`` of a single write), fills it where the node has none (``fill_props``)
    or, carrying neither, leaves it as it is (a single write has no clause for it)."""
    _validate_prop_name(prop)
    fill = _set_if_absent_clause(f"n.{prop}", f"row.fill_props.{prop}")
    return (
        f"n.{prop} = CASE WHEN row.set_props.{prop} IS NOT NULL THEN row.set_props.{prop} "
        f"WHEN row.fill_props.{prop} IS NOT NULL THEN {fill} ELSE n.{prop} END"
    )


# The node write of ``merge_node_with_source`` for a CVE (not an Indicator: no aging, ``active`` on
# create, max-wins confidence), with ``merge_cve``'s properties per row.
_CVE_BATCH_NODE_QUERY = f"""
UNWIND $rows AS row
MERGE (n:CVE {{cve_id: row.cve_id}})
ON CREATE SET n.first_imported_at = datetime(),
              n.uuid = row.node_uuid,
              n.edgeguard_managed = true,
              {_create_active("n")}
ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
SET n.confidence_score = CASE
        WHEN n.confidence_score IS NULL OR row.confidence > n.confidence_score
        THEN row.confidence
        ELSE n.confidence_score END,
    n.source = {_dedup_concat_clause("n.source", "row.source_array")},
    {_zone_override_global_clause("n", "row.zone")},
    n.tags = {_dedup_concat_clause("n.tags", "row.tag_array")},
    n.tag = coalesce(n.tag, row.tag_value),
    n.last_updated = datetime(),
    n.last_imported_from = row.source_id,
    n.uuid = coalesce(n.uuid, row.node_uuid),
    n.misp_event_ids = CASE WHEN row.misp_event_id IS NULL THEN n.misp_event_ids
        ELSE {_dedup_concat_clause("n.misp_event_ids", "[row.misp_event_id]")} END,
    n.misp_attribute_ids = CASE WHEN row.misp_attribute_id IS NULL THEN n.misp_attribute_ids
        ELSE {_dedup_concat_clause("n.misp_attribute_ids", "[row.misp_attribute_id]")} END,
    {",\n    ".join(_cve_batch_node_prop_item(prop) for prop in _CVE_NODE_PROPS)},
    n.tlp = CASE WHEN row.tlp IS NULL THEN n.tlp ELSE {_tlp_most_restrictive_clause("n.tlp", "row.tlp")} END
{CVE_DESCRIPTIONS.set_cypher("n", "n, row", "row.description", "row.description_source", "row.description_rank", "row.description_truncated", "row.description_length")}
"""


def _cve_batch_sourced_from_query(refresh_raw_data: bool) -> str:
    """The ``SOURCED_FROM`` write of ``_upsert_sourced_relationship`` for a batch of CVEs (2026-12-19, S1b: with the
    strip of the rows' records from the node's other item edges and the bound check of its lists)."""
    return f"""
UNWIND $rows AS row
MATCH (n:CVE)
WHERE n.cve_id = row.cve_id
MATCH (s:Source {{source_id: row.source_id}})
{_sourced_from_upsert_clauses(_batch_row_param, refresh_raw_data=refresh_raw_data)}""" + (
        _strip_other_edges("n", "r", "row.rec_prefixes", "row.fact_prefixes", ", row") + _link_input_sizes_return("r")
    )


def _cve_batch_cvss_query(label: str, rel_type: str, rows: Sequence[Dict[str, Any]]) -> str:
    """The ``_merge_cvss_node`` write of one CVSS version for a batch of CVEs. A row's payload
    (``row.cvss``) may lack a property another row has: it then leaves it as it is, and a row without any
    payload property sets ``n.created`` as a single write does."""
    props = sorted({prop for row in rows for prop in row["cvss"]})
    items = [_cvss_payload_item(prop, f"row.cvss.{prop}", may_be_absent=True) for prop in props]
    if any(not row["cvss"] for row in rows):
        items.append("n.created = CASE WHEN size(keys(row.cvss)) = 0 THEN true ELSE n.created END")
    # 2026-11-28: the scorer beside the payload, in every row (B56).
    items += _cvss_scorer_items("row.scored_by", "row.score_type")
    return "UNWIND $rows AS row" + _cvss_sub_node_statement(
        label, rel_type, ", ".join(items), _batch_row_param, carry=", row"
    )


_CVE_BATCH_NVD_OWNED_QUERY = "UNWIND $rows AS row" + _nvd_owned_cve_statement(_batch_row_param, carry=", row")
# 2026-11-28: a record's CWE names where they name the node's ``cwe`` (B50), and KEV's own facts (B51).
_CVE_BATCH_CWE_NAMES_QUERY = "UNWIND $rows AS row" + _cve_cwe_names_statement(_batch_row_param, carry=", row")
_CVE_BATCH_KEV_ONLY_QUERY = "UNWIND $rows AS row" + _kev_only_cve_statement(_batch_row_param, carry=", row")
_CVE_BATCH_SCORE_QUERY = "UNWIND $cve_ids AS cve_id\n" + _cve_score_from_cvss_query("cve_id")

# (label, relationship type, record key) of each CVSS version, in the order ``merge_cve`` writes them.
_CVE_CVSS_SUB_NODES = (
    ("CVSSv40", "HAS_CVSS_v40", "cvss_v40_data"),
    ("CVSSv31", "HAS_CVSS_v31", "cvss_v31_data"),
    ("CVSSv30", "HAS_CVSS_v30", "cvss_v30_data"),
    ("CVSSv2", "HAS_CVSS_v2", "cvss_v2_data"),
)


def _prepare_cve_write(data: Dict, source_id: str) -> Optional[Dict[str, Any]]:
    """The rows of one CVE record for ``Neo4jClient.merge_cves_batch``: the values ``merge_cve``,
    ``merge_node_with_source``, ``_upsert_sourced_relationship``, ``_replace_cve_cwe_names``, ``_merge_cvss_node``,
    ``_replace_nvd_owned_cve_data`` and ``_replace_kev_only_cve_data`` compute from the record, as the parameters of
    the batch statements (2026-11-28: ``cwe_names`` and ``kev`` are None for a record without ``cwe`` / a record
    that is not KEV's).

    None when ``merge_cve`` would not write the record as the batch does: no resolvable CVE id, a property
    outside ``_CVE_NODE_PROPS``, or a CVSS payload that is not a dict or names a property that is not a
    valid name or collides with the sub-node write's own parameters (``CVSS_PAYLOAD_RESERVED_NAMES``; the
    sync drops such entries). Such a record is written by ``merge_cve``, which returns or raises what it
    always did for it.
    """
    cve_id = resolve_vulnerability_cve_id(data)
    if not cve_id:
        return None
    data = dict(data)
    data["cve_id"] = cve_id
    key_props = {"cve_id": cve_id}
    extra_props, fill_props = _cve_node_props(data, source_id)
    description = CVE_DESCRIPTIONS.record(data.get("description"), source_id)

    # merge_node_with_source (2026-11-28: the record without its derived source facts, B59)
    canonical = source_registry.canonical_source_id(source_id) or source_id
    raw_data = {
        k: v
        for k, v in data.items()
        if k not in key_props and k not in CVE_SOURCE_FACT_KEYS and k not in (link_tlp.F_TLP_KEY, "records", "facts")
    }
    if "description" in raw_data:  # 2026-11-07: capped as in merge_node_with_source (``text_caps``)
        raw_data["description"] = CVE_DESCRIPTIONS.capped(raw_data["description"])
    if data.get("original_source"):
        raw_data["original_source"] = data["original_source"]
    claimed_confidence = data.get("confidence_score")
    clamped = clamp_confidence_score(claimed_confidence)
    confidence = clamped if clamped is not None else 0.5
    zone = data.get("zone", ["global"])
    tag_value = data.get("tag", canonical)
    extra_props = dict(extra_props)
    if data.get("tlp") and "tlp" not in extra_props:
        extra_props["tlp"] = str(data["tlp"])
    set_props: Dict[str, Any] = {}
    tlp = None
    for prop, value in extra_props.items():
        if value is None or value == "":
            continue
        if prop == "tlp":
            tlp = value
        elif prop in _CVE_NODE_PROPS:
            set_props[prop] = value
        else:
            return None
    fill: Dict[str, Any] = {}
    for prop, value in fill_props.items():
        if prop in extra_props or value is None or value == "":
            continue
        if prop not in _CVE_NODE_PROPS:
            return None
        fill[prop] = value
    misp_event_id = data.get("misp_event_id")
    node_uuid = compute_node_uuid("CVE", key_props)
    node_row = {
        "cve_id": cve_id,
        "node_uuid": node_uuid,
        "confidence": confidence,
        "source_array": _canonical_source_list(data.get("source", [canonical])),
        "zone": zone,
        "tag_array": [tag_value] if tag_value else [canonical],
        "tag_value": tag_value,
        "source_id": canonical,
        "misp_event_id": misp_event_id or None,
        "misp_attribute_id": data.get("misp_attribute_id") or None,
        "set_props": set_props,
        "fill_props": fill,
        "tlp": tlp,
        "description": description.text if description else None,
        "description_source": description.source if description else None,
        "description_rank": description.rank if description else None,
        "description_truncated": description.truncated if description else None,
        "description_length": description.length if description else None,
    }

    # _upsert_sourced_relationship
    src_uuid, trg_uuid = edge_endpoint_uuids("CVE", key_props, "Source", {"source_id": canonical})
    edge_row = {
        "cve_id": cve_id,
        "source_id": canonical,
        "raw_data": json.dumps(raw_data, default=str),
        "confidence": confidence,
        "src_uuid": src_uuid,
        "trg_uuid": trg_uuid,
        "source_reported_first_at": data.get("first_seen_at_source"),
        "source_reported_last_at": data.get("last_seen_at_source"),
        "misp_event_id": str(misp_event_id) if misp_event_id else None,
        "source_refs": [str(x) for x in (data.get("source_refs") or []) if x],
        "zones": _zone_param(zone),
        "stated_zones": _zone_param(data.get("stated_zones")) or [],
        "stated_refs": _zone_param(data.get("stated_refs")) or [],
        # 2026-11-29: the item's F level (``link_tlp.F_TLP_KEY``), else its own level
        "tlp": _sourced_tlp_param(data.get(link_tlp.F_TLP_KEY) or tlp),
    }
    # 2026-12-19 (S1b, build spec 0.2.2): the record entries and their prefixes
    edge_row.update(_record_params(data))

    # _replace_cve_cwe_names
    cwe_names_row = _cwe_names_row(data, cve_id)

    # _merge_cvss_node, per version
    tag = data.get("tag", "default")
    scorers = data.get("cvss_scorers") if isinstance(data.get("cvss_scorers"), dict) else {}
    cvss_rows: Dict[str, Dict[str, Any]] = {}
    for label, _rel_type, key in _CVE_CVSS_SUB_NODES:
        payload = data.get(key)
        if not payload:
            continue
        if not isinstance(payload, dict):
            return None
        filtered = {k: v for k, v in payload.items() if v is not None and v != ""}
        if not all(isinstance(k, str) and _PROP_NAME_RE.match(k) for k in filtered) or (
            CVSS_PAYLOAD_RESERVED_NAMES & set(filtered)
        ):
            return None
        cvss_rows[label] = {
            "cve_id": cve_id,
            "tag": tag,
            "cve_uuid": node_uuid,
            "cvss_uuid": compute_node_uuid(label, {"cve_id": cve_id}),
            "feed": (source_registry.canonical_source_id(tag) if tag != "default" else None) or "misp",
            "misp_event_id": str(misp_event_id) if misp_event_id else None,
            "cvss": filtered,
            **_cvss_scorer_values(scorers.get(key)),
        }

    # _replace_nvd_owned_cve_data, for NVD's record
    nvd_row = None
    if data.get("nvd_record"):
        nvd_row = {
            "cve_id": cve_id,
            "absent_rel_types": [rel_type for rel_type, key in _NVD_CVSS_VERSIONS if not data.get(key)],
            "nvd_event_id": str(data.get("misp_event_id") or ""),
            **_nvd_ssvc_values(data.get("ssvc")),
            **_nvd_only_values(data),
        }
        for prop in _NVD_OWNED_CVE_LISTS:
            value = data.get(prop)
            clean = [str(x) for x in value if x is not None and str(x) != ""] if isinstance(value, list) else []
            nvd_row[prop] = clean or None
        nvd_row["cwe_names"] = (_clean_string_list(data.get("cwe_names")) or None) if nvd_row["cwe"] else None

    # _replace_kev_only_cve_data, for KEV's record
    kev_row = {"cve_id": cve_id, **_kev_only_values(data)} if data.get("kev_record") else None

    return {
        "cve_id": cve_id,
        "source_id": canonical,
        "confidence": confidence,
        "claimed_confidence": claimed_confidence,
        "node": node_row,
        "edge": edge_row,
        "cwe_names": cwe_names_row,
        "cvss": cvss_rows,
        "nvd": nvd_row,
        "kev": kev_row,
    }


def _statement_head(query: Any) -> str:
    """The first characters of a Cypher statement, whitespace collapsed, for a log line."""
    text = getattr(query, "text", query)
    return " ".join(str(text).split())[:160]


def _log_if_timed_out(exc: BaseException, timeout: Optional[float], statement: str) -> None:
    """Log once when ``exc`` is the server aborting a statement at its transaction timeout (2026-10).

    The driver raises the error when the result is read, so the statement and its limit are named
    here: without this line the task log carried only the server's generic termination message.
    """
    code = str(getattr(exc, "code", "") or "")
    if "TransactionTimedOut" not in code or getattr(exc, "_edgeguard_timeout_logged", False):
        return
    try:
        exc._edgeguard_timeout_logged = True  # type: ignore[attr-defined]
    except Exception:  # an exception type without a __dict__ is logged every time it passes
        pass
    if timeout is not None and timeout == float(NEO4J_READ_TIMEOUT):
        setting = "EDGEGUARD_NEO4J_READ_TIMEOUT; raise it if the statement is expected to run longer"
    elif timeout is not None and timeout == float(_REL_QUERY_TIMEOUT):
        setting = "the relationship-batch limit (_REL_QUERY_TIMEOUT in src/neo4j_client.py)"
    else:
        setting = "the limit its caller sets (REST and STIX queries: 300 s)"
    logger.error(
        "[NEO4J-TIMEOUT] the server aborted a statement at its %s s transaction timeout: %s — set by %s",
        f"{timeout:.0f}" if timeout is not None else "?",
        statement,
        setting,
    )


class _TimeoutResult:
    """Result proxy: a timeout raised while the result is read is logged (``_log_if_timed_out``)."""

    __slots__ = ("_inner", "_timeout", "_statement")

    def __init__(self, inner: Any, timeout: float, statement: str) -> None:
        self._inner = inner
        self._timeout = timeout
        self._statement = statement

    def __iter__(self) -> Any:
        try:
            yield from self._inner
        except Exception as e:
            _log_if_timed_out(e, self._timeout, self._statement)
            raise

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def _call(*args: Any, **kwargs: Any) -> Any:
            try:
                return attr(*args, **kwargs)
            except Exception as e:
                _log_if_timed_out(e, self._timeout, self._statement)
                raise

        return _call


class _TimeoutSession:
    """Session proxy: a ``timeout=`` keyword on ``run()`` becomes a real transaction timeout.

    2026-10 production-readiness check: the neo4j 5 driver merges unknown ``run()`` keywords into
    the Cypher parameters, so every ``session.run(q, timeout=30)`` in this code base sent a
    ``$timeout`` parameter and enforced nothing — a stalled statement ran until Airflow's task
    timeout. Wrapping the statement in ``neo4j.Query(text, timeout=…)`` makes the server abort
    the auto-commit transaction after that many seconds (``TransactionTimedOut``), which the retry
    classifier and the circuit breaker then see. Every other attribute is delegated unchanged.
    """

    __slots__ = ("_inner", "_cm", "_last")

    def __init__(self, session: Any) -> None:
        self._inner = session
        self._cm: Any = None
        self._last: Optional[Tuple[float, str]] = None  # (timeout, statement) of the last timed statement

    def run(self, query: Any, parameters: Optional[Dict[str, Any]] = None, *, timeout: Any = None, **kwargs: Any):
        if timeout is not None and isinstance(query, str):
            query = Query(query, timeout=float(timeout))
        if timeout is None:
            return self._inner.run(query, parameters, **kwargs)
        statement = _statement_head(query)
        # Not a call site: the timeout now travels inside the Query object (see the module's
        # scan test, which requires ``timeout=`` on every real ``session.run`` caller).
        try:
            result = self._inner.run(query, parameters, **kwargs)
        except Exception as e:
            # The driver reads an unread earlier result before it runs the next statement, so a
            # timeout raised here belongs to the previous statement when there is one.
            _log_if_timed_out(e, *(self._last or (float(timeout), statement)))
            raise
        self._last = (float(timeout), statement)
        return _TimeoutResult(result, float(timeout), statement)

    def __enter__(self) -> "_TimeoutSession":
        # Delegate to whatever the inner context manager yields (a real Session yields itself;
        # test doubles may yield another object) and remember the manager for __exit__.
        self._cm = self._inner
        entered = self._cm.__enter__()
        if entered is not None:
            self._inner = entered
        return self

    def __exit__(self, *exc: Any) -> Any:
        manager = self._cm if self._cm is not None else self._inner
        self._cm = None
        try:
            return manager.__exit__(*exc)
        except Exception as e:
            # A session whose close raises (a test double, a future driver). The neo4j 5 driver's
            # Session.close reads a result left unread and logs its error as a WARNING without
            # raising it (2026-10-16), so every write here reads its result (``.consume()``,
            # ``.single()``, iteration) inside the caller's ``try``, where retry and error counting
            # see the error and ``_TimeoutResult`` logs a timeout.
            if self._last is not None:
                _log_if_timed_out(e, *self._last)
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _configured_database() -> Optional[str]:
    """``NEO4J_DATABASE`` when set and non-empty, else None (the server's default database).

    ``config.NEO4J_DATABASE`` was read but never passed to a session, so the variable had no
    effect; only an explicit value is forwarded, which keeps single-database servers unchanged.
    """
    return (os.getenv("NEO4J_DATABASE") or "").strip() or None


def session_kwargs() -> Dict[str, Any]:
    """Keyword arguments for a raw ``driver.session(...)`` call outside this client (CLI checks,
    version probe): ``{"database": <name>}`` when ``NEO4J_DATABASE`` is set, else empty, so every
    session of the deployment targets the same database."""
    database = _configured_database()
    return {"database": database} if database else {}


class _TimeoutDriver:
    """Driver proxy whose sessions translate ``timeout=`` into transaction timeouts (see above)
    and target the configured database when ``NEO4J_DATABASE`` is set."""

    __slots__ = ("_raw", "_database")

    def __init__(self, driver: Any, database: Optional[str] = None) -> None:
        self._raw = driver
        self._database = database

    def session(self, **kwargs: Any) -> _TimeoutSession:
        if self._database and "database" not in kwargs:
            kwargs["database"] = self._database
        return _TimeoutSession(self._raw.session(**kwargs))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


# --------------------------------------------------------------------------- #
# Report nodes (2026-11-28): one node per report record (``report_records``), ``ThreatReport`` for an OTX pulse,
# ``VulnerabilityAdvisory`` for a CISA ICS advisory. ``report_nodes.node_row`` builds the rows; the client writes,
# reads and deletes them (``merge_reports_batch``, ``report_node_states``, ``delete_report_nodes``).
# --------------------------------------------------------------------------- #

# A node write sends at most this many rows, and at most this many bytes of parameters, per statement.
REPORT_BATCH_ROWS = 100
REPORT_BATCH_BYTES = 5 * 1024 * 1024
# A delete statement removes at most this many nodes (each with all of its relationships).
REPORT_DELETE_BATCH = 100
# At most this many per-row lines (refused rows, failed refs) are logged per call; the rest are counted.
_REPORT_LOG_ROWS = 20

# The stored state of every report node, in one read (the report phase compares records against it).
REPORT_NODE_STATES_QUERY = """
MATCH (r) WHERE r:ThreatReport OR r:VulnerabilityAdvisory
RETURN r.uuid AS uuid,
       CASE WHEN r:ThreatReport THEN 'ThreatReport' ELSE 'VulnerabilityAdvisory' END AS label,
       r.record_ref AS record_ref, r.misp_event_ids AS misp_event_ids,
       r.misp_report_timestamp AS misp_report_timestamp, r.record_digest AS record_digest, r.tlp AS tlp,
       r.report_tag_tlp AS report_tag_tlp, r.node_rules_version AS node_rules_version,
       r.edgeguard_managed AS edgeguard_managed, r.links_pending AS links_pending,
       r.link_versions AS link_versions, r.link_rules AS link_rules, r.unresolved_total AS unresolved_total,
       r.links_retry_after AS links_retry_after, r.unresolved_indicators AS unresolved_indicators,
       r.unresolved_cves AS unresolved_cves, r.unresolved_malware AS unresolved_malware,
       r.unresolved_actors AS unresolved_actors, r.unresolved_techniques AS unresolved_techniques,
       r.unresolved_sectors AS unresolved_sectors, r.indicator_count AS indicator_count,
       r.indicators_listed AS indicators_listed, r.links_write_id_indicators AS links_write_id_indicators,
       r.relink_held_at AS relink_held_at
"""
REPORT_NODE_STATE_KEYS: Tuple[str, ...] = (
    "uuid",
    "label",
    "record_ref",
    "misp_event_ids",
    "misp_report_timestamp",
    "record_digest",
    "tlp",
    "report_tag_tlp",
    "node_rules_version",
    "edgeguard_managed",
    "links_pending",
    "link_versions",
    "link_rules",
    "unresolved_total",
    "links_retry_after",
    # 2026-11-28 (the link pass, build spec PR5-7): what decides which link types of a record are due, and which
    # reports the capped join outside a rebuild looks at.
    "unresolved_indicators",
    "unresolved_cves",
    "unresolved_malware",
    "unresolved_actors",
    "unresolved_techniques",
    "unresolved_sectors",
    "indicator_count",
    "indicators_listed",
    "links_write_id_indicators",
    # 2026-11-28: the re-link hold of a node whose row did not bind (``report_nodes.RELINK_HELD_AT``).
    "relink_held_at",
)


def report_delete_query(label: str) -> str:
    """The statement that deletes the report nodes of *label* named by ``$refs`` that EdgeGuard created
    (``edgeguard_managed``), with every relationship they have; it returns the ``record_ref`` of each node it
    deleted. A partner's node of the same key is never matched. Raises ValueError for any other label."""
    if label not in REPORT_NODE_LABELS:
        raise ValueError(f"{label!r} is not a report label")
    return (
        f"UNWIND $refs AS ref MATCH (n:{label} {{record_ref: ref}}) WHERE n.edgeguard_managed = true "
        "DETACH DELETE n RETURN collect(ref) AS deleted"
    )


def _report_keep_projection(label: str) -> str:
    """``n {.uuid, ...} AS keep``: what a node write keeps of an EdgeGuard node before it sets the row (its
    identity and ownership markers, and the link-phase properties only the link writer sets). The link-phase keys
    that hold a record's stated names (``report_nodes.LINK_PHASE_STATED_LISTS``) are kept only for a row that is not
    restricted (``row.restricted`` false): a record now amber or red loses them (a null in the map sets nothing)."""
    keys = ("uuid", "first_imported_at", "edgeguard_managed", "edgeguard_enriched")
    stated = report_nodes.LINK_PHASE_STATED_LISTS[label]
    keys += tuple(sorted(report_nodes.LINK_PHASE_NODE_PROPS[label] - stated))
    parts = [f".{_validate_prop_name(key)}" for key in keys]
    for key in sorted(stated):
        name = _validate_prop_name(key)
        parts.append(f"{name}: CASE WHEN row.restricted THEN null ELSE n.{name} END")
    return "n {" + ", ".join(parts) + "} AS keep"


def _report_sector_label_clauses() -> str:
    """ThreatReport: one FOREACH pair per sector label (``sector_labels.SECTOR_LABELS``, literal labels): an EdgeGuard
    node carries the label of each sector zone its row's ``zone`` names and loses the others (a restricted row has
    no ``zone``, so it loses them all). A partner's node keeps the labels it has."""
    pairs = []
    for sector_label in SECTOR_LABELS:
        _validate_prop_name(sector_label)
        zone = sector_label.lower()
        pairs.append(
            f"FOREACH (_ IN CASE WHEN n.edgeguard_managed = true AND '{zone}' IN coalesce(row.props.zone, []) "
            f"THEN [1] ELSE [] END | SET n:{sector_label})\n"
            f"FOREACH (_ IN CASE WHEN n.edgeguard_managed = true AND NOT '{zone}' IN coalesce(row.props.zone, []) "
            f"THEN [1] ELSE [] END | REMOVE n:{sector_label})"
        )
    return "\n".join(pairs)


def _report_link_restamp_clause(
    label: str, tlp: str, condition: Optional[str] = None, restricted: Optional[str] = None
) -> str:
    """The FOREACH that re-stamps every EdgeGuard link of a report node ``n`` (2026-11-28, build spec §3.2): each edge
    of ``report_links.LINK_TYPES[label]`` with ``edgeguard_managed`` gets the TLP *tlp* (a Cypher expression) and
    loses its stated text (``report_links.RESTRICTED_EDGE_TEXT`` of the label's link types: ``cited_names``,
    ``cited_industries``; ``cited_sectors`` and the ``ADVISES_ON_CVE`` text, summary, remediation categories and
    product names), so a report restricted now never keeps a link marked looser or stating a name until its links are
    rebuilt; a partner's edge is never matched. With *condition* (a Cypher boolean) only when it holds; with
    *restricted* (a Cypher boolean) the stated text goes only when that holds (a report of a new public TLP keeps it).
    Empty for a label without link types."""
    link_types = report_links.LINK_TYPES[label]
    if not link_types:
        return ""
    types = ", ".join(f"'{_validate_prop_name(t)}'" for t in link_types)
    stated = set().union(*(report_links.RESTRICTED_EDGE_TEXT[t] for t in link_types))
    names = [_validate_prop_name(p) for p in sorted(stated)]
    if restricted is None:
        text = ", ".join(f"e.{p} = null" for p in names)
    else:
        text = ", ".join(f"e.{p} = CASE WHEN {restricted} THEN null ELSE e.{p} END" for p in names)
    edges = f"[(n)-[x]->() WHERE type(x) IN [{types}] AND x.edgeguard_managed = true | x]"
    if condition is not None:
        edges = f"CASE WHEN {condition} THEN {edges} ELSE [] END"
    return f"FOREACH (e IN {edges} |\n    SET e.tlp = {tlp}, {text}, e.updated_at = datetime())\n"


# The node writes, one literal statement per label (build spec PR4-7). Each row is ``{record_ref, uuid, source_id,
# content_changed, restricted, props}``; ``props`` holds exactly ``report_nodes.ROW_KEYS[label]``, and ``SET n += row.props``
# removes a property whose value is null. On a node EdgeGuard created (``edgeguard_managed``) the write first
# replaces every property with ``keep`` (closed schema: a key the row no longer sets, or one nothing writes, goes);
# a partner's node only gets the row added. ``links_pending`` becomes true when the record's content changed and
# is cleared by the link writer. ``tlp`` is the record's current gating level, never the most restrictive one seen.
# The SOURCED_FROM edge names the record alone: ``source`` (a string), ``source_refs = [record_ref]``, the node's
# ``misp_event_ids``; never a ``raw_data`` copy of the record (a report's text stays off the edge). A row that is
# restricted, or whose TLP is not the node's stored one, re-stamps the node's EdgeGuard links in the same statement
# (``_report_link_restamp_clause``: the row's TLP; no stated text when the row is restricted), so they never keep a
# looser TLP or a stated name while the link writer has not rebuilt them yet (2026-11-28).
_REPORT_RESTAMP_CONDITION = "row.restricted OR coalesce(old_tlp, '') <> coalesce(row.props.tlp, '')"
_THREAT_REPORT_MERGE = f"""
UNWIND $rows AS row
MATCH (s:Source {{source_id: row.source_id}})
MERGE (n:ThreatReport {{record_ref: row.record_ref}})
ON CREATE SET n.uuid = row.uuid, n.edgeguard_managed = true, n.first_imported_at = datetime()
ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
WITH n, row, s, {_report_keep_projection("ThreatReport")}, n.tlp AS old_tlp
FOREACH (_ IN CASE WHEN n.edgeguard_managed = true THEN [1] ELSE [] END | SET n = keep)
SET n += row.props, n.uuid = coalesce(n.uuid, row.uuid), n.last_updated = datetime(),
    n.links_pending = CASE WHEN row.content_changed THEN true ELSE coalesce(n.links_pending, false) END
{_report_link_restamp_clause("ThreatReport", "row.props.tlp", _REPORT_RESTAMP_CONDITION, "row.restricted")}\
{_report_sector_label_clauses()}
MERGE (n)-[r:SOURCED_FROM]->(s)
ON CREATE SET r.imported_at = datetime()
SET r.source = row.source_id, r.source_refs = [row.record_ref], r.misp_event_ids = row.props.misp_event_ids,
    r.updated_at = datetime(), r.edgeguard_managed = true,
    r.src_uuid = coalesce(r.src_uuid, n.uuid), r.trg_uuid = coalesce(r.trg_uuid, s.uuid)
REMOVE r.raw_data, r.zones, r.stated_zones, r.stated_refs, r.source_id
RETURN collect(n.record_ref) AS refs
"""
_VULNERABILITY_ADVISORY_MERGE = f"""
UNWIND $rows AS row
MATCH (s:Source {{source_id: row.source_id}})
MERGE (n:VulnerabilityAdvisory {{record_ref: row.record_ref}})
ON CREATE SET n.uuid = row.uuid, n.edgeguard_managed = true, n.first_imported_at = datetime()
ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
WITH n, row, s, {_report_keep_projection("VulnerabilityAdvisory")}, n.tlp AS old_tlp
FOREACH (_ IN CASE WHEN n.edgeguard_managed = true THEN [1] ELSE [] END | SET n = keep)
SET n += row.props, n.uuid = coalesce(n.uuid, row.uuid), n.last_updated = datetime(),
    n.links_pending = CASE WHEN row.content_changed THEN true ELSE coalesce(n.links_pending, false) END
{_report_link_restamp_clause("VulnerabilityAdvisory", "row.props.tlp", _REPORT_RESTAMP_CONDITION, "row.restricted")}\
MERGE (n)-[r:SOURCED_FROM]->(s)
ON CREATE SET r.imported_at = datetime()
SET r.source = row.source_id, r.source_refs = [row.record_ref], r.misp_event_ids = row.props.misp_event_ids,
    r.updated_at = datetime(), r.edgeguard_managed = true,
    r.src_uuid = coalesce(r.src_uuid, n.uuid), r.trg_uuid = coalesce(r.trg_uuid, s.uuid)
REMOVE r.raw_data, r.zones, r.stated_zones, r.stated_refs, r.source_id
RETURN collect(n.record_ref) AS refs
"""
REPORT_MERGE_QUERIES: Dict[str, str] = {
    "ThreatReport": _THREAT_REPORT_MERGE,
    "VulnerabilityAdvisory": _VULNERABILITY_ADVISORY_MERGE,
}
assert set(REPORT_MERGE_QUERIES) == set(REPORT_NODE_LABELS)


def _report_restrict_query(label: str) -> str:
    """The statement that rewrites EdgeGuard report nodes of *label* in place as restricted nodes (2026-11-28): each
    row ``{record_ref, tlp, report_tag_tlp}`` names a node whose record no longer binds while MISP now gives it a
    stricter TLP. The node keeps ``report_nodes.RESTRICTED_KEEP[label]`` only (closed schema: the title, summary and
    every stated text go), gets the row's ``tlp`` and ``report_tag_tlp``, and a ``ThreatReport`` loses its sector
    labels. In the same statement (2026-11-28, build spec §3.2) every EdgeGuard link of the node
    (``_report_link_restamp_clause``: ``report_links.LINK_TYPES[label]``, ``edgeguard_managed``) gets the row's ``tlp``
    and loses its stated text (``report_links.RESTRICTED_EDGE_TEXT`` of the label's link types: ``cited_names``,
    ``cited_industries``; ``cited_sectors`` and the ``ADVISES_ON_CVE`` text, summary, remediation categories and
    product names), so a restricted report never keeps a link that is marked looser or states a name; a partner's
    edge is never matched. Its links are then consistent, so ``links_pending`` keeps its stored value (2026-11-28; it
    was set true for the link writer to re-stamp the edges): once the record binds again its TLP differs from the one
    its ``link_versions`` digest, and its links are rebuilt. A partner's node is never matched. Plain Cypher; it
    returns the ``record_ref`` of every node it rewrote."""
    if label not in REPORT_NODE_LABELS:
        raise ValueError(f"{label!r} is not a report label")
    keep = "n {" + ", ".join(f".{_validate_prop_name(key)}" for key in sorted(report_nodes.RESTRICTED_KEEP[label]))
    keep += "} AS keep"
    remove = ""
    if label == "ThreatReport":
        remove = "REMOVE " + ", ".join(f"n:{_validate_prop_name(sector)}" for sector in SECTOR_LABELS) + "\n"
    return (
        "UNWIND $rows AS row\n"
        f"MATCH (n:{label} {{record_ref: row.record_ref}}) WHERE n.edgeguard_managed = true\n"
        f"WITH n, row, {keep}\n"
        "SET n = keep\n"
        "SET n.tlp = row.tlp, n.report_tag_tlp = row.report_tag_tlp, n.last_updated = datetime()\n"
        f"{remove}"
        f"{_report_link_restamp_clause(label, 'row.tlp')}"
        "RETURN collect(n.record_ref) AS refs"
    )


REPORT_RESTRICT_QUERIES: Dict[str, str] = {label: _report_restrict_query(label) for label in REPORT_NODE_LABELS}


def _report_relink_hold_query(label: str) -> str:
    """The statement that holds EdgeGuard report nodes of *label* (named by ``$refs``) out of the re-link pass
    (2026-11-28): their rows did not bind when the sync last read them (``report_nodes.RELINK_HELD_AT``). It sets the
    hold to the time of the first such run and keeps an earlier one; it changes nothing else. A node write removes it
    (no node write keeps it). A partner's node is never matched. Plain Cypher; it returns the ``record_ref`` of every
    node it found."""
    if label not in REPORT_NODE_LABELS:
        raise ValueError(f"{label!r} is not a report label")
    held = _validate_prop_name(report_nodes.RELINK_HELD_AT)
    return (
        "UNWIND $refs AS ref\n"
        f"MATCH (n:{label} {{record_ref: ref}}) WHERE n.edgeguard_managed = true\n"
        f"SET n.{held} = coalesce(n.{held}, datetime())\n"
        "RETURN collect(n.record_ref) AS refs"
    )


REPORT_RELINK_HOLD_QUERIES: Dict[str, str] = {label: _report_relink_hold_query(label) for label in REPORT_NODE_LABELS}


def _report_param_bytes(cypher_row: Mapping[str, Any]) -> int:
    """The size of one row's parameters, as UTF-8 JSON (dates as text): the measure of ``REPORT_BATCH_BYTES``."""
    return len(json.dumps(cypher_row, default=str, ensure_ascii=False).encode("utf-8"))


def _report_batches(items: Sequence[Tuple[Any, Dict[str, Any]]]) -> List[List[Tuple[Any, Dict[str, Any]]]]:
    """*items* (``(row, cypher row)`` pairs) in order, in batches of at most ``REPORT_BATCH_ROWS`` rows and
    ``REPORT_BATCH_BYTES`` of parameters; a row larger than the byte bound alone goes in a batch of its own."""
    batches: List[List[Tuple[Any, Dict[str, Any]]]] = []
    current: List[Tuple[Any, Dict[str, Any]]] = []
    size = 0
    for item in items:
        n = _report_param_bytes(item[1])
        if current and (len(current) >= REPORT_BATCH_ROWS or size + n > REPORT_BATCH_BYTES):
            batches.append(current)
            current, size = [], 0
        current.append(item)
        size += n
    if current:
        batches.append(current)
    return batches


def _native_value(value: Any) -> Any:
    """A value read from Neo4j with its temporal types as Python ones (``neo4j.time.DateTime.to_native``)."""
    if isinstance(value, list):
        return [_native_value(v) for v in value]
    to_native = getattr(value, "to_native", None)
    return to_native() if callable(to_native) else value


class ReportWriteResult(NamedTuple):
    """What ``merge_reports_batch`` wrote: the ``record_ref`` of every node written, and of every row not
    written with why (refused before any write, ``not written``, or the error type of its statement)."""

    written: FrozenSet[str]
    failed: Dict[str, str]


class ReportDeleteResult(NamedTuple):
    """What ``delete_report_nodes`` deleted: the ``record_ref`` of each node deleted, and whether every
    statement ran (False: a statement failed; the nodes listed were deleted all the same)."""

    deleted: Tuple[str, ...]
    ok: bool


# --------------------------------------------------------------------------- #
# Report links (2026-11-28, build spec PR5-5, PR5-6): ``Neo4jClient.write_report_links`` writes the links a report
# record states (``report_links.plan_links``), MATCH-only, one transaction per batch of records.
# --------------------------------------------------------------------------- #

# A link transaction holds the records of at most this many template rows (``EDGEGUARD_REPORT_LINK_BATCH_ROWS``); a
# record is never split, so a record with more rows has a transaction of its own. A record counts at least one row
# (its token deletes, counters and state are written even when it states no member).
REPORT_LINK_BATCH_ROWS_DEFAULT = 20000
# ... and at most this many bytes of template rows (UTF-8 JSON), with the same rule for a larger record.
REPORT_LINK_BATCH_BYTES = 16 * 1024 * 1024
# A transient error retries the whole transaction this many times.
REPORT_LINK_MAX_RETRIES = 3


def report_link_batch_rows() -> int:
    """``EDGEGUARD_REPORT_LINK_BATCH_ROWS`` (default 20,000): the template rows one report link transaction holds at
    most, read at call time (``config.report_link_batch_rows``: a value that is not a whole number, or is below 1,
    uses the default, logged once per value)."""
    from config import report_link_batch_rows as _configured  # local import: config needs the runtime environment

    return _configured()


class ReportLinkResult(NamedTuple):
    """What ``Neo4jClient.write_report_links`` wrote (2026-11-28).

    ``written``: the ``record_ref`` of every report whose transaction committed (its links of the types it rebuilt
    replaced, its counters and link state written); ``failed``: every report whose links were not written, with why
    (the error type, never its message): it keeps its old links, ``link_versions`` and ``links_pending``, and counts
    in the run's ``report_errors``; ``missing``: reports whose node the transaction did not find (nothing written for
    them; their node write failed or the node was deleted). The counts are those of the committed reports: ``rows``
    (template rows sent), ``linked`` (links the templates wrote) and ``unresolved`` (members without a target), each
    by link type; ``rows_written`` (all template rows), ``created`` (relationships Neo4j created, the capped join's
    included), ``deleted`` (links the token deletes removed), ``beyond_list`` (links the capped join wrote),
    ``unresolved_by_source`` (``{source: {kind: members}}``), ``unresolved_refs`` (the reports whose
    ``unresolved_total`` is above 0 after the write, sorted), ``actor_names_dropped`` and ``attack_ids_invalid``
    (stated names and ATT&CK values the plans set aside). ``write_id``: the write's token."""

    written: FrozenSet[str]
    failed: Dict[str, str]
    missing: FrozenSet[str]
    rows: Dict[str, int]
    linked: Dict[str, int]
    unresolved: Dict[str, int]
    rows_written: int
    created: int
    deleted: int
    beyond_list: int
    unresolved_by_source: Dict[str, Dict[str, int]]
    unresolved_refs: Tuple[str, ...]
    actor_names_dropped: int
    attack_ids_invalid: int
    write_id: str

    @property
    def errors(self) -> int:
        """The reports whose links were not written (they join ``report_errors``)."""
        return len(self.failed)


class CappedJoinResult(NamedTuple):
    """What ``Neo4jClient.join_capped_report_indicators`` (the capped join outside a rebuild) wrote: whether its
    statement ran, the links it created and the ``record_ref`` of each report that got one."""

    ok: bool
    created: int
    reports: Tuple[str, ...]


class _LinkWork(NamedTuple):
    """One report of a link write: its plan and the link types it rebuilds (``LINK_TYPES`` order)."""

    ref: str
    plan: report_links.ReportLinkPlan
    rebuild: Tuple[str, ...]
    rows: int
    size: int


class _LinkOutcome(NamedTuple):
    """One committed link transaction: per report, the links written, members unresolved, links deleted and joined
    (``per_ref``), the relationships Neo4j created, and ``unresolved_total`` of each report node it found."""

    per_ref: Dict[str, Dict[str, Any]]
    created: int
    present: Dict[str, int]


def _report_link_work(
    plans: Sequence[report_links.ReportLinkPlan], rebuild: Optional[Mapping[str, Iterable[str]]]
) -> Tuple[List[_LinkWork], int]:
    """The reports of a link write, validated before any session opens: every plan a ``ReportLinkPlan`` of a report
    label, every type of a plan and of *rebuild* a report link type of that label (``report_links.report_link_query``);
    ``ValueError`` otherwise. A ``record_ref`` given twice is written once (the first plan) and counted; a report whose
    *rebuild* entry names no type is left out (nothing of it is due)."""
    work: List[_LinkWork] = []
    seen: set = set()
    duplicates = 0
    for plan in plans:
        if not isinstance(plan, report_links.ReportLinkPlan):
            raise ValueError(f"not a report link plan: {type(plan).__name__}")
        if plan.label not in report_links.LINK_TYPES:
            raise ValueError(f"{plan.label!r} is not a report label")
        allowed = report_links.LINK_TYPES[plan.label]
        for rel_type in plan.types:
            report_links.report_link_query(rel_type)
            if rel_type not in allowed:
                raise ValueError(f"{rel_type} is no link type of {plan.label}")
        if rebuild is not None and plan.record_ref in rebuild:
            wanted = set()
            for rel_type in rebuild[plan.record_ref]:
                report_links.report_link_query(rel_type)
                if rel_type not in plan.types:
                    raise ValueError(f"{rel_type} is no link type of {plan.label}")
                wanted.add(rel_type)
            if not wanted:
                continue
            types = tuple(t for t in allowed if t in wanted)
        else:
            types = tuple(t for t in allowed if t in plan.types)
        if plan.record_ref in seen:
            duplicates += 1
            continue
        seen.add(plan.record_ref)
        rows = [row for rel_type in types for row in plan.types[rel_type].rows]
        size = len(json.dumps(rows, default=str, ensure_ascii=False).encode("utf-8")) if rows else 0
        work.append(_LinkWork(plan.record_ref, plan, types, len(rows), size))
    return work, duplicates


def _link_work_rows(item: _LinkWork) -> int:
    """The rows a report counts toward a link transaction's bound: its template rows, and, when it rebuilds
    REPORTS_INDICATOR of a capped record, the members beyond its list the capped join writes in the same transaction
    (``indicator_count - indicators_listed``); at least one."""
    beyond = 0
    if report_links.REPORTS_INDICATOR in item.rebuild and item.plan.capped:
        beyond = item.plan.indicator_count - item.plan.indicators_listed
    return max(1, item.rows + beyond)


def _report_link_batches(work: Sequence[_LinkWork], max_rows: int) -> List[List[_LinkWork]]:
    """*work* in order, in batches of at most *max_rows* rows (``_link_work_rows``: template rows and the capped join's
    members beyond the list, 2026-11-28) and ``REPORT_LINK_BATCH_BYTES`` of template rows; a report counts at least one
    row and is never split (one larger than a bound alone has a batch of its own, so a large capped pulse is never
    written together with other reports). A batch holds the reports of one label (a ``ThreatReport`` and a
    ``VulnerabilityAdvisory`` never share a transaction), so a failed batch's line and metric name its label and
    source."""
    batches: List[List[_LinkWork]] = []
    current: List[_LinkWork] = []
    rows = size = 0
    for item in work:
        n = _link_work_rows(item)
        if current and (
            item.plan.label != current[0].plan.label
            or rows + n > max_rows
            or size + item.size > REPORT_LINK_BATCH_BYTES
        ):
            batches.append(current)
            current, rows, size = [], 0, 0
        current.append(item)
        rows += n
        size += item.size
    if current:
        batches.append(current)
    return batches


def report_row_refusal(label: str, row: Any) -> Optional[str]:
    """Why a node row (``report_nodes.NodeRow``) must not be written as a *label* node, or None when it may: the
    row's label, its key set (exactly ``report_nodes.ROW_KEYS[label]``), its uuid (the deterministic uuid of its
    ``record_ref``), its source (the label's report source, registered in ``SOURCES``) and the identity keys of
    its properties. The reason names keys, never values."""
    if not isinstance(row, report_nodes.NodeRow):
        return "not a node row"
    if row.label != label:
        return f"row of label {row.label!r}"
    if not isinstance(row.props, Mapping):
        return "props is not a map"
    keys = set(row.props)
    expected = report_nodes.ROW_KEYS[label]
    if keys != expected:
        unknown, missing = sorted(keys - expected), sorted(expected - keys)
        return (
            "keys differ from ROW_KEYS:"
            + (f" unknown {unknown}" if unknown else "")
            + (f" missing {missing}" if missing else "")
        )
    if not isinstance(row.record_ref, str) or not row.record_ref:
        return "no record_ref"
    if row.props.get("record_ref") != row.record_ref or row.props.get("source") != [row.source_id]:
        return "props name another record_ref or source"
    if not isinstance(row.source_id, str) or report_records.REPORT_LABELS.get(row.source_id) != label:
        return f"source_id is not the {label} source"
    if row.source_id not in SOURCES:
        return "source_id is not in SOURCES"
    if not row.record_ref.startswith(f"{row.source_id}:"):
        return "record_ref does not start with its source_id"
    expected_uuid = compute_node_uuid(label, {"record_ref": row.record_ref}).lower()
    if not isinstance(row.uuid, str) or row.uuid.lower() != expected_uuid:
        return "uuid is not the uuid of its record_ref"
    return None


class Neo4jClient:
    """Production-ready Neo4j client with retry logic and batch processing."""

    # Nodes deleted by ``clear_all`` / ``clear_edgeguard_managed`` since a caller last set it to 0
    # (2026-11-02): every attempt adds what it deleted, a failed one and each one ``@retry_with_backoff``
    # runs again included, so after a retried clear it holds the clear's whole count.
    # ``baseline_clean._wipe_neo4j`` resets it and reports it.
    clear_nodes_deleted: int = 0

    def __init__(self, uri: str = None, user: str = None, password: str = None):
        from config import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER

        self.uri = uri or NEO4J_URI
        self.user = user or NEO4J_USER
        self.password = password or NEO4J_PASSWORD
        self.driver = None
        self._connection_healthy = False

    @retry_with_backoff(max_retries=MAX_RETRIES)
    def connect(self) -> bool:
        """
        Connect to Neo4j with retry logic.

        Returns:
            True if connection successful, False otherwise
        """
        try:
            logger.info(f"Connecting to Neo4j at {self.uri}")
            # _TimeoutDriver: every ``session.run(..., timeout=)`` in this code base becomes a real
            # server-side transaction timeout (see the proxy classes above).
            self.driver = _TimeoutDriver(
                GraphDatabase.driver(
                    self.uri,
                    auth=(self.user, self.password),
                    connection_timeout=NEO4J_CONNECTION_TIMEOUT,
                    max_connection_lifetime=3600,
                    max_connection_pool_size=50,
                    connection_acquisition_timeout=120,
                    # The server flags apoc.coll.toSet / apoc.coll.sort as deprecated and the driver
                    # logs each notice at WARNING with the full query text: one sync wrote a 5.4 GB
                    # task log. Other notification categories still arrive.
                    notifications_disabled_categories=[NotificationDisabledCategory.DEPRECATION],
                ),
                database=_configured_database(),
            )

            # Verify connection with health check
            with self.driver.session() as session:
                result = session.run("RETURN 1 as test", timeout=NEO4J_READ_TIMEOUT)
                result.single()

            self._connection_healthy = True
            logger.info("Connected to Neo4j successfully")
            return True

        except neo4j_exceptions.AuthError as e:
            logger.error(f"Neo4j authentication failed: {e}")
            self._connection_healthy = False
            # PR-A audit fix (Bug Hunter HIGH H1): close + null-out the driver
            # before returning. ``self.driver = GraphDatabase.driver(...)`` at
            # line 435 ALREADY assigned a live driver before the verify
            # ``session.run`` raised. Returning False without closing leaks the
            # driver's connection pool. Operationally certain to bite during
            # MISP password rotation: every retry creates a fresh driver,
            # exhausting fds within the 5h baseline timeout.
            self._safe_close_driver()
            return False
        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            self._connection_healthy = False
            # Same leak shape as AuthError above — even though the retry
            # decorator will re-call ``connect()`` and overwrite ``self.driver``,
            # the previous driver instance leaks unless we explicitly close it
            # here before re-raising.
            self._safe_close_driver()
            raise  # let @retry_with_backoff handle transient errors
        except Exception as e:
            logger.error(f"Neo4j connection failed: {type(e).__name__}: {e}")
            self._connection_healthy = False
            self._safe_close_driver()
            return False

    def _safe_close_driver(self) -> None:
        """Close the driver if alive and null it out. No-raise.

        Used by ``connect()``'s exception branches (PR-A audit fix; Bug Hunter
        HIGH H1). The neo4j-python-driver's ``Driver.close()`` is idempotent
        but can raise on a half-initialised driver, so we wrap defensively.
        """
        drv = self.driver
        self.driver = None  # null first so a re-call to connect() doesn't see a half-closed driver
        if drv is None:
            return
        try:
            drv.close()
        except Exception as exc:  # pragma: no cover — defensive
            logger.debug("Best-effort close on failed-connect driver raised: %s", exc)

    def close(self) -> None:
        """Close connection safely."""
        if self.driver:
            try:
                self.driver.close()
                logger.info("Neo4j connection closed")
            except Exception as e:
                logger.warning(f"Error closing Neo4j connection: {e}")
            finally:
                self.driver = None
                self._connection_healthy = False

    def is_connected(self) -> bool:
        """True if a Bolt driver was created (after :meth:`connect`).

        This is a **fast** check for API request guards; it does not ping the
        server. Use :meth:`health_check` for liveness + APOC validation.
        """
        return self.driver is not None

    def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on Neo4j connection.

        Returns:
            Dict with health status information
        """
        if not self.driver:
            return {"healthy": False, "error": "No driver initialized"}

        try:
            with self.driver.session() as session:
                start_time = time.time()
                result = session.run("RETURN 1 as test", timeout=10)
                result.single()
                response_time = time.time() - start_time

                # Get database info
                db_info = session.run(
                    "CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition",
                    timeout=NEO4J_READ_TIMEOUT,
                )
                db_record = db_info.single()

                base = {
                    "healthy": True,
                    "response_time_ms": round(response_time * 1000, 2),
                    "database": db_record["name"] if db_record else "unknown",
                    "version": db_record["versions"][0] if db_record and db_record["versions"] else "unknown",
                    "edition": db_record["edition"] if db_record else "unknown",
                }

                # APOC is required for MERGE list deduplication (apoc.coll.toSet) and sector labels.
                try:
                    apoc_test = session.run("RETURN size(apoc.coll.toSet([1, 2, 2])) AS n", timeout=10)
                    row = apoc_test.single()
                    if row is None or row["n"] != 2:
                        raise RuntimeError("APOC apoc.coll.toSet returned unexpected result")
                    base["apoc_available"] = True
                except Exception as apoc_err:
                    logger.error(f"Neo4j APOC check failed (sync will not work): {apoc_err}")
                    return {
                        "healthy": False,
                        "error": (
                            "Neo4j APOC plugin is missing or not allowed. "
                            "EdgeGuard requires APOC (e.g. docker-compose: NEO4J_PLUGINS='[\"apoc\"]' "
                            "and dbms.security.procedures allowlist for apoc.*). "
                            f"Details: {apoc_err}"
                        ),
                        "apoc_available": False,
                    }

                return base
        except Exception as e:
            logger.error(f"Health check failed: {e}")
            return {"healthy": False, "error": str(e)}

    def read_link_levels(self) -> link_tlp.LinkLevels:
        """The levels map of feed links (2026-11-29, ``link_tlp.load_link_levels``): the report nodes above white
        and, per report feed that has report nodes, the refs on ``SOURCED_FROM`` edges without a node. Raises on any
        error (``run`` would answer a terminal error with no rows, which reads as "no level")."""
        if not self.driver:
            raise RuntimeError("no connection to Neo4j")
        with self.driver.session() as session:

            def _run(query: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
                return [dict(record) for record in session.run(query, params, timeout=NEO4J_READ_TIMEOUT)]

            return link_tlp.load_link_levels(_run)

    def _strict_rows(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """The records of one read, raising on any error (2026-11-29: the settler's reads; ``run`` answers an error
        with no rows)."""
        if not self.driver:
            raise RuntimeError("no connection to Neo4j")
        with self.driver.session() as session:
            return [dict(record) for record in session.run(query, params or {}, timeout=NEO4J_READ_TIMEOUT)]

    def read_link_tlp_changed(self) -> List[str]:
        """The refs of the report nodes whose level the settler has not carried to their links yet
        (``link_tlp.CHANGED_QUERY``). Raises on any error (2026-11-29)."""
        return sorted({str(r["record_ref"]) for r in self._strict_rows(link_tlp.CHANGED_QUERY) if r.get("record_ref")})

    def report_feed_has_refs(self, feed: str) -> bool:
        """Whether the report feed *feed* has a ref on a ``SOURCED_FROM`` edge of the graph's items
        (``link_tlp.FEED_REFS_EXIST_QUERIES``). Raises on any error (2026-11-29)."""
        rows = self._strict_rows(link_tlp.FEED_REFS_EXIST_QUERIES[feed])
        return bool(rows and rows[0].get("has_refs"))

    def settle_link_tlp(self, levels: link_tlp.LinkLevels, visit_refs: Sequence[str]) -> "LinkTlpSettleResult":
        """Carry the report records' current levels to the feed and campaign links that cite them (2026-11-29, build
        spec L1-6): the sync's settler, after the report phase.

        For each type of ``link_tlp.FEED_LINK_TYPES`` and ``CAMPAIGN_LINK_TYPES``, one read
        (``relationship_provenance.settle_visit_query``) gives the links to visit (a restricted R entry, or a ref of
        *visit_refs* in ``source_refs``) and the counts; one ``apoc.periodic.iterate`` over their element ids
        (``settle_write_statement``, batches of ``SETTLE_BATCH_SIZE``) re-levels them with *levels*. Only the feeds
        that have report nodes are re-levelled (``levels.feeds_without_nodes`` keep their write level). A type that
        fails is listed in ``failed`` (its name and the error type, never a message) and the others still run; the
        caller writes no stamp then. Logs nothing (the caller logs the counts)."""
        param = levels.as_param()
        settle_feeds = [feed for feed in link_tlp.REPORT_FEEDS if feed not in levels.feeds_without_nodes]
        visit = sorted({str(ref) for ref in visit_refs if ref})
        settled: Dict[str, int] = {}
        failed: List[Tuple[str, str]] = []
        restricted = opened = unjoined = 0
        for rel_type in link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES:
            try:
                rows = self._strict_rows(
                    _rel_prov.settle_visit_query(rel_type),
                    {"link_levels": param, "visit_refs": visit, "settle_feeds": settle_feeds},
                )
                row = rows[0] if rows else {}
                ids = [str(x) for x in (row.get("ids") or []) if x]
                settled[rel_type] = len(ids)
                if not ids:
                    continue
                with self.driver.session() as session:
                    record = session.run(
                        "CALL apoc.periodic.iterate($outer, $inner, {batchSize: $batch, parallel: false, "
                        f"params: $params}}) YIELD {APOC_ITERATE_YIELD} RETURN {APOC_ITERATE_YIELD}",
                        {
                            "outer": "UNWIND $ids AS _id RETURN _id",
                            "inner": _rel_prov.settle_write_statement(rel_type),
                            "batch": _rel_prov.SETTLE_BATCH_SIZE,
                            "params": {"ids": ids, "link_levels": param, "settle_feeds": settle_feeds},
                        },
                        timeout=NEO4J_READ_TIMEOUT,
                    ).single()
                if record is None or apoc_iterate_failures(record):
                    failed.append((rel_type, "BatchFailed"))
                    continue
                restricted += int(row.get("refs_restricted") or 0)
                opened += int(row.get("refs_opened") or 0)
                unjoined += int(row.get("unjoined") or 0)
            except Exception as e:  # noqa: BLE001 — named by its type only
                failed.append((rel_type, type(e).__name__))
        return LinkTlpSettleResult(settled, restricted, opened, unjoined, failed)

    def stamp_link_tlp_settled(self, changed: Sequence[str]) -> int:
        """Stamp ``link_tlp_settled`` with the node's ``tlp`` on the EdgeGuard report nodes of *changed* and on every
        one without a stamp (``link_tlp.STAMP_QUERIES``; 2026-11-29). Raises on any error; returns the nodes
        stamped."""
        if not self.driver:
            raise RuntimeError("no connection to Neo4j")
        stamped = 0
        refs = sorted({str(ref) for ref in changed if ref})
        with self.driver.session() as session:
            for label in sorted(link_tlp.STAMP_QUERIES):
                record = session.run(
                    link_tlp.STAMP_QUERIES[label], {"changed": refs}, timeout=NEO4J_READ_TIMEOUT
                ).single()
                stamped += int((record["stamped"] if record is not None else 0) or 0)
        return stamped

    @retry_with_backoff(max_retries=3)
    def run(self, query: str, parameters: Dict = None, timeout: int = None) -> List[Dict]:
        """
        Run a generic query with retry logic.

        Args:
            query: Cypher query string
            parameters: Query parameters
            timeout: Query timeout in seconds

        Returns:
            List of result records
        """
        if not self.driver:
            logger.error("Cannot run query: no connection to Neo4j")
            return []

        timeout = timeout or NEO4J_READ_TIMEOUT
        parameters = parameters or {}

        _t0 = time.monotonic()
        try:
            with self.driver.session() as session:
                result = session.run(query, parameters, timeout=timeout)
                records = [dict(record) for record in result]
            if _METRICS_AVAILABLE:
                NEO4J_QUERIES.labels(query_type="cypher", status="success").inc()
                NEO4J_QUERY_DURATION.labels(query_type="cypher").observe(time.monotonic() - _t0)
            return records
        except neo4j_exceptions.CypherSyntaxError as e:
            if _METRICS_AVAILABLE:
                NEO4J_QUERIES.labels(query_type="cypher", status="error").inc()
            logger.error(f"Cypher syntax error: {e}")
            return []
        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            if _METRICS_AVAILABLE:
                NEO4J_QUERIES.labels(query_type="cypher", status="error").inc()
            raise  # let @retry_with_backoff handle transient errors
        except neo4j_exceptions.DatabaseError as e:
            # PR-N15 (2026-04-21 pre-baseline audit Fix #1): distinguish
            # retryable DatabaseError subtypes from terminal ones via
            # the shared ``_is_retryable_neo4j_error`` classifier. Pre-
            # PR-N15, every DatabaseError was swallowed (returned ``[]``)
            # — including ``Neo.DatabaseError.Statement.ExecutionFailed``
            # which wraps deadlocks and lock-acquisition timeouts. At
            # 730d baseline scale with concurrent build_relationships
            # and enrichment writers, that silent-zero-edge pattern was
            # guaranteed to fire (same class as PR-N7 deadlock-bug but
            # in a different layer). Retryable → re-raise so the
            # decorator retries; terminal → return [] (schema / constraint
            # / syntax are never fixed by retrying).
            if _METRICS_AVAILABLE:
                NEO4J_QUERIES.labels(query_type="cypher", status="error").inc()
            if _is_retryable_neo4j_error(e):
                code = getattr(e, "code", "")
                logger.warning(
                    "Neo4j DatabaseError classified as retryable (code=%r); re-raising for retry decorator. Error: %s",
                    code,
                    e,
                )
                raise
            logger.error(f"Neo4j database error (terminal): {type(e).__name__}: {e}")
            return []

    # Node batch of ``clear_all`` and ``clear_edgeguard_managed``; their relationships go first, in
    # batches of 50,000 (``_delete_relationships_batched``).
    _CLEAR_NODE_BATCH = 10_000

    @staticmethod
    def _delete_relationships_batched(
        session, match_clause: str, batch_size: int = 50_000, progress: Optional[_ClearProgress] = None
    ) -> int:
        """Delete the relationships selected by ``match_clause`` (which binds ``r``) in
        batches of ``batch_size`` until a batch deletes nothing. Returns the total; ``progress``
        counts each batch as it commits, so a clear that fails later still knows what went.

        Deleting relationships ahead of the node batches keeps each transaction's
        working set bounded by ``batch_size`` edges instead of by the degree of
        whatever nodes land in a ``DETACH DELETE`` batch. On the 2026-09 graph
        (478K nodes, 2.66M relationships) the first 10,000-node batch held hubs
        (Source, Tactic, popular Malware) and ran a 2g heap out of memory
        (``Neo.TransientError.General.OutOfMemoryError``, 2026-10-12).
        """
        total = 0
        while True:
            result = session.run(
                f"{match_clause} WITH DISTINCT r LIMIT {batch_size} DELETE r RETURN count(r) AS deleted",
                timeout=NEO4J_READ_TIMEOUT,
            )
            batch_deleted = result.single()["deleted"]
            if not batch_deleted:
                return total
            total += batch_deleted
            if progress is not None:
                progress.relationships += batch_deleted
            logger.debug(f"Deleted batch of {batch_deleted} relationships")

    @staticmethod
    def _record_failed_clear(
        operation: str,
        scope: str,
        progress: _ClearProgress,
        exc: BaseException,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Audit line of a clear attempt that failed after deleting something (2026-10-23).

        ``affected`` is the nodes this attempt deleted before ``exc``; ``details`` adds the
        relationships it deleted, ``outcome = "failed"`` and the error's type. An attempt that
        deleted nothing writes no line. ``@retry_with_backoff`` runs a clear again after a
        transient error and each attempt writes its own line, so the lines of one run add up to
        what it deleted.
        """
        if not (progress.nodes or progress.relationships):
            return
        record_destructive_op(
            operation,
            target="neo4j",
            affected=progress.nodes,
            scope=scope,
            details={
                **(details or {}),
                "relationships_deleted": progress.relationships,
                "outcome": "failed",
                "error": type(exc).__name__,
            },
        )

    @retry_with_backoff(max_retries=3)
    def clear_all(self) -> bool:
        """
        Clear all nodes and relationships safely.

        Returns:
            True if successful, False otherwise
        """
        if not self.driver:
            logger.error("Cannot clear: no connection to Neo4j")
            return False

        progress = _ClearProgress()
        try:
            logger.warning("Clearing all nodes and relationships from Neo4j...")
            with self.driver.session() as session:
                # Get counts before clearing
                counts = session.run("MATCH (n) RETURN count(n) as count", timeout=NEO4J_READ_TIMEOUT)
                node_count = counts.single()["count"]

                # Relationships first, in bounded batches (see _delete_relationships_batched).
                self._delete_relationships_batched(session, "MATCH ()-[r]->()", progress=progress)

                # Clear in batches to avoid memory issues
                while progress.nodes < node_count:
                    result = session.run(
                        f"MATCH (n) WITH n LIMIT {self._CLEAR_NODE_BATCH} DETACH DELETE n RETURN count(n) as deleted",
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    batch_deleted = result.single()["deleted"]
                    if batch_deleted == 0:
                        break
                    progress.nodes += batch_deleted
                    logger.debug(f"Deleted batch of {batch_deleted} nodes")

                # Clear Source nodes
                session.run("MATCH (s:Source) DETACH DELETE s", timeout=NEO4J_READ_TIMEOUT).consume()

            logger.info(f"Cleared {progress.nodes} nodes and {progress.relationships} relationships")
            record_destructive_op("clear_all", target="neo4j", affected=progress.nodes, scope="every node")
            self.clear_nodes_deleted += progress.nodes
            return True

        except Exception as e:
            # A delete that fails part-way is recorded with what it deleted, before a retry or the
            # False return.
            self.clear_nodes_deleted += progress.nodes
            self._record_failed_clear("clear_all", "every node", progress, e)
            if isinstance(e, _CLEAR_RETRYABLE_ERRORS):
                raise  # let @retry_with_backoff handle transient errors
            logger.error(f"Error clearing Neo4j: {e}")
            return False

    @staticmethod
    def _count_clear_scope(session: Any, node: str) -> Dict[str, int]:
        """Counts of the edgeguard-only clear for the node pattern ``node`` (``_clear_scope_pattern``):
        ``managed`` — the nodes it deletes (``edgeguard_managed = true``); ``others`` — the nodes it
        keeps; ``enriched`` — the kept nodes EdgeGuard wrote to (``edgeguard_enriched = true``)."""
        managed = session.run(
            f"MATCH {node} WHERE n.edgeguard_managed = true RETURN count(n) AS count",
            timeout=NEO4J_READ_TIMEOUT,
        ).single()["count"]
        others = session.run(
            f"MATCH {node} WHERE coalesce(n.edgeguard_managed, false) <> true RETURN count(n) AS count",
            timeout=NEO4J_READ_TIMEOUT,
        ).single()["count"]
        enriched = session.run(
            f"MATCH {node} WHERE coalesce(n.edgeguard_managed, false) <> true AND n.edgeguard_enriched = true "
            "RETURN count(n) AS count",
            timeout=NEO4J_READ_TIMEOUT,
        ).single()["count"]
        return {"managed": managed, "others": others, "enriched": enriched}

    def count_edgeguard_managed(self, label: Optional[str] = None) -> Dict[str, int]:
        """What ``clear_edgeguard_managed(label)`` would delete and keep, without deleting (2026-10).

        Returns ``{"managed", "others", "enriched"}`` (see ``_count_clear_scope``); ``managed +
        others`` is every node in the scope's label, or in the database without a label. Used by
        ``scripts/clear_neo4j.py`` for its preview. Raises ValueError for a label outside the
        allow-list (before any statement) and the driver's error when Neo4j cannot answer.
        """
        node = _clear_scope_pattern(label)
        if not self.driver:
            raise RuntimeError("Cannot count: no connection to Neo4j")
        with self.driver.session() as session:
            return self._count_clear_scope(session, node)

    @retry_with_backoff(max_retries=3)
    def clear_edgeguard_managed(self, label: Optional[str] = None) -> bool:
        """Delete only the nodes EdgeGuard created (2026-10, fresh-baseline PR).

        Scoped by the ownership marker ``n.edgeguard_managed = true``, which every
        node MERGE stamps on its create path only. Nodes EdgeGuard merely wrote to
        (``edgeguard_enriched = true`` — a partner created them first) and nodes it
        never touched — ResilMesh's topology, identity and mission layers on a shared
        database — are left in place, EdgeGuard's properties on them included.
        ``DETACH DELETE`` also removes every relationship attached to a deleted node,
        including any a partner drew to it; that is unavoidable when the node goes.
        ``label`` narrows the delete, and the counts, to that one label
        (``scripts/clear_neo4j.py --label``); a label outside the allow-list raises
        ValueError before any statement runs.

        Returns:
            True if successful, False otherwise
        """
        node = _clear_scope_pattern(label)
        what = "EdgeGuard-managed nodes" if label is None else f"EdgeGuard-managed {label} nodes"
        scope = "edgeguard_managed = true" if label is None else f"edgeguard_managed = true AND n:{label}"
        if not self.driver:
            logger.error("Cannot clear: no connection to Neo4j")
            return False

        progress = _ClearProgress()
        details: Dict[str, Any] = {}
        try:
            logger.warning("Clearing %s (edgeguard_managed = true) from Neo4j...", what)
            with self.driver.session() as session:
                counts = self._count_clear_scope(session, node)
                node_count, others, enriched = counts["managed"], counts["others"], counts["enriched"]
                logger.info(
                    "EdgeGuard-created nodes: %s; nodes left untouched: %s (of which EdgeGuard-enriched: %s)",
                    node_count,
                    others,
                    enriched,
                )
                details = {"left_untouched": others, "enriched_kept": enriched}
                if label is not None:
                    details["label"] = label

                # Relationships touching a marked node first, in bounded batches (same heap
                # reason as clear_all); a relationship on a node that goes, goes with it.
                self._delete_relationships_batched(
                    session, f"MATCH {node}-[r]-() WHERE n.edgeguard_managed = true", progress=progress
                )

                while progress.nodes < node_count:
                    result = session.run(
                        f"MATCH {node} WHERE n.edgeguard_managed = true WITH n LIMIT {self._CLEAR_NODE_BATCH} "
                        "DETACH DELETE n RETURN count(n) AS deleted",
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    batch_deleted = result.single()["deleted"]
                    if batch_deleted == 0:
                        break
                    progress.nodes += batch_deleted
                    logger.debug(f"Deleted batch of {batch_deleted} EdgeGuard-managed nodes")

            logger.info(f"Cleared {progress.nodes} {what} and {progress.relationships} relationships")
            record_destructive_op(
                "clear_edgeguard_managed",
                target="neo4j",
                affected=progress.nodes,
                scope=scope,
                details=details,
            )
            self.clear_nodes_deleted += progress.nodes
            return True

        except Exception as e:
            # Recorded with what this attempt deleted, before a retry or the False return.
            self.clear_nodes_deleted += progress.nodes
            self._record_failed_clear("clear_edgeguard_managed", scope, progress, e, details)
            if isinstance(e, _CLEAR_RETRYABLE_ERRORS):
                raise  # let @retry_with_backoff handle transient errors
            logger.error(f"Error clearing EdgeGuard-managed data from Neo4j: {e}")
            return False

    @retry_with_backoff(max_retries=3)
    def create_constraints(self) -> Tuple[int, int]:
        """
        Create UNIQUE constraints with error handling.

        Returns:
            Tuple of (success_count, error_count)
        """
        if not self.driver:
            logger.error("Cannot create constraints: no connection")
            return 0, 0

        success_count = 0
        error_count = 0

        # 2026-11-28: the constraints EdgeGuard declared and no longer declares, dropped only in a shape EdgeGuard
        # declared under that name (``constraint_shapes``): one SHOW read, then a drop per match. A constraint
        # another system created under such a name in another shape stays. A failed read leaves every
        # constraint as it is and counts one error; the next schema setup tries again.
        with self.driver.session() as session:
            error_count += self._drop_obsolete_constraints(session)

        # 2026-11-28: the compound (name/cve_id, tag) keys of v2026.3.28 are dropped by shape above, so the
        # single keys declared under the same names are never dropped; until 2026-11-28 a name-only drop here
        # dropped and rebuilt them at every schema setup.
        old_constraints = [
            # 2026-10 shared-database contract: UNIQUE constraints EdgeGuard used to declare on
            # partner-owned labels (SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT). Dropped on every run
            # so a database created by an older build converges without manual DDL; a no-op once absent.
            # Deliberately by name, unlike the drops by shape above (2026-11-28): these six have been dropped
            # by name on every schema setup since 2026-10.
            "DROP CONSTRAINT device_key IF EXISTS",
            "DROP CONSTRAINT networkservice_key IF EXISTS",
            "DROP CONSTRAINT softwareversion_key IF EXISTS",
            "DROP CONSTRAINT application_key IF EXISTS",
            "DROP CONSTRAINT role_key IF EXISTS",
            "DROP CONSTRAINT user_key IF EXISTS",
        ]
        with self.driver.session() as session:
            for stmt in old_constraints:
                try:
                    session.run(stmt, timeout=NEO4J_READ_TIMEOUT).consume()
                except Exception as drop_err:
                    # PR #33 round 13: silent ``except: pass`` replaced with a
                    # DEBUG log so an operator running in verbose mode can see
                    # which old-constraint drops were no-ops vs which silently
                    # masked a real schema error. Most invocations are no-ops
                    # (constraint already absent on a fresh DB), so DEBUG is
                    # the right level — INFO would spam.
                    logger.debug("Drop legacy constraint %r: %s (likely already absent)", stmt[:60], drop_err)

            # Deduplicate CVSS nodes before creating single-key constraints.
            # Old compound key (cve_id, tag) may have created multiple nodes per CVE.
            # Keep the first node (by elementId), move relationships, delete duplicates.
            for cvss_label in ("CVSSv31", "CVSSv30", "CVSSv2", "CVSSv40"):
                try:
                    dedup_result = session.run(
                        f"""
                        MATCH (n:{cvss_label})
                        // 2026-10: never group on a null key (every key-less node would fall into one
                        // group and all but the first be deleted) and never touch partner-created nodes.
                        WHERE n.cve_id IS NOT NULL AND n.edgeguard_managed = true
                        WITH n.cve_id AS cid, collect(n) AS nodes
                        WHERE size(nodes) > 1
                        WITH nodes[0] AS keep, nodes[1..] AS dups
                        UNWIND dups AS dup
                        // The keeper already carries the CVE edge; the duplicate's relationships go with it.
                        WITH keep, dup
                        OPTIONAL MATCH (dup)-[r]-()
                        DELETE r
                        DETACH DELETE dup
                        RETURN count(dup) AS removed
                        """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    row = dedup_result.single()
                    removed = row["removed"] if row else 0
                    if removed > 0:
                        logger.info("CVSS dedup: removed %s duplicate %s nodes", removed, cvss_label)
                        record_destructive_op("cvss_dedup", target="neo4j", affected=removed, scope=cvss_label)
                except Exception as e:
                    logger.debug("CVSS dedup for %s skipped: %s", cvss_label, e)

        constraints = [
            # Source nodes
            "CREATE CONSTRAINT source_key IF NOT EXISTS FOR (s:Source) REQUIRE (s.source_id) IS UNIQUE",
            "CREATE CONSTRAINT cve_key IF NOT EXISTS FOR (c:CVE) REQUIRE (c.cve_id) IS UNIQUE",
            # 2026-11-28: none on the ResilMesh finding label, whose cve_id recurs (one finding per host or
            # software version; SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT); create_indexes indexes its cve_id.
            # Indicator: match the 2-field MERGE key used in merge_indicators_batch
            "CREATE CONSTRAINT indicator_key IF NOT EXISTS FOR (i:Indicator) REQUIRE (i.indicator_type, i.value) IS UNIQUE",
            # Threat-graph node types
            "CREATE CONSTRAINT malware_key IF NOT EXISTS FOR (m:Malware) REQUIRE (m.name) IS UNIQUE",
            "CREATE CONSTRAINT actor_key IF NOT EXISTS FOR (a:ThreatActor) REQUIRE (a.name) IS UNIQUE",
            "CREATE CONSTRAINT technique_key IF NOT EXISTS FOR (t:Technique) REQUIRE (t.mitre_id) IS UNIQUE",
            # MITRE tactics — 14 fixed nodes; unique by mitre_id only
            "CREATE CONSTRAINT tactic_key IF NOT EXISTS FOR (t:Tactic) REQUIRE (t.mitre_id) IS UNIQUE",
            # Tool nodes — MITRE tools, keyed by mitre_id only
            "CREATE CONSTRAINT tool_key IF NOT EXISTS FOR (t:Tool) REQUIRE (t.mitre_id) IS UNIQUE",
            # Sector nodes — created dynamically; must stay unique by name
            "CREATE CONSTRAINT sector_key IF NOT EXISTS FOR (s:Sector) REQUIRE (s.name) IS UNIQUE",
            # CVSS sub-nodes — one per CVE (CVSS scores are properties of the vuln, not the source)
            "CREATE CONSTRAINT cvssv31_key IF NOT EXISTS FOR (n:CVSSv31) REQUIRE (n.cve_id) IS UNIQUE",
            "CREATE CONSTRAINT cvssv2_key IF NOT EXISTS FOR (n:CVSSv2) REQUIRE (n.cve_id) IS UNIQUE",
            "CREATE CONSTRAINT cvssv30_key IF NOT EXISTS FOR (n:CVSSv30) REQUIRE (n.cve_id) IS UNIQUE",
            "CREATE CONSTRAINT cvssv40_key IF NOT EXISTS FOR (n:CVSSv40) REQUIRE (n.cve_id) IS UNIQUE",
            # Campaign nodes — one per actor, keyed by name only
            "CREATE CONSTRAINT campaign_key IF NOT EXISTS FOR (c:Campaign) REQUIRE (c.name) IS UNIQUE",
            # PR #34 round 26 (invariant audit): added the missing 10 UNIQUE
            # constraints to match the labels declared in
            # ``node_identity._NATURAL_KEYS``. Without these, two concurrent
            # MERGEs on the same logical (label, key) could create duplicate
            # nodes — silently violating the deterministic-uuid contract that
            # underpins delta sync. Pinned by
            # ``test_every_natural_key_label_has_a_unique_constraint``.
            # ResilMesh / topology — only the keys that are unique in CRUSOE's own model as well.
            # 2026-10: Device / NetworkService / SoftwareVersion / Application / Role / User are no
            # longer constrained (SHARED_LABELS_WITHOUT_UNIQUE_CONSTRAINT): their keys recur
            # legitimately in the partner's data, so a UNIQUE created here made the partner's own
            # writes fail. Instances an older build created are dropped above.
            "CREATE CONSTRAINT ip_key IF NOT EXISTS FOR (n:IP) REQUIRE (n.address) IS UNIQUE",
            "CREATE CONSTRAINT host_key IF NOT EXISTS FOR (n:Host) REQUIRE (n.hostname) IS UNIQUE",
            "CREATE CONSTRAINT subnet_key IF NOT EXISTS FOR (n:Subnet) REQUIRE (n.range) IS UNIQUE",
            # Alert: alert_id is the upstream-provided idempotency key.
            "CREATE CONSTRAINT alert_key IF NOT EXISTS FOR (n:Alert) REQUIRE (n.alert_id) IS UNIQUE",
            # 2026-11-07, report records: one node per source record, keyed by the record's exact source_refs
            # string (``node_identity._NATURAL_KEYS``); created ahead of the sync that writes the nodes.
            "CREATE CONSTRAINT threatreport_key IF NOT EXISTS FOR (r:ThreatReport) REQUIRE (r.record_ref) IS UNIQUE",
            "CREATE CONSTRAINT vulnerabilityadvisory_key IF NOT EXISTS FOR (r:VulnerabilityAdvisory) REQUIRE (r.record_ref) IS UNIQUE",
        ]

        with self.driver.session() as session:
            for constraint in constraints:
                try:
                    session.run(constraint, timeout=NEO4J_READ_TIMEOUT).consume()
                    logger.info(f"Constraint created: {constraint[:50]}...")
                    success_count += 1
                except neo4j_exceptions.DatabaseError as e:
                    # 2026-11-28: an error, not a success. ``IF NOT EXISTS`` makes an existing constraint a no-op;
                    # a DatabaseError is a constraint Neo4j could not build (``ConstraintCreationFailed``: nodes
                    # that break it), so the key is missing until the data is fixed.
                    logger.warning("[SCHEMA] constraint not created: %s (%s: %s)", constraint[:90], type(e).__name__, e)
                    error_count += 1
                except Exception as e:
                    logger.warning(f"Constraint error: {e}")
                    error_count += 1

        logger.info(f"Constraints: {success_count} succeeded, {error_count} failed")
        return success_count, error_count

    @staticmethod
    def _drop_obsolete_constraints(session: Any) -> int:
        """Drop each constraint ``SHOW CONSTRAINTS`` shows in a shape of
        ``constraint_shapes.OBSOLETE_CONSTRAINT_SHAPES``; returns the number of errors (2026-11-28).

        EdgeGuard's live key of such a name (``constraint_shapes.LIVE_CONSTRAINT_SHAPES``) is left and logged
        at DEBUG; a constraint of such a name in a shape EdgeGuard never declared is left and logged at INFO.
        A failed read logs a WARNING and drops nothing; a failed drop logs a WARNING. Each counts one error."""
        try:
            rows = [
                dict(record)
                for record in session.run(
                    constraint_shapes.OBSOLETE_CONSTRAINTS_QUERY,
                    constraint_shapes.obsolete_constraints_params(),
                    timeout=NEO4J_READ_TIMEOUT,
                )
            ]
        except Exception as e:  # noqa: BLE001 - every constraint stays; the next schema setup tries again
            logger.warning(
                "[SCHEMA] could not read the constraints to drop (%s: %s); none dropped", type(e).__name__, e
            )
            return 1
        drop, kept = constraint_shapes.obsolete_constraints(rows)
        for row in kept:
            if constraint_shapes.is_live_constraint(row):  # the key create_constraints declares under that name
                logger.debug("[SCHEMA] constraint %s kept: EdgeGuard's live key", row.get("name"))
                continue
            logger.info(
                "[SCHEMA] constraint %s kept: %s on %s %s is not a shape EdgeGuard declared under that name",
                row.get("name"),
                row.get("type"),
                row.get("labels"),
                row.get("properties"),
            )
        errors = 0
        for name in drop:
            if name not in constraint_shapes.OBSOLETE_CONSTRAINT_SHAPES:  # only names of the table reach Cypher
                continue
            try:
                session.run(f"DROP CONSTRAINT {name} IF EXISTS", timeout=NEO4J_READ_TIMEOUT).consume()
                logger.info("[SCHEMA] dropped constraint %s: a shape EdgeGuard no longer declares", name)
            except Exception as e:  # noqa: BLE001 - counted; the next schema setup tries again
                logger.warning("[SCHEMA] could not drop constraint %s (%s: %s)", name, type(e).__name__, e)
                errors += 1
        return errors

    @retry_with_backoff(max_retries=3)
    def create_indexes(self) -> Tuple[int, int]:
        """
        Create indexes for performance.

        Returns:
            Tuple of (success_count, error_count)
        """
        if not self.driver:
            logger.error("Cannot create indexes: no connection")
            return 0, 0

        indexes = [
            "CREATE INDEX source_id_idx IF NOT EXISTS FOR (s:Source) ON (s.source_id)",
            # 2026-11-28: the ResilMesh findings' cve_id, read by the REFERS_TO bridge (bridge_vulnerability_cve)
            # and every lookup of a CVE's findings; a plain index, since several findings share one cve_id. While
            # an index of the same schema exists under another name (a partner's, or a constraint's own), IF NOT
            # EXISTS creates nothing; create_constraints drops EdgeGuard's old key on that schema first.
            "CREATE INDEX vulnerability_cve IF NOT EXISTS FOR (v:Vulnerability) ON (v.cve_id)",
            "CREATE INDEX indicator_value IF NOT EXISTS FOR (i:Indicator) ON (i.value)",
            "CREATE INDEX indicator_type IF NOT EXISTS FOR (i:Indicator) ON (i.indicator_type)",
            "CREATE INDEX indicator_source IF NOT EXISTS FOR (i:Indicator) ON (i.source)",
            "CREATE INDEX indicator_zone IF NOT EXISTS FOR (i:Indicator) ON (i.zone)",
            "CREATE INDEX malware_name IF NOT EXISTS FOR (m:Malware) ON (m.name)",
            "CREATE INDEX actor_name IF NOT EXISTS FOR (a:ThreatActor) ON (a.name)",
            "CREATE INDEX technique_mitre IF NOT EXISTS FOR (t:Technique) ON (t.mitre_id)",
            # PR #34 round 18: dropped indicator_original_source +
            # vulnerability_original_source indexes — the n.original_source
            # property they backed had ZERO production readers (no GraphQL
            # field, no STIX export, no Cypher MATCH/WHERE). The Python
            # helper that EXTRACTS original_source from MISP tags is alive
            # (it derives the canonical `source` field), only the Neo4j
            # property write + indexes were dead.
            # Active/inactive tracking indexes
            "CREATE INDEX indicator_active IF NOT EXISTS FOR (i:Indicator) ON (i.active)",
            "CREATE INDEX vulnerability_active IF NOT EXISTS FOR (v:Vulnerability) ON (v.active)",
            # PR #33 round 10: dropped 5 legacy-scalar indexes (indicator/
            # vulnerability/malware/actor _misp_event_id and
            # indicator_misp_attribute_id). All readers now match against
            # misp_event_ids[] / misp_attribute_ids[] via list-membership
            # predicates (`eid IN n.misp_event_ids`) — Neo4j 5 handles those
            # without an index; an explicit array-membership index would only
            # help at much larger scale (>10M rows).
            "CREATE INDEX tactic_shortname IF NOT EXISTS FOR (t:Tactic) ON (t.shortname)",
            "CREATE INDEX technique_tactic_phases IF NOT EXISTS FOR (t:Technique) ON (t.tactic_phases)",
            # CVSS sub-node lookup indexes
            "CREATE INDEX cvssv31_cve_id IF NOT EXISTS FOR (n:CVSSv31) ON (n.cve_id)",
            "CREATE INDEX cvssv30_cve_id IF NOT EXISTS FOR (n:CVSSv30) ON (n.cve_id)",
            "CREATE INDEX cvssv2_cve_id IF NOT EXISTS FOR (n:CVSSv2) ON (n.cve_id)",
            "CREATE INDEX cvssv40_cve_id IF NOT EXISTS FOR (n:CVSSv40) ON (n.cve_id)",
            # Campaign enrichment indexes
            "CREATE INDEX campaign_actor_name IF NOT EXISTS FOR (c:Campaign) ON (c.actor_name)",
            "CREATE INDEX campaign_zone IF NOT EXISTS FOR (c:Campaign) ON (c.zone)",
            # Decay / active tracking
            "CREATE INDEX indicator_last_updated IF NOT EXISTS FOR (i:Indicator) ON (i.last_updated)",
            "CREATE INDEX vulnerability_last_updated IF NOT EXISTS FOR (v:Vulnerability) ON (v.last_updated)",
            # PR (S5) (architecture redesign — Performance agent):
            # node-level indexes on first_seen_at_source / last_seen_at_source
            # were proposed in an earlier draft but are now obsolete —
            # those properties no longer exist on nodes (they live on
            # SOURCED_FROM edges). For node-level "recent IOCs"
            # dashboards we keep the existing first_imported_at /
            # last_updated indexes (added below). For per-source
            # timestamp queries, the SOURCED_FROM edge traversal goes
            # through the existing :Source(source_id) index and the
            # SOURCED_FROM edge type — Neo4j 5.x edge-property
            # indexes are not needed for our query shapes (we always
            # arrive at edges via a node match, never via a property
            # lookup on the relationship).
            "CREATE INDEX indicator_first_imported_at IF NOT EXISTS FOR (i:Indicator) ON (i.first_imported_at)",
            # 2026-10-16: the time an indicator ages from, and the per-tier counts of the aging job.
            "CREATE INDEX indicator_last_reported_at IF NOT EXISTS FOR (i:Indicator) ON (i.last_reported_at)",
            "CREATE INDEX indicator_aging_tier IF NOT EXISTS FOR (i:Indicator) ON (i.aging_tier)",
            "CREATE INDEX vulnerability_first_imported_at IF NOT EXISTS FOR (v:Vulnerability) ON (v.first_imported_at)",
            "CREATE INDEX campaign_first_seen IF NOT EXISTS FOR (c:Campaign) ON (c.first_seen)",
            "CREATE INDEX campaign_last_seen IF NOT EXISTS FOR (c:Campaign) ON (c.last_seen)",
            # build_relationships performance: CVE.cve_id needed for EXPLOITS query
            "CREATE INDEX cve_cve_id IF NOT EXISTS FOR (c:CVE) ON (c.cve_id)",
            # GraphRAG retrieval shapes (2026-06, Stage-2 dataset): CVSS range scans
            # (cvss_score >= $min_cvss) + KEV filters (cisa_exploit_add IS NOT NULL /
            # >= $since) — see tests/test_cypher_query_catalog.py _TI_GRAPHRAG.
            "CREATE INDEX cve_cvss_score IF NOT EXISTS FOR (c:CVE) ON (c.cvss_score)",
            "CREATE INDEX cve_cisa_exploit_add IF NOT EXISTS FOR (c:CVE) ON (c.cisa_exploit_add)",
            # Deterministic per-node UUID indexes — added 2026-04 for delta-sync
            # local→cloud (cloud MERGEs by uuid) and self-describing edge serialization
            # (xAI / RAG consumers resolve r.src_uuid / r.trg_uuid back to nodes by uuid).
            # Index, not UNIQUE constraint — natural-key UNIQUE constraints already
            # prevent duplicate nodes; UUIDv5 collisions are negligible; and the
            # constraint creation can't run before the backfill populates the field.
            "CREATE INDEX indicator_uuid IF NOT EXISTS FOR (i:Indicator) ON (i.uuid)",
            "CREATE INDEX vulnerability_uuid IF NOT EXISTS FOR (v:Vulnerability) ON (v.uuid)",
            "CREATE INDEX cve_uuid IF NOT EXISTS FOR (c:CVE) ON (c.uuid)",
            "CREATE INDEX malware_uuid IF NOT EXISTS FOR (m:Malware) ON (m.uuid)",
            "CREATE INDEX actor_uuid IF NOT EXISTS FOR (a:ThreatActor) ON (a.uuid)",
            "CREATE INDEX technique_uuid IF NOT EXISTS FOR (t:Technique) ON (t.uuid)",
            "CREATE INDEX tactic_uuid IF NOT EXISTS FOR (t:Tactic) ON (t.uuid)",
            "CREATE INDEX tool_uuid IF NOT EXISTS FOR (t:Tool) ON (t.uuid)",
            "CREATE INDEX sector_uuid IF NOT EXISTS FOR (s:Sector) ON (s.uuid)",
            "CREATE INDEX source_uuid IF NOT EXISTS FOR (s:Source) ON (s.uuid)",
            "CREATE INDEX campaign_uuid IF NOT EXISTS FOR (c:Campaign) ON (c.uuid)",
            "CREATE INDEX cvssv2_uuid IF NOT EXISTS FOR (n:CVSSv2) ON (n.uuid)",
            "CREATE INDEX cvssv30_uuid IF NOT EXISTS FOR (n:CVSSv30) ON (n.uuid)",
            "CREATE INDEX cvssv31_uuid IF NOT EXISTS FOR (n:CVSSv31) ON (n.uuid)",
            "CREATE INDEX cvssv40_uuid IF NOT EXISTS FOR (n:CVSSv40) ON (n.uuid)",
            # Topology uuid indexes — added 2026-04 round 7 to close the gap that the
            # 8 ResilMesh topology merge_* functions weren't stamping n.uuid (audit
            # finding after PR #33 round 6).
            "CREATE INDEX ip_uuid IF NOT EXISTS FOR (i:IP) ON (i.uuid)",
            "CREATE INDEX host_uuid IF NOT EXISTS FOR (h:Host) ON (h.uuid)",
            "CREATE INDEX device_uuid IF NOT EXISTS FOR (d:Device) ON (d.uuid)",
            "CREATE INDEX subnet_uuid IF NOT EXISTS FOR (s:Subnet) ON (s.uuid)",
            "CREATE INDEX networkservice_uuid IF NOT EXISTS FOR (n:NetworkService) ON (n.uuid)",
            "CREATE INDEX softwareversion_uuid IF NOT EXISTS FOR (sv:SoftwareVersion) ON (sv.uuid)",
            "CREATE INDEX application_uuid IF NOT EXISTS FOR (a:Application) ON (a.uuid)",
            "CREATE INDEX role_uuid IF NOT EXISTS FOR (r:Role) ON (r.uuid)",
            # PR #34 round 23: User + Alert uuid indexes — close the
            # delta-sync coverage gap. Both labels now stamp n.uuid in their
            # respective MERGE sites (merge_resilmesh_user, create_alert_node).
            "CREATE INDEX user_uuid IF NOT EXISTS FOR (u:User) ON (u.uuid)",
            "CREATE INDEX alert_uuid IF NOT EXISTS FOR (a:Alert) ON (a.uuid)",
            # 2026-11-28, report records: the node uuid (= the MISP Event Report uuid) and the publication time
            # (newest reports first), then the full-text indexes over the reports' public text and the entities'
            # names and descriptions. A restricted (amber, red) report node holds no title or summary, so
            # report_text indexes no restricted text.
            "CREATE INDEX threatreport_uuid IF NOT EXISTS FOR (r:ThreatReport) ON (r.uuid)",
            "CREATE INDEX vulnerabilityadvisory_uuid IF NOT EXISTS FOR (r:VulnerabilityAdvisory) ON (r.uuid)",
            "CREATE INDEX threatreport_published IF NOT EXISTS FOR (r:ThreatReport) ON (r.published)",
            "CREATE INDEX vulnerabilityadvisory_published IF NOT EXISTS FOR (r:VulnerabilityAdvisory) ON (r.published)",
            # The definitions live in ``text_search`` (one source for the writer and the search routes).
            text_search.REPORT_TEXT_INDEX_DEFINITION,
            text_search.ENTITY_TEXT_INDEX_DEFINITION,
        ]

        success_count = 0
        error_count = 0

        with self.driver.session() as session:
            for index in indexes:
                try:
                    session.run(index, timeout=NEO4J_READ_TIMEOUT).consume()
                    logger.info(f"Index created: {index[:40]}...")
                    success_count += 1
                except neo4j_exceptions.DatabaseError as e:
                    logger.debug(f"Index (may exist): {e}")
                    success_count += 1
                except (
                    neo4j_exceptions.ServiceUnavailable,
                    neo4j_exceptions.TransientError,
                    ConnectionError,
                    TimeoutError,
                ):
                    raise  # let @retry_with_backoff handle transient errors
                except Exception as e:
                    logger.warning(f"Index error: {e}")
                    error_count += 1

        logger.info(f"Indexes: {success_count} succeeded, {error_count} failed")
        return success_count, error_count

    @retry_with_backoff(max_retries=3)
    def ensure_sources(self) -> bool:
        """
        Ensure one Source node per registered source, keyed by its canonical id (``SOURCES``), and
        delete an EdgeGuard Source node keyed by a registry alias that has no relationship.

        Returns:
            True if successful
        """
        if not self.driver:
            logger.error("Cannot ensure sources: no connection")
            return False

        try:
            with self.driver.session() as session:
                for source_id, info in SOURCES.items():
                    # Deterministic Source uuid — referenced by SOURCED_FROM edges'
                    # trg_uuid stamping in merge_indicators_batch.
                    source_uuid = compute_node_uuid("Source", {"source_id": source_id})
                    query = """
                    MERGE (s:Source {source_id: $source_id})
                    ON CREATE SET s.created_at = datetime(),
                                  s.uuid = $source_uuid,
                                  s.edgeguard_managed = true
                    ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
                    SET s.name = $name,
                        s.type = $type,
                        s.reliability = $reliability,
                        s.updated_at = datetime(),
                        s.uuid = coalesce(s.uuid, $source_uuid)
                    """
                    session.run(
                        query,
                        source_id=source_id,
                        source_uuid=source_uuid,
                        name=info["name"],
                        type=info["type"],
                        reliability=info["reliability"],
                        timeout=NEO4J_READ_TIMEOUT,
                    ).consume()

                # A Source node keyed by a registry alias (``otx``, ``cisa``, ...) is never created; one
                # that a graph still holds and that has no relationship is deleted. Only EdgeGuard's own
                # nodes (``edgeguard_managed``) qualify; one with a relationship is kept.
                canonical_ids = {src.canonical_id for src in source_registry.all_sources()}
                alias_ids = sorted(source_registry.all_aliases() - canonical_ids)
                record = session.run(
                    """
                    MATCH (stale:Source)
                    WHERE stale.source_id IN $alias_ids AND stale.edgeguard_managed = true AND NOT EXISTS { (stale)--() }
                    WITH stale, stale.source_id AS source_id
                    DELETE stale
                    RETURN count(source_id) AS deleted, collect(source_id) AS source_ids
                    """,
                    alias_ids=alias_ids,
                    timeout=NEO4J_READ_TIMEOUT,
                ).single()
                deleted = record["deleted"] if record else 0
                if isinstance(deleted, int) and deleted > 0:
                    deleted_ids = sorted(str(sid) for sid in (record["source_ids"] or []))
                    logger.info(
                        f"Deleted {deleted} Source node(s) keyed by a registry alias with no relationship: "
                        + ", ".join(deleted_ids)
                    )
                    record_destructive_op(
                        "source_alias_cleanup",
                        target="neo4j",
                        affected=deleted,
                        scope="Source keyed by a registry alias, edgeguard_managed, no relationship",
                        details={"source_ids": deleted_ids},
                    )

            logger.info(f"Ensured {len(SOURCES)} Source nodes exist")
            return True

        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            raise  # let @retry_with_backoff handle transient errors
        except Exception as e:
            logger.error(f"Error ensuring sources: {e}")
            return False

    @retry_with_backoff(max_retries=3)
    def apply_sector_labels(self) -> int:
        """
        Apply secondary sector labels (e.g. :Finance, :Healthcare) to all nodes that
        carry a non-'global' zone value.  Labels are derived from the node's ``zone``
        list property and are applied with APOC so the label name is dynamic.

        This must be called *after* nodes have been merged so that the ``zone``
        property is already present. The sync calls it at its end; campaigns, which
        ``build_campaign_nodes`` creates after the sync, get theirs from that builder
        (``sector_labels``).

        Returns:
            Number of nodes with a sector zone (a zone other than ``global``) whose sector labels were
            passed to ``apoc.create.addLabels``: every such node, also one that carried its labels
            already (2026-11-02: the text said "received at least one new sector label").
        """
        if not self.driver:
            logger.error("Cannot apply sector labels: no connection")
            return 0

        # Scope to EdgeGuard-managed node labels only — avoids a full-graph scan
        # (`MATCH (n)`) and prevents accidentally labelling nodes from other
        # applications that share the same Neo4j instance.
        edgeguard_labels = SECTOR_LABELLED_NODE_LABELS
        per_label_query = """
        MATCH (n:{label})
        WHERE n.zone IS NOT NULL AND size(n.zone) > 0
        WITH n, [z IN n.zone WHERE z <> 'global' | apoc.text.capitalize(z)] AS sectorLabels
        WHERE size(sectorLabels) > 0
        CALL apoc.create.addLabels(n, sectorLabels) YIELD node
        RETURN count(DISTINCT node) AS labeled
        """

        total_labeled = 0
        try:
            with self.driver.session() as session:
                for lbl in edgeguard_labels:
                    _validate_label(lbl)
                    result = session.run(per_label_query.format(label=lbl), timeout=NEO4J_READ_TIMEOUT)
                    record = result.single()
                    total_labeled += record["labeled"] if record else 0
            logger.info(
                "Sector labels applied to %d nodes with a sector zone (labels they already carried included)",
                total_labeled,
            )
            return total_labeled
        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            raise  # let @retry_with_backoff handle transient errors
        except Exception as e:
            logger.error(f"Error applying sector labels: {e}")
            return 0

    @retry_with_backoff(max_retries=3)
    def merge_node_with_source(
        self,
        label: str,
        key_props: Dict,
        data: Dict,
        source_id: str,
        extra_props: Dict = None,
        fill_props: Optional[Dict] = None,
        description: Optional[RankedDescription] = None,
        refresh_raw_data: bool = False,
    ) -> bool:
        """
        Merge a node with proper source tracking.

        PR-N16 Fix #3 (HIGH, 2026-04-22 pre-baseline merge-audit):
        decorated with ``@retry_with_backoff`` so single-item merge
        paths (``merge_indicator``, ``merge_malware``, ``merge_actor``,
        ``merge_technique``, ``merge_tactic``, ``merge_tool``,
        ``merge_cve``, topology mergers) retry
        on Neo4j transient errors (deadlock, lock timeout, GC pause,
        cluster failover) — not just the batched paths that PR-N15
        hardened. At 730-day baseline scale, single-item merges of
        Malware/Actor/MITRE nodes are foundational — a transient that
        drops one Malware node silently breaks every downstream
        `create_misp_relationships_batch` INDICATES edge referencing it.

        Args:
            label: Node label (e.g., 'Indicator', 'CVE')
            key_props: Dict of key properties for MERGE
            data: Dict of all properties to store
            source_id: The source providing this data
            extra_props: Additional properties to set on the node (beyond standard fields)
            fill_props: Properties set only where the node has no value (2026-10,
                ``_set_if_absent_clause``); a key also in ``extra_props`` is set from there
            description: The record's description with its source and that source's rank
                (2026-10-16): set with ``description_source`` when the source ranks at least as
                high as the stored description's (``description_ranking``). A label with a
                description ranking takes ``description`` and ``description_source`` only from
                here, never from ``extra_props`` or ``fill_props``.
            refresh_raw_data: Replace ``SOURCED_FROM.raw_data`` with this record on every write
                (2026-10, ``merge_cve``), so the edge holds the source's latest record; otherwise it is
                written when the edge is created only.

        Returns:
            True if successful
        """
        if not self.driver:
            logger.error("Cannot merge node: no connection")
            return False
        # The canonical id, as in the batch writers: the node's ``source`` default, ``last_imported_from``
        # and report source name the ``Source`` node its ``SOURCED_FROM`` edge reaches (``SOURCES`` above).
        source_id = source_registry.canonical_source_id(source_id) or source_id

        # 2026-10-16: refused before the statement is built, so a caller that bypasses the ranking fails
        # loudly instead of being logged as a terminal write error.
        ranking = ranking_for_label(label)
        bypass = _RANKED_DESCRIPTION_PROPS & (set(extra_props or {}) | set(fill_props or {}))
        if ranking is not None and bypass:
            raise ValueError(f"merge_node_with_source: {label} {sorted(bypass)} are written through the source ranking")
        if description is not None and ranking is None:
            raise ValueError(f"merge_node_with_source: {label} has no description ranking")

        try:
            # Validate property names before interpolating into Cypher.
            for k in key_props:
                _validate_prop_name(k)
            # Build key property assignments
            key_set = ", ".join([f"{k}: ${k}" for k in key_props.keys()])

            # Serialize raw data to JSON string for storage
            # 2026-12-19 (S1b): the item's records and facts go into the edge's lists, never into ``raw_data``.
            raw_data = {
                k: v
                for k, v in data.items()
                if k not in key_props and k not in (link_tlp.F_TLP_KEY, "records", "facts")
            }
            # 2026-11-07: the record's copy holds the description as capped as the node's (``text_caps``).
            if ranking is not None and "description" in raw_data:
                raw_data["description"] = ranking.capped(raw_data["description"])

            # Get source as array (like zone)
            source_array = _canonical_source_list(data.get("source", [source_id]))

            # Include original_source if present in the data
            original_source = data.get("original_source")
            if original_source:
                raw_data["original_source"] = original_source

            raw_data_json = json.dumps(raw_data, default=str)

            # PR-N14 Fix #2 (2026-04-21 pre-baseline audit): clamp
            # confidence_score to [0.0, 1.0] + reject non-finite (inf/
            # nan). A compromised feed shipping ``confidence_score:
            # "1e309"`` would otherwise pin ``r.confidence_score = inf``
            # on every max-wins upsert. Fall back to 0.5 on bad input
            # (same default as the missing-field case).
            _claimed_conf = data.get("confidence_score")
            _clamped_conf = clamp_confidence_score(_claimed_conf)
            if _claimed_conf is not None and _clamped_conf is None:
                logger.warning(
                    "confidence_score rejected by clamp for %s/%s (claimed=%r) — "
                    "falling back to 0.5. Compromised feed?",
                    label,
                    source_id,
                    _claimed_conf,
                )
            confidence = _clamped_conf if _clamped_conf is not None else 0.5
            zone = data.get("zone", ["global"])  # zone is an array
            # Accumulate tag into tags array (tag removed from MERGE key)
            tag_value = data.get("tag", source_id)
            tag_array = [tag_value] if tag_value else [source_id]

            _validate_label(label)

            # Deterministic per-node UUID — uuid5(namespace, canonical(label, key_props)).
            # Stable across machines and Neo4j instances so the cloud copy of a
            # local Indicator has the same n.uuid; edges carry src_uuid/trg_uuid
            # that resolve correctly cross-environment. Computed here from the
            # actual MERGE key (not the label's documented natural key) so the
            # uuid always matches what the Cypher MERGE binds to.
            node_uuid = compute_node_uuid(label, key_props)

            # PR #34 round 24: apply "specifics-override-global" at accumulation
            # time — see _zone_override_global_clause for full rationale.
            _zone_clause = _zone_override_global_clause("n", "$zone")
            # PR (S5) (architecture redesign): source-truthful
            # timestamps moved OFF the node and ONTO the per-source
            # SOURCED_FROM edge. The node now carries only DB-local
            # facts (first_imported_at / last_updated) which cannot be
            # misread as "first observed in reality" claims. The
            # extractor's output is still pulled from data here and
            # threaded through to ``_upsert_sourced_relationship``
            # below, where it lives on the (n)-[r:SOURCED_FROM]->(s)
            # edge as ``r.source_reported_first_at`` /
            # ``r.source_reported_last_at`` with MIN/MAX CASE semantics.
            first_seen_at_source = data.get("first_seen_at_source")
            last_seen_at_source = data.get("last_seen_at_source")
            # 2026-10-16 (indicator aging): an Indicator keeps the highest confidence a source gave
            # (``source_confidence``), records the report the data carries (the items of the
            # MISP -> Neo4j sync, the one writer of an Indicator through this method, carry one; data
            # without one never advances the basis) and gets its ``confidence_score`` and lifecycle
            # from the one rule. Any
            # other label keeps the max-wins confidence and gets ``active`` on create only.
            is_indicator = label == "Indicator"
            if is_indicator:
                confidence_items = f"""{source_confidence_item("n", "$confidence")},
                {node_report_items("n", "$report", "$source_id")},"""
                create_items = ""
            else:
                confidence_items = """n.confidence_score = CASE
                    WHEN n.confidence_score IS NULL OR $confidence > n.confidence_score
                    THEN $confidence
                    ELSE n.confidence_score END,"""
                create_items = f",\n                          {_create_active('n')}"
            query = f"""
            MERGE (n:{label} {{{key_set}}})
            ON CREATE SET n.first_imported_at = datetime(),
                          n.uuid = $node_uuid,
                          n.edgeguard_managed = true{create_items}
            ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END

            // Always accumulate sources and zones — provenance is never overwritten.
            // Use APOC to deduplicate the merged arrays in one step.
            SET {confidence_items}
                n.source = {_dedup_concat_clause("n.source", "$source_array")},
                {_zone_clause},
                n.tags = {_dedup_concat_clause("n.tags", "$tag_array")},
                n.tag = coalesce(n.tag, $tag_value),
                n.last_updated = datetime(),
                n.last_imported_from = $source_id,
                // n.uuid is deterministic — coalesce so we never overwrite it.
                // (Defensive only; same input always produces same uuid, but if a
                // node was created before this code was deployed it will get the
                // uuid stamped here on next MERGE.)
                n.uuid = coalesce(n.uuid, $node_uuid)"""

            # PR #33 round 10: dropped legacy scalars misp_event_id / misp_attribute_id
            # (pre-release, no real data to migrate). Multi-event provenance lives only
            # in the misp_event_ids[] / misp_attribute_ids[] arrays, accumulated
            # via apoc.coll.toSet so duplicates within an array are de-duped.
            misp_event_id = data.get("misp_event_id")
            if misp_event_id:
                query += f""",
                n.misp_event_ids = {_dedup_concat_clause("n.misp_event_ids", "[$misp_event_id]")}"""

            misp_attribute_id = data.get("misp_attribute_id")
            if misp_attribute_id:
                query += f""",
                n.misp_attribute_ids = {_dedup_concat_clause("n.misp_attribute_ids", "[$misp_attribute_id]")}"""

            # PR #34 round 17: deleted ``n.original_published_date`` and
            # ``n.original_modified_date`` SET clauses. They were intended to
            # capture the upstream NVD ``published`` / ``last_modified`` dates,
            # but every non-NVD path (CISA KEV, OTX, MISP-event-only) silently
            # fell back to the MISP event date — making the field name lie
            # ("original" really means "first-seen-by-EdgeGuard"). The
            # canonical EdgeGuard first-touch / last-modified values already
            # live in ``first_imported_at`` (precise timestamp + TZ) and
            # ``last_updated``. Zero readers in production: no GraphQL field,
            # no STIX export, no Cypher consumer, no doc reference.

            # PR #34 round 18: deleted ``n.original_source`` SET clause +
            # the matching index. The Neo4j property had ZERO production
            # readers (no GraphQL field, no STIX export, no Cypher
            # MATCH/WHERE). The Python helper that EXTRACTS original_source
            # from MISP tags is alive (line 847 above) — it's stored on the
            # SOURCED_FROM edge's r.raw_data JSON for audit trail, and the
            # extraction in misp_collector derives the canonical `source`
            # field. Only the dead n.original_source write is removed.

            # Add extra_props (aliases, description, etc.) if provided.
            # Validate every property name before interpolating into Cypher.
            # Array properties that should ACCUMULATE (deduplicated) across sources,
            # not overwrite. Scalar properties are set with last-write-wins.
            # 2026-10 audit: the 50 cap was sized for aliases (p99 ≈ 30) but was applied to every
            # accumulating list — MITRE groups carry up to 130 `uses_techniques` (27/172 exceed 50) and
            # the writer sends up to 400 (`_technique_meta`), so the node kept the first 50 and ~670
            # `mitre_explicit` edges could never exist. Technique / software / report lists get their
            # own ceilings (≥ the writer's caps); `aliases` and the rest keep 50. 2026-11-30 (build spec L4-2): no
            # writer here sends ``pulse_ids`` or ``reported_techniques`` any more; ``build_relationships`` step 1c
            # sets them from the report links. 2026-12-19 (S1b, build spec S1-6): each list here keeps the sorted first N
            # of the union of its stored and incoming values, never the first N in arrival order.
            _ARRAY_ITEM_CAPS = {
                "uses_techniques": 512,
                "uses_malware": 256,
                "uses_tools": 256,
            }
            _ARRAY_ACCUMULATE_PROPS = frozenset(
                {
                    "aliases",
                    "malware_types",
                    "uses_techniques",
                    "tactic_phases",
                    "uses_malware",
                    "uses_tools",
                }
            )
            # PR-N14 Fix #3 (2026-04-21 pre-baseline audit): cardinality
            # cap + placeholder-entry filter for accumulating array
            # properties. A compromised feed can otherwise ship
            # ``aliases=["a1",...,"a100000"]`` and grow a Malware
            # node's aliases to 10M entries over several syncs —
            # the Q2 alias-match then walks that array per-row,
            # OOM-crashing the relationship build. Also drop placeholder-name entries
            # (``"unknown"``, ``"n/a"``, …) to mirror the PR-N10
            # reject of placeholder node NAMES to their aliases lists.
            #
            # 50 is generous — MITRE / Malpedia malware corpora have
            # p99 ≈ 30 aliases per family. Truncation policy: keep
            # the FIRST 50 non-placeholder entries (stable order),
            # log-and-drop the rest. The bounds are module constants (``_MAX_ARRAY_ITEMS``, ``_MAX_ARRAY_ITEM_LEN``):
            # acceptance check 17w8 holds a Tool's ``aliases`` to them (2026-11-28).

            def _sanitize_array_value(prop: str, items: list) -> list:
                """Drop placeholder entries, truncate overlong strings,
                cap cardinality. Returns a new list (does NOT mutate)."""
                out: list = []
                dropped_placeholder = 0
                for entry in items:
                    if not isinstance(entry, str):
                        # Non-strings pass through (e.g. numeric
                        # malware_types in some feeds); only placeholder
                        # name fields are filtered.
                        out.append(entry)
                        continue
                    stripped = entry.strip()
                    if not stripped:
                        continue
                    # Filter placeholder-name entries from accumulating
                    # arrays. Uses the same canonical set as PR-N10's
                    # merge-key reject.
                    if prop == "aliases" and is_placeholder_name(stripped):
                        dropped_placeholder += 1
                        continue
                    if len(stripped) > _MAX_ARRAY_ITEM_LEN:
                        stripped = stripped[:_MAX_ARRAY_ITEM_LEN]
                    out.append(stripped)
                if dropped_placeholder:
                    logger.info(
                        "PR-N14: dropped %d placeholder entries from %s[%s] during merge "
                        "(e.g. 'unknown'/'apt'/'n/a' — would otherwise create false-hub "
                        "alias matches in Q2/Q9)",
                        dropped_placeholder,
                        label,
                        prop,
                    )
                cap = _ARRAY_ITEM_CAPS.get(prop, _MAX_ARRAY_ITEMS)
                if len(out) > cap:
                    logger.warning(
                        "PR-N14: %s[%s] incoming size %d exceeds cap %d — truncating to "
                        "first %d entries (sorted for a capped list). A compromised feed may be "
                        "shipping an unbounded alias list.",
                        label,
                        prop,
                        len(out),
                        cap,
                        cap,
                    )
                    # 2026-12-19 (S1b, S1-6): a capped list keeps its sorted first N (strings first)
                    if prop in _ARRAY_ITEM_CAPS:
                        out = sorted(dict.fromkeys(out), key=lambda v: (not isinstance(v, str), str(v)))
                    out = out[:cap]
                return out

            extra_props = dict(extra_props or {})
            # 2026-10 (fresh-baseline PR): TLP travels as a ``tlp:<level>`` MISP tag,
            # is rehydrated into ``item["tlp"]`` by the sync, and lands on every
            # node that goes through this chokepoint (CVE, Malware, ThreatActor,
            # Technique, Tactic, Tool). Indicators use the batch path, which
            # promotes it explicitly.
            if data.get("tlp") and "tlp" not in extra_props:
                extra_props["tlp"] = str(data["tlp"])
            params_extra = {}
            for prop_name, prop_value in extra_props.items():
                _validate_prop_name(prop_name)
                if prop_value is not None and prop_value != "":
                    # PR-N16 Fix #1 (BLOCK, 2026-04-22 pre-baseline merge-audit):
                    # for accumulating-array props, ALWAYS take the list
                    # accumulation path — coerce scalars to a single-
                    # element list if the caller passed a string.
                    # Pre-PR-N16 the ``isinstance(prop_value, list)``
                    # check silently fell through to the scalar SET
                    # branch (``SET n.aliases = $aliases``), which
                    # OVERWROTE the accumulated list with a scalar
                    # string — destroying every alias from previous
                    # syncs. MISP objects emit string-typed
                    # ``aliases`` / ``malware_types`` attributes
                    # commonly (misp_collector.py:385,410,478,498);
                    # this bug fired on every overlap and broke
                    # downstream alias-based relationship MATCHes
                    # (Q2/Q9).
                    if prop_name in _ARRAY_ACCUMULATE_PROPS:
                        if isinstance(prop_value, (list, tuple)):
                            prop_value = list(prop_value)
                        elif isinstance(prop_value, str):
                            # Scalar string → single-element list.
                            # Strip whitespace; empty-after-strip →
                            # skip (same semantic as the outer
                            # ``!= ""`` gate).
                            stripped = prop_value.strip()
                            if not stripped:
                                continue
                            prop_value = [stripped]
                        else:
                            # Non-list / non-string (int, dict, …) —
                            # cannot safely merge into an array. Log
                            # + skip rather than corrupt.
                            logger.warning(
                                "PR-N16: %s[%s] skipped — incoming value type %s "
                                "is neither list nor string; cannot merge into "
                                "accumulating-array property. value=%r",
                                label,
                                prop_name,
                                type(prop_value).__name__,
                                prop_value,
                            )
                            continue
                        prop_value = _sanitize_array_value(prop_name, prop_value)
                        if not prop_value:
                            # Sanitization left an empty list — skip
                            # emitting the SET clause entirely.
                            continue
                        union = _dedup_concat_clause(f"n.{prop_name}", f"${prop_name}")
                        if prop_name in _ARRAY_ITEM_CAPS:  # 2026-12-19 (S1b, S1-6): sorted first N, any order
                            union = f"apoc.coll.sort({union})[0..{_ARRAY_ITEM_CAPS[prop_name]}]"
                        query += f", n.{prop_name} = {union}"
                    elif prop_name == "tlp":
                        query += f", n.tlp = {_tlp_most_restrictive_clause('n.tlp', '$tlp')}"
                    else:
                        query += f", n.{prop_name} = ${prop_name}"
                    params_extra[prop_name] = prop_value

            # 2026-10: values a record may supply but must not replace (a CVE's dates from any record but
            # NVD's, ``merge_cve``) are set only where the node has none. The parameter is prefixed so it
            # cannot collide with a standard parameter of this statement.
            for prop_name, prop_value in (fill_props or {}).items():
                _validate_prop_name(prop_name)
                if prop_name in extra_props or prop_value is None or prop_value == "":
                    continue
                query += f", n.{prop_name} = {_set_if_absent_clause(f'n.{prop_name}', f'$fill_{prop_name}')}"
                params_extra[f"fill_{prop_name}"] = prop_value

            # 2026-10-16: an Indicator's aging, in a SET clause of its own after the one above: the rule
            # reads the report and ``source_confidence`` that clause recorded (``indicator_aging``).
            if is_indicator:
                query += "\n            " + aging_set_clause("n")

            # 2026-10-16: the description and its source, by the source ranking of the label
            # (``description_ranking``), decided once after every other property is set.
            if description is not None and ranking is not None:
                query += "\n" + ranking.set_cypher(
                    "n",
                    "n",
                    "$ranked_description",
                    "$ranked_description_source",
                    "$ranked_description_rank",
                    "$ranked_description_truncated",
                    "$ranked_description_length",
                )
                params_extra["ranked_description"] = description.text
                params_extra["ranked_description_source"] = description.source
                params_extra["ranked_description_rank"] = description.rank
                params_extra["ranked_description_truncated"] = description.truncated
                params_extra["ranked_description_length"] = description.length

            if params_extra:
                # 2026-12-19 (S1b, build spec B3 rule 6): the node's uuid, never its key (a name or a value).
                logger.debug(
                    "MERGE %s(%s): promoting %s to node properties",
                    label,
                    compute_node_uuid(label, key_props),
                    list(params_extra.keys()),
                )

            # Check existing confidence before update for audit logging. 2026-10-16: an Indicator's
            # comparison value is the confidence a source gave (``source_confidence``; a node written
            # before has only ``confidence_score``), not its aged ``confidence_score``.
            confidence_expr = (
                "coalesce(n.source_confidence, n.confidence_score)" if is_indicator else "n.confidence_score"
            )
            check_query = f"""
            MATCH (n:{label} {{{key_set}}})
            RETURN {confidence_expr} as existing_confidence, n.source as existing_source,
                   n.retired_at as retired_at, n.retired_by as retired_by
            """

            with self.driver.session() as session:
                # Check existing values for audit
                existing = session.run(check_query, **{k: v for k, v in key_props.items()}, timeout=NEO4J_READ_TIMEOUT)
                existing_record = existing.single()

                if existing_record:
                    existing_conf = existing_record.get("existing_confidence")
                    existing_src = existing_record.get("existing_source")
                    key_str = ", ".join(f"{k}={v}" for k, v in key_props.items())
                    if existing_conf is not None and confidence < existing_conf:
                        logger.info(
                            f"AUDIT: Keeping the higher confidence of {label}({key_str}): "
                            f"existing={existing_conf} (source={existing_src}), new={confidence} (source={source_id})"
                        )
                    # 2026-10-16: a retired node written again. A manual decommission stays; an
                    # Indicator's decay retirement is recomputed from its report time by the aging rule.
                    existing_retired = existing_record.get("retired_at")
                    if existing_retired is not None:
                        logger.info(
                            "AUDIT: Re-imported retired node %s(%s): retired_by=%s, retired_at=%s, source=%s — %s",
                            label,
                            key_str,
                            existing_record.get("retired_by"),
                            existing_retired,
                            source_id,
                            "the aging rule decides from the report time"
                            if is_indicator and existing_record.get("retired_by") == "decay"
                            else "kept",
                        )

                # Execute the merge
                params = {
                    **key_props,
                    "source_id": source_id,
                    "source_array": source_array,
                    "confidence": confidence,
                    "zone": zone,
                    "tag_array": tag_array,
                    "tag_value": tag_value,
                    "node_uuid": node_uuid,
                    **params_extra,
                }
                if is_indicator:
                    # 2026-10-16: the report the data carries (all None without one).
                    params["report"] = report_row(data)
                # PR (S5) (architecture redesign + bugbot 9e58af6 LOW):
                # source-truthful timestamps live on the SOURCED_FROM
                # edge (not the node), so they are NOT bound into the
                # node MERGE params dict above. They are passed
                # separately to ``_upsert_sourced_relationship`` below
                # via the ``source_reported_first_at`` /
                # ``source_reported_last_at`` keyword arguments.
                # The local ``first_seen_at_source`` / ``last_seen_at_source``
                # variables read from ``data`` are used for that pass-
                # through ONLY.
                if misp_event_id:
                    params["misp_event_id"] = misp_event_id
                if misp_attribute_id:
                    params["misp_attribute_id"] = misp_attribute_id
                if original_source:
                    params["original_source"] = original_source
                # PR #34 round 17 historical context: removed the lossy
                # ``first_seen`` / ``last_seen_val`` params along with the
                # NVD-specific ``original_published_date``/``original_modified_date``
                # SET clauses. PR (S5) reintroduces SOURCE-TRUTHFUL
                # timestamps as separate, allowlist-gated fields
                # (``first_seen_at_source`` / ``last_seen_at_source``)
                # bound above, so the previous semantic-conflation bug
                # doesn't return.
                # 2026-10-16: read the result inside this try: an error the server meets while
                # executing or committing the MERGE arrives with it, and only here does it reach the
                # retry (``_is_retryable_neo4j_error``) or the ``return False`` below.
                session.run(query, **params, timeout=NEO4J_READ_TIMEOUT).consume()

            # Now create/update the SOURCED_FROM relationship with raw data
            # PR (S5): per-source timestamps now live on the
            # edge (not the node). Thread the source-truthful values
            # through so the edge MERGE can MIN/MAX them per source.
            return self._upsert_sourced_relationship(
                label,
                key_props,
                source_id,
                raw_data_json,
                confidence,
                source_reported_first_at=first_seen_at_source,
                source_reported_last_at=last_seen_at_source,
                misp_event_id=misp_event_id,
                source_refs=data.get("source_refs"),
                report=report_row(data) if is_indicator else None,
                zones=zone,
                stated_zones=data.get("stated_zones"),
                stated_refs=data.get("stated_refs"),
                refresh_raw_data=refresh_raw_data,
                tlp=data.get(link_tlp.F_TLP_KEY) or data.get("tlp"),
                records=data.get("records"),
                facts=data.get("facts"),
            )

        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            # Let @retry_with_backoff at the calling layer handle these.
            raise
        except Exception as e:
            # PR-N16 follow-up (cursor-bugbot 2026-04-22): the prior
            # ``except Exception: return False`` silently swallowed
            # ``DatabaseError``-wrapped transients (e.g. deadlocks
            # surfacing as ``Neo.DatabaseError.Statement.ExecutionFailed``)
            # — the @retry_with_backoff decorator's classifier never got
            # to see them because ``return False`` short-circuited the
            # propagation. PR-N15 fix #1 explicitly handles this code
            # class but only when it reaches the decorator.
            #
            # Fix: re-raise on retryable conditions via the same
            # ``_is_retryable_neo4j_error`` classifier the decorator
            # uses. Truly terminal errors (schema / syntax / constraint)
            # still log + return False so one bad row doesn't crash
            # the whole sync.
            if _is_retryable_neo4j_error(e):
                code = getattr(e, "code", "")
                logger.warning(
                    "merge_node_with_source: retryable %s%s for %s — re-raising for decorator retry",
                    type(e).__name__,
                    f" [{code}]" if code else "",
                    label,
                )
                raise
            # PR (S5) (Bug Hunter #3 HIGH): log with FULL
            # diagnostic context (label + key) and increment a counter
            # so silent drops are visible to operators. Previously this
            # `except Exception` swallowed every non-transient error
            # (malformed datetime, schema mismatch) and returned False
            # — the incremental sync logged "succeeded" while silently
            # dropping data. Bug-class fix: log at ERROR level with
            # enough info to triage, AND raise the original exception
            # so the @retry_with_backoff outer layer or the calling
            # batch context can surface the failure rather than treat
            # it as a silent skip.
            key_repr = ", ".join(f"{k}={v}" for k, v in key_props.items())
            logger.error(
                "merge_node_with_source FAILED for %s(%s) source=%s: %s: %s",
                label,
                key_repr,
                source_id,
                type(e).__name__,
                e,
            )
            return False

    # PR-N16 follow-up (cursor-bugbot 2026-04-22): the inner
    # @retry_with_backoff was REMOVED. Pre-fix this method had its
    # own decorator AND was called from merge_node_with_source which
    # ALSO has @retry_with_backoff (added in PR-N16 Fix #3). On a
    # transient: inner decorator retries 3 times → propagates → outer
    # decorator retries 3 times → each outer retry calls this method
    # which retries 3 times internally. Total: 4 × 4 = 16 attempts
    # with 14s × 4 = ~70s of waiting per upsert.
    #
    # Now: only the outer @retry_with_backoff on merge_node_with_source
    # retries (4 attempts, ~14s max waiting). _upsert_sourced_relationship
    # is private and only called from merge_node_with_source, so
    # removing the inner decorator is safe — exception classification
    # happens at the outer level via _is_retryable_neo4j_error.
    def _upsert_sourced_relationship(
        self,
        label: str,
        key_props: Dict,
        source_id: str,
        raw_data_json: str,
        confidence: float,
        source_reported_first_at: Optional[str] = None,
        source_reported_last_at: Optional[str] = None,
        misp_event_id: Optional[str] = None,
        source_refs: Optional[List[str]] = None,
        report: Optional[Dict[str, Any]] = None,
        zones: Optional[List[str]] = None,
        stated_zones: Optional[List[str]] = None,
        stated_refs: Optional[List[str]] = None,
        refresh_raw_data: bool = False,
        tlp: Optional[str] = None,
        records: Optional[Sequence[Mapping[str, Any]]] = None,
        facts: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> bool:
        """Create or update SOURCED_FROM relationship with raw data + per-source
        timestamps on the edge.

        2026-12-19 (S1b, build spec 0.2.3): ``facts`` (the fact maps of the records' tag rows) replace the facts of
        those records' attributes in ``r.link_facts``, and the same statement takes those attributes' facts off every
        other ``SOURCED_FROM`` edge of the node (``_strip_other_fact_edges``).

        2026-12-19 (S1b, build spec 0.2.2): ``records`` (the item's record maps, ``link_records.record_inputs``) replace
        their entries in ``r.record_tlps``; the edge's events, refs, zones and ``tlp`` then follow its entries, and the
        same statement takes those records' entries off every other item edge of the node
        (``_strip_other_item_edges``). A list the write leaves above its bound is logged (``_note_link_input_sizes``).

        2026-11-29 (feed-link levels): ``r.tlp`` keeps the most restrictive level of the items this source gave the
        node (``tlp``, the item's F level, ``link_tlp.F_TLP_KEY``: the most restrictive ``tlp:`` tag of the attribute
        and its event; None leaves it), so a link the build derives from the node knows the level of the source's
        assertion (``link_tlp``).

        2026-10 (source revisions): ``r.raw_data`` is written when the edge is created and, with
        ``refresh_raw_data`` (a CVE write from a MISP attribute, ``merge_cve``), replaced on every write,
        so the edge of a CVE holds its source's latest record: a KEV or NVD copy edited in MISP reaches
        the edge at the next sync. Other labels, and a CVE write with ``refresh_raw_data=False`` (no caller
        passes it), keep the record that created the edge.

        2026-10-16 (sector evidence): the edge accumulates the zones this source's records gave the node
        (``r.zones``), the part of them the source stated itself (``r.stated_zones``) and which record
        stated which zone (``r.stated_refs``), so a link to a Sector names only the feeds that gave its
        sector and cites only the records that gave it (``_sourced_zone_items``).

        2026-10-16 (indicator aging): ``report`` (an Indicator write only, ``indicator_aging.report_row``)
        records the source's report on the edge, forward only: ``r.last_recorded_at`` and, when the
        report is newer, ``r.last_reported_at`` / ``r.last_reported_ref`` / ``r.last_reported_source``
        (``indicator_aging.edge_report_items``).

        2026-10 (relationship provenance): the edge also accumulates, per source, the
        MISP events that carried this entity (``r.misp_event_ids``) and the source's own
        record ids for it (``r.source_refs``, ``"<feed>:<id>"``). ``build_relationships``
        copies both onto the links it derives from this node, so a built link traces
        back to the feed record and the MISP event like a link the sync writes directly.

        PR (S5) (architecture redesign — user-driven): source-
        reported timestamps live HERE, on the per-source edge, NOT on the
        node. Rationale: a single Indicator may be reported by multiple
        sources (NVD, AbuseIPDB, ThreatFox), each with its own
        first/last-reported claim. Aggregating to the node-level via
        MIN/MAX hides the per-source provenance — the consumer can no
        longer answer "what did NVD specifically say vs ThreatFox?".
        Per-source claims live on the per-source edge. The node carries
        only DB-local truths (``n.first_imported_at`` /
        ``n.last_updated``) — facts about EdgeGuard's own observation
        history that cannot be misread as real-world claims.

        Edge property contract (mirrors the node-level pattern but
        scoped to one source):

        - ``r.imported_at`` (existing): when EdgeGuard first saw THIS
          source report this entity. ON CREATE SET only; never
          overwritten. DB-local fact, per-source.
        - ``r.updated_at`` (existing): when EdgeGuard last saw THIS
          source report it. Refreshed on every MERGE = ``datetime()``.
          DB-local fact, per-source.
        - ``r.source_reported_first_at`` (NEW): the source's own claim
          about when it FIRST recorded this entity (NVD ``published``,
          CISA ``dateAdded``, AbuseIPDB ``firstSeen``, ThreatFox
          ``first_seen``, MITRE ``created``). Optional — NULL when the
          source isn't on the reliable allowlist. **MIN semantics on
          update**: if a stale import or a source backdate-correction
          arrives, we keep the earliest claim. Stale imports cannot
          regress because MIN-with-AND-guard rejects newer values.
        - ``r.source_reported_last_at`` (NEW): the source's own claim
          about when it LAST recorded this entity. Optional. **MAX
          semantics on update**: latest source observation wins.

        Returns:
            True if successful
        """
        if not self.driver:
            return False

        _validate_label(label)
        for k in key_props:
            _validate_prop_name(k)
        key_conditions = " AND ".join([f"n.{k} = ${k}" for k in key_props.keys()])
        # The Source node is keyed by the canonical id; an alias writes to it (``SOURCES`` above).
        source_id = source_registry.canonical_source_id(source_id) or source_id

        # Endpoint uuids — same canonicalization as the actual node MERGEs, so
        # r.src_uuid/r.trg_uuid resolve back to (label, key_props) and (Source, source_id).
        src_uuid, trg_uuid = edge_endpoint_uuids(label, key_props, "Source", {"source_id": source_id})

        # The MIN/MAX CASE clauses use the same defensive pattern as the
        # batch MERGEs:
        #   - AND-guard against NULL incoming (don't overwrite existing
        #     non-NULL with NULL aggregate)
        #   - datetime() wrapper on the parameter so the comparison is
        #     between two native Neo4j DateTime types (no string-vs-DateTime
        #     mix; pinned by tests/test_first_seen_at_source.py)
        query = f"""
        MATCH (n:{label})
        WHERE {key_conditions}
        MATCH (s:Source {{source_id: $source_id}})
        {_sourced_from_upsert_clauses(_statement_param, refresh_raw_data=refresh_raw_data)}"""
        if report is not None:
            query += f""",
            {edge_report_items("r", "$report", "$source_id")}"""
        query += _strip_other_edges("n", "r", "$rec_prefixes", "$fact_prefixes") + _link_input_sizes_return("r")
        inputs = _record_params({"records": records or (), "facts": facts or ()})

        try:
            with self.driver.session() as session:
                params = {
                    **key_props,
                    "source_id": source_id,
                    "raw_data": raw_data_json,
                    "confidence": confidence,
                    "src_uuid": src_uuid,
                    "trg_uuid": trg_uuid,
                    "source_reported_first_at": source_reported_first_at,
                    "source_reported_last_at": source_reported_last_at,
                    "misp_event_id": str(misp_event_id) if misp_event_id else None,
                    "source_refs": [str(x) for x in (source_refs or []) if x],
                    "zones": _zone_param(zones),
                    "stated_zones": _zone_param(stated_zones) or [],
                    "stated_refs": _zone_param(stated_refs) or [],
                    "tlp": _sourced_tlp_param(tlp),
                    **inputs,
                }
                if report is not None:
                    params["report"] = dict(report)
                result = session.run(query, **params, timeout=NEO4J_READ_TIMEOUT)
                sizes = _result_rows(result)
                result.consume()
            self._note_link_input_sizes(sizes)
            return True
        except (
            neo4j_exceptions.ServiceUnavailable,
            neo4j_exceptions.TransientError,
            ConnectionError,
            TimeoutError,
        ):
            raise  # let outer @retry_with_backoff (on merge_node_with_source) handle transient errors
        except Exception as e:
            # PR-N16 follow-up #3 (cursor-bugbot 2026-04-22):
            # ``except Exception: return False`` was swallowing
            # ``DatabaseError``-wrapped transients (the exact error
            # class PR-N16 Fix #3 targets). After removing the inner
            # @retry_with_backoff (follow-up #2, to avoid nested retry
            # stacking), the OUTER decorator on merge_node_with_source
            # can only retry if this inner method propagates the
            # exception. Swallowing + return False short-circuits that.
            #
            # Fix: use the same _is_retryable_neo4j_error classifier +
            # re-raise pattern as merge_node_with_source. Terminal
            # errors (schema / syntax / constraint) still log + return
            # False so one bad row doesn't crash the calling sync.
            if _is_retryable_neo4j_error(e):
                code = getattr(e, "code", "")
                logger.warning(
                    "_upsert_sourced_relationship: retryable %s%s for %s — re-raising for outer decorator retry",
                    type(e).__name__,
                    f" [{code}]" if code else "",
                    label,
                )
                raise
            # 2026-10-16: name the node and the source, as ``merge_node_with_source FAILED`` does.
            # Since the result is read here, an execution error of this statement (a source timestamp
            # the server cannot convert, for one) reaches this line, and merge_node_with_source
            # returns this False without a line of its own.
            key_repr = ", ".join(f"{k}={v}" for k, v in key_props.items())
            logger.warning(
                "SOURCED_FROM relationship error (terminal) for %s(%s) source=%s: %s: %s",
                label,
                key_repr,
                source_id,
                type(e).__name__,
                e,
            )
            return False

    def _note_link_input_sizes(self, rows: Iterable[Mapping[str, Any]]) -> None:
        """Log and count the ``SOURCED_FROM`` lists a write left above a bound (2026-12-19, S1b, build spec 0.2.4;
        the rows of ``_link_input_sizes_return``, one per edge and list). Above ``link_records.MAX_LIST_ENTRIES``
        entries, ``MAX_LIST_BYTES`` of text or with an entry above ``MAX_ENTRY_BYTES``: ERROR ``[LINK-INPUTS-OVERSIZE]``
        and the counter ``edgeguard_link_inputs_oversize_total{list}``; above ``LARGE_LIST_ENTRIES`` entries: WARNING
        ``[LINK-INPUTS-LARGE]`` and ``link_inputs_large`` (``take_link_input_counts``). The list is stored whole and
        the write succeeds. Counts and the node uuid only."""
        counts: Dict[str, int] = self.__dict__.setdefault("_link_input_counts", {"link_inputs_large": 0})
        seen: set = set()
        for row in rows or ():
            key = (row.get("src_uuid"), row.get("list"))
            if key in seen:
                continue
            seen.add(key)
            entries, size, largest = (int(row.get(k) or 0) for k in ("entries", "bytes", "largest"))
            list_name = str(row.get("list") or "")
            if entries > link_records.LARGE_LIST_ENTRIES:
                counts["link_inputs_large"] = counts.get("link_inputs_large", 0) + 1
            if (
                entries > link_records.MAX_LIST_ENTRIES
                or size > link_records.MAX_LIST_BYTES
                or largest > link_records.MAX_ENTRY_BYTES
            ):
                logger.error(
                    "[LINK-INPUTS-OVERSIZE] SOURCED_FROM of node %s: %s holds %d entries, %d bytes (largest entry %d "
                    "bytes), above its bound; stored whole, check 18f fails",
                    row.get("src_uuid"),
                    list_name,
                    entries,
                    size,
                    largest,
                )
                if _record_link_inputs_oversize is not None:
                    try:
                        _record_link_inputs_oversize(list_name)
                    except Exception:
                        logger.debug("link-inputs-oversize metric increment failed", exc_info=True)
            elif entries > link_records.LARGE_LIST_ENTRIES:
                logger.warning(
                    "[LINK-INPUTS-LARGE] SOURCED_FROM of node %s: %s holds %d entries (above %d)",
                    row.get("src_uuid"),
                    list_name,
                    entries,
                    link_records.LARGE_LIST_ENTRIES,
                )

    def take_link_input_counts(self) -> Dict[str, int]:
        """The counts of ``_note_link_input_sizes`` since the last take, reset to 0 (2026-12-19, S1b): the sync adds
        ``link_inputs_large`` to its run's stats."""
        counts = dict(self.__dict__.get("_link_input_counts") or {"link_inputs_large": 0})
        self.__dict__["_link_input_counts"] = {"link_inputs_large": 0}
        return counts

    def merge_curated_claim_facts(self, rows: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
        """Write the claims of curated package attributes as facts on curated claim edges (2026-12-19, S1b, build spec
        0.2.3, S1-4.3): per row (one package attribute: its record key ``a``, its ``subject`` as ``[label, key,
        value]`` and its claim ``facts``, ``run_misp_to_neo4j._curated_claim_facts``), in one statement per batch:

        * the attribute's facts are stripped from every ``SOURCED_FROM`` edge of the subject (item and curated edges);
          a curated edge recomputes its ``tlp`` from the facts left; an edge left with no fact and no record entry is
          deleted, unless the row writes to it again;
        * the new facts are added, per curated source, on the subject's edge to that source:
          ``MATCH (s:Source {source_id: <canonical curated source id>}) MERGE (n)-[sf:SOURCED_FROM]->(s)`` (no
          ``Source`` is created), setting ``edgeguard_managed``, ``source``, ``source_refs`` and ``misp_event_ids``
          (``[]``: checks 8 and 12b), ``link_facts``, ``tlp`` (the strictest level of its facts, ``_facts_level``),
          ``updated_at``, ``src_uuid`` and ``trg_uuid``. No ``record_tlps``, ``zones`` or ``raw_data``.

        The subject is matched, never created: a row whose subject is not in the graph writes nothing (counted in
        ``attributes_subject_missing`` and, by its facts, ``claims_subject_missing``). A list left above a bound of
        0.2.4 is logged (``_note_link_input_sizes``). Returns the counts (and ``attributes_failed`` for the rows of a
        batch that failed for good). Never logs a name, a fact or a claim."""
        out = {
            "attributes_written": 0,
            "attributes_subject_missing": 0,
            "claims_subject_missing": 0,
            "attributes_failed": 0,
        }
        if not self.driver:
            return out
        by_subject: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        for idx, row in enumerate(rows or ()):
            subject, a = row.get("subject"), row.get("a")
            if not isinstance(subject, (list, tuple)) or len(subject) != 3 or not link_records.is_record_key(a):
                continue
            label, key, value = (str(x) for x in subject)
            _validate_label(label)
            _validate_prop_name(key)
            by_source: Dict[str, List[Mapping[str, Any]]] = {}
            for fact in row.get("facts") or ():
                source = source_registry.canonical_source_id(fact.get("f"))
                if source and source_registry.is_curated_source(source):
                    by_source.setdefault(source, []).append(dict(fact, f=source))
            groups = []
            claims = 0
            for source in sorted(by_source):
                facts, _prefixes = link_records.fact_inputs(by_source[source], [a])
                if not facts:
                    continue
                claims += len(facts)
                src_uuid, trg_uuid = edge_endpoint_uuids(label, {key: value}, "Source", {"source_id": source})
                groups.append({"source": source, "facts": facts, "src_uuid": src_uuid, "trg_uuid": trg_uuid})
            by_subject.setdefault((label, key), []).append(
                {"idx": idx, "key": value, "prefix": link_records.fact_prefix(a), "groups": groups, "claims": claims}
            )
        for (label, key), batch in sorted(by_subject.items()):
            sizes: List[Dict[str, Any]] = []
            ok, _attempted = _execute_batch_with_retry(
                self.driver,
                _curated_claim_facts_query(label, key),
                label=label,
                source_id="curated",
                batch_len=len(batch),
                query_kwargs={"rows": batch},
                rows_out=sizes,
            )
            if not ok:
                out["attributes_failed"] += len(batch)
                continue
            written = {r.get("idx") for r in sizes}
            for row in batch:
                if row["idx"] in written:
                    out["attributes_written"] += 1
                else:
                    out["attributes_subject_missing"] += 1
                    out["claims_subject_missing"] += row["claims"]
            self._note_link_input_sizes([s for r in sizes for s in (r.get("sizes") or ())])
        return out

    def merge_indicator(self, data: Dict, source_id: str = "alienvault_otx") -> bool:
        """MERGE one Indicator through ``merge_indicators_batch`` (2026-11-28): the batch's statement and its one
        row, so a single Indicator is written exactly as the sync writes it (list-source facts, aging, report
        times). No sync path reaches this method: the sync sends every item with an ``indicator_type`` and a
        ``value`` to the batch.

        PR-N13 (2026-04-21 pre-baseline audit Fix #1): reject None / empty / whitespace-only ``value`` or
        ``indicator_type`` at entry, so no null-keyed sentinel hub node is created. PR #37 commit X (bugbot
        HIGH): the natural-key value is canonicalized via ``canonicalize_merge_key`` before the write, so the
        MERGE key and the uuid agree. The batch receives a copy carrying that canonical key; the caller's dict
        is left unchanged (the batch stamps ``source_id`` on its rows). A source that is not registered is
        refused with an ERROR, as the batch refuses it, and nothing is written.
        """
        norm_value = nonempty_graph_string(data.get("value"))
        norm_type = nonempty_graph_string(data.get("indicator_type"))
        if norm_value is None or norm_type is None:
            logger.warning(
                "[MERGE-REJECT] Indicator MERGE refused: indicator_type=%r value=%r "
                "(one or both are None / empty / whitespace-only). Creating a "
                "null-keyed Indicator would produce a sentinel hub node that "
                "every subsequent empty-keyed row collapses into.",
                data.get("indicator_type"),
                data.get("value"),
            )
            return False
        key_props = canonicalize_merge_key(
            "Indicator",
            {
                "indicator_type": norm_type,
                "value": norm_value,
            },
        )
        row = {**data, "indicator_type": norm_type, "value": key_props["value"]}
        return self.merge_indicators_batch([row], source_id)[0] == 1

    def merge_cve(self, data: Dict, source_id: str = "nvd", *, refresh_raw_data: bool = True) -> bool:
        """
        MERGE a CVE node with source tracking, then create CVSS sub-nodes.

        After merging the CVE, creates CVSS sub-nodes (v4.0 / v3.1 / v3.0 / v2) when
        ``cvss_v40_data`` / ``cvss_v31_data`` / ``cvss_v30_data`` / ``cvss_v2_data`` are present,
        with matching ``HAS_CVSS_*`` relationships (ResilMesh schema), then sets the node's
        ``cvss_score`` / ``severity`` / ``cvss_version`` / ``attack_vector`` from those sub-nodes
        (2026-10; the record's own ``cvss_score`` / ``severity`` / ``attack_vector`` are not written).
        ``published`` and ``last_modified`` are set by NVD's record (``nvd_record``) and only filled,
        where the node has none, by any other record (2026-10); so are ``cwe``, ``ref_tags``,
        ``cpe_type``, ``result_impacts``, ``reference_urls`` and ``affected_products`` (2026-10, a
        record of the NVD source counting as NVD's; 2026-11-28, O9: ``affected_products`` holds NVD's CPE strings
        only, so no other record writes it, not even to fill it), and a CVSS sub-node NVD has asserted keeps NVD's
        payload (``_merge_cvss_node``). ``description`` and
        ``description_source`` follow the source ranking NVD > CISA KEV > CISA ICS > any other source
        (``description_ranking.CVE_DESCRIPTIONS``, 2026-10-16). ``cisa_exploit_add``,
        ``cisa_action_due``, ``cisa_required_action`` and ``cisa_vulnerability_name`` are set by a CISA
        KEV record and only filled by any other (``_KEV_OWNED_CVE_PROPS``, 2026-10). The
        ``SOURCED_FROM`` edge's ``raw_data`` is replaced with the record on every write (2026-10), so
        the edge holds the source's latest record; ``refresh_raw_data=False`` writes it only when the
        edge is created, for a caller whose record is not the source's (no caller passes it).

        2026-11-28: the record's derived source facts (``cve_source_facts.CVE_SOURCE_FACT_KEYS``) go on the node
        and stay out of ``raw_data`` (B59). After the node write, ``cwe_names`` follows ``cwe``
        (``_replace_cve_cwe_names``, B50); each CVSS sub-node holds its scorer beside the payload (B56); NVD's record
        sets the facts only NVD gives (``_replace_nvd_owned_cve_data``) and KEV's those only KEV gives
        (``_replace_kev_only_cve_data``), a null removing a property (B51). The order: node, ``SOURCED_FROM``, CWE
        names, CVSS, NVD, KEV, score.

        Returns False when the node's MERGE or one of the sub-writes (CWE names, CVSS sub-nodes, NVD-owned data,
        KEV-owned data, score) fails with a terminal error (2026-10); a retryable error that outlasts its retries
        is raised.
        """
        cve_id = resolve_vulnerability_cve_id(data)
        if not cve_id:
            logger.warning("merge_cve: missing resolvable cve_id (expected cve_id or type=vulnerability with value)")
            return False
        data = dict(data)
        data["cve_id"] = cve_id
        key_props = {"cve_id": cve_id}

        extra_props, fill_props = _cve_node_props(data, source_id)

        ok = self.merge_node_with_source(
            "CVE",
            key_props,
            # 2026-11-28: the record without its derived source facts, which go on the node (B59)
            {k: v for k, v in data.items() if k not in CVE_SOURCE_FACT_KEYS},
            source_id,
            extra_props=extra_props or None,
            fill_props=fill_props or None,
            description=CVE_DESCRIPTIONS.record(data.get("description"), source_id),
            # 2026-10: the SOURCED_FROM edge holds the source's latest record (an edited MISP copy
            # re-read by the sync), not the record that created the edge.
            refresh_raw_data=refresh_raw_data,
        )
        if not ok:
            return False
        # 2026-10: each sub-write retries a retryable error and raises it once its retries are spent; a
        # terminal error makes it return False, the remaining sub-writes still run, and merge_cve returns
        # False, so the sync counts the CVE as an error. Before, the three helpers logged every error at
        # WARNING, retryable ones included, and the CVE counted as synced.
        failed_sub_writes = 0
        # 2026-11-28: the record's CWE names where they name the node's ``cwe`` after the node write (B50).
        if _cwe_names_row(data, cve_id) is not None and not self._replace_cve_cwe_names(cve_id, data):
            failed_sub_writes += 1
        # Create CVSS sub-nodes (ResilMesh schema)
        tag = data.get("tag", "default")
        scorers = data.get("cvss_scorers") if isinstance(data.get("cvss_scorers"), dict) else {}
        for label, rel_type, key in (
            ("CVSSv40", "HAS_CVSS_v40", "cvss_v40_data"),
            ("CVSSv31", "HAS_CVSS_v31", "cvss_v31_data"),
            ("CVSSv30", "HAS_CVSS_v30", "cvss_v30_data"),
            ("CVSSv2", "HAS_CVSS_v2", "cvss_v2_data"),
        ):
            if data.get(key) and not self._merge_cvss_node(
                cve_id,
                tag,
                label,
                rel_type,
                data[key],
                misp_event_id=data.get("misp_event_id"),
                scorer=scorers.get(key),
            ):
                failed_sub_writes += 1
        if data.get("nvd_record") and not self._replace_nvd_owned_cve_data(cve_id, data):
            failed_sub_writes += 1
        # 2026-11-28: the facts only KEV gives, from KEV's record (B51).
        if data.get("kev_record") and not self._replace_kev_only_cve_data(cve_id, data):
            failed_sub_writes += 1
        # Last step: any code that adds or removes CVSS sub-nodes of this CVE must run before it,
        # or the node keeps a score derived from sub-nodes that no longer apply.
        if not self._set_cve_score_from_cvss(cve_id):
            failed_sub_writes += 1
        return failed_sub_writes == 0

    @retry_with_backoff(max_retries=3)
    def _replace_nvd_owned_cve_data(self, cve_id: str, data: Dict) -> bool:
        """Remove from the node what NVD's record no longer has (2026-10).

        For an NVD record read from MISP (``nvd_record``, set by the sync when the attribute carries
        ``NVD_META``). ``merge_cve`` never overwrites a list with an empty one and never removes a CVSS
        sub-node, so data NVD withdrew (a rejection, a removed CWE, CVSS or CPE) would otherwise stay
        from an earlier record:

        - the lists ``cwe``, ``ref_tags``, ``cpe_type``, ``result_impacts``, ``reference_urls`` and
          ``affected_products`` are set from the record even when empty (an empty list removes the
          property), but only on a node EdgeGuard manages whose only source is NVD. CISA ICS, the KEV
          and OTX records and partner writes supply these lists as well (since 2026-11-28, O9, no record
          but NVD's writes ``affected_products``; a partner write or a graph kept from before can still
          leave one), and on such a node an empty NVD list leaves them as they are (on the hosted graph
          of 2026-10-14, 126,669 of the CVE nodes with ``cwe`` had NVD as their only source);
        - a CVSS sub-node of a version the record no longer has is removed when EdgeGuard manages it
          and NVD is the only feed that asserted it (``sources`` of its ``HAS_CVSS_*`` edge, or the
          node's ``tag`` where the edge predates ``sources``): CISA ICS writes CVSS sub-nodes too. On
          a sub-node another feed also asserted, NVD is taken out of ``sources`` and the record's event
          out of ``misp_event_ids`` of both edges (2026-10), as a rebuild from the same records gives:
          the sub-node no longer counts as NVD's (``_merge_cvss_node``), so the other feed's next
          record sets its payload. Until that record the sub-node keeps the values it has, NVD's;
          before, NVD stayed in ``sources``, and the other feed's records only filled the sub-node;
        - CISA's SSVC decision points (``ssvc_exploitation``, ``ssvc_automatable``,
          ``ssvc_technical_impact``, with ``ssvc_version`` and ``ssvc_timestamp``; 2026-10) are set
          from the record on any node, and removed when the record has none: no other source supplies
          them, so a decision CISA changed or withdrew never stays from an earlier record;
        - so are the facts only NVD gives (2026-11-28, ``_NVD_ONLY_CVE_PROPS``): its analysis state
          (``nvd_vuln_status``), the tagged reference URLs (``exploit_urls``, ``patch_urls``, ``advisory_urls``)
          with their ``_truncated`` flags and ``reference_urls_truncated``, and the CNA's names (``cna_vendors``,
          ``cna_products``): an Exploit URL NVD withdrew leaves the node;
        - on a node whose only source is NVD, ``cwe_names`` goes with ``cwe`` (2026-11-28): a revision that empties
          ``cwe`` removes the names too.

        A retryable error is retried and then raised, a terminal one logged and returned as False, which
        ``merge_cve`` returns (``_cve_sub_write_failed``, 2026-10); either leaves the node as it was.
        """
        if not self.driver or not cve_id:
            return False
        lists: Dict[str, Optional[List[str]]] = {}
        for prop in _NVD_OWNED_CVE_LISTS:
            value = data.get(prop)
            clean = [str(x) for x in value if x is not None and str(x) != ""] if isinstance(value, list) else []
            lists[prop] = clean or None
        absent = [rel_type for rel_type, key in _NVD_CVSS_VERSIONS if not data.get(key)]
        ssvc = _nvd_ssvc_values(data.get("ssvc"))
        query = _nvd_owned_cve_statement(_statement_param)
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    cve_id=cve_id,
                    absent_rel_types=absent,
                    nvd_event_id=str(data.get("misp_event_id") or ""),
                    **lists,
                    cwe_names=(_clean_string_list(data.get("cwe_names")) or None) if lists["cwe"] else None,
                    **ssvc,
                    **_nvd_only_values(data),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            return True
        except Exception as e:
            return _cve_sub_write_failed(e, f"Failed to replace the NVD data of CVE {cve_id}")

    @retry_with_backoff(max_retries=3)
    def _replace_kev_only_cve_data(self, cve_id: str, data: Dict) -> bool:
        """Set the facts only CISA KEV's record gives on the CVE node (2026-11-28, ``_KEV_ONLY_CVE_PROPS``, B51).

        For a KEV record read from MISP (``kev_record``, set by the sync for a CISA KEV attribute with
        ``NVD_META``): ``cisa_short_description`` (capped at 500) and ``cisa_notes`` (capped at 1,200 after a ``;``)
        with their ``_truncated`` flags, ``cisa_cwes``, ``cisa_forensic_triage``, ``cisa_vendor_project`` and
        ``cisa_product`` are set from the record on any node, and removed when the record has none: no other source
        gives them, and KEV revises its entries in place, so a note CISA withdrew never stays. A retryable error is
        retried and then raised, a terminal one logged and returned as False (``_cve_sub_write_failed``)."""
        if not self.driver or not cve_id:
            return False
        try:
            with self.driver.session() as session:
                session.run(
                    _kev_only_cve_statement(_statement_param),
                    cve_id=cve_id,
                    **_kev_only_values(data),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            return True
        except Exception as e:
            return _cve_sub_write_failed(e, f"Failed to replace the KEV data of CVE {cve_id}")

    @retry_with_backoff(max_retries=3)
    def _replace_cve_cwe_names(self, cve_id: str, data: Dict) -> bool:
        """Write the record's CWE names where they name the node's ``cwe`` (2026-11-28, B50,
        ``_cve_cwe_names_statement``): run right after the node write for every record with a ``cwe``, so
        ``cwe_names`` holds the names of the ids the node has, whichever record wrote them. A retryable error is
        retried and then raised, a terminal one logged and returned as False (``_cve_sub_write_failed``)."""
        row = _cwe_names_row(data, cve_id)
        if not self.driver or not cve_id or row is None:
            return False
        try:
            with self.driver.session() as session:
                session.run(_cve_cwe_names_statement(_statement_param), **row, timeout=NEO4J_READ_TIMEOUT).consume()
            return True
        except Exception as e:
            return _cve_sub_write_failed(e, f"Failed to write the CWE names of CVE {cve_id}")

    @retry_with_backoff(max_retries=3)
    def _set_cve_score_from_cvss(self, cve_id: str) -> bool:
        """Set the CVE node's ``cvss_score`` / ``severity`` / ``cvss_version`` / ``attack_vector``
        from its CVSS sub-nodes (v3.1 → v3.0 → v2 → v4.0); no CVSS → null score, version and attack
        vector, severity UNKNOWN. The attack vector is that of the sub-node that gives the score,
        in NVD's words (``cvss_selection.payload_attack_vector``).

        Runs after every ``merge_cve`` (2026-10), whichever source the record came from, so a
        record without CVSS (OTX, KEV, an NVD record awaiting analysis) cannot erase another
        source's score and a CVSS 3.1 from CISA ICS outranks NVD's CVSS 4.0. A retryable error is
        retried and then raised, a terminal one logged and returned as False (``_cve_sub_write_failed``,
        2026-10); either leaves the previous values.
        """
        if not self.driver or not cve_id:
            return False
        try:
            with self.driver.session() as session:
                session.run(_CVE_SCORE_FROM_CVSS_QUERY, cve_id=cve_id, timeout=NEO4J_READ_TIMEOUT).consume()
            return True
        except Exception as e:
            return _cve_sub_write_failed(e, f"Failed to set the CVSS score of CVE {cve_id}")

    @retry_with_backoff(max_retries=3)
    def _merge_cvss_node(
        self,
        cve_id: str,
        tag: str,
        label: str,
        rel_type: str,
        cvss_data: Dict,
        misp_event_id: Optional[str] = None,
        scorer: Optional[Dict[str, str]] = None,
    ) -> bool:
        """
        MERGE a CVSS sub-node (v2 / v3.0 / v3.1 / v4.0) and link it to its parent CVE.

        Implements the ResilMesh schema, e.g.:
          [CVE]-[:HAS_CVSS_v31]->[CVSSv31 {...}]
          [CVE]-[:HAS_CVSS_v30]->[CVSSv30 {...}]
          [CVE]-[:HAS_CVSS_v2]->[CVSSv2 {...}]

        Both HAS_CVSS_v* edges are stamped with src_uuid/trg_uuid (the CVE's
        and the CVSS sub-node's deterministic uuids) for cross-environment
        traceability and self-describing edge serialization.

        2026-10 (relationship provenance): both edges also name the feed that
        delivered the score (``r.sources``, the CVE's source tag, normally ``nvd``)
        and the MISP event that carried it (``r.misp_event_ids``).

        2026-10 (NVD precedence): one sub-node per CVE and version holds NVD's and CISA ICS's
        score alike. Once NVD has asserted it (``'nvd'`` in ``sources`` of the CVE's edge to it,
        or the node's ``tag`` where the edge predates ``sources``), another feed's payload only
        fills a property the node lacks (``_set_if_absent_clause``), so the node holds NVD's payload
        whatever the order of the records; NVD's own write and a write to a sub-node only other
        feeds asserted set the payload. ``r.sources`` and ``r.misp_event_ids`` still name every feed
        and event. An edge that predates ``sources`` gets the feed the guard read from the node's
        ``tag`` (``_cvss_legacy_sources_cypher``) before the writing feed is added, so a sub-node NVD
        asserted that way stays NVD's on the next write too; a new edge names the writing feed only.
        Before, every write set its whole payload and the record merged last won. An NVD
        record without the version takes NVD out of ``sources`` (``_replace_nvd_owned_cve_data``), so
        the other feed's next write sets its payload again.

        2026-11-28 (B56): ``scorer`` (``{"scored_by", "score_type"}`` of the record's ``cvss_scorers``) names who
        scored the payload, beside it on the sub-node (``scored_by``, ``score_type``; ``_cvss_scorer_items``): set by
        the writing record, except that another feed's write keeps NVD's scorer on a sub-node NVD has asserted, as it
        keeps NVD's payload. Both are parameters of every write, a missing scorer clearing them.

        A retryable error is retried and then raised, a terminal one logged and returned as False,
        which ``merge_cve`` returns (``_cve_sub_write_failed``, 2026-10).
        """
        if not self.driver or not cve_id:
            return False
        try:
            _validate_label(label)
            _validate_rel_type(rel_type)

            # Build SET clause dynamically from the cvss_data dict.
            # Filter out None/empty values to avoid setting properties to NULL. 2026-11-28: the scorer's names are
            # the scorer's parameters, never the payload's (``CVSS_PAYLOAD_RESERVED_NAMES``).
            filtered_cvss = {
                k: v for k, v in cvss_data.items() if v is not None and v != "" and k not in ("scored_by", "score_type")
            }
            prop_assignments = [_cvss_payload_item(k, f"${k}") for k in filtered_cvss]
            set_clause = ", ".join(
                (prop_assignments or ["n.created = true"]) + _cvss_scorer_items("$scored_by", "$score_type")
            )

            cve_uuid = compute_node_uuid("CVE", {"cve_id": cve_id})
            cvss_uuid = compute_node_uuid(label, {"cve_id": cve_id})

            query = _cvss_sub_node_statement(label, rel_type, set_clause, _statement_param)
            # NB (PR #33 round 8, bugbot MED): spread filtered_cvss FIRST so the
            # explicit cve_uuid / cvss_uuid / cve_id / tag entries below always
            # win on key collision. If cvss_data ever contained a key named
            # ``cve_uuid`` or ``cvss_uuid`` (passes _validate_prop_name), a
            # later spread would silently overwrite the computed deterministic
            # uuids with attribute data.
            params = {
                **filtered_cvss,
                "cve_id": cve_id,
                "tag": tag,
                "cve_uuid": cve_uuid,
                "cvss_uuid": cvss_uuid,
                # ``tag`` falls back to "default" upstream when an item carries none.
                "feed": (source_registry.canonical_source_id(tag) if tag != "default" else None) or "misp",
                "misp_event_id": str(misp_event_id) if misp_event_id else None,
                **_cvss_scorer_values(scorer),
            }
            dropped = len(cvss_data) - len(filtered_cvss)
            with self.driver.session() as session:
                session.run(query, **params, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.debug(
                "%s node merged for CVE %s (%s properties set, %s null/empty filtered)",
                label,
                cve_id,
                len(filtered_cvss),
                dropped,
            )
            return True
        except Exception as e:
            return _cve_sub_write_failed(e, f"Failed to merge {label} for CVE {cve_id}")

    def merge_cves_batch(
        self,
        records: Sequence[Tuple[Dict, str]],
        *,
        refresh_raw_data: bool = True,
        on_fallback: Optional[Callable[[int], None]] = None,
        on_unbatched: Optional[Callable[[str], None]] = None,
    ) -> List[Union[bool, Exception]]:
        """Write CVE records as ``merge_cve`` writes each, in batches (2026-11).

        ``records`` are ``(data, source_id)`` pairs, written in their order. Returns, per record, what
        ``merge_cve(data, source_id=source_id, refresh_raw_data=refresh_raw_data)`` returns (True or False)
        or the exception it raises, so the caller keeps its accounting per CVE. ``on_fallback`` is called
        with the number of CVEs of each batch whose transaction failed, before they are written one by one
        (the sync's ``cve_batch_fallbacks`` statistics).

        Up to ``CVE_BATCH_SIZE`` records of different CVEs are written together (``_write_cve_batch``): one
        transaction of one UNWIND statement per write ``merge_cve`` makes, with the values ``merge_cve``
        computes for each record (``_prepare_cve_write``). A record whose CVE the current batch already holds
        is written in the next batch, after it, as ``merge_cve`` writes the second record after the first.
        A record the batch does not write as ``merge_cve`` does (``_prepare_cve_write`` returns None, or the
        node holds a ``confidence_score`` that is not a number) is written by ``merge_cve`` itself, in its
        place in the order. A batch whose transaction fails (a terminal error, or a retryable one that
        outlasts its retries) has written nothing; its records are then written one by one by
        ``merge_cve``, so each gets the result and the log lines it always got; the batch is logged as
        ``[CVE-BATCH-FALLBACK]`` and counted in ``edgeguard_neo4j_cve_batch_fallback_total``.

        ``on_unbatched`` (2026-11-28) is called with the CVE id of each record ``_prepare_cve_write`` cannot batch
        (it returns None or raises), which ``merge_cve`` then writes alone at the per-record rate: a code defect for
        a record the sync built (the sync's ``cve_unbatched_records``). A record without a resolvable CVE id is not
        reported: ``merge_cve`` refuses it and logs it as before.
        """
        results: List[Union[bool, Exception, None]] = [None] * len(records)

        def write_one(index: int) -> None:
            data, source_id = records[index]
            try:
                results[index] = self.merge_cve(data, source_id=source_id, refresh_raw_data=refresh_raw_data)
            except Exception as exc:  # noqa: BLE001 - returned to the caller, as merge_cve raised it
                results[index] = exc

        batch: List[Tuple[int, Dict[str, Any]]] = []
        batch_ids: set = set()

        def flush() -> None:
            if batch:
                self._merge_cve_batch(batch, results, write_one, refresh_raw_data, on_fallback)
                batch.clear()
                batch_ids.clear()

        for index, (data, source_id) in enumerate(records):
            try:
                prepared = _prepare_cve_write(data, source_id)
            except Exception as exc:  # noqa: BLE001 - merge_cve meets the same and answers for it
                logger.debug("CVE record %d not batched (%s: %s); written alone", index, type(exc).__name__, exc)
                prepared = None
            if prepared is None:
                if on_unbatched is not None:
                    try:
                        unbatched_id = resolve_vulnerability_cve_id(data)
                    except Exception:  # noqa: BLE001 - merge_cve meets it and answers for it
                        unbatched_id = None
                    if unbatched_id:
                        on_unbatched(str(unbatched_id))
                flush()
                write_one(index)
                continue
            if prepared["cve_id"] in batch_ids or len(batch) >= CVE_BATCH_SIZE:
                flush()
            batch.append((index, prepared))
            batch_ids.add(prepared["cve_id"])
        flush()
        return [False if r is None else r for r in results]

    def _merge_cve_batch(
        self,
        batch: List[Tuple[int, Dict[str, Any]]],
        results: List[Union[bool, Exception, None]],
        write_one: Callable[[int], None],
        refresh_raw_data: bool,
        on_fallback: Optional[Callable[[int], None]] = None,
    ) -> None:
        """Write one batch of ``merge_cves_batch`` and record each record's result; on a failed
        transaction, count the fallback and write its records one by one."""
        try:
            existing, diverted = self._write_cve_batch([p for _, p in batch], refresh_raw_data)
        except Exception as exc:  # noqa: BLE001 - nothing of the batch was written; merge_cve writes each
            logger.warning(
                "[CVE-BATCH-FALLBACK] The batched write of %d CVEs failed (%s: %s) — nothing of it was "
                "written; writing them one at a time",
                len(batch),
                type(exc).__name__,
                exc,
            )
            _emit_cve_batch_fallback("retries_exhausted" if _is_retryable_neo4j_error(exc) else "non_retryable")
            if on_fallback is not None:
                on_fallback(len(batch))
            for index, _ in batch:
                write_one(index)
            return
        for index, prepared in batch:
            if prepared["cve_id"] in diverted:
                continue
            # merge_node_with_source's log lines for the record, in its order.
            claimed = prepared["claimed_confidence"]
            if claimed is not None and clamp_confidence_score(claimed) is None:
                logger.warning(
                    "confidence_score rejected by clamp for %s/%s (claimed=%r) — "
                    "falling back to 0.5. Compromised feed?",
                    "CVE",
                    prepared["source_id"],
                    claimed,
                )
            record = existing.get(prepared["cve_id"])
            if record is not None:
                key_str = f"cve_id={prepared['cve_id']}"
                existing_conf = record.get("existing_confidence")
                if existing_conf is not None and prepared["confidence"] < existing_conf:
                    logger.info(
                        f"AUDIT: Keeping the higher confidence of CVE({key_str}): "
                        f"existing={existing_conf} (source={record.get('existing_source')}), "
                        f"new={prepared['confidence']} (source={prepared['source_id']})"
                    )
                if record.get("retired_at") is not None:
                    logger.info(
                        "AUDIT: Re-imported retired node %s(%s): retired_by=%s, retired_at=%s, source=%s — %s",
                        "CVE",
                        key_str,
                        record.get("retired_by"),
                        record.get("retired_at"),
                        prepared["source_id"],
                        "kept",
                    )
            results[index] = True
        # Records of CVEs whose node merge_node_with_source would refuse: merge_cve writes them, after the
        # batch (each is a CVE the batch holds once, and the next batch starts after it).
        for index, prepared in batch:
            if prepared["cve_id"] in diverted:
                write_one(index)

    @retry_with_backoff(max_retries=3)
    def _write_cve_batch(
        self, batch: List[Dict[str, Any]], refresh_raw_data: bool
    ) -> Tuple[Dict[str, Dict[str, Any]], set]:
        """One transaction for a batch of ``_prepare_cve_write`` results (different CVEs): the read
        ``merge_node_with_source`` makes before its write, then the node, ``SOURCED_FROM``, CWE names (2026-11-28),
        CVSS sub-node, NVD-data, KEV-data (2026-11-28) and score writes, each one UNWIND statement over the batch,
        in ``merge_cve``'s order.

        Returns the existing node values by CVE id (for ``merge_node_with_source``'s audit lines) and the
        CVE ids left out of the writes: a node whose ``confidence_score`` is not a number, on which
        ``merge_node_with_source`` fails before it writes; ``merge_cve`` writes those afterwards. A failed
        statement rolls the whole batch back and raises; a retryable error is retried
        (``retry_with_backoff``), the batch being written again from the start.

        The transaction's statements reach the driver without the session proxy (``_TimeoutSession``
        logs ``[NEO4J-TIMEOUT]`` for ``session.run`` only), so a batch that reaches the transaction
        timeout, which covers all its statements together, names itself here.
        """
        existing: Dict[str, Dict[str, Any]] = {}
        diverted: set = set()
        sizes: List[Dict[str, Any]] = []
        try:
            with self.driver.session() as session:
                with session.begin_transaction(timeout=float(NEO4J_READ_TIMEOUT)) as tx:
                    ids = [p["cve_id"] for p in batch]
                    for record in tx.run(_CVE_BATCH_AUDIT_QUERY, cve_ids=ids):
                        existing[record["cve_id"]] = dict(record)
                    for prepared in batch:
                        existing_conf = (existing.get(prepared["cve_id"]) or {}).get("existing_confidence")
                        if existing_conf is not None:
                            try:
                                _ = prepared["confidence"] < existing_conf
                            except TypeError:
                                diverted.add(prepared["cve_id"])
                    written = [p for p in batch if p["cve_id"] not in diverted]
                    if written:
                        tx.run(_CVE_BATCH_NODE_QUERY, rows=[p["node"] for p in written]).consume()
                        edge_result = tx.run(
                            _cve_batch_sourced_from_query(refresh_raw_data), rows=[p["edge"] for p in written]
                        )
                        sizes = _result_rows(edge_result)
                        edge_result.consume()
                        cwe_names_rows = [p["cwe_names"] for p in written if p.get("cwe_names") is not None]
                        if cwe_names_rows:
                            tx.run(_CVE_BATCH_CWE_NAMES_QUERY, rows=cwe_names_rows).consume()
                        for label, rel_type, _key in _CVE_CVSS_SUB_NODES:
                            rows = [p["cvss"][label] for p in written if label in p["cvss"]]
                            if rows:
                                tx.run(_cve_batch_cvss_query(label, rel_type, rows), rows=rows).consume()
                        nvd_rows = [p["nvd"] for p in written if p["nvd"] is not None]
                        if nvd_rows:
                            tx.run(_CVE_BATCH_NVD_OWNED_QUERY, rows=nvd_rows).consume()
                        kev_rows = [p["kev"] for p in written if p.get("kev") is not None]
                        if kev_rows:
                            tx.run(_CVE_BATCH_KEV_ONLY_QUERY, rows=kev_rows).consume()
                        tx.run(_CVE_BATCH_SCORE_QUERY, cve_ids=[p["cve_id"] for p in written]).consume()
                    tx.commit()
            # 2026-12-19 (S1b): the bounds of the written lists, once the batch is committed
            self._note_link_input_sizes(sizes)
        except Exception as exc:
            _log_if_timed_out(
                exc,
                float(NEO4J_READ_TIMEOUT),
                f"[CVE-BATCH] batched write of {len(batch)} CVEs (the read and the node, SOURCED_FROM, CWE-names, "
                "CVSS, NVD-data, KEV-data and score statements in one transaction)",
            )
            raise
        return existing, diverted

    def merge_malware(self, data: Dict, source_id: str = "alienvault_otx") -> bool:
        """MERGE a Malware node with source tracking.

        PR #37 (Logic Tracker Tier S): the natural-key ``name`` is now
        lowercase + NFC + stripped via ``canonicalize_merge_key`` BEFORE
        the MERGE. Without this, ``Malware{name:"TrickBot"}`` (OTX) and
        ``Malware{name:"trickbot"}`` (ThreatFox) became two distinct
        nodes that shared the SAME ``n.uuid`` (UUID computation already
        lowercases its hash input — see node_identity.py:340 — so the
        original Cypher-side case-sensitive MERGE was the only thing
        creating duplicates). Operators who relied on display case can
        recover the variant strings from ``n.aliases[]``.

        PR-N10 (2026-04-21 7-agent audit Bug Hunter P1, Red Team #1):
        reject MERGE when ``name`` canonicalizes to a placeholder
        sentinel like "unknown", "Unknown malware", "N/A", "none", etc.
        Three failure modes pre-fix:
          (1) Feeds emitting default ``"unknown"`` (VT fallback, OTX
              pulse-author fallback, MISPCollector meta-category
              fallback, ThreatFox malware_printable) create a single
              ``Malware{name:"unknown"}`` node. Q9 then links every
              Indicator with family="unknown" to it.
          (2) A compromised MISP peer (or low-privilege MISP user)
              creates ``Malware{name:"unknown", attributed_to:"APT29"}``.
              Q9 → thousands of false INDICATES; Q2 → false ATTRIBUTED_TO
              edge to real APT29 ThreatActor. Adversarial attribution.
          (3) ``build_campaign_nodes`` treats the placeholder-"unknown"
              Malware as a campaign anchor → false campaign absorbs
              indicators from dozens of unrelated threats.
        Defense-in-depth: Q2/Q9 Cypher WHERE also filter placeholders.

        ``description`` and ``description_source`` (2026-10-16): the source ranking MITRE ATT&CK > a curated
        source > any other source (``description_ranking.ENTITY_DESCRIPTIONS``); until then MITRE's record
        set the description and any other record only filled an empty one.
        """
        # PR-N10: reject placeholder names at ingest. Canonicalization
        # (NFC + strip + lower) happens inside is_placeholder_name so
        # "Unknown", "UNKNOWN", "  unknown  " all normalize identically.
        raw_name = data.get("name")
        if is_placeholder_name(raw_name):
            logger.warning(
                "[MERGE-REJECT] Malware name=%r is a placeholder sentinel — "
                "skipping MERGE. Source=%s. This is defense against feeds "
                "emitting 'unknown'/'N/A'/'Generic' as default names and "
                "against adversarial MISP attribution hijack (audit Bug "
                "Hunter P1, Red Team #1). See node_identity."
                "_REJECTED_PLACEHOLDER_NAMES for the full list.",
                raw_name,
                source_id,
            )
            # PR-N18 (2026-04-22): emit the counter PR-N11 promised.
            # Closes the log-grep-only detection path with proper
            # Prometheus alerting. None-guarded (PR-N5 R1 pattern).
            if _MERGE_REJECT_PLACEHOLDER is not None:
                try:
                    _MERGE_REJECT_PLACEHOLDER.labels(
                        label="Malware", source=source_registry.canonical_source_id(source_id) or source_id
                    ).inc()
                except Exception as _metric_err:
                    logger.debug("placeholder-reject metric increment failed: %s", _metric_err, exc_info=True)
            return False
        key_props = canonicalize_merge_key("Malware", {"name": raw_name})
        # Store malware types and aliases on the node for easier querying
        malware_types = data.get("malware_types", [])
        aliases = data.get("aliases", [])
        # MITRE ATT&CK STIX ``uses`` edges (technique IDs), via collector + MISP MITRE_USES_TECHNIQUES comment
        uses_techniques = data.get("uses_techniques", [])

        # 2026-11-30 (build spec L4-2): no ``reported_techniques`` and no ``pulse_ids``. MISP keeps a pulse's
        # techniques and pulse id on the attribute, but the attribute of a later pulse is a copy MISP never stores, so
        # the lists drifted from the pulses; ``build_relationships`` step 1c sets both from the report links (the open
        # OTX reports that name the node). The sync still reads ``pid`` and ``rids`` for the same-run pairing.
        extra_props: Dict[str, Any] = {
            "malware_types": malware_types,
            "aliases": aliases,
            "uses_techniques": uses_techniques,
        }
        # 2026-11: the ATT&CK software id (S####) of a MITRE record, as on Tool nodes; the name stays the key.
        attack_id = nonempty_graph_string(data.get("mitre_id"))
        if attack_id:
            extra_props["mitre_id"] = attack_id.upper()
        # 2026-10: the record merged last used to set the description (an OTX pulse's text or a raw JSON
        # block among them); 2026-10-16: the source ranking decides (``description_ranking``).
        _mark_deprecated(data, extra_props, source_id)
        _mark_attack_properties(data, extra_props, source_id, platforms=True, domains=True)  # 2026-11-28
        return self.merge_node_with_source(
            "Malware",
            key_props,
            data,
            source_id,
            extra_props=extra_props,
            description=ENTITY_DESCRIPTIONS.record(data.get("description"), source_id),
        )

    def merge_actor(self, data: Dict, source_id: str = "mitre_attck") -> bool:
        """MERGE a ThreatActor node with source tracking.

        PR #37: same ``canonicalize_merge_key`` treatment as ``merge_malware``
        — actor names like "APT29"/"apt29"/"Apt29" all merge into a single
        canonical lowercase node. Display-case variants are still
        recoverable via ``n.aliases[]``. (Note: this does NOT solve the
        actor-rename problem — e.g. APT29 → Cozy Bear → Midnight Blizzard
        — that's Tier A A1 and needs an alias-graph resolution pass,
        not just casing.)

        PR-N10: same placeholder-name reject as merge_malware. See that
        function's docstring for the full rationale. Without this guard,
        ``ThreatActor{name:"unknown"}`` becomes a false-hub to every
        Malware whose attributed_to is "unknown" / "unspecified" / etc.

        ``description`` and ``description_source``: as in ``merge_malware`` (2026-10-16).
        """
        raw_name = data.get("name")
        if is_placeholder_name(raw_name):
            logger.warning(
                "[MERGE-REJECT] ThreatActor name=%r is a placeholder sentinel — "
                "skipping MERGE. Source=%s. See merge_malware docstring for "
                "rationale (PR-N10 audit Bug Hunter P3, Red Team #2).",
                raw_name,
                source_id,
            )
            # PR-N18 (2026-04-22): same counter emission as merge_malware.
            if _MERGE_REJECT_PLACEHOLDER is not None:
                try:
                    _MERGE_REJECT_PLACEHOLDER.labels(
                        label="ThreatActor", source=source_registry.canonical_source_id(source_id) or source_id
                    ).inc()
                except Exception as _metric_err:
                    logger.debug("placeholder-reject metric increment failed: %s", _metric_err, exc_info=True)
            return False
        key_props = canonicalize_merge_key("ThreatActor", {"name": raw_name})
        aliases = data.get("aliases", [])
        # uses_techniques: list of MITRE technique IDs this actor explicitly uses,
        # extracted from the ATT&CK STIX relationships bundle by the MITRE collector.
        uses_techniques = data.get("uses_techniques", [])

        # 2026-11-30 (build spec L4-2): no ``reported_techniques`` and no ``pulse_ids``, as in ``merge_malware``.
        extra_props: Dict[str, Any] = {
            "aliases": aliases,
            "uses_techniques": uses_techniques,
            # 2026-10 (R6): MITRE group → software claims → USES_MALWARE / USES_TOOL (build_relationships 2b/2c)
            "uses_malware": data.get("uses_malware", []) or [],
            "uses_tools": data.get("uses_tools", []) or [],
        }
        # 2026-11: the ATT&CK group id (G####) of a MITRE record; the name stays the key.
        attack_id = nonempty_graph_string(data.get("mitre_id"))
        if attack_id:
            extra_props["mitre_id"] = attack_id.upper()
        # 2026-11-28: no ``sophistication``, ``primary_motivation`` or ``resource_level``: no source gives them.
        # 2026-10-16: as in merge_malware — the source ranking decides the description.
        _mark_deprecated(data, extra_props, source_id)
        _mark_attack_properties(data, extra_props, source_id, platforms=False, domains=True)  # 2026-11-28
        return self.merge_node_with_source(
            "ThreatActor",
            key_props,
            data,
            source_id,
            extra_props=extra_props,
            description=ENTITY_DESCRIPTIONS.record(data.get("description"), source_id),
        )

    def _normalize_mitre_id(self, raw: Any, *, label: str, data: Dict) -> Optional[str]:
        """PR-N16 Fix #2 (BLOCK, 2026-04-22): normalize a MITRE ATT&CK
        id (T####, TA####, S####, G####) to canonical UPPERCASE +
        None-guard.

        Pre-PR-N16, ``merge_technique`` / ``merge_tactic`` /
        ``merge_tool`` stored mitre_ids as-received. ``compute_node_uuid``
        goes through ``canonical_node_key`` which ``.lower()`` the
        joined canonical string — so ``"T1056"`` and ``"t1056"`` compute
        the SAME uuid. But the Cypher ``MERGE (n:Technique {mitre_id:
        $mitre_id})`` is case-sensitive, so two distinct nodes get
        created sharing one uuid. Cross-environment delta-sync hits
        either node non-deterministically → split subgraphs.

        Same asymmetry class as PR #37 (Indicator value canonicalization
        — fixed then) but in MITRE helpers missed at that time.

        MITRE ID convention: uppercase throughout
        (https://attack.mitre.org/techniques/T1056/). Normalize at
        ingest to uppercase so both MERGE key AND uuid match. Strip
        surrounding whitespace.
        """
        mitre_id = nonempty_graph_string(raw)
        if mitre_id is None:
            logger.warning(
                "[MERGE-REJECT] %s MERGE refused: mitre_id=%r (None / empty / whitespace-only). name=%r",
                label,
                raw,
                data.get("name"),
            )
            return None
        # PR-N16 Fix #2: canonicalize to uppercase — matches both the
        # MITRE spec AND the canonical_node_key's .lower() so the
        # Cypher MERGE key and the uuid don't diverge.
        return mitre_id.upper()

    def merge_technique(self, data: Dict, source_id: str = "mitre_attck") -> bool:
        """MERGE a Technique node with source tracking.

        PR-N13 (2026-04-21 pre-baseline audit Fix #2): reject None /
        empty / whitespace-only ``mitre_id``. Without this, a single
        malformed MITRE tag like ``{"name": "Foo"}`` (no mitre_id)
        hijacks the sentinel ``(Technique {mitre_id: null})`` node
        that every subsequent None-keyed row also collapses into.
        Mirrors the PR-N10 placeholder-name guard for Malware / Actor.

        PR-N16 Fix #2 (2026-04-22 BLOCK): canonicalize mitre_id to
        uppercase via ``_normalize_mitre_id`` so the case-sensitive
        Cypher MERGE key agrees with the case-insensitive uuid
        computation. Prevents split-node / shared-uuid bugs on
        MISP peers storing lowercase ids.

        ``description`` and ``description_source``: as in ``merge_malware`` (2026-10-16).

        ``is_subtechnique``: whether the normalised id is dotted (2026-10), whatever the record says.
        """
        mitre_id = self._normalize_mitre_id(data.get("mitre_id"), label="Technique", data=data)
        if mitre_id is None:
            return False
        key_props = {"mitre_id": mitre_id}
        extra_props: Dict[str, Any] = {
            "tactic_phases": data.get("tactic_phases", []),
            # 2026-10: ATT&CK domain so ICS techniques link only to ICS tactics.
            "attack_domain": str(data.get("attack_domain") or "enterprise"),
        }
        # 2026-11-28: no ``detection``: ATT&CK 20.1 gives no detection text and MISP holds none.
        # 2026-10: from the ATT&CK id, as build_relationships step 1b reads it: ATT&CK identifies a
        # sub-technique by its parent's id and a dotted suffix (T1059.001 under T1059). The MISP round
        # trip carries no flag, so reading it from the record wrote the default False onto every
        # sub-technique on each sync.
        extra_props["is_subtechnique"] = "." in mitre_id
        if data.get("name"):
            extra_props["name"] = data["name"]
        # 2026-10-16: the source ranking decides the description (any record used to set it).
        _mark_deprecated(data, extra_props, source_id)
        _mark_attack_properties(data, extra_props, source_id, platforms=True, domains=False)  # 2026-11-28
        return self.merge_node_with_source(
            "Technique",
            key_props,
            data,
            source_id,
            extra_props=extra_props,
            description=ENTITY_DESCRIPTIONS.record(data.get("description"), source_id),
        )

    def merge_tactic(self, data: Dict, source_id: str = "mitre_attck") -> bool:
        """MERGE a Tactic node with source tracking.

        PR-N13 Fix #2 + PR-N16 Fix #2: None-guard + uppercase canonicalization.

        ``description`` and ``description_source``: as in ``merge_malware`` (2026-10-16).
        """
        mitre_id = self._normalize_mitre_id(data.get("mitre_id"), label="Tactic", data=data)
        if mitre_id is None:
            return False
        key_props = {"mitre_id": mitre_id}
        extra_props: Dict[str, Any] = {
            "shortname": data.get("shortname", ""),
            "attack_domain": str(data.get("attack_domain") or "enterprise"),  # 2026-10
        }
        if data.get("name"):
            extra_props["name"] = data["name"]
        # 2026-10-16: the source ranking decides the description (any record used to set it).
        _mark_deprecated(data, extra_props, source_id)
        _mark_attack_properties(data, extra_props, source_id, platforms=False, domains=False)  # 2026-11-28
        return self.merge_node_with_source(
            "Tactic",
            key_props,
            data,
            source_id,
            extra_props=extra_props,
            description=ENTITY_DESCRIPTIONS.record(data.get("description"), source_id),
        )

    def merge_tool(self, data: Dict, source_id: str = "mitre_attck") -> bool:
        """MERGE a Tool node with source tracking.

        PR-N13 Fix #2 + PR-N16 Fix #2: None-guard + uppercase canonicalization.

        ``description`` and ``description_source``: as in ``merge_malware`` (2026-10-16).
        """
        mitre_id = self._normalize_mitre_id(data.get("mitre_id"), label="Tool", data=data)
        if mitre_id is None:
            return False
        key_props = {
            "mitre_id": mitre_id,
        }
        extra_props: Dict[str, Any] = {}
        if data.get("uses_techniques"):
            extra_props["uses_techniques"] = data["uses_techniques"]
        if data.get("tool_types"):
            extra_props["tool_types"] = data["tool_types"]
        if data.get("name"):
            extra_props["name"] = data["name"]
        if data.get("aliases"):
            extra_props["aliases"] = data["aliases"]
        # 2026-10-16: as in merge_malware — the source ranking decides the description.
        _mark_deprecated(data, extra_props, source_id)
        _mark_attack_properties(data, extra_props, source_id, platforms=True, domains=True)  # 2026-11-28
        return self.merge_node_with_source(
            "Tool",
            key_props,
            data,
            source_id,
            extra_props=extra_props,
            description=ENTITY_DESCRIPTIONS.record(data.get("description"), source_id),
        )

    # 2026-10-16: ``mark_inactive_nodes`` (no caller) was removed. It set ``active`` from whether a
    # node's MISP events were still listed, without a ``retired_by`` tag, on Indicator and
    # Vulnerability nodes alike: a rule beside the one aging rule (``indicator_aging``) that a later
    # write would have undone, and a lifecycle write on a label that does not age.

    def merge_indicators_batch(self, items: List[Dict], source_id: str = "misp") -> Tuple[int, int]:
        """
        Batch merge indicators using UNWIND for better performance.

        Args:
            items: List of indicator dicts
            source_id: Source identifier

        Returns:
            Tuple of (success_count, error_count)
        """
        if not self.driver or not items:
            return 0, len(items) if items else 0

        success_count = 0
        error_count = 0
        # The Source node is keyed by the canonical id; an alias writes to it (``SOURCES`` above).
        source_id = source_registry.canonical_source_id(source_id) or source_id

        # PR (S5) (Red Team v3 H1 + H2): defensive pre-validation.
        # The inner Cypher does ``MATCH (s:Source {source_id: item.source_id})``
        # — a non-OPTIONAL MATCH that, if it returns zero rows, would
        # cause the entire row's edge MERGE to silently not fire while
        # the node MERGE that ran BEFORE the WITH had already committed.
        # That's a silent-orphan failure mode (Indicator created with
        # no SOURCED_FROM edge → audit queries miss it forever).
        # Equally, ``$source_node_uuid`` is computed ONCE per batch from
        # the function-arg ``source_id`` but ``item.source_id`` is per
        # row — heterogeneous batches would mismatch the trg_uuid.
        # Defense: assert all items use the function-arg source_id and
        # that the source_id resolves to a real Source.
        for item in items:
            if "source_id" in item and source_registry.canonical_source_id(item["source_id"]) != source_id:
                logger.warning(
                    "merge_indicators_batch: item source_id=%r differs from "
                    "batch source_id=%r — overriding to batch value to keep "
                    "trg_uuid consistent (Red Team v3 H2 defense)",
                    item.get("source_id"),
                    source_id,
                )
            # Stamp the batch's canonical id (an item's alias of the same source included) so the
            # inner Cypher's ``MATCH (s:Source {source_id: item.source_id})`` resolves.
            item["source_id"] = source_id
        if source_id not in SOURCES:
            logger.error(
                "merge_indicators_batch refused: source_id=%r is not in SOURCES "
                "dict — would create %d orphan Indicator nodes with no "
                "SOURCED_FROM edges (Red Team v3 H1). Add the source to "
                "src/neo4j_client.py::SOURCES + run ensure_sources(), then retry.",
                source_id,
                len(items),
            )
            return 0, len(items)

        # The Source node uuid is the same for every row in this batch — compute
        # once and pass as a query-level param. Used for r.trg_uuid on the
        # SOURCED_FROM edge created by the inner Cypher. Safe per the
        # pre-validation above (all items normalized to the same source_id).
        source_node_uuid = compute_node_uuid("Source", {"source_id": source_id})

        # Process in batches
        for i in range(0, len(items), BATCH_SIZE):
            batch = items[i : i + BATCH_SIZE]

            try:
                # Prepare batch data with zone information
                batch_data = []
                for item in batch:
                    # 2026-11-28: the list-source facts are edge and node properties, never ``raw_data``.
                    raw_data = {k: v for k, v in item.items() if k not in _INDICATOR_RAW_DATA_EXCLUDED}
                    # Extract zone from item (always a list — defensive coercion)
                    zone = item.get("zone", ["global"])
                    if isinstance(zone, str):
                        zone = [zone] if zone else ["global"]
                    # Extract source as array (like zone)
                    source_list = _canonical_source_list(item.get("source", [source_id]))
                    tag = item.get("tag", "default")

                    # PR #37 (Logic Tracker Tier S): canonicalize the merge-key
                    # value via ``canonicalize_merge_key`` BEFORE both UUID
                    # computation and the Cypher MERGE. Without this, an
                    # Indicator with ``value="Conti"`` (one feed) and
                    # ``value="conti"`` (another feed) collided on uuid (UUID
                    # is computed case-insensitively at node_identity.py:340)
                    # but landed as TWO Cypher nodes (MERGE matches case-
                    # sensitively). Canonicalization is per-type — IPs/hashes/
                    # domains lowercased; a URL's scheme and host lowercased,
                    # its path, emails and file paths left as-is (case is
                    # meaningful there). See node_identity.py
                    # ``canonicalize_merge_key`` for the full rules.
                    # PR #37 commit X (bugbot LOW): import is hoisted to
                    # module level (line 36) so it doesn't re-resolve
                    # once per item in this hot batch loop.
                    #
                    # PR-N13 Fix #1 (2026-04-21): skip rows whose
                    # natural key is None / empty / whitespace-only
                    # BEFORE constructing the batch_item. The inner
                    # Cypher would otherwise MERGE on ``value: null``
                    # and collapse every such row into a single
                    # sentinel hub node. merge_indicator (single-item)
                    # already has this guard; the batch path must
                    # match.
                    norm_value = nonempty_graph_string(item.get("value"))
                    norm_type = nonempty_graph_string(item.get("indicator_type"))
                    if norm_value is None or norm_type is None:
                        logger.warning(
                            "[MERGE-REJECT] merge_indicators_batch: skipping row — "
                            "indicator_type=%r value=%r (None / empty / "
                            "whitespace-only). Would otherwise collapse into a "
                            "sentinel hub Indicator node.",
                            item.get("indicator_type"),
                            item.get("value"),
                        )
                        error_count += 1
                        continue
                    canonical_key = canonicalize_merge_key(
                        "Indicator",
                        {"indicator_type": norm_type, "value": norm_value},
                    )
                    canonical_value = canonical_key.get("value")

                    # Per-row Indicator uuid — same uuid will be computed by every
                    # other process MERGEing the same (indicator_type, value), so
                    # cloud copy / delta-sync resolves correctly. Computed from
                    # the CANONICAL value so the uuid + the MERGE key agree
                    # (otherwise we'd silently re-introduce the duplicate-uuid
                    # state that caused the bug).
                    node_uuid = compute_node_uuid(
                        "Indicator",
                        {"indicator_type": norm_type, "value": canonical_value},
                    )

                    batch_item = {
                        "indicator_type": norm_type,
                        "value": canonical_value,
                        "tag": tag,
                        "source_id": source_id,
                        "source_array": source_list,
                        # PR-N14 Fix #2 (follow-up 2026-04-21): clamp confidence to
                        # [0,1]; fall back to 0.5 on inf/nan/negative/>1. Use the
                        # single-evaluation helper so (a) the clamp doesn't run
                        # twice per row in this hot loop, and (b) the batch path
                        # emits the same WARN-on-reject that
                        # merge_node_with_source does (cursor-bugbot Medium).
                        "confidence": _clamp_confidence_with_log(
                            item.get("confidence_score"),
                            label="Indicator",
                            source_id=source_id,
                        ),
                        "zone": zone,
                        # 2026-10-16: the zones the source stated itself, and which record stated
                        # which zone (``sector_evidence``)
                        "stated_zones": _zone_param(item.get("stated_zones")) or [],
                        "stated_refs": _zone_param(item.get("stated_refs")) or [],
                        "raw_data": json.dumps(raw_data, default=str),
                        "node_uuid": node_uuid,
                        # PR (S5): source-truthful timestamps — see
                        # source_truthful_timestamps.py for the per-source
                        # allowlist. NULL when source is unreliable; the
                        # MERGE Cypher's MIN/MAX CASE clauses preserve any
                        # existing value rather than overwriting with NULL.
                        "first_seen_at_source": item.get("first_seen_at_source"),
                        "last_seen_at_source": item.get("last_seen_at_source"),
                        # 2026-10-16 (indicator aging): the report this item makes (recorded_at,
                        # reported_at, report_ref, reported_basis; all None without one).
                        "report": report_row(item),
                        # 2026-11-28: the list-source facts of the source's edge and the file facts of the
                        # node (``feed_facts.parse``), each None when the item has none.
                        "feed_facts": item.get("feed_facts") or None,
                        "file_facts": item.get("file_facts") or None,
                    }

                    # PR #34 round 17 historical context: dropped the old
                    # first_seen / last_seen pass-through (along with the
                    # NVD-specific original_published_date / original_modified_date
                    # SET clauses) because non-NVD paths silently fell back
                    # to MISP event date. Canonical EdgeGuard times live in
                    # first_imported_at + last_updated. PR (S5) reintroduces
                    # the SOURCE-TRUTHFUL timestamps as separate, allowlist-
                    # gated fields (first_seen_at_source / last_seen_at_source)
                    # so the previous semantic-conflation bug doesn't return.

                    # Add MISP IDs if present
                    if item.get("misp_event_id"):
                        batch_item["misp_event_id"] = item.get("misp_event_id")
                    if item.get("source_refs"):
                        batch_item["source_refs"] = [str(x) for x in item["source_refs"] if x]
                    if item.get("misp_attribute_id"):
                        batch_item["misp_attribute_id"] = item.get("misp_attribute_id")

                    # New enrichment fields (stored as-is if present, None-safe)
                    if item.get("indicator_role"):
                        batch_item["indicator_role"] = item["indicator_role"]
                    if item.get("tlp"):
                        batch_item["tlp"] = str(item["tlp"])  # 2026-10: TLP level from the tlp:<level> MISP tag
                    # 2026-11-29: the item's F level on its SOURCED_FROM edge (``link_tlp.F_TLP_KEY``), else its own
                    # level; the edge of an item with records takes its level from them (2026-12-19, S1b)
                    batch_item["edge_tlp"] = _sourced_tlp_param(item.get(link_tlp.F_TLP_KEY) or item.get("tlp"))
                    # 2026-12-19 (S1b, build spec 0.2.2): the record entries and their prefixes
                    batch_item.update(_record_params(item))
                    # 2026-11-28: ``url_status`` follows the URLhaus edge (``feed_facts.NODE_FOLLOWS_EDGE``), and
                    # ``abuse_categories`` is not written (no MISP key holds it).
                    if item.get("last_online"):
                        batch_item["last_online"] = item["last_online"]
                    if item.get("yara_rules"):
                        batch_item["yara_rules"] = item["yara_rules"]
                    if item.get("sigma_rules"):
                        batch_item["sigma_rules"] = item["sigma_rules"]
                    if item.get("threat_label"):
                        batch_item["threat_label"] = item["threat_label"]

                    # Parity with the single-item ``merge_indicator`` (neo4j_client.py
                    # ~L2329): promote the OTX / ThreatFox enrichment fields it promotes.
                    # Pre-fix the batch path (the baseline + scheduled-sync path) dropped
                    # these — they survived only inside the SOURCED_FROM edge's raw_data
                    # JSON, never as queryable node properties. That silently zeroed
                    # ``Indicator.attack_ids`` (so build_relationships step 8 USES_TECHNIQUE
                    # built 0 edges) and ``Indicator.malware_family`` (so step 9 INDICATES
                    # family-match matched nothing) for every batch-ingested Indicator.
                    # Confirmed against the 2026-05 baseline: attack_ids / malware_family /
                    # targeted_countries = 0/146,185, while indicator_role (which IS in the
                    # SET clause below) = 41. ``coalesce(item.x, n.x)`` keeps any existing
                    # value when a later (e.g. non-OTX) source omits the field.
                    for _enrich_field in (
                        "attack_ids",
                        "targeted_countries",
                        "malware_family",
                        "malware_malpedia",
                        "reference",
                        "reporter",
                        "domain",
                        "hostnames",
                    ):
                        if item.get(_enrich_field):
                            batch_item[_enrich_field] = item[_enrich_field]
                    # 2026-10 (regular-update linking): families / adversaries of the pulse(s) that
                    # listed the IOC accumulate on the node (build_relationships Q9b / Q2d), and so do
                    # the pulses among them the OTX collector judged, with the canonical reference, to
                    # name several actors (step 2d attributes nothing from them; the actor nodes miss a
                    # pulse edited to name several, whose mark arrives with the pulse's new IOCs).
                    # A mark judged by name without the reference (``several_actor_pulses_by_name``)
                    # is never stored: it serves the sync's own run.
                    for _list_field in ("pulse_malware_families", "pulse_malware_actor_pairs", "several_actor_pulses"):
                        _vals = [str(x) for x in (item.get(_list_field) or []) if x]
                        if _vals:
                            batch_item[_list_field] = _vals

                    batch_data.append(batch_item)

                # 2026-11-28: rows of one edge are decided against the stored edge, then written in row order;
                # in date order the last write is the newest group (``_time_variant_row_order``).
                if feed_facts.time_variant_props(source_id):
                    batch_data.sort(key=_time_variant_row_order)

                # PR #34 round 24: zone-accumulation now applies the
                # specifics-override-global rule on write — see
                # _zone_override_global_clause for rationale.
                _zone_clause = _zone_override_global_clause("n", "item.zone")
                # 2026-11-28: the list-source facts of this batch's source (``feed_facts``): the file facts on
                # the node, the static and list facts on the edge, then the time-variant group.
                _node_fact_items = _feed_fact_node_items(source_id)
                _edge_fact_items = _feed_fact_edge_items(source_id)
                _time_variant_clauses = _feed_fact_time_variant_clauses(source_id)
                # PR (S5) (architecture redesign — user-driven):
                # source-truthful timestamps moved OFF the node and ONTO
                # the per-source ``SOURCED_FROM`` edge. The node now
                # carries only DB-local facts; per-source claims live
                # per-edge so multi-source IOCs preserve the full
                # provenance (NVD's published date AND AbuseIPDB's
                # firstSeen AND ThreatFox's first_seen — each on its
                # own edge). MIN/MAX semantics apply at the edge.
                query = f"""
                UNWIND $batch as item
                MERGE (n:Indicator {{indicator_type: item.indicator_type, value: item.value}})
                ON CREATE SET n.first_imported_at = datetime(),
                              n.uuid = item.node_uuid,
                              n.edgeguard_managed = true
                ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
                SET {source_confidence_item("n", "item.confidence")},
                    n.source = {_dedup_concat_clause("n.source", "item.source_array")},
                    {_zone_clause},
                    n.tags = {_dedup_concat_clause("n.tags", "[item.tag]")},
                    n.last_updated = datetime(),
                    n.last_imported_from = item.source_id,
                    n.uuid = coalesce(n.uuid, item.node_uuid),
                    n.misp_event_ids = {_dedup_concat_optional_clause("n.misp_event_ids", "item.misp_event_id")},
                    n.misp_attribute_ids = {_dedup_concat_optional_clause("n.misp_attribute_ids", "item.misp_attribute_id")},
                    n.indicator_role = coalesce(item.indicator_role, n.indicator_role),
                    n.tlp = {_tlp_most_restrictive_clause("n.tlp", "item.tlp")},
                    n.last_online = coalesce(item.last_online, n.last_online),
                    // 2026-11-28: a list only when a copy carries one, never an empty list.
                    n.yara_rules = CASE WHEN item.yara_rules IS NULL THEN n.yara_rules ELSE {_dedup_concat_clause("n.yara_rules", "item.yara_rules")} END,
                    n.sigma_rules = CASE WHEN item.sigma_rules IS NULL THEN n.sigma_rules ELSE {_dedup_concat_clause("n.sigma_rules", "item.sigma_rules")} END,
                    n.threat_label = coalesce(item.threat_label, n.threat_label),
                    n.attack_ids = coalesce(item.attack_ids, n.attack_ids),
                    n.targeted_countries = coalesce(item.targeted_countries, n.targeted_countries),
                    n.malware_family = coalesce(item.malware_family, n.malware_family),
                    n.malware_malpedia = coalesce(item.malware_malpedia, n.malware_malpedia),
                    n.reference = coalesce(item.reference, n.reference),
                    n.reporter = coalesce(item.reporter, n.reporter),
                    n.domain = coalesce(item.domain, n.domain),
                    n.hostnames = coalesce(item.hostnames, n.hostnames),
                    n.pulse_malware_families = {_dedup_concat_clause("n.pulse_malware_families", "coalesce(item.pulse_malware_families, [])")},
                    n.pulse_malware_actor_pairs = {_dedup_concat_clause("n.pulse_malware_actor_pairs", "coalesce(item.pulse_malware_actor_pairs, [])")},
                    n.several_actor_pulses = {_dedup_concat_clause("n.several_actor_pulses", "coalesce(item.several_actor_pulses, [])")},
                    {_node_fact_items}// 2026-10-16 (indicator aging): the report, forward only (``indicator_aging``).
                    {node_report_items("n", "item.report", "item.source_id")}
                // 2026-10-16: the one aging rule, in a SET clause of its own, so it reads the report and
                // source_confidence recorded above; a newer report reactivates the node in this write.
                {aging_set_clause("n")}
                WITH n, item
                MATCH (s:Source {{source_id: item.source_id}})
                MERGE (n)-[r:SOURCED_FROM]->(s)
                ON CREATE SET r.imported_at = datetime(),
                    r.raw_data = item.raw_data,
                    r.src_uuid = item.node_uuid,
                    r.trg_uuid = $source_node_uuid,
                    r.source_reported_first_at = CASE WHEN item.first_seen_at_source IS NULL THEN NULL ELSE datetime(item.first_seen_at_source) END,
                    r.source_reported_last_at = CASE WHEN item.last_seen_at_source IS NULL THEN NULL ELSE datetime(item.last_seen_at_source) END
                // 2026-12-19 (S1b, build spec 0.2.2): the item's records replace their entries
                SET {_INDICATOR_RECORD_ENTRIES_ITEM}
                SET {_INDICATOR_LINK_FACTS_ITEM}
                SET r.confidence = item.confidence,
                    r.source = item.source_id,
                    // 2026-10 (relationship provenance): per source, the MISP events and the
                    // source's own record ids; build_relationships copies both onto built links.
                    // 2026-10-16 (sector evidence): this source's zones, those it stated, and which record stated which.
                    // 2026-11-29: the level of this source's items, read as the level of its assertion.
                    // 2026-12-19 (S1b): all six from the edge's record entries (an edge without any keeps the old rule).
                    {_sourced_value_items("r", "item.misp_event_id", "item.source_refs", "item.zone", "item.stated_zones", "item.stated_refs", "item.edge_tlp")},
                    r.updated_at = datetime(),
                    r.edgeguard_managed = true,
                    r.src_uuid = coalesce(r.src_uuid, item.node_uuid),
                    r.trg_uuid = coalesce(r.trg_uuid, $source_node_uuid),
                    // Nested-CASE for explicit short-circuit (see
                    // _upsert_sourced_relationship for rationale).
                    r.source_reported_first_at = CASE
                        WHEN item.first_seen_at_source IS NULL THEN r.source_reported_first_at
                        WHEN r.source_reported_first_at IS NULL THEN datetime(item.first_seen_at_source)
                        WHEN datetime(item.first_seen_at_source) < r.source_reported_first_at
                            THEN datetime(item.first_seen_at_source)
                        ELSE r.source_reported_first_at END,
                    r.source_reported_last_at = CASE
                        WHEN item.last_seen_at_source IS NULL THEN r.source_reported_last_at
                        WHEN r.source_reported_last_at IS NULL THEN datetime(item.last_seen_at_source)
                        WHEN datetime(item.last_seen_at_source) > r.source_reported_last_at
                            THEN datetime(item.last_seen_at_source)
                        ELSE r.source_reported_last_at END,
                    // 2026-10-16: this source's report times, forward only (``indicator_aging``)
                    {edge_report_items("r", "item.report", "item.source_id")}{_edge_fact_items}
                {_time_variant_clauses}
                {_INDICATOR_RECORD_ENTRIES_END}
                """

                # PR-N15 (2026-04-21 pre-baseline audit Fix #2): run
                # the batch MERGE via ``_execute_batch_with_retry`` so
                # transient errors (Neo4j GC pause / deadlock / lock
                # acquisition timeout / leader election) get retried
                # with exponential backoff instead of being silently
                # counted as error_count. Permanent failures emit the
                # ``edgeguard_neo4j_batch_permanent_failure_total``
                # Prometheus counter so operators can alert on
                # silent-data-loss in progress. PR-N9 B6 counter
                # inspection is still run inside the helper.
                sizes: List[Dict[str, Any]] = []
                ok, rows_attempted = _execute_batch_with_retry(
                    self.driver,
                    query,
                    label="Indicator",
                    source_id=source_id,
                    batch_len=len(batch),
                    query_kwargs={
                        "batch": batch_data,
                        "source_node_uuid": source_node_uuid,
                    },
                    rows_out=sizes,
                )
                if ok:
                    self._note_link_input_sizes(sizes)
                    success_count += rows_attempted
                    logger.debug(f"Batch merged {rows_attempted} indicators")
                else:
                    error_count += rows_attempted

            except Exception as e:
                # Per-batch unexpected (e.g. Cypher-string construction
                # bug above the retry helper). Keep the wide catch to
                # preserve the invariant that one bad batch doesn't
                # crash the whole sync; ALSO emit the permanent-failure
                # counter so the operator sees it.
                logger.error(f"Batch merge error (outer): {type(e).__name__}: {e}")
                _emit_batch_permanent_failure(label="Indicator", source_id=source_id, reason="non_retryable")
                error_count += len(batch)

        return success_count, error_count

    def merge_reports_batch(
        self,
        label: str,
        rows: Sequence[report_nodes.NodeRow],
        *,
        states: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> ReportWriteResult:
        """Write report nodes of *label* (``ThreatReport`` or ``VulnerabilityAdvisory``) from their node rows
        (``report_nodes.node_row``), each with its ``SOURCED_FROM`` edge (2026-11-28, build spec PR4-7).

        Every row is checked before anything is sent (``report_row_refusal``: its label, exactly the label's
        ``ROW_KEYS``, the uuid of its ``record_ref``, its source); a refused row is logged
        ``[REPORT-NODE-REFUSED]`` and never sent. The rest go in statements of at most ``REPORT_BATCH_ROWS`` rows
        and ``REPORT_BATCH_BYTES`` of parameters (``REPORT_MERGE_QUERIES[label]``), each retried on a transient
        error; a statement returns the ``record_ref`` of every node it wrote, so a row it did not write (its
        ``Source`` node missing) counts as failed (``not written``). A batch that fails is written again one row at
        a time, so one bad row costs only itself; once a row fails because Neo4j cannot be reached
        (``BatchRowsOutcome.unavailable``: the driver's ``ServiceUnavailable``, a connection error, an unavailable
        database), the rows left are not attempted. A row whose own statement keeps failing (a lock timeout, a
        deadlock) fails alone, and the rows after it are still written.

        *states*: the stored state of the nodes by ``record_ref`` (``report_node_states``). A node absent from it,
        or whose ``record_digest``, ``tlp`` or ``node_rules_version`` differs from its row, gets
        ``links_pending = true`` (``report_nodes.content_changed``); without *states* every row counts as changed.

        Logs counts and ``record_ref`` values only, never a property value or an error message. Raises ValueError
        for any other *label*."""
        if label not in REPORT_MERGE_QUERIES:
            raise ValueError(f"{label!r} is not a report label")
        query = REPORT_MERGE_QUERIES[label]
        source_id = next(src for src, lbl in report_records.REPORT_LABELS.items() if lbl == label)
        failed: Dict[str, str] = {}
        sendable: List[Tuple[report_nodes.NodeRow, Dict[str, Any]]] = []
        seen: set = set()
        refused = 0
        for index, row in enumerate(rows):
            reason = report_row_refusal(label, row)
            ref = row.record_ref if isinstance(row, report_nodes.NodeRow) and isinstance(row.record_ref, str) else ""
            if reason is None and ref in seen:
                reason = "duplicate record_ref (the first row is written)"
            if reason is not None:
                refused += 1
                if refused <= _REPORT_LOG_ROWS:
                    logger.error("[REPORT-NODE-REFUSED] %s %s: %s", label, ref or f"row {index}", reason)
                if not ref:
                    failed[f"<row {index}>"] = reason
                elif ref not in seen:
                    failed[ref] = reason
                continue
            seen.add(ref)
            changed = True if states is None else report_nodes.content_changed(row.props, states.get(ref))
            sendable.append(
                (
                    row,
                    {
                        "record_ref": ref,
                        "uuid": row.uuid.lower(),
                        "source_id": row.source_id,
                        "content_changed": changed,
                        "restricted": bool(row.restricted),
                        "props": dict(row.props),
                    },
                )
            )
        if refused > _REPORT_LOG_ROWS:
            logger.error("[REPORT-NODE-REFUSED] %s: %d more rows refused", label, refused - _REPORT_LOG_ROWS)

        written: set = set()
        if sendable and not self.driver:
            logger.error("[REPORT-SYNC-FAILED] stage=node_write %s: no connection to Neo4j", label)
            failed.update({row.record_ref: "no connection to Neo4j" for row, _ in sendable})
            sendable = []

        unavailable = False

        def _write(batch: List[Tuple[report_nodes.NodeRow, Dict[str, Any]]]) -> BatchRowsOutcome:
            return _execute_batch_with_retry_rows(
                self.driver,
                query,
                label=label,
                source_id=source_id,
                batch_len=len(batch),
                query_kwargs={"rows": [cypher_row for _, cypher_row in batch]},
            )

        def _settle(batch: List[Tuple[report_nodes.NodeRow, Dict[str, Any]]], outcome: BatchRowsOutcome) -> None:
            returned = {value for value in outcome.values if isinstance(value, str)}
            for row, _ in batch:
                if row.record_ref in returned:
                    written.add(row.record_ref)
                else:
                    failed[row.record_ref] = "not written"

        for batch in _report_batches(sendable):
            if unavailable:
                failed.update({row.record_ref: "not attempted (Neo4j unavailable)" for row, _ in batch})
                continue
            outcome = _write(batch)
            if outcome.ok:
                _settle(batch, outcome)
                continue
            if len(batch) == 1:
                failed[batch[0][0].record_ref] = outcome.reason
                unavailable = outcome.unavailable
                continue
            logger.warning(
                "[REPORT-NODES] %s: a batch of %d rows failed (%s); writing its rows one at a time",
                label,
                len(batch),
                outcome.reason,
            )
            for single in batch:
                if unavailable:
                    failed[single[0].record_ref] = "not attempted (Neo4j unavailable)"
                    continue
                one = _write([single])
                if one.ok:
                    _settle([single], one)
                else:
                    failed[single[0].record_ref] = one.reason
                    unavailable = one.unavailable

        restricted = sum(1 for row, _ in sendable if row.record_ref in written and row.restricted)
        logger.info(
            "[REPORT-NODES] %s: %d written (%d public, %d restricted), %d failed",
            label,
            len(written),
            len(written) - restricted,
            restricted,
            len(failed),
        )
        if failed:
            reasons: Dict[str, int] = {}
            for why in failed.values():
                reasons[why] = reasons.get(why, 0) + 1
            logger.error(
                "[REPORT-SYNC-FAILED] stage=node_write %s: %d rows not written (%s); first refs: %s",
                label,
                len(failed),
                ", ".join(f"{why}: {n}" for why, n in sorted(reasons.items())),
                ", ".join(sorted(failed)[:10]),
            )
        return ReportWriteResult(frozenset(written), failed)

    def restrict_report_nodes(self, label: str, rows: Sequence[Mapping[str, Any]]) -> ReportWriteResult:
        """Rewrite EdgeGuard report nodes of *label* as restricted nodes at a stricter TLP (2026-11-28): the nodes of
        records whose rows no longer bind while MISP now gives them a stricter TLP (the sync's
        ``_restrict_unbound_report_nodes``; tighten only). *rows*: ``{record_ref, tlp, report_tag_tlp}``; a row whose
        ``tlp`` is not a restricted level (amber, amber+strict, red) is refused and never sent. One statement
        (``REPORT_RESTRICT_QUERIES[label]``) per ``REPORT_BATCH_ROWS`` rows, retried on a transient error; a ref the
        statement did not return (no such EdgeGuard node) counts as ``not written``. Logs counts and refs only.
        Raises ValueError for any other *label*."""
        if label not in REPORT_RESTRICT_QUERIES:
            raise ValueError(f"{label!r} is not a report label")
        query = REPORT_RESTRICT_QUERIES[label]
        source_id = next(src for src, lbl in report_records.REPORT_LABELS.items() if lbl == label)
        failed: Dict[str, str] = {}
        sendable: List[Dict[str, Any]] = []
        for row in rows:
            ref = row.get("record_ref") if isinstance(row, Mapping) else None
            level = report_records.tlp_level(row.get("tlp")) if isinstance(row, Mapping) else None
            if not isinstance(ref, str) or not ref:
                continue
            if level is None or level in report_records.PUBLIC_TLP:
                failed[ref] = "not a restricted level"
                continue
            report_tag = report_records.tlp_level(row.get("report_tag_tlp"))
            sendable.append({"record_ref": ref, "tlp": level, "report_tag_tlp": report_tag})
        written: set = set()
        if sendable and not self.driver:
            logger.error("[REPORT-SYNC-FAILED] stage=restrict %s: no connection to Neo4j", label)
            failed.update({row["record_ref"]: "no connection to Neo4j" for row in sendable})
            sendable = []
        for start in range(0, len(sendable), REPORT_BATCH_ROWS):
            batch = sendable[start : start + REPORT_BATCH_ROWS]
            outcome = _execute_batch_with_retry_rows(
                self.driver,
                query,
                label=label,
                source_id=source_id,
                batch_len=len(batch),
                query_kwargs={"rows": batch},
            )
            returned = {value for value in outcome.values if isinstance(value, str)} if outcome.ok else set()
            for row in batch:
                if row["record_ref"] in returned:
                    written.add(row["record_ref"])
                else:
                    failed[row["record_ref"]] = "not written" if outcome.ok else outcome.reason
        if written or failed:
            logger.info("[REPORT-NODES] %s: %d restricted in place, %d failed", label, len(written), len(failed))
        return ReportWriteResult(frozenset(written), failed)

    def hold_report_relinks(self, label: str, record_refs: Sequence[str]) -> ReportWriteResult:
        """Hold EdgeGuard report nodes of *label* out of the re-link pass (2026-11-28): the nodes kept for rows that
        did not bind (the sync's ``_hold_report_relinks``). One statement (``REPORT_RELINK_HOLD_QUERIES[label]``) per
        ``REPORT_BATCH_ROWS`` refs, retried on a transient error; a ref the statement did not return (no such
        EdgeGuard node) counts as ``not written``. Logs counts only. Raises ValueError for any other *label*."""
        if label not in REPORT_RELINK_HOLD_QUERIES:
            raise ValueError(f"{label!r} is not a report label")
        query = REPORT_RELINK_HOLD_QUERIES[label]
        source_id = next(src for src, lbl in report_records.REPORT_LABELS.items() if lbl == label)
        refs = [ref for ref in dict.fromkeys(record_refs) if isinstance(ref, str) and ref]
        failed: Dict[str, str] = {}
        written: set = set()
        if refs and not self.driver:
            logger.error("[REPORT-SYNC-FAILED] stage=relink_hold %s: no connection to Neo4j", label)
            return ReportWriteResult(frozenset(), {ref: "no connection to Neo4j" for ref in refs})
        for start in range(0, len(refs), REPORT_BATCH_ROWS):
            batch = refs[start : start + REPORT_BATCH_ROWS]
            outcome = _execute_batch_with_retry_rows(
                self.driver,
                query,
                label=label,
                source_id=source_id,
                batch_len=len(batch),
                query_kwargs={"refs": batch},
            )
            returned = {value for value in outcome.values if isinstance(value, str)} if outcome.ok else set()
            for ref in batch:
                if ref in returned:
                    written.add(ref)
                else:
                    failed[ref] = "not written" if outcome.ok else outcome.reason
        if written or failed:
            logger.info(
                "[REPORT-NODES] %s: %d held out of the re-link pass, %d failed", label, len(written), len(failed)
            )
        return ReportWriteResult(frozenset(written), failed)

    def report_node_states(self) -> Optional[List[Dict[str, Any]]]:
        """The stored state of every report node, in one read (2026-11-28, build spec PR4-8): one dict per node
        with the keys of ``REPORT_NODE_STATE_KEYS`` (``label`` is ``ThreatReport`` or ``VulnerabilityAdvisory``;
        temporal values as Python datetimes). A transient error is retried twice; None when the read fails (logged
        ``[REPORT-SYNC-FAILED] stage=node_states`` with the error type only)."""
        if not self.driver:
            logger.error("[REPORT-SYNC-FAILED] stage=node_states: no connection to Neo4j")
            return None
        attempts = 3
        for attempt in range(attempts):
            try:
                with self.driver.session(default_access_mode=READ_ACCESS) as session:
                    result = session.run(REPORT_NODE_STATES_QUERY, timeout=NEO4J_READ_TIMEOUT)
                    return [{key: _native_value(record[key]) for key in REPORT_NODE_STATE_KEYS} for record in result]
            except Exception as e:  # noqa: BLE001 — classified below; never logs the message
                code = getattr(e, "code", "") or ""
                if _is_retryable_neo4j_error(e) and attempt + 1 < attempts:
                    logger.warning(
                        "[REPORT-SYNC] node state read attempt %d/%d: %s%s — retrying",
                        attempt + 1,
                        attempts,
                        type(e).__name__,
                        f" [{code}]" if code else "",
                    )
                    time.sleep(RETRY_DELAY_BASE * (2**attempt))
                    continue
                logger.error(
                    "[REPORT-SYNC-FAILED] stage=node_states: %s%s", type(e).__name__, f" [{code}]" if code else ""
                )
                return None
        return None  # pragma: no cover - the loop returns

    def report_link_context_rows(self) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
        """What the report link pass reads beyond its records, in one read session (2026-11-28, build spec PR5-4):
        ``(malware_rows, actor_rows)``, the ``Malware`` nodes that hold folded names or come from MITRE
        (``attack_software_names.CYPHER_FOLDED_FAMILIES_READ``: ``name``, ``merged_from``, ``mitre``) and every
        ``ThreatActor`` name with its ``merged_from`` (``report_links.CYPHER_LINK_ACTORS_READ``), for
        ``report_links.build_link_context``. A transient error is retried twice; None when the read fails (logged
        ``[REPORT-LINK-FAILED] stage=context`` with the error type only)."""
        if not self.driver:
            logger.error("[REPORT-LINK-FAILED] stage=context: no connection to Neo4j")
            return None
        attempts = 3
        for attempt in range(attempts):
            try:
                with self.driver.session(default_access_mode=READ_ACCESS) as session:
                    malware = session.run(
                        report_links.CYPHER_FOLDED_FAMILIES_READ,
                        {"mitre_source": report_links.MITRE_SOURCE},
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    malware_rows = [
                        {"name": r["name"], "merged_from": r["merged_from"], "mitre": r["mitre"]} for r in malware
                    ]
                    actors = session.run(report_links.CYPHER_LINK_ACTORS_READ, timeout=NEO4J_READ_TIMEOUT)
                    actor_rows = [{"name": r["name"], "merged_from": r["merged_from"]} for r in actors]
                    return malware_rows, actor_rows
            except Exception as e:  # noqa: BLE001 — classified below; never logs the message
                code = getattr(e, "code", "") or ""
                if _is_retryable_neo4j_error(e) and attempt + 1 < attempts:
                    logger.warning(
                        "[REPORT-LINK] context read attempt %d/%d: %s%s — retrying",
                        attempt + 1,
                        attempts,
                        type(e).__name__,
                        f" [{code}]" if code else "",
                    )
                    time.sleep(RETRY_DELAY_BASE * (2**attempt))
                    continue
                logger.error("[REPORT-LINK-FAILED] stage=context: %s%s", type(e).__name__, f" [{code}]" if code else "")
                return None
        return None  # pragma: no cover - the loop returns

    def delete_report_nodes(
        self,
        label: str,
        record_refs: Iterable[str],
        reason: str,
        *,
        event_id: Optional[str] = None,
    ) -> ReportDeleteResult:
        """Delete the report nodes of *label* named by *record_refs* that EdgeGuard created, with all their
        relationships (2026-11-28, build spec PR4-8): a record deleted in MISP or gone from its event. *reason*
        (``row_deleted``, ``absent_in_event``, ``event_gone``) and *event_id* go into the audit line
        (operation ``report_node_delete`` of ``destructive_ops_audit``, written whenever a statement ran, with the
        number of nodes deleted) and the deleted refs into ``[REPORT-SYNC-DELETED]`` lines (at most 50 refs per line). A node
        a partner created (no ``edgeguard_managed``) is never deleted; a ref without a node is not counted.

        Raises ValueError for any other *label*. A failed statement is logged ``[REPORT-SYNC-FAILED]
        stage=delete`` with the error type only; the result then has ``ok`` False and still lists the nodes the
        statements before it deleted."""
        query = report_delete_query(label)
        refs = list(dict.fromkeys(ref for ref in record_refs if isinstance(ref, str) and ref))
        if not refs:
            return ReportDeleteResult((), True)
        if not self.driver:
            logger.error("[REPORT-SYNC-FAILED] stage=delete %s: no connection to Neo4j", label)
            return ReportDeleteResult((), False)
        deleted: List[str] = []
        ok = True
        try:
            with self.driver.session() as session:
                for start in range(0, len(refs), REPORT_DELETE_BATCH):
                    result = session.run(
                        query, refs=refs[start : start + REPORT_DELETE_BATCH], timeout=NEO4J_READ_TIMEOUT
                    )
                    record = result.single()
                    deleted.extend(str(ref) for ref in ((record["deleted"] if record is not None else None) or []))
        except Exception as e:  # noqa: BLE001 — counted by the caller; never logs the message
            ok = False
            code = getattr(e, "code", "") or ""
            logger.error(
                "[REPORT-SYNC-FAILED] stage=delete %s: %s%s (%d of %d nodes deleted before it)",
                label,
                type(e).__name__,
                f" [{code}]" if code else "",
                len(deleted),
                len(refs),
            )
        details: Dict[str, Any] = {"reason": reason, "requested": len(refs)}
        if event_id is not None:
            details["event_id"] = str(event_id)
        if not ok:
            details["outcome"] = "failed"
        record_destructive_op("report_node_delete", target="neo4j", affected=len(deleted), scope=label, details=details)
        for start in range(0, len(deleted), 50):
            logger.warning(
                "[REPORT-SYNC-DELETED] %s %d: %s", label, len(deleted), ", ".join(deleted[start : start + 50])
            )
        return ReportDeleteResult(tuple(deleted), ok)

    def link_to_source(self, node_label: str, node_key: Dict, source_id: str) -> bool:
        """Create SOURCED_FROM relationship to Source node."""
        if not self.driver:
            return False

        _validate_label(node_label)
        for k in node_key:
            _validate_prop_name(k)
        key_conditions = " AND ".join([f"n.{k} = ${k}" for k in node_key.keys()])
        # The Source node is keyed by the canonical id; an alias writes to it (``SOURCES`` above).
        source_id = source_registry.canonical_source_id(source_id) or source_id

        query = f"""
        MATCH (n:{node_label})
        WHERE {key_conditions}
        MATCH (s:Source {{source_id: $source_id}})
        MERGE (n)-[r:SOURCED_FROM]->(s)
        SET r.imported_at = datetime(), r.updated_at = datetime(), r.edgeguard_managed = true
        """

        try:
            with self.driver.session() as session:
                params = {**node_key, "source_id": source_id}
                session.run(query, **params, timeout=NEO4J_READ_TIMEOUT).consume()
            return True
        except Exception as e:
            logger.warning(f"Link to source failed: {e}")
            return False

    def _single_link_levels(self, link_levels: Optional[Mapping[str, str]]) -> Mapping[str, str]:
        """The levels map a single-item link write reads (2026-11-29): the caller's, else the graph's
        (``read_link_levels``, which raises on a failed read)."""
        return link_levels if link_levels is not None else self.read_link_levels().as_param()

    def create_indicator_vulnerability_relationship(
        self,
        indicator_value: str,
        cve_id: str,
        source_id: str = "misp",
        indicator_type: Optional[str] = None,
        tlp: Optional[str] = None,
        link_levels: Optional[Mapping[str, str]] = None,
    ) -> bool:
        """Create INDICATES/EXPLOITS relationship: Indicator -> Vulnerability or CVE.

        Matches the Indicator by value (any type) and links to both Vulnerability
        and CVE nodes (NVD-rich items are stored under the CVE label), cross-source.

        PR-M3a §5-MD-C1: when ``indicator_type`` is provided, the ``indicator_value``
        is canonicalized via ``canonicalize_merge_key`` BEFORE the MATCH — matching
        the canonicalization that ``merge_indicators_batch`` applies before MERGE.
        Without this, a caller passing ``"DEADBEEF..."`` (mixed case) would MATCH
        zero nodes because the stored node is at ``"deadbeef..."`` → edge silently
        dropped. When ``indicator_type`` is None, the raw value is used (backward-
        compat for callers that haven't been migrated; NOT safe for case-sensitive
        types — caller takes responsibility).

        2026-11-29: ``tlp`` is the assertion's level (``EDGEGUARD_DEFAULT_TLP`` when None); the link is written with
        the batch writer's clause (``_single_link_write``): the level splits the provenance, and the confidence (0.5)
        follows the open-view rule. ``link_levels`` is the levels map (``LinkLevels.as_param``); when None it is read
        (``read_link_levels``), and a failed read writes nothing.
        """
        if not self.driver:
            return False
        # 2026-10 (relationship provenance): ``r.sources`` names the feed (canonical registry id).
        source_id = source_registry.canonical_source_id(source_id) or "misp"

        ind = nonempty_graph_string(indicator_value)
        if ind and indicator_type:
            canon = canonicalize_merge_key("Indicator", {"indicator_type": indicator_type, "value": ind})
            ind = canon.get("value", ind)
        cve = normalize_cve_id_for_graph(cve_id)
        if not ind or not cve:
            logger.debug("Skipping indicator↔vulnerability link: missing normalized indicator value or CVE id")
            return False

        logger.debug(f"Creating indicator-vulnerability relationship: {ind} -> {cve}")

        # Link to Vulnerability nodes (MISP-sourced)
        query_vuln = f"""
        MATCH (i:Indicator {{value: $value}})
        MATCH (v:Vulnerability {{cve_id: $cve_id}})
        MERGE (i)-[r:INDICATES]->(v)
        {_single_link_write("i", "v", label="null", confidence="0.5", mode="explicit")}
        """
        # Link to CVE nodes (NVD-sourced, ResilMesh schema)
        query_cve = f"""
        MATCH (i:Indicator {{value: $value}})
        MATCH (v:CVE {{cve_id: $cve_id}})
        MERGE (i)-[r:INDICATES]->(v)
        {_single_link_write("i", "v", label="null", confidence="0.5", mode="explicit", kind=("INDICATES", "Indicator", "CVE"))}
        """
        try:
            levels = _single_link_params(source_id, tlp, self._single_link_levels(link_levels))
            with self.driver.session() as session:
                session.run(
                    query_vuln, value=ind, cve_id=cve, source_id=source_id, **levels, timeout=NEO4J_READ_TIMEOUT
                ).consume()
                session.run(
                    query_cve, value=ind, cve_id=cve, source_id=source_id, **levels, timeout=NEO4J_READ_TIMEOUT
                ).consume()
                logger.debug(f"Indicator-vulnerability relationship created: {ind} -> {cve}")
            return True
        except Exception as e:
            logger.warning(f"Indicator-vulnerability relationship error: {e}")
            return False

    def create_indicator_sector_relationship(
        self,
        indicator_value: str,
        sector_name: str,
        source_id: str = "misp",
        indicator_type: Optional[str] = None,
        tlp: Optional[str] = None,
        link_levels: Optional[Mapping[str, str]] = None,
    ) -> bool:
        """Create TARGETS relationship: Indicator -> Sector.

        PR-M3a §5-MD-C1: Indicator value canonicalization when
        ``indicator_type`` is provided. See
        ``create_indicator_vulnerability_relationship`` for the rationale.

        2026-11-29: ``tlp`` is the assertion's level (``EDGEGUARD_DEFAULT_TLP`` when None); the batch writer's
        clause (``_single_link_write``), the label and confidence by the stronger evidence under the open-view rule.
        ``link_levels`` as in ``create_indicator_vulnerability_relationship``.
        """
        if not self.driver:
            return False
        # 2026-10 (relationship provenance): ``r.sources`` names the feed (canonical registry id).
        source_id = source_registry.canonical_source_id(source_id) or "misp"

        iv = nonempty_graph_string(indicator_value)
        if iv and indicator_type:
            iv = canonicalize_merge_key("Indicator", {"indicator_type": indicator_type, "value": iv}).get("value", iv)
        sec = nonempty_graph_string(sector_name)
        if not iv or not sec:
            logger.debug("Skipping indicator↔sector link: missing indicator value or sector name")
            return False

        # First ensure the Sector node exists with its deterministic uuid stamped.
        # Pre-2026-04 the Sector creation here didn't stamp s.uuid — the
        # subsequent rel query's ``coalesce(r.trg_uuid, s.uuid)`` then read
        # NULL. Bugbot caught this on PR #33 round 5; same fix as 7a/7b in
        # build_relationships.py.
        sec_uuid = compute_node_uuid("Sector", {"name": sec})
        ensure_sector_query = """
        MERGE (s:Sector {name: $sector_name})
        ON CREATE SET s.created_at = datetime(),
                      s.uuid = $sector_uuid,
                      s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.updated_at = datetime(),
            s.uuid = coalesce(s.uuid, $sector_uuid)
        """

        # Create the relationship
        label, confidence = sector_link_evidence(source_id, sec, None, "TARGETS")
        rel_query = f"""
        MATCH (i:Indicator {{value: $indicator_value}})
        MATCH (s:Sector {{name: $sector_name}})
        MERGE (i)-[r:TARGETS]->(s)
        {_single_link_write("i", "s", label="$label", confidence="$confidence", mode="max")}
        """

        try:
            levels = _single_link_params(source_id, tlp, self._single_link_levels(link_levels))
            with self.driver.session() as session:
                session.run(
                    ensure_sector_query,
                    sector_name=sec,
                    sector_uuid=sec_uuid,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
                session.run(
                    rel_query,
                    indicator_value=iv,
                    sector_name=sec,
                    source_id=source_id,
                    label=label,
                    confidence=confidence,
                    **levels,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            return True
        except Exception as e:
            logger.warning(f"Indicator-sector relationship error: {e}")
            return False

    def create_vulnerability_sector_relationship(
        self,
        cve_id: str,
        sector_name: str,
        source_id: str = "misp",
        tlp: Optional[str] = None,
        link_levels: Optional[Mapping[str, str]] = None,
    ) -> bool:
        """Create AFFECTS relationship: Vulnerability/CVE -> Sector.

        PR #33 round 11 (bugbot LOW): edge type changed from TARGETS to
        AFFECTS to match the canonical schema (TARGETS reserved for
        Indicator → Sector; Vuln/CVE → Sector is AFFECTS — see
        build_relationships.py 7b query and ARCHITECTURE.md).

        Handles both label variants:
        - Vulnerability: items from MISP/non-NVD sources
        - CVE: items from NVD (stored via merge_cve for ResilMesh compatibility)

        2026-11-29: ``tlp`` is the assertion's level (``EDGEGUARD_DEFAULT_TLP`` when None); the batch writer's
        clause (``_single_link_write``). ``link_levels`` as in ``create_indicator_vulnerability_relationship``.
        """
        if not self.driver:
            return False
        # 2026-10 (relationship provenance): ``r.sources`` names the feed (canonical registry id).
        source_id = source_registry.canonical_source_id(source_id) or "misp"

        cve = normalize_cve_id_for_graph(cve_id)
        sec = nonempty_graph_string(sector_name)
        if not cve or not sec:
            logger.debug("Skipping vulnerability↔sector link: missing normalized CVE id or sector name")
            return False

        # Same Sector uuid stamp as create_indicator_sector_relationship (round 5
        # bugbot fix) — pre-compute the deterministic uuid and stamp on Sector
        # creation so the rel query's ``coalesce(r.trg_uuid, s.uuid)`` reads a
        # populated value rather than NULL.
        sec_uuid = compute_node_uuid("Sector", {"name": sec})
        ensure_sector_query = """
        MERGE (s:Sector {name: $sector_name})
        ON CREATE SET s.created_at = datetime(),
                      s.uuid = $sector_uuid,
                      s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.updated_at = datetime(),
            s.uuid = coalesce(s.uuid, $sector_uuid)
        """

        label, confidence = sector_link_evidence(source_id, sec, None, "AFFECTS")
        rel_props = _single_link_write("v", "s", label="$label", confidence="$confidence", mode="max")

        # Vulnerability label (MISP/non-NVD) — AFFECTS per canonical schema.
        vuln_query = f"""
        MATCH (v:Vulnerability {{cve_id: $cve_id}})
        MATCH (s:Sector {{name: $sector_name}})
        MERGE (v)-[r:AFFECTS]->(s)
        {rel_props}
        """
        # CVE label (NVD — ResilMesh schema) — AFFECTS per canonical schema.
        cve_query = f"""
        MATCH (v:CVE {{cve_id: $cve_id}})
        MATCH (s:Sector {{name: $sector_name}})
        MERGE (v)-[r:AFFECTS]->(s)
        {rel_props}
        """

        try:
            levels = _single_link_params(source_id, tlp, self._single_link_levels(link_levels))
            with self.driver.session() as session:
                session.run(
                    ensure_sector_query,
                    sector_name=sec,
                    sector_uuid=sec_uuid,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
                for query in (vuln_query, cve_query):
                    session.run(
                        query,
                        cve_id=cve,
                        sector_name=sec,
                        source_id=source_id,
                        label=label,
                        confidence=confidence,
                        **levels,
                        timeout=NEO4J_READ_TIMEOUT,
                    ).consume()
            return True
        except Exception as e:
            logger.warning(f"Vulnerability-sector relationship error: {e}")
            return False

    def create_misp_relationships_batch(
        self,
        relationships: List[Dict],
        source_id: str = "misp",
        link_levels: Optional[Mapping[str, str]] = None,
    ) -> "RelationshipBatchResult":
        """
        Create MISP-derived relationships in bulk via UNWIND.

        Mirrors the semantics of ``create_indicator_sector_relationship`` and
        ``create_vulnerability_sector_relationship`` (null/blank endpoints skipped). Indicator -> INDICATES -> CVE (2026-10-18, the sync's
        same-report rows) MATCHes the ``CVE`` node by ``cve_id`` and writes the row's label,
        confidence and provenance like every other row; ``create_indicator_vulnerability_relationship``
        (no caller) writes neither.

        Unknown ``rel_type`` / shape combinations are skipped during row collection: a row of a type, or a type
        and end, that no group writes is counted (``RelationshipBatchResult.unknown_type``) and logged ERROR
        ``[REL-UNKNOWN-TYPE] <rel_type>/<to_type>: N rows dropped`` (2026-11-28).
        2026-11-29 (feed-link levels, ``link_tlp``): every row carries its level (``tlp``; a row without one is at
        ``EDGEGUARD_DEFAULT_TLP``, an unknown value counts as amber) and its kind (``kind``: ``"C"`` for a curated
        claim, ``"R"`` for a report record, ``"F"`` otherwise; ``link_tlp.row_kind`` when the row has none). Every
        template splits the row's assertion by level (``relationship_provenance.split_with``): an open one goes to
        ``sources`` / ``source_refs`` / ``misp_event_ids``, any other to ``restricted_refs`` /
        ``restricted_event_ids``; a report ref is at the more restrictive of the row's level and its level in
        ``link_levels`` (the run's levels map, ``link_tlp.load_link_levels``; a ref not in it is white). The label,
        confidence, ``cited_ids`` and ``imported_at`` follow the open-view rule (``open_view_set``), and ``tlp`` is
        the least level among the link's assertions (``link_tlp_set``, with the report join for the kinds of
        ``link_tlp.STATING_JOIN``). A curated claim's level goes to ``claim_tlps``.

        Each UNWIND query runs in its own try/except so earlier groups still commit if a
        later group fails. Returns a ``RelationshipBatchResult``: as an ``int`` it is the
        sum of row counts for the groups that were written; its ``failed`` attribute is the
        number of rows belonging to groups that failed permanently (non-retryable error or
        retries exhausted) and were therefore not written. For the curated templates the sum
        holds only the rows that found both ends (2026-10, see ``RelationshipBatchResult``).
        """
        if not self.driver or not relationships:
            return RelationshipBatchResult(0)
        levels_param: Dict[str, str] = {str(k): str(v) for k, v in (link_levels or {}).items()}

        # Specialized technique edge types (the legacy generic ``USES`` bucket
        # was retired in 2026-04 PR #41; the backward-compat ``rt == "USES"``
        # routing shim was removed in PR-N1 once verified that no caller
        # emits the legacy value):
        # EMPLOYS_TECHNIQUE = attribution  (ThreatActor/Campaign → Technique)
        # IMPLEMENTS_TECHNIQUE = capability (Malware/Tool → Technique)
        # USES_TECHNIQUE already existed for Indicator → Technique (OTX attack_ids)
        #
        # EMPLOYS_TECHNIQUE rows are further split by from_type so each
        # UNWIND MATCH can hit a single label index. Without that split,
        # Campaign rows routed to a ThreatActor-only query silently matched
        # zero nodes while _run_rows still counted them as success.
        actor_employs_rows: List[Dict[str, Any]] = []
        campaign_employs_rows: List[Dict[str, Any]] = []
        implements_rows: List[Dict[str, Any]] = []
        attr_rows: List[Dict[str, Any]] = []
        ind_mal_rows: List[Dict[str, Any]] = []
        # 2026-10-18: Indicator -> CVE named in the same OTX report (``match_type`` ``otx_pulse``)
        ind_cve_rows: List[Dict[str, Any]] = []
        tgt_ind_rows: List[Dict[str, Any]] = []
        tgt_vuln_rows: List[Dict[str, Any]] = []
        expl_rows: List[Dict[str, Any]] = []
        # 2026-10 (curated packages): MITRE-style claims of a curated source
        uses_malware_rows: List[Dict[str, Any]] = []
        # technique claims of a curated source: exact canonical names, never alias matching
        actor_employs_exact_rows: List[Dict[str, Any]] = []
        malware_implements_exact_rows: List[Dict[str, Any]] = []
        uses_tool_rows: List[Dict[str, Any]] = []
        actor_exploits_rows: List[Dict[str, Any]] = []
        malware_exploits_rows: List[Dict[str, Any]] = []

        _dropped_rels = 0
        # 2026-11-28 (build spec B37): rows of a type, or of a type and end, no group below writes, by
        # ``<rel_type>/<to_type>``; dropped, counted (``RelationshipBatchResult.unknown_type``) and logged ERROR.
        unknown_types: Dict[str, int] = {}
        for rel in relationships:
            rt = rel.get("rel_type")
            fk = rel.get("from_key") or {}
            tk = rel.get("to_key") or {}
            # PR-M3a §5-MD-C1: canonicalize Indicator / Malware / ThreatActor /
            # Campaign natural keys via ``canonicalize_merge_key`` BEFORE
            # appending rows. Without this, ``merge_indicators_batch`` stores
            # e.g. SHA256 as lowercase (canonicalize_merge_key) but the
            # relationship MATCH below uses the raw value from ``fk.get("value")``
            # → mixed-case MISP data (uppercase hash/hostname/domain from some
            # collectors) produces a row whose MATCH finds no node → edge
            # SILENTLY DROPPED and _dropped_rels doesn't catch it (it only
            # counts missing-endpoint rows BEFORE the query runs). Same issue
            # affects Malware/ThreatActor/Campaign name matches — canonicalize
            # uniformly so both sides of the MERGE↔MATCH pairing agree.
            from_type = rel.get("from_type")
            to_type = rel.get("to_type")
            if from_type == "Indicator":
                fk = {**fk, **canonicalize_merge_key("Indicator", fk)}
            elif from_type in ("Malware", "ThreatActor", "Campaign"):
                fk = {**fk, **canonicalize_merge_key(from_type, fk)}
            if to_type == "Indicator":
                tk = {**tk, **canonicalize_merge_key("Indicator", tk)}
            elif to_type in ("Malware", "ThreatActor", "Campaign"):
                tk = {**tk, **canonicalize_merge_key(to_type, tk)}
            conf = rel.get("confidence", 0.5)
            # Originating MISP event id, stamped by parse_attribute /
            # _build_cross_item_relationships. Threaded into each row dict so the
            # Cypher MERGE can accumulate it on r.misp_event_ids[]. Empty/None →
            # the SET clause skips the array append (CASE expression).
            mev = str(rel.get("misp_event_id", "") or "")
            # 2026-10 (relationship provenance): the feed that asserts this row (canonical
            # registry id; a row without one falls back to the batch's ``source_id``) and
            # that feed's own record ids (``"<feed>:<id>"``), accumulated on the edge as
            # ``r.sources`` / ``r.source_refs``.
            row_source = source_registry.canonical_source_id(rel.get("source") or source_id) or "misp"
            row_refs = [str(x) for x in (rel.get("source_refs") or []) if x is not None and str(x).strip()]
            # 2026-11-29 (feed-link levels): the row's level and kind (``link_tlp``); a curated row is "C" whatever
            # it states (the curated groups below set it).
            row_tlp = _row_link_tlp(rel.get("tlp"))
            row_kind = str(rel.get("kind") or "") or link_tlp.row_kind(row_source, row_refs)
            # 2026-10 (explainability): the technique ids the source cited that ATT&CK revoked into
            # the row's technique (``attack_revoked``); written to ``r.cited_ids`` by ``_set_clause``.
            row_cited = sorted({c.strip() for c in (rel.get("cited_ids") or []) if isinstance(c, str) and c.strip()})
            # NOTE: edge src_uuid / trg_uuid are NO LONGER pre-computed in the
            # dispatch loop. Each Cypher template SETs them directly from the
            # MATCHed node's bound-variable .uuid (Mechanism B), e.g. for
            # INDICATES: `r.src_uuid = coalesce(r.src_uuid, i.uuid)`. This
            # eliminates an entire class of bugs where the precomputed uuid
            # disagreed with the actual node uuid because the from_key dict
            # was incomplete (e.g. Indicator from_key missing indicator_type
            # → uuid computed from "" → wrong fallback uuid that doesn't
            # match the node's n.uuid). Bugbot caught this on PR #33 round 4.
            #
            # PR-N1 §9-A2: removed the backward-compat ``rt == "USES"
            # and to_type == "Technique"`` branch. Verified no caller
            # anywhere in the codebase emits ``rel_type="USES"``
            # (grep ``rel_type=.USES.`` returns zero hits in src/, dags/,
            # and tests/), so the shim was dead defensive code that
            # masked schema-drift regressions. The legacy ``USES`` edge
            # type was retired in 2026-04 (PR #41) and fresh-start
            # writes only the specialized rel_types below.
            if rt in ("EMPLOYS_TECHNIQUE", "IMPLEMENTS_TECHNIQUE"):
                # Require an explicit from_type. The previous default of
                # "ThreatActor" silently misrouted any IMPLEMENTS_TECHNIQUE
                # caller that forgot to set it — their row went to the
                # actor bucket and never matched a Malware/Tool node,
                # while _run_rows still counted it as success. Drop the
                # row loudly instead, so a caller that omits from_type
                # sees it in the dropped-rel warning and fixes the call.
                from_type = rel.get("from_type")
                if from_type is None:
                    logger.warning(
                        "Dropping %s row with no from_type — specialized technique "
                        "rel_types must set from_type explicitly (ThreatActor, "
                        "Campaign, Malware, or Tool)",
                        rt,
                    )
                    _dropped_rels += 1
                    continue
                mid = nonempty_graph_string(tk.get("mitre_id"))
                if from_type == "ThreatActor":
                    an = nonempty_graph_string(fk.get("name"))
                    if an and mid:
                        # 2026-10: a curated claim (``exact_names``) matches the canonical name only.
                        (actor_employs_exact_rows if rel.get("exact_names") else actor_employs_rows).append(
                            {
                                "actor": an,
                                "mitre_id": mid,
                                "source": row_source,
                                "source_refs": row_refs,
                                "confidence": conf,
                                "misp_event_id": mev,
                                "tlp": row_tlp,
                                "kind": row_kind,
                                "match_type": rel.get("match_type"),
                                "cited_ids": row_cited,
                            }
                        )
                    else:
                        _dropped_rels += 1
                elif from_type == "Campaign":
                    cn = nonempty_graph_string(fk.get("name"))
                    if cn and mid:
                        campaign_employs_rows.append(
                            {
                                "campaign": cn,
                                "mitre_id": mid,
                                "source": row_source,
                                "source_refs": row_refs,
                                "confidence": conf,
                                "misp_event_id": mev,
                                "tlp": row_tlp,
                                "kind": row_kind,
                                "match_type": rel.get("match_type"),
                                "cited_ids": row_cited,
                            }
                        )
                    else:
                        _dropped_rels += 1
                elif from_type == "Malware":
                    # Malware natural key is `name` — used by the Cypher MATCH.
                    nm = nonempty_graph_string(fk.get("name"))
                    if nm and mid:
                        (malware_implements_exact_rows if rel.get("exact_names") else implements_rows).append(
                            {
                                "entity": nm,
                                "entity_label": "Malware",
                                "mitre_id": mid,
                                "source": row_source,
                                "source_refs": row_refs,
                                "confidence": conf,
                                "misp_event_id": mev,
                                "tlp": row_tlp,
                                "kind": row_kind,
                                "match_type": rel.get("match_type"),
                                "cited_ids": row_cited,
                            }
                        )
                    else:
                        _dropped_rels += 1
                elif from_type == "Tool":
                    # Tool's natural key is `mitre_id` (UNIQUE constraint on Tool.mitre_id —
                    # see Neo4jClient.create_constraints). Producers send from_key as
                    # ``{"mitre_id": ...}`` — earlier shared-with-Malware code read
                    # fk.get("name") and silently dropped Tool rows. Now Tool routes
                    # through its own branch with the correct key, and the q_tool_implements
                    # Cypher MATCHes on tool.mitre_id (not tool.name) to match.
                    tool_mid = nonempty_graph_string(fk.get("mitre_id"))
                    if tool_mid and mid:
                        implements_rows.append(
                            {
                                "entity": tool_mid,
                                "entity_label": "Tool",
                                "mitre_id": mid,
                                "source": row_source,
                                "source_refs": row_refs,
                                "confidence": conf,
                                "misp_event_id": mev,
                                "tlp": row_tlp,
                                "kind": row_kind,
                                "match_type": rel.get("match_type"),
                                "cited_ids": row_cited,
                            }
                        )
                    else:
                        _dropped_rels += 1
                else:
                    _dropped_rels += 1
            elif rt == "ATTRIBUTED_TO":
                mn = nonempty_graph_string(fk.get("name"))
                an = nonempty_graph_string(tk.get("name"))
                if mn and an:
                    attr_rows.append(
                        {
                            "malware": mn,
                            "actor": an,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            # 2026-10: report-scoped edges say what asserted them.
                            "match_type": rel.get("match_type"),
                        }
                    )
                else:
                    _dropped_rels += 1
            elif rt == "INDICATES" and rel.get("to_type") == "Malware":
                iv = nonempty_graph_string(fk.get("value"))
                mn = nonempty_graph_string(tk.get("name"))
                if iv and mn:
                    ind_mal_rows.append(
                        {
                            "value": iv,
                            "malware": mn,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            # 2026-10: report-scoped edges say what asserted them.
                            "match_type": rel.get("match_type"),
                        }
                    )
                else:
                    _dropped_rels += 1
            elif rt == "INDICATES" and rel.get("to_type") == "CVE":
                # 2026-10-18: the indicator and the CVE are named in the same report (the sync's
                # report-scoped build). The CVE node is MATCHed by its key, never created here.
                iv = nonempty_graph_string(fk.get("value"))
                cid = normalize_cve_id_for_graph(tk.get("cve_id"))
                if iv and cid:
                    ind_cve_rows.append(
                        {
                            "value": iv,
                            "cve_id": cid,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            "match_type": rel.get("match_type"),
                        }
                    )
                else:
                    _dropped_rels += 1
            elif rt == "TARGETS":
                # Canonical: Indicator → Sector. PR #33 round 12 split the
                # Vulnerability→Sector path off into a separate ``AFFECTS``
                # branch (below) — TARGETS now exclusively means
                # Indicator → Sector.
                sec = nonempty_graph_string(tk.get("name"))
                if not sec:
                    _dropped_rels += 1
                    continue
                sec_uuid = compute_node_uuid("Sector", {"name": sec})
                ft = rel.get("from_type")
                if ft == "Indicator":
                    iv = nonempty_graph_string(fk.get("value"))
                    if iv:
                        tgt_ind_rows.append(
                            {
                                "value": iv,
                                "sector": sec,
                                "source": row_source,
                                "source_refs": row_refs,
                                "confidence": conf,
                                "misp_event_id": mev,
                                "tlp": row_tlp,
                                "kind": row_kind,
                                "match_type": rel.get("match_type"),
                                "sector_uuid": sec_uuid,
                            }
                        )
                    else:
                        _dropped_rels += 1
                else:
                    # TARGETS with non-Indicator from_type is now invalid (Vuln/CVE
                    # use AFFECTS, Tool→Sector is unsupported here).
                    logger.debug("Dropping TARGETS row with non-Indicator from_type=%s — use AFFECTS for Vuln/CVE", ft)
                    _dropped_rels += 1
            elif rt == "AFFECTS":
                # Canonical: Vulnerability/CVE → Sector. Replayed against BOTH
                # labels (q_aff_vuln + q_aff_cve) — Mechanism B uuids mean one
                # row dict serves both queries (each template reads its
                # MATCHed node's .uuid directly).
                sec = nonempty_graph_string(tk.get("name"))
                if not sec:
                    _dropped_rels += 1
                    continue
                sec_uuid = compute_node_uuid("Sector", {"name": sec})
                cid = normalize_cve_id_for_graph(fk.get("cve_id"))
                if cid:
                    tgt_vuln_rows.append(
                        {
                            "cve_id": cid,
                            "sector": sec,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            "match_type": rel.get("match_type"),
                            "sector_uuid": sec_uuid,
                        }
                    )
                else:
                    _dropped_rels += 1
            elif rt in ("USES_MALWARE", "USES_TOOL") or (
                rt == "EXPLOITS" and rel.get("from_type") in ("ThreatActor", "Malware")
            ):
                # 2026-10 (curated packages): actor → malware / tool, actor or malware → CVE.
                # Exact canonical names (canonicalised above); objects are MATCHed, never created.
                subject = nonempty_graph_string(fk.get("name"))
                if rt == "USES_MALWARE":
                    obj, rows_out, obj_field = nonempty_graph_string(tk.get("name")), uses_malware_rows, "malware"
                elif rt == "USES_TOOL":
                    obj, rows_out, obj_field = nonempty_graph_string(tk.get("mitre_id")), uses_tool_rows, "tool"
                else:
                    obj = normalize_cve_id_for_graph(tk.get("cve_id"))
                    rows_out = actor_exploits_rows if rel.get("from_type") == "ThreatActor" else malware_exploits_rows
                    obj_field = "cve_id"
                if subject and obj:
                    rows_out.append(
                        {
                            "subject": subject,
                            obj_field: obj,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            "match_type": rel.get("match_type"),
                        }
                    )
                else:
                    _dropped_rels += 1
            elif rt == "EXPLOITS":
                iv = nonempty_graph_string(fk.get("value"))
                cid = normalize_cve_id_for_graph(tk.get("cve_id"))
                if iv and cid:
                    # expl_rows replays against BOTH Vulnerability and CVE labels.
                    # Mechanism B (template reads i.uuid / v.uuid directly) means
                    # no per-label uuid precomputation needed.
                    expl_rows.append(
                        {
                            "value": iv,
                            "cve_id": cid,
                            "source": row_source,
                            "source_refs": row_refs,
                            "confidence": conf,
                            "misp_event_id": mev,
                            "tlp": row_tlp,
                            "kind": row_kind,
                            "match_type": rel.get("match_type"),
                        }
                    )
                else:
                    _dropped_rels += 1
            else:
                # 2026-11-28 (build spec B37): no group writes this type (or this type to this end): before, the
                # row fell through the chain without a trace.
                unknown_key = f"{rt}/{to_type}"
                unknown_types[unknown_key] = unknown_types.get(unknown_key, 0) + 1

        for unknown_key, unknown_rows in sorted(unknown_types.items()):
            logger.error("[REL-UNKNOWN-TYPE] %s: %d rows dropped", unknown_key, unknown_rows)

        # PR #33 round 13: log the drop count UNCONDITIONALLY so the operator
        # can distinguish "0 drops" (healthy) from "we forgot to log" (silent).
        # WARNING when there are drops, INFO when there are none.
        if _dropped_rels:
            logger.warning(
                "Relationship batch: %s/%s definitions dropped (blank/missing endpoints)",
                _dropped_rels,
                len(relationships),
            )
        else:
            logger.info(
                "Relationship batch: 0/%s dropped (all definitions had non-blank endpoints)",
                len(relationships),
            )

        total = 0
        # Rows belonging to groups that failed permanently; surfaced to the caller through
        # ``RelationshipBatchResult.failed`` so the loss is accounted for, not only logged.
        failed = 0
        # 2026-10 (curated packages): rows sent to / matched by the curated templates, and a
        # sample of the ends they did not find (``RelationshipBatchResult.curated_*``).
        curated_sent = 0
        curated_matched = 0
        curated_missing: List[str] = []
        # 2026-11-02: relationships the statements created, from Neo4j's counters
        # (``RelationshipBatchResult.created``).
        created = 0

        # Curated rows are "C" whatever the dispatch computed.
        for _curated_rows in (
            actor_employs_exact_rows,
            malware_implements_exact_rows,
            uses_malware_rows,
            uses_tool_rows,
            actor_exploits_rows,
            malware_exploits_rows,
        ):
            for _row in _curated_rows:
                _row["kind"] = "C"

        # Canonical write clause shared by every batch-relationship template below (2026-11-29, ``link_tlp``):
        # ``split_with`` splits the row's assertion by level and computes the link's new lists; the first SET writes
        # them with the label, confidence, ``cited_ids`` and ``imported_at`` under the open-view rule and the
        # ownership marker; the second SET computes ``tlp`` from the lists just written. Every list is a sorted set
        # and the events are capped by the fixed rule (``relationship_provenance.capped_event_ids``).
        #
        # 2026-10 (curated packages, label takeover fix): a curated claim never relabels a link that already has an
        # open assertion: it sets its label and 0.85 on a link it creates (open-view mode ``create``). The feed
        # templates keep the stronger evidence (mode ``max``: a weaker later row never lowers an edge). The curated
        # most-restrictive ``r.tlp`` (2026-10) is gone: a claim's level is its ``claim_tlps`` entry, and ``tlp`` is the
        # least level among all assertions. ``fixed_label`` (``cve_tag`` on the indicator EXPLOITS) is set by every
        # write that may set the label.
        def _set_clause(
            src_var: str,
            trg_var: str,
            merge: str,
            *,
            kind: Optional[Tuple[str, str, str]] = None,
            curated: bool = False,
            fixed_label: Optional[str] = None,
        ) -> str:
            view = _rel_prov.open_view_set(
                "r",
                fixed_label or "row.match_type",
                "row.confidence",
                "create" if curated else "max",
                label_mode="explicit" if fixed_label else None,
                cited="row.cited_ids",
                times=("imported_at",),
            )
            return _rel_prov.per_row(
                f"row, {src_var}, {trg_var}",
                merge
                + "\n        "
                + _rel_prov.split_with(_rel_prov.row_candidates("row"), "r", f"row, {src_var}, {trg_var}")
                + "\n        SET "
                + view
                + ",\n            "
                + _rel_prov.split_prov_set("r")
                + ",\n            "
                + _rel_prov.attribute_tlp_set("r")
                + ",\n            r.edgeguard_managed = true,\n"
                f"            r.updated_at = datetime(),\n"
                f"            r.src_uuid = coalesce(r.src_uuid, {src_var}.uuid),\n"
                f"            r.trg_uuid = coalesce(r.trg_uuid, {trg_var}.uuid)\n"
                "        SET " + _rel_prov.link_tlp_set("r", kind, src_var, trg_var),
                returns="r" if curated else None,
            )

        # Attribution edge: ThreatActor → Technique
        q_actor_employs = f"""
        UNWIND $rows AS row
        MATCH (a:ThreatActor)
        WHERE a.name = row.actor OR row.actor IN coalesce(a.aliases, [])
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("a", "t", "MERGE (a)-[r:EMPLOYS_TECHNIQUE]->(t)", kind=("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"))}
        """
        # Attribution edge: Campaign → Technique. Separate from the
        # ThreatActor query so the planner hits a single label index.
        # (Merging both into one query via OR or UNION fragments the plan
        # and was the root cause of the silent 0-row bug caught by bugbot
        # on PR #24 — Campaign rows routed to a ThreatActor-only query.)
        q_campaign_employs = f"""
        UNWIND $rows AS row
        MATCH (c:Campaign)
        WHERE c.name = row.campaign OR row.campaign IN coalesce(c.aliases, [])
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("c", "t", "MERGE (c)-[r:EMPLOYS_TECHNIQUE]->(t)")}
        """
        # Capability edge: Malware or Tool → Technique. Single query handles
        # both labels via CALL ... apoc.do.case-style branching; we run one
        # UNWIND per from_type inside the caller so planner can use label
        # lookups efficiently (see _run_rows calls below).
        q_malware_implements = f"""
        UNWIND $rows AS row
        MATCH (m:Malware)
        WHERE (m.name = row.entity OR row.entity IN coalesce(m.aliases, []))
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("m", "t", "MERGE (m)-[r:IMPLEMENTS_TECHNIQUE]->(t)", kind=("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"))}
        """
        # Tool's natural key (and UNIQUE constraint) is mitre_id, NOT name —
        # the dispatch loop above puts the Tool's mitre_id into row.entity for
        # this query. Aliases-based matching wouldn't apply here (Tool's
        # canonical id is the MITRE id). Pre-2026-04 this query MATCHed by
        # tool.name, which silently dropped every Tool row sent through this
        # path because parse_attribute correctly sends from_key={"mitre_id": …}.
        q_tool_implements = f"""
        UNWIND $rows AS row
        MATCH (tool:Tool {{mitre_id: row.entity}})
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("tool", "t", "MERGE (tool)-[r:IMPLEMENTS_TECHNIQUE]->(t)")}
        """
        q_attr = f"""
        UNWIND $rows AS row
        MATCH (m:Malware)
        WHERE (m.name = row.malware OR row.malware IN coalesce(m.aliases, []))
        MATCH (a:ThreatActor)
        WHERE (a.name = row.actor OR row.actor IN coalesce(a.aliases, []))
        {_set_clause("m", "a", "MERGE (m)-[r:ATTRIBUTED_TO]->(a)", kind=("ATTRIBUTED_TO", "Malware", "ThreatActor"))}
        """
        q_ind_mal = f"""
        UNWIND $rows AS row
        MATCH (i:Indicator {{value: row.value}})
        MATCH (m:Malware)
        WHERE (m.name = row.malware OR row.malware IN coalesce(m.aliases, []))
        {_set_clause("i", "m", "MERGE (i)-[r:INDICATES]->(m)", kind=("INDICATES", "Indicator", "Malware"))}
        """
        # 2026-10-18: Indicator -> CVE named in the same report. Both ends are MATCHed (the CVE by
        # ``cve_id``, its key); only the link is MERGEd, so the link never creates a CVE node.
        q_ind_cve = f"""
        UNWIND $rows AS row
        MATCH (i:Indicator {{value: row.value}})
        MATCH (c:CVE {{cve_id: row.cve_id}})
        {_set_clause("i", "c", "MERGE (i)-[r:INDICATES]->(c)", kind=("INDICATES", "Indicator", "CVE"))}
        """
        q_tgt_ind = f"""
        UNWIND $rows AS row
        MERGE (s:Sector {{name: row.sector}})
        ON CREATE SET s.created_at = datetime(),
                      s.uuid = row.sector_uuid,
                      s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.updated_at = datetime(),
            s.uuid = coalesce(s.uuid, row.sector_uuid)
        WITH row, s
        MATCH (i:Indicator {{value: row.value}})
        {_set_clause("i", "s", "MERGE (i)-[r:TARGETS]->(s)")}
        """
        # PR #33 round 11 (bugbot LOW): Vulnerability/CVE → Sector edges use
        # AFFECTS, not TARGETS. TARGETS is reserved for Indicator → Sector
        # (see q_tgt_ind below + build_relationships.py 7a). Vuln/CVE → Sector
        # is AFFECTS (build_relationships.py 7b + ARCHITECTURE.md edges table).
        q_aff_vuln = f"""
        UNWIND $rows AS row
        MERGE (s:Sector {{name: row.sector}})
        ON CREATE SET s.created_at = datetime(),
                      s.uuid = row.sector_uuid,
                      s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.updated_at = datetime(),
            s.uuid = coalesce(s.uuid, row.sector_uuid)
        WITH row, s
        MATCH (v:Vulnerability {{cve_id: row.cve_id}})
        {_set_clause("v", "s", "MERGE (v)-[r:AFFECTS]->(s)")}
        """
        q_aff_cve = f"""
        UNWIND $rows AS row
        MERGE (s:Sector {{name: row.sector}})
        ON CREATE SET s.created_at = datetime(),
                      s.uuid = row.sector_uuid,
                      s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.updated_at = datetime(),
            s.uuid = coalesce(s.uuid, row.sector_uuid)
        WITH row, s
        MATCH (v:CVE {{cve_id: row.cve_id}})
        {_set_clause("v", "s", "MERGE (v)-[r:AFFECTS]->(s)")}
        """
        q_expl_vuln = f"""
        UNWIND $rows AS row
        MATCH (i:Indicator {{value: row.value}})
        MATCH (v:Vulnerability {{cve_id: row.cve_id}})
        {_set_clause("i", "v", "MERGE (i)-[r:EXPLOITS]->(v)", fixed_label='"cve_tag"')}
        """
        q_expl_cve = f"""
        UNWIND $rows AS row
        MATCH (i:Indicator {{value: row.value}})
        MATCH (v:CVE {{cve_id: row.cve_id}})
        {_set_clause("i", "v", "MERGE (i)-[r:EXPLOITS]->(v)", fixed_label='"cve_tag"')}
        """

        # 2026-10 (curated packages): exact canonical names on both ends — never aliases (aliases
        # are rehydrated from MISP tags; matching on them under a curated label would be the
        # forgery vector build_relationships Q2 branch 3 was removed for). Only curated-package
        # rows reach these six templates; their label and confidence are written on creation only
        # (``_set_clause(curated=True)``), and each returns ``count(r)``: a claim whose subject or
        # object is not in the graph matches nothing, and only matched rows count as written.
        q_actor_employs_exact = f"""
        UNWIND $rows AS row
        MATCH (a:ThreatActor {{name: row.actor}})
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("a", "t", "MERGE (a)-[r:EMPLOYS_TECHNIQUE]->(t)", kind=("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"), curated=True)}
        RETURN count(r) AS matched
        """
        q_malware_implements_exact = f"""
        UNWIND $rows AS row
        MATCH (m:Malware {{name: row.entity}})
        MATCH (t:Technique {{mitre_id: row.mitre_id}})
        {_set_clause("m", "t", "MERGE (m)-[r:IMPLEMENTS_TECHNIQUE]->(t)", kind=("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"), curated=True)}
        RETURN count(r) AS matched
        """
        q_actor_uses_malware = f"""
        UNWIND $rows AS row
        MATCH (a:ThreatActor {{name: row.subject}})
        MATCH (m:Malware {{name: row.malware}})
        {_set_clause("a", "m", "MERGE (a)-[r:USES_MALWARE]->(m)", curated=True)}
        RETURN count(r) AS matched
        """
        q_actor_uses_tool = f"""
        UNWIND $rows AS row
        MATCH (a:ThreatActor {{name: row.subject}})
        MATCH (t:Tool {{mitre_id: row.tool}})
        {_set_clause("a", "t", "MERGE (a)-[r:USES_TOOL]->(t)", curated=True)}
        RETURN count(r) AS matched
        """
        q_actor_exploits = f"""
        UNWIND $rows AS row
        MATCH (a:ThreatActor {{name: row.subject}})
        MATCH (c:CVE {{cve_id: row.cve_id}})
        {_set_clause("a", "c", "MERGE (a)-[r:EXPLOITS]->(c)", curated=True)}
        RETURN count(r) AS matched
        """
        q_malware_exploits = f"""
        UNWIND $rows AS row
        MATCH (m:Malware {{name: row.subject}})
        MATCH (c:CVE {{cve_id: row.cve_id}})
        {_set_clause("m", "c", "MERGE (m)-[r:EXPLOITS]->(c)", curated=True)}
        RETURN count(r) AS matched
        """

        # The curated templates by batch label, with the (label, key, row field) of the two ends
        # each MATCHes: ``_run_rows`` counts their matched rows and names the ends not found.
        _actor = ("ThreatActor", "name", "subject")
        _technique = ("Technique", "mitre_id", "mitre_id")
        _cve = ("CVE", "cve_id", "cve_id")
        curated_ends: Dict[str, _CuratedEnds] = {
            "EMPLOYS_TECHNIQUE_curated": (("ThreatActor", "name", "actor"), _technique),
            "IMPLEMENTS_TECHNIQUE_curated": (("Malware", "name", "entity"), _technique),
            "USES_MALWARE_curated": (_actor, ("Malware", "name", "malware")),
            "USES_TOOL_curated": (_actor, ("Tool", "mitre_id", "tool")),
            "EXPLOITS_actor_cve": (_actor, _cve),
            "EXPLOITS_malware_cve": (("Malware", "name", "subject"), _cve),
        }

        def _record_curated(session: Any, label: str, rows: List[Dict], matched: int) -> None:
            """Count a curated batch; when rows found no link, name the ends that are missing.

            Never raises: the batch is written, and a failed name lookup loses only the sample.
            """
            nonlocal curated_sent, curated_matched
            ends = curated_ends[label]
            curated_sent += len(rows)
            curated_matched += matched
            if matched >= len(rows) or len(curated_missing) >= CURATED_MISSING_SAMPLE:
                return
            try:
                result = session.run(
                    _curated_missing_query(*ends), rows=rows, limit=CURATED_MISSING_SAMPLE, timeout=_REL_QUERY_TIMEOUT
                )
                for record in result:
                    for (end_label, _key, _field), column in zip(ends, ("subject", "object"), strict=True):
                        value = record[column]
                        name = f"{end_label} {str(value)!r}"
                        if value is not None and name not in curated_missing:
                            curated_missing.append(name)
            except Exception as e:
                logger.warning(
                    "[CURATED] could not name the missing ends of batch %s: %s: %s", label, type(e).__name__, e
                )
            del curated_missing[CURATED_MISSING_SAMPLE:]

        def _run_rows(
            session: Any, label: str, query: str, rows: List[Dict[str, Any]], *, count_rows: bool = True
        ) -> bool:
            """Run one group; True when it was written. ``count_rows=False`` (a replayed group,
            counted by ``_count_replayed``) leaves ``total`` / ``failed`` to the caller."""
            nonlocal total, failed, created
            if not rows:
                return True
            # PR-N16 Fix #4 (HIGH, 2026-04-22 pre-baseline merge-audit):
            # retry on transient errors instead of silently logging a
            # WARN + dropping the batch. Sibling bug-class to PR-N15
            # (which hardened merge_indicators_batch and the other
            # node batch writers but missed this relationship
            # batch path). At 700K-relationship baseline scale, a single
            # Neo4j GC pause mid-batch dropped up to 1000 relationships
            # with no counter, no retry, just a WARN log — the exact
            # class of silent data loss PR-N15 closed elsewhere.
            #
            # Exponential backoff: 2s → 4s → 8s, 3 retries. On
            # permanent failure, emit
            # ``edgeguard_neo4j_batch_permanent_failure_total{label=<rel>,
            # source, reason}`` via the shared helper so operators can
            # alert on silent relationship-loss.
            max_retries = 3
            base_delay = 2.0
            last_exc: Optional[BaseException] = None
            for attempt in range(max_retries + 1):
                try:
                    result = session.run(query, rows=rows, link_levels=levels_param, timeout=_REL_QUERY_TIMEOUT)
                    if label not in curated_ends:
                        # 2026-10-16: read this group's result here. The groups share one session:
                        # unread, its execution error was raised by the next group's run() (and
                        # retried or counted as that group's) or, for the last group, logged by the
                        # session's close and the rows counted as written.
                        created += _relationships_created(result.consume())
                        if count_rows:
                            total += len(rows)
                        return True
                    # 2026-10 (curated packages): a curated row whose subject or object is not in
                    # the graph matches nothing, so the template's count(r), not the rows sent,
                    # is what was written.
                    matched = _curated_matched_count(result, len(rows))
                    created += _relationships_created(result.consume() if hasattr(result, "consume") else None)
                    total += matched
                    _record_curated(session, label, rows, matched)
                    return True
                except Exception as e:
                    last_exc = e
                    if not _is_retryable_neo4j_error(e):
                        logger.error(
                            "[BATCH-PERMANENT-FAILURE] MISP relationship batch %s (%d rows) — non-retryable %s: %s",
                            label,
                            len(rows),
                            type(e).__name__,
                            e,
                        )
                        _emit_batch_permanent_failure(label=label, source_id=source_id, reason="non_retryable")
                        if count_rows:
                            failed += len(rows)
                        return False
                    if attempt >= max_retries:
                        break
                    delay = base_delay * (2**attempt)
                    code = getattr(e, "code", "")
                    logger.warning(
                        "[BATCH-RETRY] MISP relationship batch %s (%d rows) attempt=%d/%d: %s%s — retrying in %.1fs",
                        label,
                        len(rows),
                        attempt + 1,
                        max_retries + 1,
                        type(e).__name__,
                        f" [{code}]" if code else "",
                        delay,
                    )
                    time.sleep(delay)
            # Retries exhausted.
            logger.error(
                "[BATCH-PERMANENT-FAILURE] MISP relationship batch %s (%d rows) — "
                "transient persisted after %d retries: %s: %s",
                label,
                len(rows),
                max_retries,
                type(last_exc).__name__ if last_exc else "UNKNOWN",
                last_exc,
            )
            _emit_batch_permanent_failure(label=label, source_id=source_id, reason="retries_exhausted")
            if count_rows:
                failed += len(rows)
            return False

        def _count_replayed(rows: List[Dict[str, Any]], written: bool) -> None:
            """Count rows replayed against two labels once: written when both statements were."""
            nonlocal total, failed
            if written:
                total += len(rows)
            else:
                failed += len(rows)

        with self.driver.session() as session:
            _run_rows(session, "EMPLOYS_TECHNIQUE_actor", q_actor_employs, actor_employs_rows)
            if actor_employs_rows:
                query_pause()
            _run_rows(session, "EMPLOYS_TECHNIQUE_campaign", q_campaign_employs, campaign_employs_rows)
            if campaign_employs_rows:
                query_pause()
            # Split IMPLEMENTS_TECHNIQUE rows by entity_label so each UNWIND
            # hits a single label index instead of a union scan.
            mal_impl_rows = [r for r in implements_rows if r.get("entity_label") == "Malware"]
            tool_impl_rows = [r for r in implements_rows if r.get("entity_label") == "Tool"]
            _run_rows(session, "IMPLEMENTS_TECHNIQUE_malware", q_malware_implements, mal_impl_rows)
            if mal_impl_rows:
                query_pause()
            _run_rows(session, "IMPLEMENTS_TECHNIQUE_tool", q_tool_implements, tool_impl_rows)
            if tool_impl_rows:
                query_pause()
            _run_rows(session, "ATTRIBUTED_TO", q_attr, attr_rows)
            if attr_rows:
                query_pause()
            _run_rows(session, "INDICATES_malware", q_ind_mal, ind_mal_rows)
            if ind_mal_rows:
                query_pause()
            _run_rows(session, "INDICATES_cve", q_ind_cve, ind_cve_rows)
            if ind_cve_rows:
                query_pause()
            _run_rows(session, "TARGETS_indicator", q_tgt_ind, tgt_ind_rows)
            if tgt_vuln_rows:
                # Same row payload replayed against two labels (Vulnerability + CVE).
                # No per-label uuid swap is needed anymore — each template's SET
                # reads its MATCHed node's bound .uuid directly (Mechanism B), so
                # the same row dict works for both queries.
                # 2026-11-02: the rows count once (``_count_replayed``), not once per label.
                query_pause()
                aff_vuln_ok = _run_rows(session, "AFFECTS_vulnerability", q_aff_vuln, tgt_vuln_rows, count_rows=False)
                query_pause()
                aff_cve_ok = _run_rows(session, "AFFECTS_cve", q_aff_cve, tgt_vuln_rows, count_rows=False)
                _count_replayed(tgt_vuln_rows, aff_vuln_ok and aff_cve_ok)
            if expl_rows:
                # Same as TARGETS_vuln/cve — Mechanism B uuids mean one row dict
                # serves both EXPLOITS templates without any precomputed swap.
                query_pause()
                expl_vuln_ok = _run_rows(session, "EXPLOITS_vulnerability", q_expl_vuln, expl_rows, count_rows=False)
                query_pause()
                expl_cve_ok = _run_rows(session, "EXPLOITS_cve", q_expl_cve, expl_rows, count_rows=False)
                _count_replayed(expl_rows, expl_vuln_ok and expl_cve_ok)
            for _label, _query, _rows in (
                ("EMPLOYS_TECHNIQUE_curated", q_actor_employs_exact, actor_employs_exact_rows),
                ("IMPLEMENTS_TECHNIQUE_curated", q_malware_implements_exact, malware_implements_exact_rows),
                ("USES_MALWARE_curated", q_actor_uses_malware, uses_malware_rows),
                ("USES_TOOL_curated", q_actor_uses_tool, uses_tool_rows),
                ("EXPLOITS_actor_cve", q_actor_exploits, actor_exploits_rows),
                ("EXPLOITS_malware_cve", q_malware_exploits, malware_exploits_rows),
            ):
                if _rows:
                    query_pause()
                    _run_rows(session, _label, _query, _rows)

        if failed:
            logger.warning(
                "Relationship batch: %s of %s rows not written for source %s (permanent batch failures; "
                "see the [BATCH-PERMANENT-FAILURE] lines above)",
                failed,
                total + failed + curated_sent - curated_matched,
                source_id,
            )
        return RelationshipBatchResult(
            total,
            failed,
            curated_sent,
            curated_matched,
            curated_missing,
            created=created,
            unknown_type=sum(unknown_types.values()),
        )

    # ------------------------------------------------------------------ #
    # Report links (2026-11-28, build spec PR5-5, PR5-6)
    # ------------------------------------------------------------------ #

    def write_report_links(
        self,
        plans: Sequence[report_links.ReportLinkPlan],
        *,
        rebuild: Optional[Mapping[str, Iterable[str]]] = None,
        write_id: Optional[str] = None,
    ) -> ReportLinkResult:
        """Write the links of report records from their plans (``report_links.plan_links``), MATCH-only (2026-11-28,
        build spec PR5-5).

        *rebuild*: per ``record_ref``, the link types to rebuild (PR5-7 decides them); a report it does not name
        rebuilds every type of its plan, one it names with no type is left out. Every plan and type is validated
        before a session opens (``ValueError``: no plan, no report label, a type that is no report link type of the
        plan's label, ``report_links.report_link_query``).

        The reports go in batches of at most ``EDGEGUARD_REPORT_LINK_BATCH_ROWS`` template rows (default 20,000; a
        report is never split), one transaction each, opened with the statement timeout. Per link type being
        rebuilt, in ``LINK_TYPES`` order: the type's template (``report_links._REPORT_LINK_CYPHER``: the record's
        targets that exist, each link SET from the record alone and stamped with the write's token); for
        REPORTS_INDICATOR of a capped record the capped join (``CAPPED_JOIN_REBUILD_CYPHER``, PR5-6 mode i); the token
        delete (the record's EdgeGuard links of the type the write did not stamp; a partner's edge is never matched);
        the type's node counters (``TYPE_NODE_COUNTERS``). Then each report's link state
        (``report_link_state_query``: ``unresolved_total``, ``link_versions``, ``link_rules``, ``links_pending`` false,
        ``links_updated_at`` and the retry state). Every result is read inside the transaction.

        A transient error retries the whole transaction up to ``REPORT_LINK_MAX_RETRIES`` times (every statement is
        idempotent). A permanent failure (any other error, or the retries spent) rolls back and counts
        ``edgeguard_neo4j_batch_permanent_failure_total{label=<the failing type>}``; the batch is then written one report
        at a time (not once Neo4j cannot be reached), and a report that still fails keeps its old links, link versions
        and ``links_pending`` (``ReportLinkResult.failed``). Nothing is committed partially.

        Logs ids, counts and error types only: one INFO line per link type (``[REPORT-LINK] <type>: N rows, M linked,
        K unresolved``), a WARNING naming up to 10 reports with unresolved members, and ERROR lines for the failed."""
        work, duplicates = _report_link_work(plans, rebuild)
        token = write_id or _uuid4().hex
        empty: Dict[str, int] = {t: 0 for t in report_links.REPORT_LINK_TYPES}
        rows_by_type, linked_by_type, unresolved_by_type = dict(empty), dict(empty), dict(empty)
        unresolved_by_source: Dict[str, Dict[str, int]] = {}
        written: set = set()
        missing: set = set()
        failed: Dict[str, str] = {}
        unresolved_refs: List[str] = []
        totals = {"rows": 0, "created": 0, "deleted": 0, "beyond": 0, "dropped": 0, "invalid": 0}
        if duplicates:
            logger.warning("[REPORT-LINK] %d plans named a report given before; the first plan is written", duplicates)
        if work and not self.driver:
            logger.error("[REPORT-LINK-FAILED] stage=write: no connection to Neo4j (%d reports not linked)", len(work))
            failed.update({w.ref: "no connection to Neo4j" for w in work})
            work = []

        def settle(batch: Sequence[_LinkWork], outcome: _LinkOutcome) -> None:
            totals["created"] += outcome.created
            for w in batch:
                if w.ref not in outcome.present:
                    missing.add(w.ref)
                    continue
                written.add(w.ref)
                if outcome.present[w.ref] > 0:
                    unresolved_refs.append(w.ref)
                tally = outcome.per_ref[w.ref]
                totals["rows"] += w.rows
                totals["deleted"] += tally["deleted"]
                totals["beyond"] += tally["beyond"]
                for rel_type in w.rebuild:
                    links = w.plan.types[rel_type]
                    rows_by_type[rel_type] += len(links.rows)
                    linked_by_type[rel_type] += tally["linked"][rel_type]
                    unresolved_by_type[rel_type] += tally["unresolved"][rel_type]
                    kinds = unresolved_by_source.setdefault(w.plan.source, {})
                    kind = report_links.MEMBER_KINDS[rel_type]
                    kinds[kind] = kinds.get(kind, 0) + tally["unresolved"][rel_type]
                    if rel_type == report_links.REPORTS_ACTOR:
                        totals["dropped"] += int(links.counters.get("actor_names_dropped") or 0)
                    if rel_type == report_links.REPORTS_TECHNIQUE:
                        totals["invalid"] += int(links.notes.get("invalid_ids") or 0)

        unavailable = False
        for batch in _report_link_batches(work, report_link_batch_rows()):
            if unavailable:
                failed.update({w.ref: "not attempted (Neo4j unavailable)" for w in batch})
                continue
            outcome, reason, unavailable = self._report_link_attempts(batch, token)
            if outcome is not None:
                settle(batch, outcome)
                continue
            if len(batch) == 1 or unavailable:
                failed.update({w.ref: reason for w in batch})
                continue
            logger.warning(
                "[REPORT-LINK] a batch of %d reports was not written (%s); writing its reports one at a time",
                len(batch),
                reason,
            )
            for w in batch:
                if unavailable:
                    failed[w.ref] = "not attempted (Neo4j unavailable)"
                    continue
                one, why, unavailable = self._report_link_attempts([w], token)
                if one is not None:
                    settle([w], one)
                else:
                    failed[w.ref] = why

        for rel_type in report_links.REPORT_LINK_TYPES:
            if rows_by_type[rel_type] or any(rel_type in w.rebuild for w in work if w.ref in written):
                logger.info(
                    "[REPORT-LINK] %s: %d rows, %d linked, %d unresolved",
                    rel_type,
                    rows_by_type[rel_type],
                    linked_by_type[rel_type],
                    unresolved_by_type[rel_type],
                )
        if written or failed or missing:
            logger.info(
                "[REPORT-LINK] %d reports linked: %d links created, %d deleted, %d beyond the list; %d failed, %d "
                "without a node",
                len(written),
                totals["created"],
                totals["deleted"],
                totals["beyond"],
                len(failed),
                len(missing),
            )
        unresolved_refs.sort()
        if unresolved_refs:
            logger.warning(
                "[REPORT-LINK] %d reports have unresolved members (no node of that key or name); first refs: %s",
                len(unresolved_refs),
                ", ".join(unresolved_refs[:10]),
            )
        if missing:
            logger.warning(
                "[REPORT-LINK] %d reports have no node, nothing linked; first refs: %s",
                len(missing),
                ", ".join(sorted(missing)[:10]),
            )
        if failed:
            reasons: Dict[str, int] = {}
            for why in failed.values():
                reasons[why] = reasons.get(why, 0) + 1
            logger.error(
                "[REPORT-LINK-FAILED] stage=write %d reports not linked (%s); first refs: %s",
                len(failed),
                ", ".join(f"{why}: {n}" for why, n in sorted(reasons.items())),
                ", ".join(sorted(failed)[:10]),
            )
        return ReportLinkResult(
            written=frozenset(written),
            failed=failed,
            missing=frozenset(missing),
            rows=rows_by_type,
            linked=linked_by_type,
            unresolved=unresolved_by_type,
            rows_written=totals["rows"],
            created=totals["created"],
            deleted=totals["deleted"],
            beyond_list=totals["beyond"],
            unresolved_by_source=unresolved_by_source,
            unresolved_refs=tuple(unresolved_refs),
            actor_names_dropped=totals["dropped"],
            attack_ids_invalid=totals["invalid"],
            write_id=token,
        )

    def _report_link_attempts(
        self, batch: Sequence[_LinkWork], write_id: str
    ) -> Tuple[Optional[_LinkOutcome], str, bool]:
        """One link transaction for *batch*, retried on a transient error: ``(outcome, "", False)`` when it committed,
        else ``(None, reason, unavailable)`` after the permanent failure was logged and counted (``reason``:
        ``non_retryable`` or ``retries_exhausted`` and the error type; ``unavailable``: the last error says Neo4j
        cannot be reached)."""
        stage = [""]
        last: Optional[BaseException] = None
        metric_reason = "retries_exhausted"
        for attempt in range(REPORT_LINK_MAX_RETRIES + 1):
            stage[0] = ""
            try:
                return self._report_link_transaction(batch, write_id, stage), "", False
            except Exception as e:  # noqa: BLE001 — classified below; never logs the message
                last = e
                _log_if_timed_out(
                    e,
                    float(NEO4J_READ_TIMEOUT),
                    f"[REPORT-LINK] the link transaction of {len(batch)} reports (templates, capped join, token "
                    "deletes, counters and link state in one transaction)",
                )
                if not _is_retryable_neo4j_error(e):
                    metric_reason = "non_retryable"
                    break
                if attempt >= REPORT_LINK_MAX_RETRIES:
                    break
                code = getattr(e, "code", "") or ""
                logger.warning(
                    "[REPORT-LINK] link transaction of %d reports, attempt %d/%d at %s: %s%s — retrying",
                    len(batch),
                    attempt + 1,
                    REPORT_LINK_MAX_RETRIES + 1,
                    stage[0] or "start",
                    type(e).__name__,
                    f" [{code}]" if code else "",
                )
                time.sleep(RETRY_DELAY_BASE * (2**attempt))
        name = type(last).__name__ if last is not None else "UNKNOWN"
        code = getattr(last, "code", "") or ""
        failing = stage[0] if stage[0] in report_links.REPORT_LINK_TYPES else batch[0].plan.label
        logger.error(
            "[REPORT-LINK-FAILED] stage=write %s: the link transaction of %d reports failed (%s %s%s); rolled back",
            failing,
            len(batch),
            metric_reason,
            name,
            f" [{code}]" if code else "",
        )
        _emit_batch_permanent_failure(label=failing, source_id=batch[0].plan.source, reason=metric_reason)
        return None, f"{metric_reason} {name}", _neo4j_unreachable(last)

    def _report_link_transaction(self, batch: Sequence[_LinkWork], write_id: str, stage: List[str]) -> _LinkOutcome:
        """The statements of one link transaction (``write_report_links``), committed at the end; *stage* names the
        statement running (the link type, or the report label for the link state), for the failure line and metric."""
        per_ref: Dict[str, Dict[str, Any]] = {
            w.ref: {"linked": {}, "unresolved": {}, "deleted": 0, "beyond": 0} for w in batch
        }
        present: Dict[str, int] = {}
        created = 0
        with self.driver.session() as session:
            with session.begin_transaction(timeout=float(NEO4J_READ_TIMEOUT)) as tx:
                for rel_type in report_links.REPORT_LINK_TYPES:
                    items = [w for w in batch if rel_type in w.rebuild]
                    if not items:
                        continue
                    stage[0] = rel_type
                    rows = [row for w in items for row in w.plan.types[rel_type].rows]
                    linked: Dict[str, Tuple[int, List[Any]]] = {}
                    if rows:
                        result = tx.run(report_links.report_link_query(rel_type), rows=rows, write_id=write_id)
                        for record in result:
                            ref = record.get("record_ref")
                            if isinstance(ref, str):
                                linked[ref] = (int(record.get("linked") or 0), list(record.get("members") or []))
                        created += _relationships_created(result.consume())
                    beyond: Dict[str, int] = {}
                    capped = [w for w in items if rel_type == report_links.REPORTS_INDICATOR and w.plan.capped]
                    if capped:
                        result = tx.run(
                            report_links.CAPPED_JOIN_REBUILD_CYPHER,
                            capped={w.ref: True for w in capped},
                            versions={w.ref: w.plan.version_of(rel_type) for w in capped},
                            write_id=write_id,
                        )
                        for record in result:
                            ref = record.get("record_ref")
                            if isinstance(ref, str):
                                beyond[ref] = int(record.get("beyond") or 0)
                        created += _relationships_created(result.consume())
                    result = tx.run(
                        report_links.report_link_delete_query(rel_type),
                        reports=[{"record_ref": w.ref} for w in items],
                        write_id=write_id,
                    )
                    for record in result:
                        ref = record.get("record_ref")
                        if isinstance(ref, str) and ref in per_ref:
                            per_ref[ref]["deleted"] += int(record.get("deleted") or 0)
                    result.consume()
                    nodes = []
                    for w in items:
                        links = w.plan.types[rel_type]
                        n_linked, members = linked.get(w.ref, (0, []))
                        counters = dict(links.counters)
                        counters.update(report_links.linked_counters(links, members, n_linked))
                        if rel_type == report_links.REPORTS_INDICATOR:
                            joined = beyond.get(w.ref, 0)
                            counters["indicators_beyond_list"] = joined
                            counters["indicators_beyond_cap_unlinked"] = report_links.indicators_beyond_cap_unlinked(
                                w.plan.indicator_count, w.plan.indicators_listed, joined
                            )
                            counters["links_write_id_indicators"] = write_id
                            per_ref[w.ref]["beyond"] = joined
                        kind = report_links.MEMBER_KINDS[rel_type]
                        per_ref[w.ref]["linked"][rel_type] = int(counters[f"{kind}_linked"])
                        per_ref[w.ref]["unresolved"][rel_type] = int(counters[f"unresolved_{kind}"])
                        nodes.append(
                            {
                                "record_ref": w.ref,
                                **{k: counters.get(k) for k in report_links.TYPE_NODE_COUNTERS[rel_type]},
                            }
                        )
                    tx.run(report_links.report_link_counters_query(rel_type), nodes=nodes).consume()
                for label in report_nodes.REPORT_NODE_LABELS:
                    states = [
                        {
                            "record_ref": w.ref,
                            "link_versions": w.plan.link_versions or None,
                            "link_rules": w.plan.link_rules,
                        }
                        for w in batch
                        if w.plan.label == label
                    ]
                    if not states:
                        continue
                    stage[0] = label
                    result = tx.run(report_links.report_link_state_query(label), nodes=states)
                    for record in result:
                        ref = record.get("record_ref")
                        if isinstance(ref, str):
                            present[ref] = int(record.get("unresolved_total") or 0)
                    result.consume()
                stage[0] = batch[0].plan.label if batch else ""
                tx.commit()
        return _LinkOutcome(per_ref, created, present)

    def join_capped_report_indicators(self, rebuilt: Iterable[str] = ()) -> CappedJoinResult:
        """The capped join outside a rebuild, once per sync (2026-11-28, build spec PR5-6 mode ii): for every capped
        report EdgeGuard linked before whose REPORTS_INDICATOR this run did not rebuild (*rebuilt*: the refs it
        rebuilt), link the members beyond its list that have no REPORTS_INDICATOR from it yet
        (``report_links.CAPPED_JOIN_UPDATE_CYPHER``: ``otx_pulse_attribute`` at 0.9, the token and link version of the
        report's last rebuild; nothing deleted or changed). A report that gets a link has its ``indicators_beyond_list``
        and ``indicators_beyond_cap_unlinked`` updated and ``links_updated_at`` stamped. One statement with the
        statement timeout, retried on a transient error; a failure is logged ``[REPORT-LINK-FAILED] stage=capped_join``
        with the error type only, counted as a permanent batch failure of REPORTS_INDICATOR, and returns ``ok`` False."""
        refs = sorted({str(ref) for ref in rebuilt if isinstance(ref, str) and ref})
        if not self.driver:
            logger.error("[REPORT-LINK-FAILED] stage=capped_join: no connection to Neo4j")
            return CappedJoinResult(False, 0, ())
        last: Optional[BaseException] = None
        metric_reason = "retries_exhausted"
        for attempt in range(REPORT_LINK_MAX_RETRIES + 1):
            try:
                with self.driver.session() as session:
                    result = session.run(
                        report_links.CAPPED_JOIN_UPDATE_CYPHER, rebuilt=refs, timeout=NEO4J_READ_TIMEOUT
                    )
                    rows = []
                    for record in result:
                        ref = record.get("record_ref")
                        if isinstance(ref, str):
                            rows.append((ref, int(record.get("created") or 0)))
                    result.consume()
                created = sum(n for _ref, n in rows)
                reports = tuple(sorted(ref for ref, n in rows if n > 0))
                if reports:
                    logger.info(
                        "[REPORT-LINK] capped join: %d links beyond the list created for %d reports: %s",
                        created,
                        len(reports),
                        ", ".join(reports[:10]),
                    )
                return CappedJoinResult(True, created, reports)
            except Exception as e:  # noqa: BLE001 — classified below; never logs the message
                last = e
                if not _is_retryable_neo4j_error(e):
                    metric_reason = "non_retryable"
                    break
                if attempt >= REPORT_LINK_MAX_RETRIES:
                    break
                code = getattr(e, "code", "") or ""
                logger.warning(
                    "[REPORT-LINK] capped join attempt %d/%d: %s%s — retrying",
                    attempt + 1,
                    REPORT_LINK_MAX_RETRIES + 1,
                    type(e).__name__,
                    f" [{code}]" if code else "",
                )
                time.sleep(RETRY_DELAY_BASE * (2**attempt))
        code = getattr(last, "code", "") or ""
        logger.error(
            "[REPORT-LINK-FAILED] stage=capped_join: %s %s%s",
            metric_reason,
            type(last).__name__ if last is not None else "UNKNOWN",
            f" [{code}]" if code else "",
        )
        _emit_batch_permanent_failure(
            label=report_links.REPORTS_INDICATOR, source_id=report_records.SOURCE_OTX, reason=metric_reason
        )
        return CappedJoinResult(False, 0, ())

    def count_nodes_by_label(self, labels: Sequence[str] = NODE_COUNT_LABELS) -> Dict[str, int]:
        """Node count per label, in one read-only query (2026-10, for the ``edgeguard_neo4j_nodes`` gauge).

        One branch per label, joined with ``UNION ALL``. Each branch counts first and names the label
        afterwards (``MATCH (n:Label) WITH count(n) AS c RETURN 'Label' AS label, c AS count``): an
        aggregation without a grouping key returns one row even when no node matches, so a label
        without nodes is reported as 0. Written as ``RETURN 'Label' AS label, count(n)``, the literal
        would be a grouping key, and a label without nodes would return no row at all. Unlike
        ``get_stats`` (which reports 0 for a label it failed to count), this raises on any failure,
        including a missing or unexpected row: a caller that exports the counts must never export a
        count it did not read.
        """
        if not self.driver:
            raise RuntimeError("Neo4j is not connected")
        wanted = [_validate_label(label) for label in labels]
        if not wanted:
            return {}
        query = "\nUNION ALL\n".join(
            f"MATCH (n:{label}) WITH count(n) AS c RETURN '{label}' AS label, c AS count" for label in wanted
        )
        with self.driver.session(default_access_mode=READ_ACCESS) as session:
            result = session.run(query, timeout=_NODE_COUNT_TIMEOUT_SEC)
            counts = {str(record["label"]): int(record["count"]) for record in result}
        if set(counts) != set(wanted):
            raise RuntimeError(f"node count query returned labels {sorted(counts)}, expected {sorted(wanted)}")
        return counts

    def get_stats(self) -> Dict[str, Any]:
        """Get graph statistics."""
        if not self.driver:
            return {"error": "No connection"}

        stats = {}

        try:
            with self.driver.session() as session:
                # Count nodes by type (labels must stay in _ALLOWED_NODE_LABELS)
                for label in _STATS_NODE_LABELS:
                    try:
                        _validate_label(label)
                        result = session.run(f"MATCH (n:{label}) RETURN count(n) as count", timeout=NEO4J_READ_TIMEOUT)
                        record = result.single()
                        stats[label] = record["count"] if record else 0
                    except Exception as e:
                        logger.warning(f"Error counting {label}: {e}")
                        stats[label] = 0

                # Count Source nodes
                try:
                    result = session.run("MATCH (s:Source) RETURN count(s) as count", timeout=NEO4J_READ_TIMEOUT)
                    record = result.single()
                    stats["Sources"] = record["count"] if record else 0
                except Exception:
                    stats["Sources"] = 0

                # Count by source (now an array - use UNWIND). 2026-11-28: the report nodes (``ThreatReport``,
                # ``VulnerabilityAdvisory``) are left out of the per-source and per-zone counts, which count
                # items; their own counts are in the per-label counts above.
                try:
                    result = session.run(
                        """
                        MATCH (n)
                        WHERE n.source IS NOT NULL AND NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory
                        UNWIND n.source AS s
                        RETURN s as source, count(DISTINCT n) as count
                        ORDER BY count DESC
                    """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    stats["by_source"] = {row["source"]: row["count"] for row in result}
                except Exception:
                    stats["by_source"] = {}

                # Count SOURCED_FROM relationships
                try:
                    result = session.run(
                        "MATCH ()-[r:SOURCED_FROM]->() RETURN count(r) as count", timeout=NEO4J_READ_TIMEOUT
                    )
                    record = result.single()
                    stats["sourced_relationships"] = record["count"] if record else 0
                except Exception:
                    stats["sourced_relationships"] = 0

                # Count by zone - properly handle arrays with UNWIND
                try:
                    result = session.run(
                        """
                        MATCH (n)
                        WHERE n.zone IS NOT NULL AND NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory
                        UNWIND n.zone AS z
                        RETURN z as zone, count(DISTINCT n) as count
                        ORDER BY count DESC
                    """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    stats["by_zone"] = {row["zone"]: row["count"] for row in result}
                except Exception:
                    stats["by_zone"] = {}

                # Count multi-zone nodes (appear in 2+ zones)
                try:
                    result = session.run(
                        """
                        MATCH (n)
                        WHERE n.zone IS NOT NULL AND size(n.zone) > 1
                          AND NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory
                        RETURN count(n) AS multi_zone_count
                    """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    record = result.single()
                    stats["multi_zone_count"] = record["multi_zone_count"] if record else 0
                except Exception:
                    stats["multi_zone_count"] = 0

                # Count active/inactive for Indicators and Vulnerabilities (only those
                # with at least one MISP event in misp_event_ids[]).
                try:
                    result = session.run(
                        """
                        MATCH (n:Indicator)
                        WHERE n.misp_event_ids IS NOT NULL AND size(n.misp_event_ids) > 0
                        RETURN n.active as active, count(n) as count
                    """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    stats["indicators_active"] = {str(row["active"]): row["count"] for row in result}
                except Exception:
                    stats["indicators_active"] = {}

                try:
                    result = session.run(
                        """
                        MATCH (n:Vulnerability)
                        WHERE n.misp_event_ids IS NOT NULL AND size(n.misp_event_ids) > 0
                        RETURN n.active as active, count(n) as count
                    """,
                        timeout=NEO4J_READ_TIMEOUT,
                    )
                    stats["vulnerabilities_active"] = {str(row["active"]): row["count"] for row in result}
                except Exception:
                    stats["vulnerabilities_active"] = {}

            return stats

        except Exception as e:
            logger.error(f"Error getting stats: {e}")
            return {"error": str(e)}

    def get_node_with_sources(self, label: str, key_props: Dict) -> Optional[Dict]:
        """Get a node with all its raw source data from relationships."""
        if not self.driver:
            return None

        _validate_label(label)
        for k in key_props:
            _validate_prop_name(k)
        key_conditions = " AND ".join([f"n.{k} = ${k}" for k in key_props.keys()])

        query = f"""
        MATCH (n:{label})
        WHERE {key_conditions}
        OPTIONAL MATCH (n)-[r:SOURCED_FROM]->(s:Source)
        RETURN n, collect(DISTINCT s.source_id) as source_ids,
               collect({{source: s.source_id, raw_data: r.raw_data, confidence: r.confidence, imported_at: r.imported_at}}) as source_relationships
        """

        try:
            with self.driver.session() as session:
                result = session.run(query, **key_props, timeout=NEO4J_READ_TIMEOUT)
                record = result.single()
                if record:
                    node_data = dict(record["n"]._properties)
                    sources = []
                    for rel in record["source_relationships"]:
                        if rel.get("source"):
                            sources.append(
                                {
                                    "source": rel["source"],
                                    "confidence": rel.get("confidence"),
                                    "raw_data": json.loads(rel["raw_data"]) if rel.get("raw_data") else None,
                                    "imported_at": str(rel.get("imported_at")) if rel.get("imported_at") else None,
                                }
                            )
                    return {"node": node_data, "sources": sources}
        except Exception as e:
            logger.error(f"Error getting node with sources: {e}")

        return None

    def find_duplicates_by_source(self, label: str, value: str) -> Optional[Dict]:
        """Find same indicator/value from multiple sources with raw data comparison."""
        if not self.driver:
            return None

        _validate_label(label)
        query = f"""
        MATCH (n:{label} {{value: $value}})-[r:SOURCED_FROM]->(s:Source)
        RETURN n.value as value, s.source_id as source, r.raw_data as raw_data, 
               r.confidence as confidence, r.imported_at as imported_at
        """

        try:
            with self.driver.session() as session:
                result = session.run(query, value=value, timeout=NEO4J_READ_TIMEOUT)
                sources = []
                for record in result:
                    sources.append(
                        {
                            "source": record["source"],
                            "confidence": record["confidence"],
                            "raw_data": json.loads(record["raw_data"]) if record["raw_data"] else None,
                            "imported_at": str(record["imported_at"]) if record["imported_at"] else None,
                        }
                    )
                return {"value": value, "sources": sources}
        except Exception as e:
            logger.error(f"Error finding duplicates: {e}")
            return None

    def get_active_indicators(self, limit: int = 100, indicator_type: str = None) -> List[Dict]:
        """
        Get active indicators only (with active=true or no active property).

        Args:
            limit: Maximum number of results
            indicator_type: Optional filter by indicator type

        Returns:
            List of indicator nodes
        """
        if not self.driver:
            return []

        type_filter = "AND n.indicator_type = $indicator_type" if indicator_type else ""

        query = f"""
        MATCH (n:Indicator)
        WHERE (n.active = true OR n.active IS NULL)
          AND n.misp_event_ids IS NOT NULL AND size(n.misp_event_ids) > 0
        {type_filter}
        RETURN n
        LIMIT $limit
        """

        try:
            with self.driver.session() as session:
                params = {"limit": limit}
                if indicator_type:
                    params["indicator_type"] = indicator_type
                result = session.run(query, **params, timeout=NEO4J_READ_TIMEOUT)
                return [dict(record["n"]._properties) for record in result]
        except Exception as e:
            logger.error(f"Error getting active indicators: {e}")
            return []

    def get_active_vulnerabilities(self, limit: int = 100, min_cvss: float = None) -> List[Dict]:
        """
        Get active vulnerabilities only (with active=true or no active property).

        Args:
            limit: Maximum number of results
            min_cvss: Optional minimum CVSS score filter

        Returns:
            List of vulnerability nodes
        """
        if not self.driver:
            return []

        cvss_filter = "AND n.cvss_score >= $min_cvss" if min_cvss is not None else ""

        query = f"""
        MATCH (n:Vulnerability)
        WHERE (n.active = true OR n.active IS NULL)
          AND n.misp_event_ids IS NOT NULL AND size(n.misp_event_ids) > 0
        {cvss_filter}
        RETURN n
        ORDER BY n.cvss_score DESC
        LIMIT $limit
        """

        try:
            with self.driver.session() as session:
                params = {"limit": limit}
                if min_cvss is not None:
                    params["min_cvss"] = min_cvss
                result = session.run(query, **params, timeout=NEO4J_READ_TIMEOUT)
                return [dict(record["n"]._properties) for record in result]
        except Exception as e:
            logger.error(f"Error getting active vulnerabilities: {e}")
            return []

    def get_inactive_nodes(self, label: str = "Indicator", limit: int = 100) -> List[Dict]:
        """
        Get inactive nodes (marked as active=false).

        Args:
            label: Node label ('Indicator' or 'Vulnerability')
            limit: Maximum number of results

        Returns:
            List of inactive nodes
        """
        if not self.driver:
            return []

        _validate_label(label)
        query = f"""
        MATCH (n:{label})
        WHERE n.active = false
        RETURN n
        LIMIT $limit
        """

        try:
            with self.driver.session() as session:
                result = session.run(query, limit=limit, timeout=NEO4J_READ_TIMEOUT)
                return [dict(record["n"]._properties) for record in result]
        except Exception as e:
            logger.error(f"Error getting inactive {label} nodes: {e}")
            return []

    # ============================================================
    # RESILMESH SCHEMA - NODE MERGE METHODS
    # ============================================================

    def merge_ip(self, data: dict) -> bool:
        """MERGE an IP node. Properties: address, status, tag (LIST), version.

        ResilMesh spec: tag is LIST OF STRING identifying components that
        contributed data. We accumulate via apoc.coll.toSet so multiple
        sources are tracked.

        PR #37 (Bug Hunter Tier S A3): refuses to merge when ``address``
        is missing or empty. Without this guard, ``MERGE (i:IP
        {address: NULL})`` matches/creates a single sentinel node that
        every subsequent unknown-IP merge HIJACKS — silently folding
        all unknown-IP rows into one Neo4j node and breaking
        deduplication. Common trigger: ResilMesh/ISIM payload arriving
        from an incomplete CMDB sync. Same pattern fix as the existing
        ``merge_device`` validation.
        """
        address = data.get("address")
        if not address or (isinstance(address, str) and not address.strip()):
            logger.warning("merge_ip refused: missing or empty 'address' — skipping to avoid null-key collapse")
            return False
        # PR #33 follow-up: stamp deterministic IP n.uuid for cross-environment
        # traceability. Same compute_node_uuid pattern as the MISP-side mergers.
        ip_uuid = compute_node_uuid("IP", {"address": address})
        # PR (S5) (Bug Hunter v2 #1 HIGH): use the canonical
        # ``first_imported_at`` (ON CREATE SET only — set once, never
        # overwritten) instead of writing the legacy ``first_seen``
        # field. Topology nodes (IP/Host/Device/etc.) are DB-local-only;
        # they have no upstream "source" claiming a first observation.
        # Same convention as the threat-intel nodes after the edge
        # refactor — node has only DB-local timestamps.
        query = f"""
        MERGE (i:IP {{address: $address}})
        ON CREATE SET i.uuid = $ip_uuid,
                      i.first_imported_at = datetime(),
                      i.edgeguard_managed = true
        ON MATCH SET i.edgeguard_enriched = CASE WHEN i.edgeguard_managed = true THEN i.edgeguard_enriched ELSE true END
        SET i.status = $status,
            i.tag = {_dedup_concat_clause("i.tag", "$tag_list")},
            i.version = $version,
            i.last_updated = datetime(),
            i.uuid = coalesce(i.uuid, $ip_uuid)
        """
        try:
            # Normalise tag to a list for ResilMesh compatibility
            raw_tag = data.get("tag")
            tag_list = [raw_tag] if isinstance(raw_tag, str) else (raw_tag or [])
            with self.driver.session() as session:
                session.run(
                    query,
                    address=address,
                    ip_uuid=ip_uuid,
                    status=data.get("status"),
                    tag_list=tag_list,
                    version=data.get("version"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated IP: {address}")
            return True
        except Exception as e:
            logger.error(f"Error creating IP: {e}")
            return False

    def merge_host(self, data: dict) -> bool:
        """MERGE a Host node. Properties: hostname

        PR #37: refuses null/empty hostname to avoid the same null-key
        collapse described in ``merge_ip``.
        """
        hostname = data.get("hostname")
        if not hostname or (isinstance(hostname, str) and not hostname.strip()):
            logger.warning("merge_host refused: missing or empty 'hostname' — skipping to avoid null-key collapse")
            return False
        host_uuid = compute_node_uuid("Host", {"hostname": hostname})
        query = """
        MERGE (h:Host {hostname: $hostname})
        ON CREATE SET h.uuid = $host_uuid, h.edgeguard_managed = true
        ON MATCH SET h.edgeguard_enriched = CASE WHEN h.edgeguard_managed = true THEN h.edgeguard_enriched ELSE true END
        SET h.first_seen = CASE WHEN h.first_seen IS NULL THEN datetime() ELSE h.first_seen END,
            h.last_updated = datetime(),
            h.uuid = coalesce(h.uuid, $host_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, hostname=hostname, host_uuid=host_uuid, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated Host: {hostname}")
            return True
        except Exception as e:
            logger.error(f"Error creating Host: {e}")
            return False

    def merge_device(self, data: dict) -> bool:
        """MERGE a Device node. Properties: device_id (required for deterministic uuid)."""
        # Bugbot (PR #33 round 8, MED): the previous fallback ``str(id(data))``
        # used Python's memory-address id() — non-deterministic across calls,
        # processes, and machines. compute_node_uuid would then hash an
        # ephemeral value, producing a different n.uuid every time the same
        # logical Device was MERGEd, silently violating the uuid contract.
        # Refuse the call instead of writing a poisoned node.
        device_id = data.get("device_id")
        if not device_id:
            logger.error(
                "merge_device: data missing required 'device_id' — cannot compute deterministic uuid; refusing"
            )
            return False
        device_uuid = compute_node_uuid("Device", {"device_id": device_id})
        query = """
        MERGE (d:Device {device_id: $device_id})
        ON CREATE SET d.uuid = $device_uuid, d.edgeguard_managed = true
        ON MATCH SET d.edgeguard_enriched = CASE WHEN d.edgeguard_managed = true THEN d.edgeguard_enriched ELSE true END
        SET d.first_seen = CASE WHEN d.first_seen IS NULL THEN datetime() ELSE d.first_seen END,
            d.last_updated = datetime(),
            d.uuid = coalesce(d.uuid, $device_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, device_id=device_id, device_uuid=device_uuid, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated Device: {device_id}")
            return True
        except Exception as e:
            logger.error(f"Error creating Device: {e}")
            return False

    def merge_subnet(self, data: dict) -> bool:
        """MERGE a Subnet node. Properties: range, note, version"""
        subnet_range = data.get("range")
        subnet_uuid = compute_node_uuid("Subnet", {"range": subnet_range})
        query = """
        MERGE (s:Subnet {range: $range})
        ON CREATE SET s.uuid = $subnet_uuid, s.edgeguard_managed = true
        ON MATCH SET s.edgeguard_enriched = CASE WHEN s.edgeguard_managed = true THEN s.edgeguard_enriched ELSE true END
        SET s.note = $note,
            s.version = $version,
            s.first_seen = CASE WHEN s.first_seen IS NULL THEN datetime() ELSE s.first_seen END,
            s.last_updated = datetime(),
            s.uuid = coalesce(s.uuid, $subnet_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    range=subnet_range,
                    subnet_uuid=subnet_uuid,
                    note=data.get("note"),
                    version=data.get("version"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated Subnet: {subnet_range}")
            return True
        except Exception as e:
            logger.error(f"Error creating Subnet: {e}")
            return False

    def merge_networkservice(self, data: dict) -> bool:
        """MERGE a NetworkService node. Properties: port, protocol, service"""
        port = data.get("port")
        protocol = data.get("protocol")
        ns_uuid = compute_node_uuid("NetworkService", {"port": port, "protocol": protocol})
        query = """
        MERGE (ns:NetworkService {port: $port, protocol: $protocol})
        ON CREATE SET ns.uuid = $ns_uuid, ns.edgeguard_managed = true
        ON MATCH SET ns.edgeguard_enriched = CASE WHEN ns.edgeguard_managed = true THEN ns.edgeguard_enriched ELSE true END
        SET ns.service = $service,
            ns.first_seen = CASE WHEN ns.first_seen IS NULL THEN datetime() ELSE ns.first_seen END,
            ns.last_updated = datetime(),
            ns.uuid = coalesce(ns.uuid, $ns_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    port=port,
                    protocol=protocol,
                    ns_uuid=ns_uuid,
                    service=data.get("service"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated NetworkService: {port}/{protocol}")
            return True
        except Exception as e:
            logger.error(f"Error creating NetworkService: {e}")
            return False

    def merge_softwareversion(self, data: dict) -> bool:
        """MERGE a SoftwareVersion node. Properties: cve_timestamp, version"""
        version = data.get("version")
        sv_uuid = compute_node_uuid("SoftwareVersion", {"version": version})
        query = """
        MERGE (sv:SoftwareVersion {version: $version})
        ON CREATE SET sv.uuid = $sv_uuid, sv.edgeguard_managed = true
        ON MATCH SET sv.edgeguard_enriched = CASE WHEN sv.edgeguard_managed = true THEN sv.edgeguard_enriched ELSE true END
        SET sv.cve_timestamp = $cve_timestamp,
            sv.first_seen = CASE WHEN sv.first_seen IS NULL THEN datetime() ELSE sv.first_seen END,
            sv.last_updated = datetime(),
            sv.uuid = coalesce(sv.uuid, $sv_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    version=version,
                    sv_uuid=sv_uuid,
                    cve_timestamp=data.get("cve_timestamp"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated SoftwareVersion: {version}")
            return True
        except Exception as e:
            logger.error(f"Error creating SoftwareVersion: {e}")
            return False

    def merge_application(self, data: dict) -> bool:
        """MERGE an Application node. Properties: name"""
        name = data.get("name")
        app_uuid = compute_node_uuid("Application", {"name": name})
        query = """
        MERGE (a:Application {name: $name})
        ON CREATE SET a.uuid = $app_uuid, a.edgeguard_managed = true
        ON MATCH SET a.edgeguard_enriched = CASE WHEN a.edgeguard_managed = true THEN a.edgeguard_enriched ELSE true END
        SET a.first_seen = CASE WHEN a.first_seen IS NULL THEN datetime() ELSE a.first_seen END,
            a.last_updated = datetime(),
            a.uuid = coalesce(a.uuid, $app_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, name=name, app_uuid=app_uuid, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated Application: {name}")
            return True
        except Exception as e:
            logger.error(f"Error creating Application: {e}")
            return False

    # PR #33 round 12: deleted the 4 standalone merge_cvssv2/30/31/40 (and
    # their create_cve_has_cvss_v* / create_cvssv*_has_cvssv*_cve helper
    # callers). They were vector_string-keyed and uuid-less — superseded by
    # the canonical _merge_cvss_node (called from merge_cve) which keys on
    # cve_id and stamps the deterministic uuid. Pre-release fresh-start has
    # no callers and no legacy data depending on the old path.

    def merge_role(self, data: dict) -> bool:
        """MERGE a Role node. Properties: permission"""
        permission = data.get("permission")
        role_uuid = compute_node_uuid("Role", {"permission": permission})
        query = """
        MERGE (r:Role {permission: $permission})
        ON CREATE SET r.uuid = $role_uuid, r.edgeguard_managed = true
        ON MATCH SET r.edgeguard_enriched = CASE WHEN r.edgeguard_managed = true THEN r.edgeguard_enriched ELSE true END
        SET r.first_seen = CASE WHEN r.first_seen IS NULL THEN datetime() ELSE r.first_seen END,
            r.last_updated = datetime(),
            r.uuid = coalesce(r.uuid, $role_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, permission=permission, role_uuid=role_uuid, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated Role: {permission}")
            return True
        except Exception as e:
            logger.error(f"Error creating Role: {e}")
            return False

    def merge_component(self, data: dict) -> bool:
        """MERGE a Component node. Properties: name"""
        query = """
        MERGE (c:Component {name: $name})
        ON CREATE SET c.edgeguard_managed = true
        ON MATCH SET c.edgeguard_enriched = CASE WHEN c.edgeguard_managed = true THEN c.edgeguard_enriched ELSE true END
        SET c.first_seen = CASE WHEN c.first_seen IS NULL THEN datetime() ELSE c.first_seen END,
            c.last_updated = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, name=data.get("name"), timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated Component: {data.get('name')}")
            return True
        except Exception as e:
            logger.error(f"Error creating Component: {e}")
            return False

    def merge_mission(self, data: dict) -> bool:
        """MERGE a Mission node. Properties: criticality, structure, description, name"""
        query = """
        MERGE (m:Mission {name: $name})
        ON CREATE SET m.edgeguard_managed = true
        ON MATCH SET m.edgeguard_enriched = CASE WHEN m.edgeguard_managed = true THEN m.edgeguard_enriched ELSE true END
        SET m.criticality = $criticality,
            m.structure = $structure,
            m.description = $description,
            m.first_seen = CASE WHEN m.first_seen IS NULL THEN datetime() ELSE m.first_seen END,
            m.last_updated = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    name=data.get("name"),
                    criticality=data.get("criticality"),
                    structure=data.get("structure"),
                    description=data.get("description"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated Mission: {data.get('name')}")
            return True
        except Exception as e:
            logger.error(f"Error creating Mission: {e}")
            return False

    def merge_organizationunit(self, data: dict) -> bool:
        """MERGE an OrganizationUnit node. Properties: name"""
        query = """
        MERGE (o:OrganizationUnit {name: $name})
        ON CREATE SET o.edgeguard_managed = true
        ON MATCH SET o.edgeguard_enriched = CASE WHEN o.edgeguard_managed = true THEN o.edgeguard_enriched ELSE true END
        SET o.first_seen = CASE WHEN o.first_seen IS NULL THEN datetime() ELSE o.first_seen END,
            o.last_updated = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, name=data.get("name"), timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated OrganizationUnit: {data.get('name')}")
            return True
        except Exception as e:
            logger.error(f"Error creating OrganizationUnit: {e}")
            return False

    def merge_missiondependency(self, data: dict) -> bool:
        """MERGE a MissionDependency node. Properties: dependency_id (required)."""
        # PR #33 round 9: same anti-pattern audit as merge_device round 8 —
        # the previous ``str(id(data))`` fallback used Python's memory-address
        # id(), producing a different MERGE key every call for the same
        # logical dependency. Each call would create a duplicate
        # MissionDependency node. Refuse the call instead. (MissionDependency
        # is not in _NATURAL_KEYS so there is no n.uuid to poison, but
        # accepting an ephemeral key still violates the dedup contract.)
        dependency_id = data.get("dependency_id")
        if not dependency_id:
            logger.error(
                "merge_missiondependency: data missing required 'dependency_id' — "
                "would create duplicate nodes per call; refusing"
            )
            return False
        query = """
        MERGE (md:MissionDependency {dependency_id: $dependency_id})
        ON CREATE SET md.edgeguard_managed = true
        ON MATCH SET md.edgeguard_enriched = CASE WHEN md.edgeguard_managed = true THEN md.edgeguard_enriched ELSE true END
        SET md.first_seen = CASE WHEN md.first_seen IS NULL THEN datetime() ELSE md.first_seen END,
            md.last_updated = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, dependency_id=dependency_id, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Created/updated MissionDependency: {dependency_id}")
            return True
        except Exception as e:
            logger.error(f"Error creating MissionDependency: {e}")
            return False

    def merge_resilmesh_user(self, data: dict) -> bool:
        """MERGE a ResilMesh User node. Properties: username, domain.

        PR #34 round 23: stamps deterministic ``n.uuid`` so User nodes
        participate in the cross-environment delta-sync contract.

        PR #34 round 25 (red-team audit): normalize ``domain=None`` and
        ``domain=""`` to ``"default"`` explicitly. Previously,
        ``data.get("domain", "default")`` returned ``"default"`` ONLY when
        the key was missing; if the caller passed ``domain=None`` or
        ``domain=""`` explicitly, ``domain`` would be that falsy value →
        ``compute_node_uuid`` produced a DIFFERENT uuid for the same
        logical user. Three callers (missing key, None, empty string) all
        represent "no domain specified" — must canonicalize to ONE form.
        """
        username = data.get("username")
        if not username:
            logger.error("merge_resilmesh_user: missing username — cannot MERGE without natural key")
            return False
        # ``data.get("domain") or "default"`` collapses None/""/missing-key
        # to the single canonical "default" form.
        domain = data.get("domain") or "default"
        # Deterministic uuid — MUST use the same key dict the MERGE binds to.
        node_uuid = compute_node_uuid("User", {"username": username, "domain": domain})
        query = """
        MERGE (u:User {username: $username, domain: $domain})
        ON CREATE SET u.uuid = $node_uuid, u.edgeguard_managed = true
        ON MATCH SET u.edgeguard_enriched = CASE WHEN u.edgeguard_managed = true THEN u.edgeguard_enriched ELSE true END
        SET u.first_seen = CASE WHEN u.first_seen IS NULL THEN datetime() ELSE u.first_seen END,
            u.last_updated = datetime(),
            u.uuid = coalesce(u.uuid, $node_uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, username=username, domain=domain, node_uuid=node_uuid, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Created/updated ResilMesh User: {username}")
            return True
        except Exception as e:
            logger.error(f"Error creating User: {e}")
            return False

    # 2026-11-28: no writer of ``Vulnerability``, ResilMesh's scanner finding, of which several share one cve_id
    # (one per host or software version; ResilMesh sets their key). The writers keyed on cve_id
    # (merge_vulnerability, merge_vulnerabilities_batch, merge_resilmesh_vulnerability) and the single-pair IN /
    # REFERS_TO helpers that matched a finding by cve_id are gone; enrichment_jobs.bridge_vulnerability_cve links
    # every finding to its CVE.

    def merge_resilmesh_cve(self, data: dict) -> bool:
        """MERGE a ResilMesh CVE node with full ResilMesh-spec properties.

        This is the ResilMesh-native path. The MISP pipeline uses
        ``merge_cve()`` which sets the same properties plus EdgeGuard
        extensions (CISA KEV, reference_urls). Both produce compatible
        CVE nodes keyed on ``cve_id`` with the same deterministic n.uuid.

        ``published`` and ``last_modified`` only fill a node that has none (2026-10): NVD's record, merged
        by ``merge_cve``, sets them, and a call without them no longer removes the stored values.
        ``description`` follows the source ranking (2026-10-16, ``description_ranking``) with
        ``description_source`` ``resilmesh``, below every registered feed, so a write here never replaces a
        feed's text (NVD's, CISA's, ...) and fills a node without one. ``cpe_type``,
        ``result_impacts``, ``ref_tags`` and ``cwe`` are set when the call carries them and kept when
        it does not (2026-10; a call without them removed NVD's lists). A call that sets ``cwe`` sets ``cwe_names``
        to the names of its ids from the pinned MITRE list, none when no id has one (2026-11-28, B50).
        """
        cve_id = data.get("cve_id")
        cve_uuid = compute_node_uuid("CVE", {"cve_id": cve_id})
        query = f"""
        MERGE (c:CVE {{cve_id: $cve_id}})
        ON CREATE SET c.uuid = $cve_uuid, c.edgeguard_managed = true
        ON MATCH SET c.edgeguard_enriched = CASE WHEN c.edgeguard_managed = true THEN c.edgeguard_enriched ELSE true END
        SET c.published = {_set_if_absent_clause("c.published", "$published")},
            c.last_modified = {_set_if_absent_clause("c.last_modified", "$last_modified")},
            c.cpe_type = coalesce($cpe_type, c.cpe_type),
            c.result_impacts = coalesce($result_impacts, c.result_impacts),
            c.ref_tags = coalesce($ref_tags, c.ref_tags),
            c.cwe = coalesce($cwe, c.cwe),
            c.cwe_names = CASE WHEN $cwe IS NULL THEN c.cwe_names ELSE $cwe_names END,
            c.tags = {_dedup_concat_clause("c.tags", "[$tag]")},
            c.tag = coalesce(c.tag, $tag),
            c.first_seen = CASE WHEN c.first_seen IS NULL THEN datetime() ELSE c.first_seen END,
            c.last_updated = datetime(),
            c.uuid = coalesce(c.uuid, $cve_uuid)
        {CVE_DESCRIPTIONS.set_cypher("c", "c", "$description", "$description_source", "$description_rank", "$description_truncated", "$description_length")}
        """
        ranked = CVE_DESCRIPTIONS.record(data.get("description"), RESILMESH_NATIVE_SOURCE)
        try:
            tag = data.get("tag", "default")
            with self.driver.session() as session:
                session.run(
                    query,
                    cve_id=cve_id,
                    cve_uuid=cve_uuid,
                    tag=tag,
                    description=ranked.text if ranked else None,
                    description_source=RESILMESH_NATIVE_SOURCE,
                    description_rank=ranked.rank if ranked else 0,
                    description_truncated=ranked.truncated if ranked else None,
                    description_length=ranked.length if ranked else None,
                    published=data.get("published"),
                    last_modified=data.get("last_modified"),
                    cpe_type=data.get("cpe_type"),
                    result_impacts=data.get("result_impacts"),
                    ref_tags=data.get("ref_tags"),
                    cwe=data.get("cwe"),
                    # 2026-11-28: the names of the call's CWE ids, from the pinned list (B50), or none
                    cwe_names=(_cwe_names.cwe_names(data["cwe"]) or None)
                    if isinstance(data.get("cwe"), list)
                    else None,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated ResilMesh CVE: {cve_id}")
            return True
        except Exception as e:
            logger.error(f"Error creating CVE: {e}")
            return False

    def merge_node(self, data: dict) -> bool:
        """MERGE a ResilMesh Node entity with centrality metrics. Properties: node_id, degree_centrality, pagerank_centrality"""
        query = """
        MERGE (n:Node {node_id: $node_id})
        ON CREATE SET n.edgeguard_managed = true
        ON MATCH SET n.edgeguard_enriched = CASE WHEN n.edgeguard_managed = true THEN n.edgeguard_enriched ELSE true END
        SET n.degree_centrality = $degree_centrality,
            n.pagerank_centrality = $pagerank_centrality,
            n.first_seen = CASE WHEN n.first_seen IS NULL THEN datetime() ELSE n.first_seen END,
            n.last_updated = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query,
                    node_id=data.get("node_id"),
                    degree_centrality=data.get("degree_centrality"),
                    pagerank_centrality=data.get("pagerank_centrality"),
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Created/updated ResilMesh Node: {data.get('node_id')}")
            return True
        except Exception as e:
            logger.error(f"Error creating Node: {e}")
            return False

    # ============================================================
    # RESILMESH SCHEMA - ALL 45 RELATIONSHIP METHODS
    # Generated from: /Users/user/Documents/python-projects/ResilMesh guidance/model/neo4j_relationships_properties.csv
    # ============================================================

    # 1. SoftwareVersion ON Host
    def create_softwareversion_on_host(self, version: str, hostname: str) -> bool:
        """Create ON relationship: SoftwareVersion -> Host"""
        query = """
        MATCH (sv:SoftwareVersion {version: $version})
        MATCH (h:Host {hostname: $hostname})
        MERGE (sv)-[r:ON]->(h)
        ON CREATE SET r.src_uuid = sv.uuid, r.trg_uuid = h.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, sv.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, h.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, version=version, hostname=hostname, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked SoftwareVersion {version} ON Host {hostname}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create SoftwareVersion ON Host: {e}")
            return False

    # 2. Role TO Device
    def create_role_to_device(self, permission: str, device_id: str) -> bool:
        """Create TO relationship: Role -> Device"""
        query = """
        MATCH (r:Role {permission: $permission})
        MATCH (d:Device {device_id: $device_id})
        MERGE (r)-[rel:TO]->(d)
        ON CREATE SET rel.src_uuid = r.uuid, rel.trg_uuid = d.uuid
        SET rel.created_at = datetime(),
            rel.updated_at = datetime(),
            rel.src_uuid = coalesce(rel.src_uuid, r.uuid),
            rel.trg_uuid = coalesce(rel.trg_uuid, d.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, permission=permission, device_id=device_id, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Role {permission} TO Device {device_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Role TO Device: {e}")
            return False

    # 3. Role ASSIGNED_TO User
    def create_role_assigned_to_user(self, permission: str, username: str, domain: str = "default") -> bool:
        """Create ASSIGNED_TO relationship: Role -> User.

        PR #34 round 23: stamps r.src_uuid / r.trg_uuid from bound endpoint
        vars now that User has a deterministic n.uuid (added in round 23).
        """
        query = """
        MATCH (r:Role {permission: $permission})
        MATCH (u:User {username: $username, domain: $domain})
        MERGE (r)-[rel:ASSIGNED_TO]->(u)
        ON CREATE SET rel.src_uuid = r.uuid, rel.trg_uuid = u.uuid
        SET rel.created_at = datetime(),
            rel.updated_at = datetime(),
            rel.src_uuid = coalesce(rel.src_uuid, r.uuid),
            rel.trg_uuid = coalesce(rel.trg_uuid, u.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, permission=permission, username=username, domain=domain, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Role {permission} ASSIGNED_TO User {username}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Role ASSIGNED_TO User: {e}")
            return False

    # 4. User ASSIGNED_TO Role
    def create_user_assigned_to_role(self, username: str, domain: str, permission: str) -> bool:
        """Create ASSIGNED_TO relationship: User -> Role.

        PR #34 round 23: stamps r.src_uuid / r.trg_uuid (round-23 User uuid).
        """
        query = """
        MATCH (u:User {username: $username, domain: $domain})
        MATCH (r:Role {permission: $permission})
        MERGE (u)-[rel:ASSIGNED_TO]->(r)
        ON CREATE SET rel.src_uuid = u.uuid, rel.trg_uuid = r.uuid
        SET rel.created_at = datetime(),
            rel.updated_at = datetime(),
            rel.src_uuid = coalesce(rel.src_uuid, u.uuid),
            rel.trg_uuid = coalesce(rel.trg_uuid, r.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, username=username, domain=domain, permission=permission, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked User {username} ASSIGNED_TO Role {permission}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create User ASSIGNED_TO Role: {e}")
            return False

    # 5. Device TO Role
    def create_device_to_role(self, device_id: str, permission: str) -> bool:
        """Create TO relationship: Device -> Role"""
        query = """
        MATCH (d:Device {device_id: $device_id})
        MATCH (r:Role {permission: $permission})
        MERGE (d)-[rel:TO]->(r)
        ON CREATE SET rel.src_uuid = d.uuid, rel.trg_uuid = r.uuid
        SET rel.created_at = datetime(),
            rel.updated_at = datetime(),
            rel.src_uuid = coalesce(rel.src_uuid, d.uuid),
            rel.trg_uuid = coalesce(rel.trg_uuid, r.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, device_id=device_id, permission=permission, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Device {device_id} TO Role {permission}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Device TO Role: {e}")
            return False

    # 6. Device HAS_IDENTITY Host
    def create_device_has_identity_host(self, device_id: str, hostname: str) -> bool:
        """Create HAS_IDENTITY relationship: Device -> Host"""
        query = """
        MATCH (d:Device {device_id: $device_id})
        MATCH (h:Host {hostname: $hostname})
        MERGE (d)-[r:HAS_IDENTITY]->(h)
        ON CREATE SET r.src_uuid = d.uuid, r.trg_uuid = h.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, d.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, h.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, device_id=device_id, hostname=hostname, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Device {device_id} HAS_IDENTITY Host {hostname}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Device HAS_IDENTITY Host: {e}")
            return False

    # 8. IP HAS_ASSIGNED Node
    def create_ip_has_assigned_node(self, address: str, node_id: str) -> bool:
        """Create HAS_ASSIGNED relationship: IP -> Node"""
        query = """
        MATCH (i:IP {address: $address})
        MATCH (n:Node {node_id: $node_id})
        MERGE (i)-[r:HAS_ASSIGNED]->(n)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, address=address, node_id=node_id, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked IP {address} HAS_ASSIGNED Node {node_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create IP HAS_ASSIGNED Node: {e}")
            return False

    # 9. Node IS_A Host
    def create_node_is_a_host(self, node_id: str, hostname: str) -> bool:
        """Create IS_A relationship: Node -> Host"""
        query = """
        MATCH (n:Node {node_id: $node_id})
        MATCH (h:Host {hostname: $hostname})
        MERGE (n)-[r:IS_A]->(h)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, node_id=node_id, hostname=hostname, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Node {node_id} IS_A Host {hostname}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Node IS_A Host: {e}")
            return False

    # 10. Node HAS_ASSIGNED IP
    def create_node_has_assigned_ip(self, node_id: str, address: str) -> bool:
        """Create HAS_ASSIGNED relationship: Node -> IP"""
        query = """
        MATCH (n:Node {node_id: $node_id})
        MATCH (i:IP {address: $address})
        MERGE (n)-[r:HAS_ASSIGNED]->(i)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, node_id=node_id, address=address, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Node {node_id} HAS_ASSIGNED IP {address}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Node HAS_ASSIGNED IP: {e}")
            return False

    # 11. Host IS_A Node
    def create_host_is_a_node(self, hostname: str, node_id: str) -> bool:
        """Create IS_A relationship: Host -> Node"""
        query = """
        MATCH (h:Host {hostname: $hostname})
        MATCH (n:Node {node_id: $node_id})
        MERGE (h)-[r:IS_A]->(n)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(query, hostname=hostname, node_id=node_id, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Host {hostname} IS_A Node {node_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Host IS_A Node: {e}")
            return False

    # 12. Host HAS_IDENTITY Device
    def create_host_has_identity_device(self, hostname: str, device_id: str) -> bool:
        """Create HAS_IDENTITY relationship: Host -> Device"""
        query = """
        MATCH (h:Host {hostname: $hostname})
        MATCH (d:Device {device_id: $device_id})
        MERGE (h)-[r:HAS_IDENTITY]->(d)
        ON CREATE SET r.src_uuid = h.uuid, r.trg_uuid = d.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, h.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, d.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, hostname=hostname, device_id=device_id, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Host {hostname} HAS_IDENTITY Device {device_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Host HAS_IDENTITY Device: {e}")
            return False

    # 13. Host ON SoftwareVersion
    def create_host_on_softwareversion(self, hostname: str, version: str) -> bool:
        """Create ON relationship: Host -> SoftwareVersion"""
        query = """
        MATCH (h:Host {hostname: $hostname})
        MATCH (sv:SoftwareVersion {version: $version})
        MERGE (h)-[r:ON]->(sv)
        ON CREATE SET r.src_uuid = h.uuid, r.trg_uuid = sv.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, h.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, sv.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, hostname=hostname, version=version, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Host {hostname} ON SoftwareVersion {version}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Host ON SoftwareVersion: {e}")
            return False

    # 14. IP PART_OF Subnet
    def create_ip_part_of_subnet(self, address: str, subnet_range: str) -> bool:
        """Create PART_OF relationship: IP -> Subnet"""
        query = """
        MATCH (i:IP {address: $address})
        MATCH (s:Subnet {range: $subnet_range})
        MERGE (i)-[r:PART_OF]->(s)
        ON CREATE SET r.src_uuid = i.uuid, r.trg_uuid = s.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, i.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, s.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, address=address, subnet_range=subnet_range, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked IP {address} PART_OF Subnet {subnet_range}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create IP PART_OF Subnet: {e}")
            return False

    # 15. Subnet PART_OF IP
    def create_subnet_part_of_ip(self, subnet_range: str, address: str) -> bool:
        """Create PART_OF relationship: Subnet -> IP"""
        query = """
        MATCH (s:Subnet {range: $subnet_range})
        MATCH (i:IP {address: $address})
        MERGE (s)-[r:PART_OF]->(i)
        ON CREATE SET r.src_uuid = s.uuid, r.trg_uuid = i.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, s.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, i.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(query, subnet_range=subnet_range, address=address, timeout=NEO4J_READ_TIMEOUT).consume()
            logger.info(f"Linked Subnet {subnet_range} PART_OF IP {address}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Subnet PART_OF IP: {e}")
            return False

    # 16. Mission FOR OrganizationUnit
    def create_mission_for_organizationunit(self, mission_name: str, orgunit_name: str) -> bool:
        """Create FOR relationship: Mission -> OrganizationUnit"""
        query = """
        MATCH (m:Mission {name: $mission_name})
        MATCH (o:OrganizationUnit {name: $orgunit_name})
        MERGE (m)-[r:FOR]->(o)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, mission_name=mission_name, orgunit_name=orgunit_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Mission {mission_name} FOR OrganizationUnit {orgunit_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Mission FOR OrganizationUnit: {e}")
            return False

    # 17. Mission SUPPORTS Component
    def create_mission_supports_component(self, mission_name: str, component_name: str) -> bool:
        """Create SUPPORTS relationship: Mission -> Component"""
        query = """
        MATCH (m:Mission {name: $mission_name})
        MATCH (c:Component {name: $component_name})
        MERGE (m)-[r:SUPPORTS]->(c)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, mission_name=mission_name, component_name=component_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Mission {mission_name} SUPPORTS Component {component_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Mission SUPPORTS Component: {e}")
            return False

    # 18. Component FROM MissionDependency
    def create_component_from_missiondependency(self, component_name: str, dependency_id: str) -> bool:
        """Create FROM relationship: Component -> MissionDependency"""
        query = """
        MATCH (c:Component {name: $component_name})
        MATCH (md:MissionDependency {dependency_id: $dependency_id})
        MERGE (c)-[r:FROM]->(md)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, component_name=component_name, dependency_id=dependency_id, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Component {component_name} FROM MissionDependency {dependency_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Component FROM MissionDependency: {e}")
            return False

    # 19. Component PROVIDED_BY Host
    def create_component_provided_by_host(self, component_name: str, hostname: str) -> bool:
        """Create PROVIDED_BY relationship: Component -> Host"""
        query = """
        MATCH (c:Component {name: $component_name})
        MATCH (h:Host {hostname: $hostname})
        MERGE (c)-[r:PROVIDED_BY]->(h)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, component_name=component_name, hostname=hostname, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Component {component_name} PROVIDED_BY Host {hostname}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Component PROVIDED_BY Host: {e}")
            return False

    # 20. Component SUPPORTS Mission
    def create_component_supports_mission(self, component_name: str, mission_name: str) -> bool:
        """Create SUPPORTS relationship: Component -> Mission"""
        query = """
        MATCH (c:Component {name: $component_name})
        MATCH (m:Mission {name: $mission_name})
        MERGE (c)-[r:SUPPORTS]->(m)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, component_name=component_name, mission_name=mission_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Component {component_name} SUPPORTS Mission {mission_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Component SUPPORTS Mission: {e}")
            return False

    # 21. Component TO MissionDependency
    def create_component_to_missiondependency(self, component_name: str, dependency_id: str) -> bool:
        """Create TO relationship: Component -> MissionDependency"""
        query = """
        MATCH (c:Component {name: $component_name})
        MATCH (md:MissionDependency {dependency_id: $dependency_id})
        MERGE (c)-[r:TO]->(md)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, component_name=component_name, dependency_id=dependency_id, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Component {component_name} TO MissionDependency {dependency_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Component TO MissionDependency: {e}")
            return False

    # 22. OrganizationUnit FOR Mission
    def create_organizationunit_for_mission(self, orgunit_name: str, mission_name: str) -> bool:
        """Create FOR relationship: OrganizationUnit -> Mission"""
        query = """
        MATCH (o:OrganizationUnit {name: $orgunit_name})
        MATCH (m:Mission {name: $mission_name})
        MERGE (o)-[r:FOR]->(m)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, orgunit_name=orgunit_name, mission_name=mission_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked OrganizationUnit {orgunit_name} FOR Mission {mission_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create OrganizationUnit FOR Mission: {e}")
            return False

    # 23. OrganizationUnit PART_OF OrganizationUnit
    def create_organizationunit_part_of_organizationunit(self, child_orgunit: str, parent_orgunit: str) -> bool:
        """Create PART_OF relationship: OrganizationUnit -> OrganizationUnit"""
        query = """
        MATCH (child:OrganizationUnit {name: $child_orgunit})
        MATCH (parent:OrganizationUnit {name: $parent_orgunit})
        MERGE (child)-[r:PART_OF]->(parent)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, child_orgunit=child_orgunit, parent_orgunit=parent_orgunit, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked OrganizationUnit {child_orgunit} PART_OF OrganizationUnit {parent_orgunit}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create OrganizationUnit PART_OF OrganizationUnit: {e}")
            return False

    # 24. Subnet PART_OF Subnet
    def create_subnet_part_of_subnet(self, child_subnet: str, parent_subnet: str) -> bool:
        """Create PART_OF relationship: Subnet -> Subnet"""
        query = """
        MATCH (child:Subnet {range: $child_subnet})
        MATCH (parent:Subnet {range: $parent_subnet})
        MERGE (child)-[r:PART_OF]->(parent)
        ON CREATE SET r.src_uuid = child.uuid, r.trg_uuid = parent.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.src_uuid = coalesce(r.src_uuid, child.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, parent.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, child_subnet=child_subnet, parent_subnet=parent_subnet, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Subnet {child_subnet} PART_OF Subnet {parent_subnet}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Subnet PART_OF Subnet: {e}")
            return False

    # 25. Subnet PART_OF OrganizationUnit
    def create_subnet_part_of_organizationunit(self, subnet_range: str, orgunit_name: str) -> bool:
        """Create PART_OF relationship: Subnet -> OrganizationUnit"""
        query = """
        MATCH (s:Subnet {range: $subnet_range})
        MATCH (o:OrganizationUnit {name: $orgunit_name})
        MERGE (s)-[r:PART_OF]->(o)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, subnet_range=subnet_range, orgunit_name=orgunit_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Subnet {subnet_range} PART_OF OrganizationUnit {orgunit_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Subnet PART_OF OrganizationUnit: {e}")
            return False

    # 26. MissionDependency TO Component
    def create_missiondependency_to_component(self, dependency_id: str, component_name: str) -> bool:
        """Create TO relationship: MissionDependency -> Component"""
        query = """
        MATCH (md:MissionDependency {dependency_id: $dependency_id})
        MATCH (c:Component {name: $component_name})
        MERGE (md)-[r:TO]->(c)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, dependency_id=dependency_id, component_name=component_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked MissionDependency {dependency_id} TO Component {component_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create MissionDependency TO Component: {e}")
            return False

    # 27. MissionDependency FROM Component
    def create_missiondependency_from_component(self, dependency_id: str, component_name: str) -> bool:
        """Create FROM relationship: MissionDependency -> Component"""
        query = """
        MATCH (md:MissionDependency {dependency_id: $dependency_id})
        MATCH (c:Component {name: $component_name})
        MERGE (md)-[r:FROM]->(c)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, dependency_id=dependency_id, component_name=component_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked MissionDependency {dependency_id} FROM Component {component_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create MissionDependency FROM Component: {e}")
            return False

    # 28. OrganizationUnit PART_OF Subnet
    def create_organizationunit_part_of_subnet(self, orgunit_name: str, subnet_range: str) -> bool:
        """Create PART_OF relationship: OrganizationUnit -> Subnet"""
        query = """
        MATCH (o:OrganizationUnit {name: $orgunit_name})
        MATCH (s:Subnet {range: $subnet_range})
        MERGE (o)-[r:PART_OF]->(s)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, orgunit_name=orgunit_name, subnet_range=subnet_range, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked OrganizationUnit {orgunit_name} PART_OF Subnet {subnet_range}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create OrganizationUnit PART_OF Subnet: {e}")
            return False

    # 29. Node IS_CONNECTED_TO Node (with start/end properties)
    def create_node_is_connected_to_node(
        self, node1_id: str, node2_id: str, start: int = None, end: int = None
    ) -> bool:
        """Create IS_CONNECTED_TO relationship: Node -> Node (with start/end properties)"""
        query = """
        MATCH (n1:Node {node_id: $node1_id})
        MATCH (n2:Node {node_id: $node2_id})
        MERGE (n1)-[r:IS_CONNECTED_TO]->(n2)
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.start = $start,
            r.end = $end
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, node1_id=node1_id, node2_id=node2_id, start=start, end=end, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Node {node1_id} IS_CONNECTED_TO Node {node2_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Node IS_CONNECTED_TO Node: {e}")
            return False

    # 30. NetworkService ON Host (with status property)
    def create_networkservice_on_host(self, port: int, protocol: str, hostname: str, status: str = None) -> bool:
        """Create ON relationship: NetworkService -> Host (with status property)"""
        query = """
        MATCH (ns:NetworkService {port: $port, protocol: $protocol})
        MATCH (h:Host {hostname: $hostname})
        MERGE (ns)-[r:ON]->(h)
        ON CREATE SET r.src_uuid = ns.uuid, r.trg_uuid = h.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.status = $status,
            r.src_uuid = coalesce(r.src_uuid, ns.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, h.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, port=port, protocol=protocol, hostname=hostname, status=status, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked NetworkService {port}/{protocol} ON Host {hostname}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create NetworkService ON Host: {e}")
            return False

    # 31. Host PROVIDED_BY Component
    def create_host_provided_by_component(self, hostname: str, component_name: str) -> bool:
        """Create PROVIDED_BY relationship: Host -> Component"""
        query = """
        MATCH (h:Host {hostname: $hostname})
        MATCH (c:Component {name: $component_name})
        MERGE (h)-[r:PROVIDED_BY]->(c)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, hostname=hostname, component_name=component_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Host {hostname} PROVIDED_BY Component {component_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Host PROVIDED_BY Component: {e}")
            return False

    # 32. Host ON NetworkService (with status property)
    def create_host_on_networkservice(self, hostname: str, port: int, protocol: str, status: str = None) -> bool:
        """Create ON relationship: Host -> NetworkService (with status property)"""
        query = """
        MATCH (h:Host {hostname: $hostname})
        MATCH (ns:NetworkService {port: $port, protocol: $protocol})
        MERGE (h)-[r:ON]->(ns)
        ON CREATE SET r.src_uuid = h.uuid, r.trg_uuid = ns.uuid
        SET r.created_at = datetime(),
            r.updated_at = datetime(),
            r.status = $status,
            r.src_uuid = coalesce(r.src_uuid, h.uuid),
            r.trg_uuid = coalesce(r.trg_uuid, ns.uuid)
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, hostname=hostname, port=port, protocol=protocol, status=status, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Host {hostname} ON NetworkService {port}/{protocol}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Host ON NetworkService: {e}")
            return False

    # 33. Application HAS_IDENTITY Component
    def create_application_has_identity_component(self, app_name: str, component_name: str) -> bool:
        """Create HAS_IDENTITY relationship: Application -> Component"""
        query = """
        MATCH (a:Application {name: $app_name})
        MATCH (c:Component {name: $component_name})
        MERGE (a)-[r:HAS_IDENTITY]->(c)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, app_name=app_name, component_name=component_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Application {app_name} HAS_IDENTITY Component {component_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Application HAS_IDENTITY Component: {e}")
            return False

    # 34. Component HAS_IDENTITY Application
    def create_component_has_identity_application(self, component_name: str, app_name: str) -> bool:
        """Create HAS_IDENTITY relationship: Component -> Application"""
        query = """
        MATCH (c:Component {name: $component_name})
        MATCH (a:Application {name: $app_name})
        MERGE (c)-[r:HAS_IDENTITY]->(a)
        SET r.created_at = datetime(),
            r.updated_at = datetime()
        """
        try:
            with self.driver.session() as session:
                session.run(
                    query, component_name=component_name, app_name=app_name, timeout=NEO4J_READ_TIMEOUT
                ).consume()
            logger.info(f"Linked Component {component_name} HAS_IDENTITY Application {app_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to create Component HAS_IDENTITY Application: {e}")
            return False

    # PR #33 round 12: deleted the 8 vector_string-keyed CVSS edge helpers
    # (create_cve_has_cvss_v2/30/31/40 + create_cvssv*_has_cvssv*_cve) along
    # with the 4 standalone CVSS mergers above. The canonical _merge_cvss_node
    # (called from merge_cve) creates the bidirectional HAS_CVSS_v* edges
    # with stamped src_uuid/trg_uuid; no separate helper needed.

    # ============================================================
    # RESILMESH ALERT/INDICATOR METHODS
    # ============================================================

    def create_alert_node(self, alert_data: dict) -> bool:
        """Create an Alert node from a ResilMesh alert.

        PR #34 round 23: stamps deterministic ``n.uuid`` so Alert nodes
        participate in the cross-environment delta-sync contract.
        """
        try:
            alert_id = alert_data.get("alert_id")
            if not alert_id:
                logger.error("create_alert_node: missing alert_id — cannot MERGE without natural key")
                return False
            source = alert_data.get("source", "unknown")
            zone = _normalise_zone_list(alert_data.get("zone"))  # list, like every other zone property
            timestamp = alert_data.get("timestamp", datetime.now(timezone.utc).isoformat())
            _tags = alert_data.get("tags", [])
            threat = alert_data.get("threat", {})

            indicator = threat.get("indicator")
            indicator_type = threat.get("type", "unknown")
            malware = threat.get("malware")
            cve = threat.get("cve")
            description = threat.get("description", "")
            severity = threat.get("severity", 0)

            # Deterministic uuid — keyed on alert_id (the UNIQUE constraint).
            node_uuid = compute_node_uuid("Alert", {"alert_id": alert_id})

            query = """
            MERGE (a:Alert {alert_id: $alert_id})
            ON CREATE SET a.uuid = $node_uuid, a.edgeguard_managed = true
            ON MATCH SET a.edgeguard_enriched = CASE WHEN a.edgeguard_managed = true THEN a.edgeguard_enriched ELSE true END
            SET a.source = $source,
                a.zone = $zone,
                a.timestamp = $timestamp,
                a.severity = $severity,
                a.description = $description,
                a.indicator = $indicator,
                a.indicator_type = $indicator_type,
                a.malware = $malware,
                a.cve = $cve,
                a.enriched = false,
                a.received_at = coalesce(a.received_at, datetime()),
                a.last_updated = datetime(),
                a.uuid = coalesce(a.uuid, $node_uuid)
            """

            with self.driver.session() as session:
                session.run(
                    query,
                    alert_id=alert_id,
                    source=source,
                    zone=zone,
                    timestamp=timestamp,
                    severity=severity,
                    description=description,
                    indicator=indicator,
                    indicator_type=indicator_type,
                    malware=malware,
                    cve=cve,
                    node_uuid=node_uuid,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()

            logger.info(f"Created/updated Alert node: {alert_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to create Alert node: {e}")
            return False

    def link_alert_to_indicator(self, alert_id: str, indicator_value: str) -> bool:
        """Create INVOLVES relationship between Alert and Indicator.

        PR #34 round 23: stamps r.src_uuid / r.trg_uuid from bound endpoint
        vars (Alert uuid added in round 23; Indicator uuid was already there).
        """
        try:
            query = """
            MATCH (a:Alert {alert_id: $alert_id})
            MATCH (i:Indicator {value: $indicator_value})
            MERGE (a)-[r:INVOLVES]->(i)
            ON CREATE SET r.src_uuid = a.uuid, r.trg_uuid = i.uuid, r.created_at = datetime()
            SET r.updated_at = datetime(),
                r.edgeguard_managed = true,
                r.source = 'resilmesh',
                r.src_uuid = coalesce(r.src_uuid, a.uuid),
                r.trg_uuid = coalesce(r.trg_uuid, i.uuid)
            """

            with self.driver.session() as session:
                session.run(
                    query, alert_id=alert_id, indicator_value=indicator_value, timeout=NEO4J_READ_TIMEOUT
                ).consume()

            logger.info(f"Linked Alert {alert_id} to Indicator {indicator_value}")
            return True

        except Exception as e:
            logger.warning(f"Failed to link Alert to Indicator: {e}")
            return False

    def update_alert_enrichment_status(self, alert_id: str, enrichment_data: dict, latency_ms: float) -> bool:
        """Update an Alert node with enrichment results."""
        try:
            query = """
            MATCH (a:Alert {alert_id: $alert_id})
            SET a.enriched = true,
                a.enrichment_latency_ms = $latency_ms,
                a.enrichment_data = $enrichment_data,
                a.enrichment_timestamp = datetime()
            """
            with self.driver.session() as session:
                session.run(
                    query,
                    alert_id=alert_id,
                    enrichment_data=json.dumps(enrichment_data),
                    latency_ms=latency_ms,
                    timeout=NEO4J_READ_TIMEOUT,
                ).consume()
            logger.info(f"Updated Alert {alert_id} with enrichment data")
            return True
        except Exception as e:
            logger.error(f"Failed to update alert enrichment: {e}")
            return False

    def get_alert_with_enrichment(self, alert_id: str) -> dict:
        """Retrieve an Alert with its enrichment data."""
        query = """
        MATCH (a:Alert {alert_id: $alert_id})
        OPTIONAL MATCH (a)-[:INVOLVES]->(i:Indicator)
        RETURN a, collect(i) as indicators
        """
        try:
            with self.driver.session() as session:
                result = session.run(query, alert_id=alert_id, timeout=NEO4J_READ_TIMEOUT)
                record = result.single()
                if record:
                    alert = dict(record["a"]._properties)
                    alert["indicators"] = [dict(i._properties) for i in record["indicators"] if i]
                    return alert
                return None
        except Exception as e:
            logger.error(f"Error getting alert: {e}")
            return None

    def create_indicator_from_alert(self, indicator_value, indicator_type, zone, alert_data=None, zones=None):
        """Create an Indicator node from a ResilMesh alert."""
        now = datetime.now(timezone.utc).isoformat()

        # Post-#126 hardening: resolve (type, value) through the SAME
        # canonicalization layer every other entrypoint uses
        # (ioc_normalize wraps the sync's TYPE_MAPPING vocabulary) instead
        # of a private local map. The old map here was the last unguarded
        # copy of the type vocabulary and had ALREADY drifted: it kept
        # sha256/md5 as distinct graph types (the sync collapses both to
        # "hash") and blanket-mapped ip→ipv4 (IPv6 alerts got the wrong
        # type) — since the Indicator MERGE key is (indicator_type, value),
        # any caller bypassing alert_processor's pre-resolution MERGEd a
        # duplicate node beside the sync-written one. alert_processor
        # already pre-canonicalizes, so this is idempotent on that path.
        normalized_type, normalized_value = canonicalize_lookup(indicator_type, indicator_value)
        if not normalized_value:
            # Same contract as the read paths: "" means no usable merge key
            # (empty / whitespace / zero-width / bare defang token). Never
            # MERGE an empty-key Indicator node.
            logger.warning(
                f"create_indicator_from_alert: no usable merge key after canonicalization "
                f"(type={indicator_type!r}) — skipping Indicator MERGE"
            )
            return False
        # Bugbot (PR #130): a blank/"unknown" type whose value is NOT
        # shape-inferable resolves to None — and a null MERGE-key property
        # raises in Neo4j, silently dropping the indicator. Coalesce to the
        # graph's "unknown" sentinel: the exact key the sync stores for
        # un-typeable values (TYPE_MAPPING "text" → "unknown") and the same
        # coalesce alert_processor applies (`resolved_type or "unknown"`),
        # so the alert path keys the node sync data already uses.
        normalized_type = normalized_type or "unknown"

        # One validated zone list for the whole alert (Bugbot on #147): the Indicator must carry
        # the same zones as the Alert node it is INVOLVED in, or zone-filtered reads see one side only.
        zone_array = _normalise_zone_list(zones if zones else zone)

        data = {
            "indicator_type": normalized_type,
            "value": normalized_value,
            "tag": f"{zone_array[0]}_{normalized_type}",
            "zone": zone_array,
            # 2026-10 audit: every EdgeGuard node carries `tlp` (acceptance check `tlp_on_every_node`);
            # an alert states no TLP, so the deployment default applies.
            "tlp": _alert_default_tlp(),
            # PR (S5) (bugbot 6543da4 LOW): dropped the stale
            # ``"first_seen": now`` key — the Cypher no longer references
            # ``$first_seen`` (the legacy node field write was removed
            # in the Bug Hunter v2 #1 fix earlier in this PR). Neo4j
            # silently ignored the extra parameter but keeping the dead
            # key was confusing dead code that contradicted the
            # architecture's "node carries only DB-local timestamps
            # set server-side via datetime()" contract.
            "last_updated": now,
            "source": ["resilmesh"],
            "confidence_score": 0.8 if alert_data else 0.5,
        }

        # PR #34 round 18: dropped n.original_source SET — Neo4j property had
        # zero readers (see neo4j_client.py:606 deletion comment).
        # PR #34 round 24: zone accumulation applies specifics-override-global
        # rule on write.
        _zone_clause_i = _zone_override_global_clause("i", "$zone")
        # PR (S5) (Bug Hunter v2 #1 HIGH): the alert-path
        # Indicator merge previously wrote ``i.first_seen = datetime()``
        # to the node — bypassing the architecture's "node carries
        # only DB-local timestamps" contract. Worse, the STIX exporter's
        # back-compat fallback chain READ ``i.first_seen`` BEFORE
        # ``i.first_imported_at`` so the polluted alert-stamp beat the
        # canonical sync time, masking the new edge-based architecture
        # for any indicator that arrived via an alert. Fixed: write
        # only ``i.first_imported_at`` (ON CREATE SET, never overwritten)
        # and ``i.last_updated`` (= datetime() every MERGE).
        # 2026-10-16 (indicator aging): the alert keeps the highest confidence a source gave
        # (``source_confidence``) and applies the one aging rule. It records no report: an alert
        # does not advance ``last_reported_at`` (its time and whether it is independent evidence,
        # rather than a match of a list EdgeGuard exported to Wazuh, are to be designed with the
        # ResilMesh alert integration; no subscriber is deployed), so a node it creates ages from
        # ``first_imported_at`` and an existing node keeps its basis.
        query = f"""
        MERGE (i:Indicator {{indicator_type: $indicator_type, value: $value}})
        ON CREATE SET i.first_imported_at = datetime(), i.edgeguard_managed = true
        ON MATCH SET i.edgeguard_enriched = CASE WHEN i.edgeguard_managed = true THEN i.edgeguard_enriched ELSE true END
        SET i.last_updated = datetime(),
            i.source = {_dedup_concat_clause("i.source", "$source")},
            {source_confidence_item("i", "$confidence_score")},
            {_zone_clause_i},
            i.tags = {_dedup_concat_clause("i.tags", "['resilmesh']")},
            i.tlp = coalesce(i.tlp, $tlp)
        """
        # 2026-10-16: the aging rule, in a second statement of the same transaction. In the statement
        # above the planner reads the node's basis (``last_reported_at``, ``first_imported_at``) with
        # the MERGE, before the SET takes the node's write lock (EXPLAIN: CacheProperties under the
        # Merge), so the rule could miss a write committed in between. The second statement reads the
        # node after that SET, under the write lock this transaction holds until it commits.
        aging_query = f"""
        MATCH (i:Indicator {{indicator_type: $indicator_type, value: $value}})
        {aging_set_clause("i")}
        """

        def _write(statement: str) -> None:
            with self.driver.session() as session:
                with session.begin_transaction(timeout=float(NEO4J_READ_TIMEOUT)) as tx:
                    tx.run(statement, **data).consume()
                    tx.run(aging_query, indicator_type=normalized_type, value=normalized_value).consume()
                    tx.commit()

        try:
            _write(query)
            logger.info(f"Created/updated indicator: {indicator_value} ({normalized_type})")
            return True
        except Exception:
            # PR (S5) (Bug Hunter v3 #3 MED): fallback Cypher
            # now uses server-side ``datetime()`` for ``i.last_updated``
            # — same as the primary query — instead of the Python-side
            # ``$last_updated`` parameter. Mixing two "now" semantics
            # (server clock + Python clock) introduced clock-drift risk.
            # ``i.last_updated`` is a DB-local fact; the server should
            # be the single source of truth for it.
            # 2026-10-16: followed by the same aging statement as the primary query, in the same
            # transaction (the rule itself needs no APOC).
            fallback_query = f"""
            MERGE (i:Indicator {{indicator_type: $indicator_type, value: $value}})
            ON CREATE SET i.first_imported_at = datetime(), i.edgeguard_managed = true
            ON MATCH SET i.edgeguard_enriched = CASE WHEN i.edgeguard_managed = true THEN i.edgeguard_enriched ELSE true END
            SET i.last_updated = datetime(),
                {source_confidence_item("i", "$confidence_score")},
                {_zone_clause_i},
                i.tlp = coalesce(i.tlp, $tlp)
            """
            try:
                _write(fallback_query)
                return True
            except Exception as e2:
                logger.error(f"Failed to create indicator: {e2}")
                return False

    def process_complete_resilmesh_alert(self, alert_data: dict) -> dict:
        """Process a complete ResilMesh alert, creating all nodes and relationships."""
        result = {
            "alert_id": alert_data.get("alert_id"),
            "created_nodes": [],
            "created_relationships": [],
            "errors": [],
        }

        try:
            alert_id = alert_data.get("alert_id")
            zone = alert_data.get("zone", "global")
            tags = alert_data.get("tags", [])
            threat = alert_data.get("threat", {})

            # 1. Create Alert node
            if self.create_alert_node(alert_data):
                result["created_nodes"].append(f"Alert:{alert_id}")

            # 2. Create Indicator
            indicator = threat.get("indicator")
            indicator_type = threat.get("type", "unknown")
            if indicator:
                zones = tags if tags else [zone]
                self.create_indicator_from_alert(
                    indicator_value=indicator,
                    indicator_type=indicator_type,
                    zone=zone,
                    alert_data=alert_data,
                    zones=zones,
                )
                result["created_nodes"].append(f"Indicator:{indicator}")
                self.link_alert_to_indicator(alert_id, indicator)

            logger.info(f"Complete ResilMesh alert processing finished for {alert_id}")

        except Exception as e:
            logger.error(f"Error processing complete alert: {e}")
            result["errors"].append(str(e))

        return result

    # ============================================================
    # STUB METHODS FOR TEST COMPATIBILITY
    # ============================================================

    def get_enrichment_chain(self, indicator_value: str) -> Optional[Dict]:
        """Stub for get_enrichment_chain - returns sample data for testing."""
        return {"indicator": {"value": indicator_value}, "malware": [], "resolved_ips": [], "targeted_hosts": []}


def test_connection():
    """Test Neo4j connection with health check."""
    client = Neo4jClient()

    if client.connect():
        # Run health check
        health = client.health_check()
        print(f"\nHealth Check: {health}")

        # Test operations
        client.create_constraints()
        client.create_indexes()
        client.ensure_sources()

        stats = client.get_stats()
        print(f"\nNeo4j Stats: {stats}")

        client.close()
        return True

    return False


# --------------------------------------------------------------------------- #
# Periodic list-size scrape (Prometheus instrumentation for Phase-3 sizing)
# --------------------------------------------------------------------------- #
def scrape_list_dedup_sizes(client: "Neo4jClient", *, sample_size: int = 200) -> int:
    """Sample list-size distribution on dedup-accumulator properties and
    record observations to ``NEO4J_LIST_DEDUP_SIZE``.

    Why this exists:
        ``_dedup_concat_clause`` and ``_dedup_concat_optional_clause`` are
        the chokepoint for every list-accumulator SET in the codebase.
        Phase 3 of the apoc.coll.toSet → native-Cypher migration plan
        flips those helpers' internals — and the safe replacement
        depends on the live distribution of list sizes (the prod-readiness
        audit measured ``reduce()`` at 120× regression at n=500). This
        helper exposes that distribution as a Prometheus histogram so we
        can decide *before* shipping Phase 3 whether the cheap O(n)
        ``CASE WHEN $x IN coalesce(...)`` form is sufficient or whether
        we need the O(n log n) ``UNWIND … collect(DISTINCT)`` subquery
        for the long-tail nodes.

    Sampling strategy:
        Returns the TOP-K largest sizes per (label_or_type, prop) — not
        the median. The Phase-3 sizing decision is governed by the
        worst-case, not the average; sampling the head of the
        distribution is the right shape for that decision.

    Cardinality:
        7 (label_or_type, prop) pairs × ``sample_size`` observations per
        scrape → bounded ≤ 1400 observations per call. Designed to be
        invoked every 5–15 min from a metrics-update task; per-write
        instrumentation would add a round-trip per batch and is not
        worth the cost for distributional data.

    Args:
        client: an open ``Neo4jClient`` (its ``driver`` must be alive).
        sample_size: per-(label, prop) row cap. Defaults to 200.

    Returns:
        Total number of observations recorded (across all targets).
    """
    if not client.driver:
        return 0
    try:
        from metrics_server import record_neo4j_list_dedup_size
    except ImportError:
        logger.debug("scrape_list_dedup_sizes: metrics_server unavailable, no-op")
        return 0

    targets = [
        # Threat-intel node accumulators (the lists that grow with cross-source
        # observation count — most likely to hit the long tail).
        (
            "Indicator",
            "source",
            "MATCH (n:Indicator) WHERE n.source IS NOT NULL RETURN size(n.source) AS sz ORDER BY sz DESC LIMIT $k",
        ),
        (
            "Indicator",
            "tags",
            "MATCH (n:Indicator) WHERE n.tags IS NOT NULL RETURN size(n.tags) AS sz ORDER BY sz DESC LIMIT $k",
        ),
        (
            "Indicator",
            "misp_event_ids",
            "MATCH (n:Indicator) WHERE n.misp_event_ids IS NOT NULL "
            "RETURN size(n.misp_event_ids) AS sz ORDER BY sz DESC LIMIT $k",
        ),
        (
            "Vulnerability",
            "misp_event_ids",
            "MATCH (n:Vulnerability) WHERE n.misp_event_ids IS NOT NULL "
            "RETURN size(n.misp_event_ids) AS sz ORDER BY sz DESC LIMIT $k",
        ),
        # Edge accumulators on the BATCH-RELATIONSHIP edges only — these are
        # the ones produced by create_misp_relationships_batch and they all
        # carry r.sources[] + r.misp_event_ids[] via the canonical
        # _set_clause helper.
        #
        # NOT included: SOURCED_FROM. That edge has only the SCALAR
        # ``r.source = item.source_id`` (singular, not a list) — see
        # ``_upsert_sourced_relationship`` and the SET clauses in
        # ``merge_indicators_batch``. A
        # ``size(r.sources)`` query on SOURCED_FROM would silently return
        # zero observations because the WHERE filter excludes every edge
        # (bugbot LOW on PR #46 caught this — was a copy-paste from the
        # batch-rel template). SOURCED_FROM also carries no other list
        # property, so there is nothing to sample on it.
        (
            "INDICATES",
            "sources",
            "MATCH ()-[r:INDICATES]->() WHERE r.sources IS NOT NULL "
            "RETURN size(r.sources) AS sz ORDER BY sz DESC LIMIT $k",
        ),
        (
            "INDICATES",
            "misp_event_ids",
            "MATCH ()-[r:INDICATES]->() WHERE r.misp_event_ids IS NOT NULL "
            "RETURN size(r.misp_event_ids) AS sz ORDER BY sz DESC LIMIT $k",
        ),
    ]

    observed = 0
    try:
        with client.driver.session() as session:
            for label_or_type, prop, query in targets:
                try:
                    result = session.run(query, k=sample_size, timeout=NEO4J_READ_TIMEOUT)
                    for row in result:
                        sz = row.get("sz") if hasattr(row, "get") else row["sz"]
                        if isinstance(sz, int):
                            record_neo4j_list_dedup_size(label_or_type, prop, sz)
                            observed += 1
                except Exception as e:
                    logger.warning("scrape_list_dedup_sizes: %s.%s failed: %s", label_or_type, prop, e)
    except Exception as e:
        logger.warning("scrape_list_dedup_sizes: session open failed: %s", e)
        return observed

    logger.info("scrape_list_dedup_sizes: observed %d list-size samples", observed)
    return observed


def _cli_bootstrap_sources() -> bool:
    """PR-N18 (2026-04-22, RUNBOOK drift): run ``ensure_sources()`` as
    a standalone one-shot for on-call use.

    The RUNBOOK's Neo4j-ineffective-batch remediation directs on-call
    to run ``python -m src.neo4j_client --bootstrap-sources`` when the
    Source node is missing. Pre-PR-N18 the CLI had no argparse and
    this invocation silently ran ``test_connection()`` instead — the
    documented command was fabricated.

    This helper provides the real implementation: connect, ensure
    constraints (needed for Source UNIQUE), run ensure_sources, close.
    Returns True on success so the process exits 0 for the operator.
    """
    client = Neo4jClient()
    if not client.connect():
        logger.error("[BOOTSTRAP-SOURCES] failed: could not connect to Neo4j")
        return False
    try:
        # Constraints first — Source UNIQUE on source_id is required
        # before ensure_sources can be safely idempotent.
        client.create_constraints()
        client.create_indexes()
        client.ensure_sources()
        logger.info("[BOOTSTRAP-SOURCES] ensure_sources() completed")
        return True
    finally:
        client.close()


if __name__ == "__main__":
    import argparse

    # Configure logging for standalone execution
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")

    parser = argparse.ArgumentParser(
        description="EdgeGuard Neo4j client — standalone utility commands. "
        "Default (no flags): run a connection health check. "
        "For scripted use, prefer the Python API.",
    )
    parser.add_argument(
        "--bootstrap-sources",
        action="store_true",
        help="Run ensure_sources() + create_constraints() + create_indexes() "
        "as a one-shot. Use when docs/RUNBOOK.md § Neo4j ineffective-batch "
        "indicates missing Source node.",
    )
    args = parser.parse_args()

    if args.bootstrap_sources:
        success = _cli_bootstrap_sources()
    else:
        success = test_connection()
    sys.exit(0 if success else 1)
