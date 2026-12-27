"""
EdgeGuard — Baseline Clean (destructive)
=========================================

Single source of truth for the 3-step "clean slate" used by:

  - new ``edgeguard fresh-baseline`` operator command in ``src/edgeguard.py``
  - new ``baseline_clean`` Airflow task in ``dags/edgeguard_pipeline.py``
    (gated on ``dag_run.conf={"fresh_baseline": true}``)

Wipe order: checkpoints → Neo4j graph → MISP EdgeGuard events. Each step is
**all-or-nothing** — if any step fails, the function raises
:class:`BaselineCleanError` and downstream collectors MUST NOT run. The
in-line wipe of the in-process fresh baseline of run_pipeline.py (retired
2026-11-02) logged warnings on failures and continued, leaving operators with a half-cleaned state that
was harder to debug than a clean failure (audit Prod Readiness HIGH).

After the wipe the helper settles briefly (configurable; default 5s) and
runs a verification poll that re-counts everything until all three
datastores read zero or a configurable timeout elapses. If verify fails,
the helper raises — collectors still don't run.

This module is the chokepoint where the audit's "informed consent" UX
gets its data: the pre-wipe counts returned by :func:`probe_baseline_state`
are what the CLI wrapper renders in its blast-radius display.

Why probes are inline (not in their own module)
-----------------------------------------------
PR #47 (closed) tried to extract these probes into ``src/datastore_probes.py``
as an independent module. Devil's Advocate flagged that as premature
abstraction (the probes had no consumers in production until PR-C
needed them). The probes live HERE, inside the only module that calls
them, until a second consumer materializes — at which point we extract
into a shared module on demand.
"""

from __future__ import annotations

import logging
import os
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Result types — structured outcomes for callers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class BaselineState:
    """Snapshot of the three baseline-relevant datastores.

    All counts are 0 if the underlying probe failed; check ``ok_*`` flags
    to disambiguate "datastore is empty" from "probe could not run".
    Used by:
      - the CLI wrapper to render the blast-radius display before asking
        for typed confirmation
      - the post-clean verify loop to assert all zeros
      - operators reading log lines emitted by ``log_state``
    """

    neo4j_count: int = 0
    # Every node in the database — ``reset_baseline_data`` deletes only EdgeGuard-managed nodes unless ``wipe_scope="all"``, so this is
    # the real blast radius on a database shared with ResilMesh (2026-10).
    neo4j_total_count: int = 0
    # True only when the all-nodes count was read (2026-12-03). The backup gate skips under ``wipe_scope="all"``
    # only on a readable total of 0 (``clean_install_skips_backup_gate``); False by default, so fail-closed.
    neo4j_total_ok: bool = False
    neo4j_breakdown: tuple[tuple[str, int], ...] = field(default_factory=tuple)
    neo4j_ok: bool = False
    neo4j_error: Optional[str] = None

    misp_count: int = 0
    misp_ok: bool = False
    misp_error: Optional[str] = None

    checkpoint_count: int = 0
    checkpoint_ok: bool = False
    checkpoint_error: Optional[str] = None

    @property
    def all_reachable(self) -> bool:
        """True iff all three probes succeeded (regardless of count)."""
        return self.neo4j_ok and self.misp_ok and self.checkpoint_ok

    @property
    def all_zero(self) -> bool:
        """True iff all three datastores are reachable AND empty.
        Used by the post-clean verify loop as the success condition.
        """
        return self.all_reachable and self.neo4j_count == 0 and self.misp_count == 0 and self.checkpoint_count == 0

    def render_summary(self) -> str:
        """Multi-line human-readable summary, suitable for log output.

        Example::

            Neo4j EdgeGuard nodes:        347,197   ✓
                top labels: Indicator=281K, Vulnerability=38K, CVE=22K
            MISP EdgeGuard events:          8,247   ✓
            Checkpoint entries:                12   ✓
        """
        lines = []
        # Neo4j
        if self.neo4j_ok:
            lines.append(f"  Neo4j EdgeGuard nodes:        {self.neo4j_count:>12,}   ✓")
            if not self.neo4j_total_ok:
                # 2026-12-03: say so — under the wipe scope 'all' an omitted line would hide the partner nodes.
                lines.append(
                    f"  Neo4j nodes in total:         {'unreadable':>12}   "
                    "(nodes not created by EdgeGuard not counted — kept unless the wipe scope is 'all')"
                )
            elif self.neo4j_total_count != self.neo4j_count:
                other = self.neo4j_total_count - self.neo4j_count
                lines.append(
                    f"  Neo4j nodes in total:         {self.neo4j_total_count:>12,}   "
                    f"({other:,} not created by EdgeGuard — kept unless the wipe scope is 'all')"
                )
            if self.neo4j_breakdown:
                top5 = ", ".join(f"{lbl}={cnt:,}" for lbl, cnt in self.neo4j_breakdown[:5])
                lines.append(f"      top labels: {top5}")
        else:
            lines.append(f"  Neo4j EdgeGuard nodes:        unreachable: {self.neo4j_error}")
        # MISP
        if self.misp_ok:
            lines.append(f"  MISP EdgeGuard events:        {self.misp_count:>12,}   ✓")
        else:
            lines.append(f"  MISP EdgeGuard events:        unreachable: {self.misp_error}")
        # Checkpoint
        if self.checkpoint_ok:
            lines.append(f"  Checkpoint entries:           {self.checkpoint_count:>12,}   ✓")
        else:
            lines.append(f"  Checkpoint entries:           unreachable: {self.checkpoint_error}")
        return "\n".join(lines)


@dataclass(frozen=True)
class CleanResult:
    """Outcome of a successful :func:`reset_baseline_data` call.

    On failure the helper raises ``BaselineCleanError`` instead — callers
    only see this dataclass on the all-clean path. ``before`` is the
    pre-wipe snapshot (what the probes saw); ``after`` is the post-verify
    snapshot (always all-zeros if we reach this point).

    ``neo4j_nodes_deleted`` and ``misp_events_deleted`` (2026-11-02) are what
    the wipe itself reported: the nodes the Neo4j clear deleted (every node
    under ``wipe_scope="all"``, the EdgeGuard-managed ones otherwise) and the
    events ``_wipe_misp_events`` deleted. ``None`` when not reported (a result
    built without them). ``deleted_summary`` renders them for the
    ``BASELINE_CLEAN`` line of the DAG task and the CLI.
    """

    before: BaselineState
    after: BaselineState
    duration_seconds: float
    verify_attempts: int
    neo4j_nodes_deleted: Optional[int] = None
    misp_events_deleted: Optional[int] = None

    def deleted_summary(self) -> str:
        """``deleted <N> Neo4j nodes, <M> MISP events, <K> checkpoint entries (<s>s)``, from what the wipe
        reported (``unknown`` for a count it did not report); the checkpoint entries are the pre-wipe
        count, since the checkpoint wipe clears every entry."""

        def _count(value: Optional[int]) -> str:
            return "unknown" if value is None else str(value)

        return (
            f"deleted {_count(self.neo4j_nodes_deleted)} Neo4j nodes, {_count(self.misp_events_deleted)} MISP events, "
            f"{self.before.checkpoint_count} checkpoint entries ({self.duration_seconds:.1f}s)"
        )


class BaselineCleanError(RuntimeError):
    """Raised when any step of the baseline clean failed.

    Carries the partial state observed at failure time so callers (the
    CLI wrapper, the DAG task) can render a useful error message and
    decide whether the partial-clean is recoverable. The pipeline MUST
    NOT continue to collectors after this is raised.
    """

    def __init__(self, message: str, *, partial_state: Optional[BaselineState] = None):
        super().__init__(message)
        self.partial_state = partial_state


# --------------------------------------------------------------------------- #
# Backup-timestamp gate — shared by the CLI wrapper AND the DAG wipe path
# --------------------------------------------------------------------------- #


def check_recent_backup_timestamp() -> Optional[str]:
    """Verify ``EDGEGUARD_LAST_BACKUP_AT`` is set and within the freshness
    window (default 240h / 10 days, override via
    ``EDGEGUARD_BACKUP_MAX_AGE_HOURS``). See ``docs/BACKUP.md`` for the
    rationale on the 240h default (operator cadence vs strict-RPO).

    Returns:
        ``None`` if the gate passes (operator has a recent backup);
        a human-readable error message string if the gate fails.

    PR-F2 audit fix (Devil's Advocate #1 + Prod Readiness BLOCK 1.1,
    post-PR-C-merge): refuse to run ``edgeguard fresh-baseline`` against
    production data unless a recent backup is recorded.

    Moved here from ``src/edgeguard.py`` (2026-06) so the destructive DAG
    task ``_baseline_clean`` can enforce the same gate — previously an
    Airflow UI/API trigger with ``{"fresh_baseline": true}`` bypassed the
    gate entirely because it only ran in the CLI wrapper. ``edgeguard.py``
    keeps a thin delegating wrapper for backward compatibility.

    Accepted timestamp formats:
      - ISO 8601 ``YYYY-MM-DDTHH:MM:SSZ`` (recommended; UTC)
      - ISO 8601 with ``+HH:MM`` timezone offset
      - Unix epoch (integer seconds; treated as UTC)
    """
    from datetime import datetime, timezone

    raw = os.getenv("EDGEGUARD_LAST_BACKUP_AT", "").strip()
    if not raw:
        return (
            "EDGEGUARD_LAST_BACKUP_AT is not set in the environment.\n"
            "This must be set to the ISO timestamp (UTC) of your most recent\n"
            "Neo4j + MISP backup before fresh-baseline will proceed."
        )

    # Try ISO 8601 first (the documented format)
    parsed: Optional[datetime] = None
    try:
        # Accept "Z" suffix as +00:00 alias (per ISO 8601-1:2019)
        normalized = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        # Fall back to unix epoch (integer seconds)
        try:
            parsed = datetime.fromtimestamp(int(raw), tz=timezone.utc)
        except (ValueError, OSError):
            return (
                f"EDGEGUARD_LAST_BACKUP_AT={raw!r} is not parseable.\n"
                "Expected ISO 8601 (e.g. ``2026-04-19T14:30:00Z``) or unix epoch seconds.\n"
                'Set with: ``echo "EDGEGUARD_LAST_BACKUP_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> .env``'
            )

    # Naive datetime → assume UTC (operators may forget the trailing Z)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    # Default freshness window: 240h = 10 days. Operators can tighten via
    # ``EDGEGUARD_BACKUP_MAX_AGE_HOURS`` env var (e.g. 24h for strict-RPO
    # production). 240h reflects the typical operator cadence: take a
    # backup once per ~10 days during which fresh-baseline can be
    # re-triggered freely without re-backing-up. See docs/BACKUP.md for
    # the operator workflow + RPO trade-off discussion.
    try:
        max_age_hours = float(os.getenv("EDGEGUARD_BACKUP_MAX_AGE_HOURS", "240"))
    except (ValueError, TypeError):
        max_age_hours = 240.0

    age = datetime.now(timezone.utc) - parsed
    age_hours = age.total_seconds() / 3600.0

    if age_hours < 0:
        return (
            f"EDGEGUARD_LAST_BACKUP_AT={raw!r} is in the future "
            f"(by {-age_hours:.1f}h). Check your system clock or the env var value."
        )
    if age_hours > max_age_hours:
        return (
            f"EDGEGUARD_LAST_BACKUP_AT={raw!r} is {age_hours:.1f}h old "
            f"(max allowed: {max_age_hours:.1f}h via EDGEGUARD_BACKUP_MAX_AGE_HOURS, "
            f"default 240h = 10 days).\n"
            "Take a fresh backup and update the env var before proceeding."
        )

    # Gate passes — log the freshness state so operators can see WHY the
    # gate accepted (and how much window is left before the next backup
    # is required). Also helps debug "I just took a backup but the gate
    # is rejecting" → the parsed/now math is exposed.
    remaining_hours = max_age_hours - age_hours
    logger.info(
        "Backup-timestamp gate passed: backup is %.1fh old "
        "(max %.1fh via EDGEGUARD_BACKUP_MAX_AGE_HOURS; %.1fh remaining "
        "before next backup required).",
        age_hours,
        max_age_hours,
        remaining_hours,
    )
    return None


def clean_install_skips_backup_gate(state: BaselineState, wipe_scope: str) -> bool:
    """The clean-install rule of the backup gate, shared by ``edgeguard fresh-baseline`` and the DAG's
    ``_enforce_dag_backup_gate`` (2026-12-03).

    True when the wipe of ``wipe_scope`` has nothing to lose, so ``EDGEGUARD_LAST_BACKUP_AT`` is not
    required: every probe succeeded, Neo4j holds no EdgeGuard-managed node and MISP no EdgeGuard event.
    The checkpoint count is not considered (cursor state, not data). Under ``wipe_scope="all"`` the wipe
    deletes every node (``clear_all``), so the whole database must also be empty: the all-nodes count was
    read (``neo4j_total_ok``) and is 0. A database that holds only nodes of other producers (ResilMesh) is
    not a clean install there, and an unreadable total does not skip (fail-closed). Any other scope is
    treated as ``"edgeguard"``.
    """
    if not (state.neo4j_ok and state.misp_ok and state.checkpoint_ok):
        return False
    if state.neo4j_count != 0 or state.misp_count != 0:
        return False
    if str(wipe_scope or "").strip().lower() == WIPE_SCOPE_ALL:
        return state.neo4j_total_ok and state.neo4j_total_count == 0
    return True


# --------------------------------------------------------------------------- #
# Probes — inline (no separate module; see header rationale)
# --------------------------------------------------------------------------- #


_NEO4J_TOTAL_COUNT_QUERY = """
MATCH (n) WHERE n.edgeguard_managed = true
RETURN count(n) AS cnt
"""

_NEO4J_ALL_NODES_COUNT_QUERY = """
MATCH (n)
RETURN count(n) AS cnt
"""

_NEO4J_BREAKDOWN_QUERY = """
MATCH (n) WHERE n.edgeguard_managed = true
RETURN labels(n)[0] AS label, count(n) AS cnt
ORDER BY cnt DESC
LIMIT 10
"""


def _count_from_rows(rows: Any) -> tuple[int, Optional[str]]:
    """The ``cnt`` of a COUNT query's result as ``(count, error)``.

    A COUNT query always returns exactly one row, 0 on an empty database. No row means the read
    failed: ``Neo4jClient.run`` returns ``[]`` for a terminal error (``DatabaseError``,
    ``CypherSyntaxError``) and without a driver. A row without an integer ``cnt`` is unreadable too.
    Both are errors, not 0 (2026-12-03: an empty result read as 0 let the backup gate skip).
    """
    if not rows:
        return 0, "count query returned no row"
    cnt = rows[0].get("cnt") if isinstance(rows[0], dict) else None
    if isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 0:
        return 0, "count query returned no readable count"
    return cnt, None


def _probe_neo4j(client: Any) -> tuple[int, tuple[tuple[str, int], ...], Optional[str]]:
    """Probe Neo4j for EdgeGuard node count + top-10 label breakdown.

    Returns ``(count, breakdown, error)``. ``error`` is None on success;
    ``count`` is 0 sentinel on failure (callers must check ``error``).
    A count query without a row, or without a readable count, is a failure
    (``_count_from_rows``); an empty database still returns one row with 0.
    """
    try:
        rows = client.run(_NEO4J_TOTAL_COUNT_QUERY)
        total, count_err = _count_from_rows(rows)
        if count_err is not None:
            return 0, (), count_err
        br_rows = client.run(_NEO4J_BREAKDOWN_QUERY)
        breakdown = tuple((str(r.get("label") or "<unknown>"), int(r.get("cnt") or 0)) for r in (br_rows or []))
        return total, breakdown, None
    except Exception as e:
        logger.debug("probe_neo4j failed", exc_info=True)
        return 0, (), f"{type(e).__name__}: {str(e)[:160]}"


def _probe_neo4j_total(client: Any) -> tuple[int, Optional[str]]:
    """Every node in the database (the ``clear_all`` wipe scope) as ``(count, error)``.

    ``error`` is None on success; ``count`` is 0 on failure, so callers must check ``error``
    (2026-12-03: the backup gate must tell an empty database from an unreadable count). A result
    without a row, or without a readable count, is a failure (``_count_from_rows``).
    """
    try:
        return _count_from_rows(client.run(_NEO4J_ALL_NODES_COUNT_QUERY))
    except Exception as e:
        logger.debug("probe_neo4j_total failed", exc_info=True)
        return 0, f"{type(e).__name__}: {str(e)[:160]}"


def _probe_misp(misp_url: str, misp_api_key: str, ssl_verify: bool) -> tuple[int, Optional[str]]:
    """Probe MISP for EdgeGuard-tagged event count via /events/index.

    Returns ``(count, error)``. PAGINATED — walks the pages
    with ``searchall=EdgeGuard&limit=500`` until exhausted (capped at 50 rounds
    = 25K events), counting each event id once (2026-11-02: a MISP that ignores
    the query-string paging answers the whole listing on every page). The
    post-clean verify-poll relies on this returning the TRUE count, not just
    the first page; without pagination, a MISP holding >page-size EdgeGuard
    events would let verify succeed even though stale events remain past
    page 1 (PR #50).

    Server-side ``searchall=EdgeGuard`` filters MISP-side so we don't
    paginate the entire MISP event corpus on the verify path. Client-side
    ``info`` substring filter still applies (defense-in-depth: the
    server filter is best-effort across info/tags/attrs/comments).
    """
    if not misp_api_key:
        return 0, "MISP_API_KEY env var not set"
    try:
        import requests as _req
        import urllib3
    except ImportError as e:
        return 0, f"{type(e).__name__}: {e}"

    sess = _req.Session()
    sess.headers.update({"Authorization": misp_api_key, "Accept": "application/json"})

    # PR-C v2 audit fix (Red Team H1, comprehensive 7-agent audit): disable
    # automatic redirect-following on the MISP probe session. ``requests``
    # follows 3xx by default and PRESERVES the Authorization header — a
    # compromised MISP host or a hijacked DNS for ``MISP_URL`` could return
    # ``302 → http://attacker/...`` and we'd happily ship the API key in
    # the follow-up GET. With ``max_redirects=0``, any 3xx becomes a
    # ``TooManyRedirects`` exception that we surface as an error.
    sess.max_redirects = 0

    # Bugbot HIGH on PR-C commit 890d61a: apply the MISP Host-header
    # transform. When MISP_URL points at a Docker DNS name (e.g.
    # ``https://misp_misp_1:443``) but Apache's ServerName / SNI cert is
    # different (commonly ``localhost`` or ``misp.local``), MISP returns
    # a 302 redirect to the canonical hostname — the verify loop then
    # sees status 302, treats it as failure, and the post-clean verify
    # never reaches all-zero. ``apply_misp_http_host_header`` reads
    # ``EDGEGUARD_MISP_HTTP_HOST`` and pins ``Host:`` on the session so
    # MISP's vhost matcher hits the right server block. Same pattern as
    # the wipe-events session below.
    try:
        from config import apply_misp_http_host_header

        apply_misp_http_host_header(sess)
    except ImportError:
        # Defensive fallback: read EDGEGUARD_MISP_HTTP_HOST directly.
        # Matches the contract config.py provides (no host-header transform
        # if env var unset).
        host_override = os.getenv("EDGEGUARD_MISP_HTTP_HOST", "").strip()
        if host_override:
            sess.headers["Host"] = host_override

    total_eg_events = 0
    page_size = 500
    max_rounds = 50  # 50 × 500 = 25K events; far above any realistic deployment
    seen_ids: set = set()
    page = 1
    for _ in range(max_rounds):
        try:
            with warnings.catch_warnings():
                if not ssl_verify:
                    warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
                params: dict[str, str | int] = {"searchall": "EdgeGuard", "limit": page_size, "page": page}
                resp = sess.get(
                    f"{misp_url}/events/index",
                    params=params,
                    verify=ssl_verify,
                    timeout=(10, 30),
                    allow_redirects=False,  # Red Team H1 — defense-in-depth
                )
        except Exception as e:
            logger.debug("probe_misp GET failed", exc_info=True)
            return 0, f"{type(e).__name__}: {str(e)[:160]}"

        if resp.status_code != 200:
            return 0, f"MISP returned HTTP {resp.status_code}"

        try:
            body = resp.json()
        except ValueError as e:
            return 0, f"{type(e).__name__}: {e}"

        events: list[Any] = []
        if isinstance(body, list):
            events = body
        elif isinstance(body, dict):
            raw = body.get("response", body.get("Event", []))
            if isinstance(raw, dict):
                events = [raw]
            elif isinstance(raw, list):
                events = raw

        if not events:
            break  # Done — no more events on this page = pagination exhausted.

        # 2026-11-02: each event counts once. MISP 2.5.45 ignores ``limit`` and ``page`` in the query
        # string of ``/events/index`` and answers the whole listing on every page (measured on the
        # hosted MISP 2026-10-16; ``run_misp_to_neo4j._fetch_edgeguard_events_via_requests_index``).
        # The probe added up every page until its 50-round cap: the 730-day baseline of 2026-11-01
        # logged 700 EdgeGuard events before the wipe, which deleted 14 (14 x 50). Rows are now
        # counted once per event id, and the walk stops at a page that brings no new id, or that holds
        # fewer rows than the limit (the last page) or more (the server ignored the limit).
        new_rows = []
        brought_new_id = False
        for row in events:
            event_id = misp_index_row_id(row)
            if event_id is None:
                new_rows.append(row)
            elif event_id not in seen_ids:
                seen_ids.add(event_id)
                new_rows.append(row)
                brought_new_id = True
        if page > 1 and not brought_new_id:
            break

        # Client-side filter: events whose `info` contains "EdgeGuard"
        # (defense-in-depth; server's searchall is best-effort).
        total_eg_events += sum(1 for row in new_rows if "EdgeGuard" in _misp_index_row_info(row))
        if len(events) != page_size:
            break
        page += 1

    return total_eg_events, None


def misp_index_row_id(row: Any) -> Optional[str]:
    """The event id of one ``/events/index`` row, ``row["id"]`` or ``row["Event"]["id"]`` (2026-11-02);
    ``None`` for a row without one."""
    if not isinstance(row, dict):
        return None
    event = row.get("Event")
    value = row.get("id")
    if value is None and isinstance(event, dict):
        value = event.get("id")
    return None if value is None else str(value)


def _misp_index_row_info(row: Any) -> str:
    """The ``info`` of one ``/events/index`` row, ``row["info"]`` or ``row["Event"]["info"]``; ``""`` without one."""
    if not isinstance(row, dict):
        return ""
    event = row.get("Event")
    info = row.get("info") or (event.get("info") if isinstance(event, dict) else "")
    return str(info or "")


def _probe_checkpoint() -> tuple[int, Optional[str]]:
    """Probe checkpoint state — count per-source entries in the JSON file.

    Returns ``(count, error)``. 0 means the file is missing or empty
    (both are valid clean states). The verify loop only needs == 0.
    """
    try:
        from baseline_checkpoint import load_checkpoint
    except ImportError as e:
        return 0, f"{type(e).__name__}: {e}"
    try:
        data = load_checkpoint()
    except Exception as e:
        logger.debug("probe_checkpoint failed", exc_info=True)
        return 0, f"{type(e).__name__}: {str(e)[:160]}"
    if not isinstance(data, dict):
        return 0, f"checkpoint file malformed (type={type(data).__name__})"
    return len(data), None


def probe_baseline_state(client: Any = None) -> BaselineState:
    """Run all three probes and return a :class:`BaselineState` snapshot.

    Used by:
      - The CLI wrapper's preflight (to display blast radius before asking
        for typed confirmation)
      - The pre-wipe log line in :func:`reset_baseline_data`
      - The post-clean verify loop (poll calls this repeatedly)

    Args:
        client: optional already-open ``Neo4jClient``. If None, opens a
            short-lived connection. Reuse a long-lived client when polling
            (every 2s) to avoid driver churn.
    """
    own_client = False
    drv_client = client
    try:
        if drv_client is None:
            from neo4j_client import Neo4jClient, connected

            drv_client = Neo4jClient()
            own_client = True
            if not connected(drv_client):
                # Neo4j unreachable; still probe MISP + checkpoint.
                drv_client = None

        if drv_client is not None:
            n_count, n_breakdown, n_err = _probe_neo4j(drv_client)
        else:
            n_count, n_breakdown, n_err = 0, (), "Cannot connect to Neo4j"

        # MISP config — lazy-import to avoid hard dep when only Neo4j matters
        misp_url = os.getenv("MISP_URL", "https://localhost:8443")
        misp_api_key = os.getenv("MISP_API_KEY", "")
        # The one rule for EDGEGUARD_SSL_VERIFY / SSL_VERIFY (fail-closed); ``tls_verify`` needs no config.
        from tls_verify import edgeguard_ssl_verify_from_env

        ssl_verify = edgeguard_ssl_verify_from_env()
        m_count, m_err = _probe_misp(misp_url, misp_api_key, ssl_verify)

        c_count, c_err = _probe_checkpoint()

        # 2026-12-03: the connection this function opened (``drv_client``), not the caller's argument,
        # which is None for the CLI preflight and the DAG backup gate (the total then read 0 and the
        # blast radius never showed the nodes not created by EdgeGuard).
        if drv_client is not None and n_err is None:
            n_total, n_total_err = _probe_neo4j_total(drv_client)
        else:
            n_total, n_total_err = 0, n_err
        return BaselineState(
            neo4j_count=n_count,
            neo4j_total_count=max(n_total, n_count),
            neo4j_total_ok=n_total_err is None,
            neo4j_breakdown=n_breakdown,
            neo4j_ok=n_err is None,
            neo4j_error=n_err,
            misp_count=m_count,
            misp_ok=m_err is None,
            misp_error=m_err,
            checkpoint_count=c_count,
            checkpoint_ok=c_err is None,
            checkpoint_error=c_err,
        )
    finally:
        if own_client and drv_client is not None:
            try:
                drv_client.close()
            except Exception:
                logger.debug("close on probe-owned Neo4jClient failed", exc_info=True)


# --------------------------------------------------------------------------- #
# Wipe — atomic, fail-fast
# --------------------------------------------------------------------------- #


def _wipe_checkpoints() -> None:
    """Step 1: clear all checkpoint state (baseline AND incremental cursors).

    Uses ``include_incremental=True`` so the "true clean slate" semantics
    promised by docs/AIRFLOW_DAGS.md are honored (operator triggering
    fresh-baseline expects EVERYTHING gone, not just baseline cursors).

    2026-11-02: the OTX retry list (``otx_retry_pulses``) goes with the incremental state, so its gauges
    are set to an empty list here; otherwise they kept the list until the first scheduled OTX run after the
    baseline, and ``EdgeGuardOtxRetryPulsesWaiting`` could fire for a list that no longer exists. A
    metrics failure is logged at DEBUG and never fails the wipe.

    2026-11-07: so do the ``report_pending`` lists of the report sources (``report_records``), on purpose:
    the wipe deletes MISP's events and with them every Event Report, and the baseline that follows pushes
    the records it collects again. Their gauges are set to empty lists here too.

    2026-11-28: and the ``report_not_in_misp`` lists beside them (records MISP will not hold: given up, foreign,
    deleted in MISP): with MISP emptied, every such record can be written again.
    """
    from baseline_checkpoint import clear_checkpoint

    clear_checkpoint(include_incremental=True)
    try:
        from metrics_server import record_otx_retry_list

        record_otx_retry_list(0, 0.0, 0)
    except Exception as exc:
        logger.debug("OTX retry gauges not reset: %s", exc)
    try:
        from metrics_server import record_report_pending
        from report_records import REPORT_SOURCES

        for source in REPORT_SOURCES:
            record_report_pending(source, 0, 0.0, 0)
    except Exception as exc:
        logger.debug("report_pending gauges not reset: %s", exc)


NEO4J_SYNC_STATE_FILENAME = "edgeguard_last_neo4j_sync.json"

# What a Neo4j clear prints when it finds no sync state file: the host it runs on may resolve another state
# directory than the DAG's, so it cannot say that the next scheduled sync runs in full.
NO_SYNC_STATE_FILE_NOTE = (
    "No Neo4j sync state file found at {path}. The next scheduled sync runs in full only if the state "
    "directory of the edgeguard_neo4j_sync DAG holds none either: that directory is EDGEGUARD_STATE_DIR "
    "(default <EDGEGUARD_BASE_DIR or the project root>/state) as the Airflow tasks see it. Check there, "
    "or set the Airflow Variable NEO4J_FULL_SYNC=true"
)


def neo4j_sync_state_file() -> str:
    """Path of the MISP → Neo4j sync state file, resolved as ``dags/edgeguard_pipeline.py::get_state_file``
    resolves it: ``EDGEGUARD_STATE_DIR``, else ``<EDGEGUARD_BASE_DIR or the project root>/state``. Nothing is
    created here."""
    base_dir = os.getenv("EDGEGUARD_BASE_DIR", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    state_dir = os.getenv("EDGEGUARD_STATE_DIR", os.path.join(base_dir, "state"))
    return os.path.join(state_dir, NEO4J_SYNC_STATE_FILENAME)


def reset_neo4j_sync_state() -> bool:
    """Remove the sync state file after a Neo4j clear that MISP did not go with (2026-12-03).

    ``run_neo4j_sync`` runs incrementally while the file exists, and an incremental run reads only what
    changed since the last sync: after ``edgeguard clear neo4j`` or ``scripts/clear_neo4j.py`` the graph got
    back only the last day's changes, and every older record MISP holds stayed missing. Without the file the
    next scheduled sync is a first run, which reads every EdgeGuard event in MISP. Returns ``True`` when a file
    was removed, ``False`` when there was none; an ``OSError`` other than a missing file propagates, so the
    caller can fail.
    """
    try:
        os.remove(neo4j_sync_state_file())
    except FileNotFoundError:
        return False
    return True


# Neo4j wipe scope of the destructive step (2026-10, shared-database contract). On a database
# shared with ResilMesh the default deletes only the nodes EdgeGuard created
# (``edgeguard_managed = true``); ``all`` deletes every node and is an explicit operator choice.
WIPE_SCOPE_EDGEGUARD = "edgeguard"
WIPE_SCOPE_ALL = "all"
VALID_WIPE_SCOPES = frozenset({WIPE_SCOPE_EDGEGUARD, WIPE_SCOPE_ALL})


def _wipe_neo4j(client: Any, scope: str = WIPE_SCOPE_EDGEGUARD, *, label: Optional[str] = None) -> Optional[int]:
    """Step 2: wipe Neo4j graph data. Also the delete of ``scripts/clear_neo4j.py``.

    ``scope="edgeguard"`` (default) calls ``Neo4jClient.clear_edgeguard_managed()`` — only the
    nodes EdgeGuard created, so partner data on a shared database is kept; ``label`` narrows it to
    the EdgeGuard-created nodes of one label. ``scope="all"`` calls ``Neo4jClient.clear_all()`` and
    takes no label. Constraints and indexes are preserved by both, and both write the
    destructive-operations audit line. Caller is responsible for the open connection.

    Returns the nodes the clear deleted (2026-11-02), every attempt of a retried clear included
    (``Neo4jClient.clear_nodes_deleted``); ``None`` for a client that does not count them.
    """
    if scope not in VALID_WIPE_SCOPES:
        raise ValueError(f"wipe scope must be one of {sorted(VALID_WIPE_SCOPES)}, got {scope!r}")
    if label is not None and scope == WIPE_SCOPE_ALL:
        raise ValueError("a label narrows the EdgeGuard-managed wipe only; the 'all' scope deletes every node")
    if not client.driver:
        raise RuntimeError("Neo4jClient is not connected — cannot wipe")
    client.clear_nodes_deleted = 0
    if scope == WIPE_SCOPE_ALL:
        if not client.clear_all():
            raise RuntimeError("Neo4jClient.clear_all() returned False")
    elif not client.clear_edgeguard_managed(label=label):
        raise RuntimeError("Neo4jClient.clear_edgeguard_managed() returned False")
    deleted = getattr(client, "clear_nodes_deleted", None)
    return deleted if isinstance(deleted, int) and not isinstance(deleted, bool) else None


def misp_delete_read_timeout_sec() -> int:
    """Read timeout of one ``DELETE /events/<id>`` in the wipe (default 900 s).

    MISP deletes an event's attributes inside the request: on 2026-10-12 the
    120,556-attribute OTX event of the 2026-09 baseline took longer than the previous
    30 s, MISP finished the delete server-side, and the client-side ``ReadTimeout``
    aborted the wipe with 320 of 329 events left. The NVD event of the same baseline
    holds 131,949 attributes. Override with ``EDGEGUARD_MISP_DELETE_TIMEOUT_SEC``.
    """
    raw = os.environ.get("EDGEGUARD_MISP_DELETE_TIMEOUT_SEC", "").strip()
    try:
        value = int(raw) if raw else 900
    except ValueError:
        logger.warning("EDGEGUARD_MISP_DELETE_TIMEOUT_SEC=%r is not an integer; using 900", raw)
        value = 900
    return value if value > 0 else 900


# The operator clears of MISP (``edgeguard clear misp``, ``scripts/clear_misp.py``; 2026-12-03): index page size
# and the safety cap on the rounds (one index read each). 1,000 rounds of up to 500 events is 500,000 events; the
# writer makes a few events per source and day. The CLI stopped after 20 rounds (10,000 events) and the script read
# one page of 1,000; both reported success with EdgeGuard events left.
MISP_CLEAR_PAGE_SIZE = 500
MISP_CLEAR_MAX_ROUNDS = 1000


@dataclass
class MispEventClear:
    """Outcome of :func:`clear_misp_edgeguard_events`. ``verified`` is true only when the index read answered 200
    every time, every EdgeGuard event it listed was deleted, and the walk ended on an index listing no EdgeGuard
    event left (at the safety cap: a re-read of page 1 that lists none and is not full)."""

    max_rounds: int
    deleted: int = 0
    found: int = 0  # unique event ids the index listed: EdgeGuard's and the skipped ones
    skipped: int = 0  # listed events whose info does not name EdgeGuard (kept)
    http_error: Optional[int] = None  # status of an index read that did not answer 200
    cap_reached: bool = False
    recheck_status: Optional[int] = None  # status of the re-read at the cap
    left: int = 0  # EdgeGuard events the re-read at the cap listed on page 1
    more_may_follow: bool = False  # the re-read's page 1 was full

    @property
    def expected(self) -> int:
        """EdgeGuard events the index listed, each of which had to be deleted."""
        return self.found - self.skipped

    @property
    def failed(self) -> int:
        return self.expected - self.deleted

    @property
    def verified(self) -> bool:
        return self.failure() is None

    def failure(self) -> Optional[str]:
        """Why the clear cannot show that it finished, or ``None`` when it can."""
        if self.http_error is not None:
            return f"MISP returned {self.http_error}: the clear failed on an HTTP error — check API key and MISP status"
        cap = f"Incomplete clear: stopped at the safety cap of {self.max_rounds} rounds after deleting {self.deleted}"
        if self.cap_reached and self.recheck_status != 200:
            return f"{cap} EdgeGuard events, and the index re-read returned HTTP {self.recheck_status}; run the clear again"
        if self.cap_reached and (self.left or self.more_may_follow):
            more = " on the first index page, more may follow" if self.more_may_follow else ""
            return f"{cap} EdgeGuard events; MISP still lists {self.left} EdgeGuard event(s){more}. Run the clear again"
        if self.failed:
            return (
                f"Partial clear: deleted {self.deleted}/{self.expected} EdgeGuard events "
                f"({self.failed} failed){self._skipped_note()}"
            )
        return None

    def summary(self) -> str:
        """The success line of a verified clear."""
        if self.expected == 0:
            return f"No EdgeGuard events found in MISP.{self._skipped_note()}"
        return f"Deleted {self.deleted}/{self.expected} EdgeGuard events from MISP{self._skipped_note()}"

    def _skipped_note(self) -> str:
        return f" ({self.skipped} skipped: info does not name EdgeGuard)" if self.skipped else ""


def misp_index_rows(payload: Any) -> list:
    """The rows of one ``/events/index`` answer: a list, or a dict's ``response`` or ``Event``."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        rows = payload.get("response", payload.get("Event", []))
        return [rows] if isinstance(rows, dict) else list(rows or [])
    return []


def fetch_misp_edgeguard_index(session: Any, misp_url: str, ssl_verify: bool, page: int, page_size: int) -> Any:
    """One page of ``/events/index?searchall=EdgeGuard``. Redirects are not followed: a redirect (an auth
    redirect to the login page) is a status other than 200 here, never a listing."""
    import urllib3

    with warnings.catch_warnings():
        if not ssl_verify:
            warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
        return session.get(
            f"{misp_url}/events/index",
            params={"searchall": "EdgeGuard", "limit": page_size, "page": page},
            verify=ssl_verify,
            timeout=(15, 60),
            allow_redirects=False,
        )


def delete_misp_event(session: Any, misp_url: str, ssl_verify: bool, event_id: str) -> bool:
    """``DELETE /events/<id>``; ``True`` only on HTTP 200. Redirects are not followed: a followed redirect answered
    200 from the login page (an API key without delete rights) and the event, still in MISP, counted as deleted."""
    import urllib3

    with warnings.catch_warnings():
        if not ssl_verify:
            warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
        resp = session.delete(
            f"{misp_url}/events/{event_id}",
            verify=ssl_verify,
            timeout=(15, misp_delete_read_timeout_sec()),
            allow_redirects=False,
        )
    if resp.status_code == 200:
        return True
    redirect = " (a redirect: likely the login page of an API key without delete rights)"
    logger.warning(
        "MISP answered HTTP %s to the delete of event %s%s",
        resp.status_code,
        event_id,
        redirect if 300 <= resp.status_code < 400 else "",
    )
    return False


def clear_misp_edgeguard_events(
    session: Any,
    misp_url: str,
    ssl_verify: bool,
    *,
    delete_event: Optional[Callable[[str], bool]] = None,
    page_size: Optional[int] = None,
    max_rounds: Optional[int] = None,
) -> MispEventClear:
    """Delete every MISP event whose ``info`` names EdgeGuard, paging ``/events/index`` until it lists no
    EdgeGuard event this clear has not handled (2026-12-03).

    The pages before the current one hold only events this clear handled and kept (skipped, or a failed delete),
    which never move. So after a round that deleted events the walk reads the same page again (later events move
    up into it); a full page with nothing deleted moves it to the next page. Each round thus deletes events or
    moves one page on, and the rounds grow linearly with the pages (restarting at page 1 made them grow with the
    square of the kept pages). The walk ends at a page that is empty, or that is not full and had nothing left to
    delete. A clear that reaches the safety cap
    (``MISP_CLEAR_MAX_ROUNDS``) re-reads page 1 and is not verified while it lists an EdgeGuard event or is full.
    ``delete_event`` (default :func:`delete_misp_event`) answers whether one delete succeeded. Exceptions of the
    session propagate; the caller fails on them.
    """
    page_size = page_size or MISP_CLEAR_PAGE_SIZE
    max_rounds = max_rounds or MISP_CLEAR_MAX_ROUNDS
    if delete_event is None:

        def delete_event(event_id: str) -> bool:
            return delete_misp_event(session, misp_url, ssl_verify, event_id)

    result = MispEventClear(max_rounds=max_rounds)
    seen_ids: set[str] = set()
    page = 1
    resp = fetch_misp_edgeguard_index(session, misp_url, ssl_verify, page, page_size)
    complete = False
    for _round in range(max_rounds):
        if resp.status_code != 200:
            result.http_error = resp.status_code
            return result
        events = misp_index_rows(resp.json())
        if not events:
            complete = True
            break
        page_ids = {misp_index_row_id(ev) for ev in events} - {None}
        if not (page_ids - seen_ids):
            if len(events) >= page_size:
                page += 1  # a full page of handled events: the next page may list more
                resp = fetch_misp_edgeguard_index(session, misp_url, ssl_verify, page, page_size)
                continue
            complete = True  # only events this clear already handled remain listed
            break
        deleted_before = result.deleted
        for ev in events:
            eid = misp_index_row_id(ev)
            if not eid or eid in seen_ids:
                continue
            seen_ids.add(eid)
            result.found += 1
            # ``searchall=EdgeGuard`` matches any field, so another system's event on a shared MISP can be listed;
            # only events whose info names EdgeGuard are deleted (the info itself is not logged).
            if "EdgeGuard" not in _misp_index_row_info(ev):
                logger.warning("Skipping MISP event id=%s: its info does not name EdgeGuard (searchall hit)", eid)
                result.skipped += 1
                continue
            if delete_event(eid):
                result.deleted += 1
        if result.deleted == deleted_before:
            # Nothing on this page left the index: every row on it is handled and stays where it is.
            if len(events) < page_size:
                complete = True
                break
            page += 1
        # Otherwise read the same page again: deleted events left the index and later events moved up into it.
        resp = fetch_misp_edgeguard_index(session, misp_url, ssl_verify, page, page_size)

    if not complete:
        result.cap_reached = True
        recheck = fetch_misp_edgeguard_index(session, misp_url, ssl_verify, 1, page_size)
        result.recheck_status = recheck.status_code
        if recheck.status_code == 200:
            rows = misp_index_rows(recheck.json())
            result.left = sum(1 for ev in rows if "EdgeGuard" in _misp_index_row_info(ev))
            result.more_may_follow = len(rows) >= page_size
    return result


def _wipe_misp_events(misp_url: str, misp_api_key: str, ssl_verify: bool, max_pages: int = 20) -> int:
    """Step 3: delete all EdgeGuard-tagged events from MISP.

    Always re-fetches page 1 after each round (deleted events disappear,
    so remaining events shift up). Capped at ``max_pages`` rounds × 500
    events/round = 10K events, which covers any realistic deployment.
    Returns the count actually deleted; raises if the MISP API errors.
    """
    if not misp_api_key:
        raise RuntimeError("MISP_API_KEY env var not set — cannot wipe")
    try:
        import requests as _req
        import urllib3
    except ImportError as e:
        raise RuntimeError(f"requests/urllib3 unavailable: {e}") from e

    try:
        from config import apply_misp_http_host_header
    except ImportError:
        # PR-C v2 audit fix (Bugbot HIGH on commit 951b163): the previous
        # fallback was a no-op ``def apply_misp_http_host_header(session): return``,
        # while the equivalent fallback in ``_probe_misp`` correctly read
        # ``EDGEGUARD_MISP_HTTP_HOST`` and pinned ``Host:`` on the session.
        # That asymmetry meant: in the rare ``config`` ImportError path,
        # the WIPE session lost host-header support and would 302-loop on
        # any deployment with a ServerName mismatch (Docker DNS hostname
        # vs Apache vhost) — exactly the configuration the host-header
        # transform exists to fix. Mirror the probe fallback's contract.
        # The mypy variant-signature check is intentionally suppressed —
        # at runtime both paths are called the same way.
        def apply_misp_http_host_header(session: Any) -> None:  # type: ignore[misc]
            host_override = os.getenv("EDGEGUARD_MISP_HTTP_HOST", "").strip()
            if host_override:
                session.headers["Host"] = host_override

    sess = _req.Session()
    sess.headers.update({"Authorization": misp_api_key, "Accept": "application/json"})

    # PR-C v2 audit fix (Red Team H1): same redirect-disable as the probe
    # session. ``DELETE`` requests following a 302 with the Authorization
    # header attached is the worst case — the API key reaches whatever URL
    # the redirect points at.
    sess.max_redirects = 0

    apply_misp_http_host_header(sess)

    deleted = 0
    saw_302_count = 0  # PR-C v2 audit fix (Bug Hunter B4): see end-of-loop check
    page = 1  # PR-C v3 (Bugbot MED on commit 500b823): see deleted_this_round logic below
    for round_idx in range(max_pages):
        with warnings.catch_warnings():
            if not ssl_verify:
                warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
            params: dict[str, str | int] = {"searchall": "EdgeGuard", "limit": 500, "page": page}
            resp = sess.get(
                f"{misp_url}/events/index",
                params=params,
                verify=ssl_verify,
                timeout=(15, 60),
                allow_redirects=False,  # Red Team H1
            )
        if resp.status_code != 200:
            raise RuntimeError(f"MISP /events/index returned HTTP {resp.status_code} on round {round_idx}")
        try:
            body = resp.json()
        except ValueError as e:
            raise RuntimeError(f"MISP /events/index returned non-JSON: {e}") from e

        events: list[Any] = []
        if isinstance(body, list):
            events = body
        elif isinstance(body, dict):
            raw = body.get("response", body.get("Event", []))
            if isinstance(raw, dict):
                events = [raw]
            elif isinstance(raw, list):
                events = raw

        if not events:
            break  # Done — no more events to delete.

        deleted_this_round = 0
        for ev in events:
            eid = ev.get("id") or ev.get("Event", {}).get("id")
            if not eid:
                continue

            # PR-C v2 audit fix (Bugbot MED on commit 951b163, destructive
            # path correctness): MISP's ``searchall=EdgeGuard`` is a
            # best-effort match across info / tags / attributes / comments
            # AND can return false positives — e.g. an event titled
            # "Discussion of EdgeGuard incident" from a different team
            # would match the searchall but is NOT EdgeGuard-managed.
            # The probe (``_probe_misp`` line 290-293) applies a
            # client-side ``"EdgeGuard" in info`` filter for exactly this
            # reason; the wipe didn't, which meant ``fresh-baseline``
            # could silently delete unrelated MISP events. Apply the same
            # filter here so the wipe is conservative.
            event_info = str(ev.get("info", "") or ev.get("Event", {}).get("info", ""))
            if "EdgeGuard" not in event_info:
                logger.warning(
                    # 2026-12-27: the id only; the title is another organisation's, whatever its TLP
                    "Skipping MISP event id=%s — its info does not contain "
                    "'EdgeGuard' (server-side searchall false positive). "
                    "If this event SHOULD be wiped, rename its info field.",
                    eid,
                )
                continue
            with warnings.catch_warnings():
                if not ssl_verify:
                    warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
                del_resp = sess.delete(
                    f"{misp_url}/events/{eid}",
                    verify=ssl_verify,
                    timeout=(15, misp_delete_read_timeout_sec()),
                    allow_redirects=False,  # Red Team H1 — defense-in-depth
                )
            if del_resp.status_code == 200:
                deleted += 1
                deleted_this_round += 1
            elif del_resp.status_code in (302,):
                # PR-C v2 audit fix (Bug Hunter B4 + Red Team H1): a 302
                # on DELETE is suspicious — most likely an auth redirect
                # (operator missing purge-permission on the MISP role) but
                # could also be a hijack attempt. Track the count; if NO
                # events get deleted but we saw 302s, that's a permission
                # error masquerading as success. The previous "log warning
                # and continue" produced a misleading ``✓ MISP cleared
                # (0 events deleted)`` log line that operators read as
                # success while the verify-poll silently failed 60s later.
                saw_302_count += 1
                logger.warning(
                    "MISP event %s delete returned 302 (likely auth redirect "
                    "or hijacked endpoint — re-issued requests are blocked by "
                    "max_redirects=0). Continuing this round but tracking.",
                    eid,
                )
            else:
                # 4xx/5xx on a delete is a real error — abort the wipe so the verify
                # loop sees the half-clean state and the helper raises.
                raise RuntimeError(f"MISP DELETE /events/{eid} returned HTTP {del_resp.status_code} — aborting wipe")

        # PR-C v3 audit fix (Bugbot MED on commit 500b823): when the wipe
        # uses a client-side EdgeGuard filter (the v2 fix above), a page
        # of ONLY false positives produces ``deleted_this_round == 0``
        # — and the previous always-fetch-page-1 logic would re-fetch
        # the same page next round, getting the same false positives,
        # stalling the loop until ``max_pages`` iterations burned ~20+
        # minutes of GET timeouts before silently returning ``deleted=0``
        # (even when real EdgeGuard events existed on later pages).
        #
        # Fix: when nothing was deleted this round, advance to the next
        # page so the false positives don't trap us. When deletions
        # happened, reset to page 1 (the rotation pattern — deleted
        # events shifted everything up, so page 1 has fresh content).
        if deleted_this_round == 0:
            page += 1
        else:
            page = 1

    # PR-C v2 audit fix (Bug Hunter B4): after the loop, if we saw 302s
    # AND deleted nothing, raise an actionable error instead of silently
    # returning 0. The verify-poll would catch the empty-state failure
    # 60s later; surfacing it here gives operators a meaningful message
    # ("check your MISP role's purge permission") rather than a generic
    # verify-timeout.
    if deleted == 0 and saw_302_count > 0:
        raise RuntimeError(
            f"MISP wipe deleted 0 events but {saw_302_count} DELETE requests returned 302. "
            "Likely cause: the MISP API key lacks purge permission for EdgeGuard events, "
            "OR the MISP_URL host is being intercepted (DNS hijack / wrong vhost). "
            "Verify: (1) the user/role attached to MISP_API_KEY can delete events; "
            "(2) curl -k -H 'Authorization: $MISP_API_KEY' $MISP_URL/events/index returns 200."
        )

    return deleted


def _reported_count(value: Any) -> Optional[int]:
    """A count a wipe step returned, or ``None`` when it returned none (a test double)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def reset_baseline_data(
    *,
    settle_seconds: float = 5.0,
    verify_timeout_seconds: Optional[float] = None,
    verify_poll_interval_seconds: float = 2.0,
    misp_max_pages: int = 20,
    wipe_scope: str = WIPE_SCOPE_EDGEGUARD,
) -> CleanResult:
    """Atomically wipe + verify the three baseline datastores.

    Order:
      1. Probe pre-wipe state (for blast-radius display + audit log).
      2. Wipe checkpoints (idempotent; safe to re-run).
      3. Wipe Neo4j graph data: ``wipe_scope="edgeguard"`` (default) deletes only
         EdgeGuard-managed nodes via ``clear_edgeguard_managed``; ``"all"`` wipes every
         node via ``clear_all`` (schema preserved by both).
      4. Wipe MISP EdgeGuard events via paginated DELETE.
      5. Settle for ``settle_seconds`` (let async commits flush).
      6. Poll-verify every ``verify_poll_interval_seconds`` until all
         three counts are 0 OR ``verify_timeout_seconds`` elapses.

    If ANY step fails (or verify times out non-zero), raises
    :class:`BaselineCleanError` carrying the partial state. Callers (CLI
    wrapper, DAG task) MUST treat the exception as "do not run collectors."

    Args:
        settle_seconds: how long to wait between wipe completion and the
            first verify probe. Default 5s — enough for Neo4j transaction
            commits + MISP database flushes to settle.
        verify_timeout_seconds: max time to spend in the verify poll
            before raising. ``None`` (default) derives from the pre-wipe
            ``before.neo4j_count`` — ``max(60, neo4j_count / 5000)``.
            On a small dev graph (~10K nodes) this is the original 60s;
            on a 350K-node baseline it's ~70s; on extreme 1M-node graphs
            ~200s. Production-test audit fix (Prod Readiness BLOCK 1.3,
            post-PR-C-merge): the previous static 60s default would fail
            on 350K+ node baselines (Neo4j ``clear_all`` + APOC batched
            delete + transaction commit + page-cache flush regularly takes
            30-90s on graphs that size). Operator saw "verify failed" on a
            wipe that succeeded → re-triggered → lost confidence in the
            tool. Pass an explicit value to override the derivation.
        verify_poll_interval_seconds: how often to re-probe during verify.
            Default 2s.
        misp_max_pages: safety cap on the MISP delete loop (max events
            deleted = pages × 500). Default 20 = 10K events.

    Returns:
        :class:`CleanResult` with the pre-wipe and post-verify snapshots
        plus timing data.

    Raises:
        :class:`BaselineCleanError` on any step failure or verify timeout.
    """
    t0 = time.monotonic()
    logger.info("=" * 70)
    logger.info("BASELINE CLEAN — wipe + verify cycle starting")
    logger.info("=" * 70)

    # Open a single Neo4jClient and reuse it for the pre-probe + wipe + verify
    # poll. Closes in the finally block.
    from neo4j_client import Neo4jClient, connected

    client = Neo4jClient()
    if not connected(client):
        raise BaselineCleanError(
            "Cannot connect to Neo4j — refusing to wipe MISP without Neo4j connectivity",
            partial_state=None,
        )

    try:
        # 1. Pre-wipe state — for blast-radius display + audit log
        before = probe_baseline_state(client=client)

        # Derive verify_timeout from pre-wipe count if caller didn't override.
        # Math: max(60s, count / 5000) — 60s floor for small graphs;
        # 350K-node baseline → 70s; 1M-node graph → 200s.
        # See ``verify_timeout_seconds`` argument doc for rationale.
        if wipe_scope not in VALID_WIPE_SCOPES:
            raise BaselineCleanError(
                f"wipe_scope must be one of {sorted(VALID_WIPE_SCOPES)}, got {wipe_scope!r}",
                partial_state=before,
            )
        if verify_timeout_seconds is None:
            verify_timeout_seconds = max(60.0, before.neo4j_count / 5000.0)
            logger.info(
                "Derived verify_timeout_seconds=%.1fs from pre-wipe Neo4j count=%d",
                verify_timeout_seconds,
                before.neo4j_count,
            )
        logger.info("Pre-wipe state:")
        for line in before.render_summary().splitlines():
            logger.info(line)
        logger.info("")

        # Refuse to wipe if any pre-probe failed — operator wouldn't have
        # informed-consent counts to act on.
        if not before.all_reachable:
            raise BaselineCleanError(
                f"Pre-wipe probe failed (Neo4j={before.neo4j_ok}, "
                f"MISP={before.misp_ok}, checkpoint={before.checkpoint_ok}) — "
                "refusing to proceed without complete blast-radius visibility.",
                partial_state=before,
            )

        # 2. Wipe checkpoints
        logger.info("Step 1/3: clearing checkpoints (incl. incremental cursors)…")
        try:
            _wipe_checkpoints()
        except Exception as e:
            raise BaselineCleanError(
                f"Checkpoint wipe failed: {type(e).__name__}: {e}",
                partial_state=before,
            ) from e
        logger.info("  ✓ checkpoints cleared")

        # 3. Wipe Neo4j
        if wipe_scope == WIPE_SCOPE_ALL:
            logger.warning(
                "Step 2/3: wiping EVERY Neo4j node via clear_all() (wipe_scope=all) — %d node(s) not created by "
                "EdgeGuard are deleted as well",
                max(0, before.neo4j_total_count - before.neo4j_count),
            )
        else:
            logger.info(
                "Step 2/3: wiping EdgeGuard-managed Neo4j nodes via clear_edgeguard_managed() — %d node(s) created "
                "by other producers are kept",
                max(0, before.neo4j_total_count - before.neo4j_count),
            )
        try:
            neo4j_deleted = _wipe_neo4j(client, wipe_scope)
        except Exception as e:
            raise BaselineCleanError(
                f"Neo4j wipe failed: {type(e).__name__}: {e}",
                partial_state=before,
            ) from e
        logger.info("  ✓ Neo4j graph cleared (constraints + indexes preserved)")

        # 4. Wipe MISP
        logger.info("Step 3/3: wiping MISP EdgeGuard events…")
        misp_url = os.getenv("MISP_URL", "https://localhost:8443")
        misp_api_key = os.getenv("MISP_API_KEY", "")
        # The one rule for EDGEGUARD_SSL_VERIFY / SSL_VERIFY (fail-closed); ``tls_verify`` needs no config.
        from tls_verify import edgeguard_ssl_verify_from_env

        ssl_verify = edgeguard_ssl_verify_from_env()
        try:
            deleted = _wipe_misp_events(misp_url, misp_api_key, ssl_verify, max_pages=misp_max_pages)
        except Exception as e:
            raise BaselineCleanError(
                f"MISP wipe failed: {type(e).__name__}: {e}",
                partial_state=before,
            ) from e
        logger.info("  ✓ MISP cleared (%d EdgeGuard events deleted)", deleted)

        # 5. Settle
        logger.info("")
        logger.info("Settling %.1fs before post-clean verification…", settle_seconds)
        time.sleep(settle_seconds)

        # 6. Poll-verify
        logger.info(
            "Verifying (poll every %.1fs, timeout %.1fs):", verify_poll_interval_seconds, verify_timeout_seconds
        )
        verify_deadline = time.monotonic() + verify_timeout_seconds
        attempt = 0
        after = before  # init so the variable exists if verify fails on attempt 1
        while time.monotonic() < verify_deadline:
            attempt += 1
            after = probe_baseline_state(client=client)
            # 2026-12-03: under the scope 'all' only a total that was read counts; an unreadable total
            # (reported as 0) is not a verified empty database (fail-closed).
            if after.all_zero and (
                wipe_scope != WIPE_SCOPE_ALL or (after.neo4j_total_ok and after.neo4j_total_count == 0)
            ):
                logger.info("  ✓ verified all-zero on attempt #%d", attempt)
                break
            logger.info(
                "  attempt #%d — Neo4j=%d, MISP=%d, checkpoint=%d (not all zero yet)",
                attempt,
                after.neo4j_count,
                after.misp_count,
                after.checkpoint_count,
            )
            time.sleep(verify_poll_interval_seconds)
        else:
            # Loop exhausted without break — verify failed
            raise BaselineCleanError(
                f"Verify failed after {attempt} attempts ({verify_timeout_seconds}s): "
                f"Neo4j={after.neo4j_count}, MISP={after.misp_count}, "
                f"checkpoint={after.checkpoint_count}"
                + (
                    f", Neo4j total={after.neo4j_total_count if after.neo4j_total_ok else 'unreadable'}"
                    if wipe_scope == WIPE_SCOPE_ALL
                    else ""
                )
                + ". "
                "Datastores still hold data — re-trigger fresh-baseline to retry "
                "(the wipe is idempotent).",
                partial_state=after,
            )

        duration = time.monotonic() - t0
        logger.info("")
        logger.info("BASELINE CLEAN complete in %.1fs (verify took %d attempts)", duration, attempt)
        logger.info("=" * 70)
        return CleanResult(
            before=before,
            after=after,
            duration_seconds=duration,
            verify_attempts=attempt,
            neo4j_nodes_deleted=_reported_count(neo4j_deleted),
            misp_events_deleted=_reported_count(deleted),
        )
    finally:
        try:
            client.close()
        except Exception:
            logger.debug("close on baseline-clean Neo4jClient failed", exc_info=True)
