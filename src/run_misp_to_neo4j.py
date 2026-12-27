#!/usr/bin/env python3
"""
EdgeGuard - MISP to Neo4j Sync Module

Syncs threat intelligence data from MISP to Neo4j.
This is the second phase of the MISP-as-Source-of-Truth architecture.

Production-ready features:
- Comprehensive error handling with logging
- Connection retry logic with exponential backoff
- Circuit breaker pattern for extended outages
- Health checks for MISP and Neo4j
- Prometheus metrics for alerting
- Batch processing for better performance
- Timeout handling for all API calls
"""

import argparse
import copy
import gc
import hashlib
import json
import logging
import math
import os
import re
import sys
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable, Collection, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Set, Tuple

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import requests
import urllib3

import country_codes
import cve_source_facts  # noqa: E402  — 2026-11-28: the CVE source facts NVD_META holds
import link_compiler  # 2026-12-19 (S2c): the settle compiles the kinds of the link compiler
import link_kinds
import link_records  # 2026-12-19 (S1b): the record entries of SOURCED_FROM (``record_tlps``)
import link_tlp  # 2026-11-29: the level model of feed links (``link_tlp``)
import log_guards
import neo4j_client as neo4j_client_module
import node_view  # 2026-12-24 (S5): which values of an item may reach its node
import record_retraction  # 2026-12-24 (S4): the record entries MISP no longer holds
import report_links
import report_nodes
import report_records
import sync_state  # 2026-12-24 (S4): the event tag digests of the state file
from actor_name_hygiene import clean_actor_names
from attack_platforms import canonical_attack_platforms
from attack_revoked import load_revoked_ids
from attack_software_names import split_attack_software_id
from attack_urls import attack_page_url
from attack_values import AttackValue, attack_object_id, looks_like_attack_value, parse_attack_value
from canonical_threat_actors import (
    CanonicalReference,
    ReferenceUnavailable,
    load_canonical_reference,
)

# Import resilience utilities
from collectors.collector_utils import TransientServerError
from config import (
    MISP_API_KEY,
    MISP_URL,
    SECTOR_TIME_RANGES,
    SSL_VERIFY,
    apply_misp_http_host_header,
    get_sector_cutoff_date,
    misp_http_headers_for_pymisp,
    record_retraction_max,
)
from cvss_selection import CVSS_VERSIONS, cvss_attack_vector, select_cvss
from feed_facts import fold as feed_facts_fold
from feed_facts import parse as feed_facts_parse
from graph_member_keys import MISP_TO_GRAPH_TYPE, indicator_graph_type, read_max_attr_value_bytes
from graph_shape_checks import SECTOR_ZONES
from indicator_aging import BASIS_MISP_RECORDED, BASIS_SOURCE_DATE
from misp_health import MISPHealthCheck
from neo4j_client import (
    _PROP_NAME_RE,
    CVSS_PAYLOAD_RESERVED_NAMES,
    LinkTlpSettleResult,
    Neo4jClient,
    _emit_cve_batch_fallback,
    _neo4j_unreachable,
    clamp_cvss_score,
    normalize_cve_id_for_graph,
    resolve_vulnerability_cve_id,
)
from neo4j_error_text import error_for_log
from node_identity import canonicalize_merge_key, compute_node_uuid, is_placeholder_name
from query_pause import query_pause
from record_retraction import EventRead
from relationship_provenance import CURATED_CLAIM_CONFIDENCE, CURATED_CLAIMS_PREFIX, CURATED_PREDICATES
from resilience import check_service_health, get_circuit_breaker, record_collection_failure, record_collection_success
from sector_evidence import industry_zones as sector_industry_zones
from sector_evidence import link_evidence as sector_link_evidence
from sector_evidence import report_zone_entry as sector_report_zone_entry
from sector_evidence import report_zone_pairs as sector_report_zone_pairs
from sector_evidence import stated_refs as sector_stated_refs
from sector_evidence import stated_zones as sector_stated_zones
from source_registry import (
    CURATED_OTHER_LABEL,
    canonical_source_id,
    curated_label_for,
    curated_source_ids,
    format_source_ref,
    is_curated_source,
    misp_tag_to_canonical_map,
)
from source_trust import is_attribute_creator_trusted
from source_truthful_timestamps import coerce_iso as _coerce_to_iso
from source_truthful_timestamps import earliest_allowed_date, extract_source_truthful_timestamps

try:
    from metrics_server import (
        record_misp_fetch_fallback,
        record_pipeline_duration,
        record_sync_event_accounting,
        record_sync_link_tlp,
        record_sync_report_records,
        record_sync_retraction,
    )

    _METRICS_AVAILABLE = True
except ImportError:
    _METRICS_AVAILABLE = False

    # PR-N31: defensive no-op so call-sites can call unconditionally.
    # Mirrors the pattern used elsewhere when prometheus_client isn't
    # installed (e.g. local pure-unit-test runs without the metrics dep).
    def record_misp_fetch_fallback(branch: str, outcome: str) -> None:  # type: ignore[no-redef]
        return None


# Suppress InsecureRequestWarning only when SSL verification is explicitly
# disabled in config — never globally for the whole process.
if not SSL_VERIFY:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Configuration constants (defined before _pymisp_client_kwargs uses them at call time)
MISP_CONNECT_TIMEOUT = 30  # Connection timeout (seconds)
MISP_REQUEST_TIMEOUT = 300  # Read timeout (seconds) — large events (95K+ attrs) need time


class RunStartUnreadable(Exception):
    """The run start could not be read from Neo4j twice (2026-12-19, S2c): ``error_type`` is the last error's type
    name (never its message). ``MISPToNeo4jSync.run`` ends the run before it fetches any event."""

    def __init__(self, error_type: str) -> None:
        super().__init__(error_type)
        self.error_type = error_type


#: ``MISPToNeo4jSync._read_changed_report_refs``' answer when the changed report refs could not be read twice (the
#: failure counted); a client's own answer, None included, is never this object (2026-12-20, S2c follow-up).
_CHANGED_REFS_UNREAD = object()


class _MispFallbackHardError(Exception):
    """Sentinel: a non-recoverable failure inside the MISP fetch fallback paths.

    PR-N29 (multi-agent audit, 2026-04-24, HIGH-1/2/3): the PyMISP and
    requests-restSearch fallback branches in ``fetch_edgeguard_events``
    discovered three distinct hard-error paths during the audit:

    1. PyMISP returning ``{"errors": ...}`` mid-pagination
    2. PyMISP returning an unexpected payload type mid-pagination
    3. requests-restSearch returning HTTP 5xx mid-pagination
    4. EITHER branch hitting the ``_FALLBACK_MAX_PAGES`` safety cap

    2026-10, same contract for the rest of the event listing:

    5. the primary ``/events/index`` (or ``/events``) listing failing on a
       page after the first with a non-transient error (see
       ``_fetch_edgeguard_events_via_requests_index``)
    6. the restSearch fallback answering a non-JSON page or failing with
       a non-transient error (recorded as ``rest_search`` / ``hard_error``),
       and any other unexpected error while listing (the outer handler of
       ``fetch_edgeguard_events`` used to return the partial list)

    All of them MUST surface to the operator. An earlier PR-N29 fix
    used a bare ``raise RuntimeError(...)`` — but the enclosing
    ``except Exception as e: logger.error(...)`` blocks at lines ~1109
    (PyMISP fallback → swallowed back to requests-restSearch path) and
    ~1201 (outer broad) silently catch ``RuntimeError`` and turn the
    failure into a partial-success "no events found" state, exactly
    the silent-truncation failure mode PR-N29 H3 was meant to close.

    A dedicated sentinel + explicit ``except _MispFallbackHardError:
    raise`` clauses ahead of the broad ``except Exception`` give us a
    clean fast-path to the calling DAG (which has retries=0 on the
    critical chain — see PR-N29 H1) without touching the legitimate
    transient-network catch above.

    The sentinel is intentionally NOT in the ``retry_with_backoff``
    retry set: a 500 mid-pagination is not a transient network issue
    and re-trying immediately would only paper over the underlying
    MISP backend problem.
    """

    pass


def _pymisp_client_kwargs() -> Dict[str, Any]:
    """PyMISP constructor kwargs: SSL verify, HTTP timeouts, optional Host override.

    Without ``timeout``, PyMISP/requests may block indefinitely on a hung MISP server
    (Airflow task stays "running"). Values align with REST fallback below.
    """
    kw: Dict[str, Any] = {
        "ssl": SSL_VERIFY,
        "timeout": (MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
    }
    extra_headers = misp_http_headers_for_pymisp()
    if extra_headers is not None:
        kw["http_headers"] = extra_headers
    return kw


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
# 2026-11-28: PyMISP's DEBUG lines hold whole MISP answers (Event Report contents) and the API key; a DEBUG root
# level must not open them up (``log_guards``).
log_guards.pin_third_party_loggers()

# Retry / circuit breaker (MISP timeouts live above for PyMISP + requests)
MAX_RETRIES = 4


# 2026-10: events with more attributes than this (MISP index ``attribute_count``) are read in pages
# (``/events/restSearch`` metadata, then ``/attributes/restSearch``) instead of one ``/events/view``.
# The hosted MISP answered HTTP 500 to every ``/events/view`` of a 145k-attribute NVD event (about
# 550 MB of JSON), so each sync that saw it changed failed. ``0`` turns the threshold off; a
# whole-event fetch that still answers 5xx after its retries falls back to pages either way.
def _paged_fetch_above() -> int:
    try:
        return int(os.environ.get("EDGEGUARD_MISP_PAGED_FETCH_ABOVE", "20000"))
    except (ValueError, TypeError):
        return 20000


RETRY_DELAY_BASE = 10  # seconds — MISP needs time to free memory under load

# Circuit breakers for MISP and Neo4j
MISP_CIRCUIT_BREAKER = get_circuit_breaker("misp", failure_threshold=3, recovery_timeout=3600)
NEO4J_CIRCUIT_BREAKER = get_circuit_breaker("neo4j", failure_threshold=3, recovery_timeout=3600)

# Chunk size for sync_to_neo4j(): avoids holding huge per-type lists and peaks in driver/heap (OOM).
# Neo4jClient.merge_*_batch still uses its own BATCH_SIZE (default 1000) per Cypher UNWIND.
NEO4J_SYNC_CHUNK_SIZE_DEFAULT = 500  # 500 keeps lock hold time manageable during relationship MERGE — 1000 caused lock contention death spiral on 100K+ attribute events.
# Log a warning when single-pass sync is used with more than this many items (OOM risk).
NEO4J_SYNC_SINGLE_PASS_WARN_THRESHOLD = 2000
NEO4J_SYNC_SINGLE_PASS_STRONG_WARN_THRESHOLD = 5000

# Substring of the event title that marks an EdgeGuard event (titles look like
# ``EdgeGuard-{source}-{date}``, ``-part<N>`` from the second part), matched case-insensitively by
# ``_is_edgeguard_index_event``.
# 2026-10: the restSearch fallback sends it as ``eventinfo: "%<needle>%"`` (a LIKE filter on
# ``Event.info``). MISP honours ``eventinfo`` from 2.4.177 on and an older MISP ignores it, so the
# fallback also keeps only the rows ``_is_edgeguard_index_event`` accepts. The ``search`` key used
# before is not a restSearch parameter: MISP dropped it and answered every event of the store.
MISP_EDGEGUARD_DISCOVERY_SEARCH = os.getenv("EDGEGUARD_MISP_EVENT_SEARCH", "EdgeGuard").strip() or "EdgeGuard"

# Lightweight event list (no attribute scan). restSearch without ``metadata`` answers full events with
# all of their attributes and can time out / 500 on very large events (e.g. URLhaus, SSL blacklist).
try:
    MISP_EVENTS_INDEX_PAGE_SIZE = int(os.getenv("EDGEGUARD_MISP_PAGE_SIZE", "500"))
except (ValueError, TypeError):
    MISP_EVENTS_INDEX_PAGE_SIZE = 500
try:
    MISP_EVENTS_INDEX_MAX_PAGES = int(os.getenv("EDGEGUARD_MISP_MAX_PAGES", "100"))
except (ValueError, TypeError):
    MISP_EVENTS_INDEX_MAX_PAGES = 100


# PR (S5) (bugbot LOW): the local ``_coerce_to_iso`` helper was
# deleted; the canonical implementation now lives in
# ``source_truthful_timestamps.coerce_iso`` (imported above as
# ``_coerce_to_iso`` to keep the existing call-site spelling). Single
# source of truth — bug fix in one place propagates to all callers
# (parse_attribute, MISPWriter handoff, alert_processor read-side).


def _is_edgeguard_index_event(ev: Dict[str, Any]) -> bool:
    """Client-side filter for EdgeGuard-created events from ``/events/index`` style payloads."""
    needle = (MISP_EDGEGUARD_DISCOVERY_SEARCH or "").strip()
    info = (ev.get("info") or "").strip()
    if isinstance(info, str) and needle and needle.lower() in info.lower():
        return True
    org = ev.get("org") or ev.get("Org") or {}
    if isinstance(org, dict) and (org.get("name") or "").strip() == "EdgeGuard":
        return True
    return False


def _fallback_search_filters() -> Dict[str, Any]:
    """Filters of the ``fetch_edgeguard_events`` restSearch fallback (PyMISP and requests, 2026-10).

    ``metadata`` asks for event headers only: the caller reads id, info and attribute_count and
    fetches each event's attributes separately, and a page of 500 full events is the whole store
    with every attribute. ``eventinfo`` narrows to EdgeGuard titles on MISP 2.4.177 or later.
    """
    return {"metadata": True, "eventinfo": f"%{MISP_EDGEGUARD_DISCOVERY_SEARCH}%"}


def _edgeguard_fallback_rows(rows: List[Any]) -> List[Any]:
    """Rows of a fallback restSearch page whose event ``_is_edgeguard_index_event`` accepts (2026-10).

    A MISP older than 2.4.177 ignores ``eventinfo`` and answers every event of the store; the index
    path applies the same filter to its rows.
    """
    kept: List[Any] = []
    for row in rows:
        ev = _unwrap_single_misp_event_row(row)
        if ev is not None and _is_edgeguard_index_event(ev):
            kept.append(row)
    return kept


def _event_covers_since(ev: Dict[str, Any], since: Optional[datetime]) -> bool:
    """Incremental sync: keep events modified on/after ``since`` when index exposes a timestamp/date."""
    if since is None:
        return True
    ts = ev.get("timestamp")
    if ts is not None and str(ts).strip() != "":
        try:
            return float(ts) >= since.timestamp()
        except (TypeError, ValueError):
            pass
    date_s = ev.get("date")
    if date_s is not None and str(date_s).strip() != "":
        try:
            if isinstance(date_s, (int, float)):
                return float(date_s) >= since.timestamp()
            ds = str(date_s).strip()[:10]
            if len(ds) >= 10:
                ev_day = datetime.strptime(ds, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                # PR-M2 §4-F7: widen the boundary by 1 day. ``Event.date``
                # is a date-only string (00:00:00 UTC) but ``since`` is a
                # full datetime — typically computed as
                # ``now - timedelta(days=N)`` which lands at e.g. 03:14:22
                # UTC. ``ev_day.date() >= since.date()`` was excluding
                # events on ``since.date()`` whose actual time-of-day was
                # before ``since`` — losing up to 24 h per incremental
                # run at the window floor. Cumulative ~3 h/run × 730 daily
                # runs ≈ 2,190 h of dropped event coverage on a 2-yr
                # baseline. Widening by 1 day errs on the side of
                # inclusion (a few duplicates resolved by MERGE-side
                # dedup) rather than silent loss.
                return ev_day.date() >= (since - timedelta(days=1)).date()
        except (ValueError, TypeError):
            pass
    return True


def _misp_attribute_time(attr: Dict[str, Any]) -> Optional[datetime]:
    """``Attribute.timestamp`` (when MISP recorded the attribute; an edit bumps it) as an aware UTC
    datetime, or None when it is missing or unparsable.

    PyMISP ``to_dict()`` returns datetimes (naive ones are UTC), the raw JSON epoch strings.
    """
    ts = attr.get("timestamp")
    if isinstance(ts, datetime):
        return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if ts is None or isinstance(ts, bool):
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _attribute_changed_since(attr: Dict[str, Any], since: datetime) -> bool:
    """Incremental sync: True when the attribute was written to MISP on/after ``since``.

    ``Attribute.timestamp`` is MISP's write-time epoch; an edit bumps it. A missing or
    unparsable timestamp counts as changed, so such rows keep the whole-event behaviour.
    """
    recorded = _misp_attribute_time(attr)
    if recorded is None:
        return True
    return recorded.timestamp() >= since.timestamp()


def _source_last_report_date(attr: Dict[str, Any], event_info: Optional[Dict[str, Any]]) -> Optional[datetime]:
    """The source's own last-report date of one MISP attribute: its native ``last_seen`` (what the
    collector stored as the source's last report, ``MISPWriter``), as an aware UTC datetime.

    None when the attribute has none, when it is unparsable or earlier than
    ``EDGEGUARD_EARLIEST_IOC_DATE`` (a sentinel must not retire an indicator), and when the trust
    check refuses the event's creator (``source_trust``; the source's other dates are refused
    then too). Read for every source, not through the first-seen allowlist: the date only ever
    makes an indicator older than its MISP record time, never newer.
    """
    iso = _coerce_to_iso(attr.get("last_seen"))
    if not iso:
        return None
    try:
        parsed = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    parsed = (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if parsed < earliest_allowed_date():
        return None
    if event_info is not None and not is_attribute_creator_trusted(event_info)[0]:
        return None
    return parsed


def misp_report_times(attr: Dict[str, Any], event_info: Optional[Dict[str, Any]] = None) -> Dict[str, Optional[str]]:
    """The report one MISP attribute makes of an indicator (2026-10-16, ``indicator_aging``).

    ``recorded_at`` is T, the attribute's MISP timestamp (UTC). ``reported_at`` is
    ``min(T, coalesce(L, T))`` with L the source's own last-report date
    (``_source_last_report_date``): a date later than T is capped at T. ``reported_basis`` says
    which it is (``source_date`` when L dates the report, ``misp_recorded`` otherwise) and
    ``report_ref`` is the attribute uuid, the record an expert reads in MISP. Without a usable
    timestamp the attribute dates nothing (both times None). Both sync paths (in-memory and
    paged) build their items with ``parse_attribute``, which calls this, so a full sync, an
    incremental one and the paged path carry the same values.
    """
    ref = str(attr.get("uuid") or "").strip() or None
    times: Dict[str, Optional[str]] = {
        "recorded_at": None,
        "reported_at": None,
        "report_ref": ref,
        "reported_basis": None,
    }
    recorded = _misp_attribute_time(attr)
    if recorded is None:
        return times
    times["recorded_at"] = recorded.isoformat()
    source_date = _source_last_report_date(attr, event_info)
    if source_date is not None and source_date <= recorded:
        times["reported_at"] = source_date.isoformat()
        times["reported_basis"] = BASIS_SOURCE_DATE
    else:
        times["reported_at"] = recorded.isoformat()
        times["reported_basis"] = BASIS_MISP_RECORDED
    return times


def _report_key(item: Dict[str, Any]) -> Optional[Tuple[datetime, str, str]]:
    """Sort key of an item's report for ``_dedupe_parsed_items``: the report time, then the
    reference and source (the smaller wins a tie, as in ``indicator_aging._newer_report``)."""
    reported = item.get("reported_at")
    if not reported:
        return None
    try:
        when = datetime.fromisoformat(str(reported).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when, str(item.get("report_ref") or ""), str(item.get("tag") or "")


def _later_iso(a: Optional[str], b: Optional[str]) -> Optional[str]:
    """The later of two ISO-8601 times (either may be None)."""
    if not a or not b:
        return a or b
    try:
        return (
            a
            if datetime.fromisoformat(a.replace("Z", "+00:00")) >= datetime.fromisoformat(b.replace("Z", "+00:00"))
            else b
        )
    except ValueError:
        return a


def _event_tags_of(event: Any) -> List[str]:
    """The tag names of a MISP event answer (``_event_tag_names``); [] when it is not an event (2026-11-29)."""
    return _event_tag_names(event) if isinstance(event, dict) else []


def event_tag_digest(event: Any) -> str:
    """One hash over an event's tag names (2026-12-24, S4). An attribute takes its level, feed and sectors from its event
    as well, and MISP moves no attribute timestamp when an event's tag changes: a digest other than the one of the last
    read (``MISPToNeo4jSync.known_event_tags``) makes an incremental run read the whole event again."""
    names = sorted(set(_event_tags_of(event)))
    return hashlib.sha256(json.dumps(names, ensure_ascii=True).encode("ascii")).hexdigest()[:16]


# 2026-12-24 (S4): how many object attributes a paged read of an event received (it lists its objects by id only).
OBJECT_ROWS_KEY = "_object_attribute_rows"
# 2026-12-24 (S4): set on an event that changed in MISP while its pages were read (``fetch_event_details_paged``).
CHANGED_WHILE_READ_KEY = "_changed_while_read"


def _index_attribute_count(row: Any) -> Optional[int]:
    """The attribute count of an event index row, or None when the row has none (``_event_sort_key`` reads 0 then)."""
    if not isinstance(row, dict):
        return None
    for key in ("attribute_count", "Attribute_count", "num_attributes"):
        try:
            return int(row[key])
        except (KeyError, TypeError, ValueError):
            continue
    return None


def attribute_record_key(attr: Dict[str, Any], event_id: Any) -> Tuple[str, bool]:
    """The record key of one MISP attribute (2026-12-19, S1b, build spec 0.2.1) and whether it is its uuid.

    The key is the attribute's uuid in lower case when that is a canonical uuid, the whole text
    (``link_records.is_uuid_key``: ``report_records.is_canonical_uuid`` also accepts a trailing newline); else
    ``"<event id>/<attribute numeric id>"`` (no uuid holds a ``/``), which the sync counts as
    ``records_without_uuid``. Every item of the attribute carries it as ``misp_attribute_id``; an attribute that gives
    neither (no uuid and no numeric ids, which MISP never sends) gets ``""`` as before (the node writers skip it), and
    its item then carries no record (``link_records.is_record_key``)."""
    uuid = str(attr.get("uuid") or "").lower()
    if link_records.is_uuid_key(uuid):
        return uuid, True
    key = f"{str(event_id or '').strip()}/{str(attr.get('id') or '').strip()}"
    return (key if link_records.is_record_key(key) else ""), False


# Outcome of the last index listing (read by ``fetch_edgeguard_events`` to record it in the run
# stats): ``truncated`` is True when the listing stopped at ``EDGEGUARD_MISP_MAX_PAGES`` with a
# full last page, i.e. events beyond the cap were not listed.
INDEX_FETCH_STATE: Dict[str, bool] = {"truncated": False}


def _is_misp_index_listing(payload: Any) -> bool:
    """True for the payload shapes ``normalize_misp_event_index_payload`` reads as an event listing.

    2026-10: anything else (for example HTTP 200 with ``{"errors": ...}``) is an error answer, not
    an empty listing; before, it was read as "no events" and the run reported an empty success.
    """
    if isinstance(payload, list):
        return True
    if isinstance(payload, dict):
        return (
            isinstance(payload.get("response"), list)
            or isinstance(payload.get("events"), list)
            or isinstance(payload.get("Event"), dict)
        )
    return False


def _fetch_edgeguard_events_via_requests_index(
    session: requests.Session,
    misp_base: str,
    since: Optional[datetime],
) -> Optional[List[Dict[str, Any]]]:
    """
    Try MISP event index endpoints (paginated). Returns:
      - list (possibly empty) if an index path responded successfully;
      - None if no index URL worked on its first page (caller may fall back to PyMISP/restSearch).

    Raises (2026-10) when a page after the first fails, because the pages read so far are not the
    whole listing: ``requests`` ConnectionError / Timeout / ChunkedEncodingError are re-raised so
    ``fetch_edgeguard_events``'s ``@retry_with_backoff`` re-runs the listing; any other failure (a
    non-200 answer, a non-JSON answer, a payload that is not a listing, another request error)
    raises ``_MispFallbackHardError``. Before, the loop stopped and returned the rows read so far as
    the complete listing, so ``run()`` succeeded and the DAG stamped its cursor past the events
    that were never listed.

    Paging that the server ignores (2026-10): MISP 2.5.45 reads ``limit`` and ``page`` of
    ``/events/index`` only from named parameters (``limit:500/page:2``) or the request body, never
    from the query string, and then answers the whole listing on every page; it narrows by time only
    with a named ``searchtimestamp:`` or a request-body ``timestamp``, while the query-string
    ``timestamp`` and a named ``timestamp:`` are both ignored (measured on the hosted MISP
    2026-10-16). Without a guard, on a MISP with ``MISP_EVENTS_INDEX_PAGE_SIZE`` or more events
    every page would repeat the listing up to the page cap, and each event would be processed once
    per page. The loop therefore de-duplicates rows by event id, stops when a page brings no new id,
    and stops when a page holds more rows than the requested ``limit`` (the server ignored it, so
    that answer is the whole listing).

    PR-K2 §1-2 — server-side ``timestamp`` narrowing:
    when ``since`` is not None, pass ``timestamp = int(since.timestamp())``
    as a query parameter so MISP narrows the result set on the server side
    BEFORE pagination. The prior implementation only filtered client-side
    (``_event_covers_since`` at the post-loop comprehension), which meant
    a re-triggered baseline against a populated MISP would walk up to
    ``MISP_EVENTS_INDEX_MAX_PAGES`` × ``MISP_EVENTS_INDEX_PAGE_SIZE``
    rows of the entire MISP instance (including non-EdgeGuard events
    from federated peers) before any filtering kicked in. On large
    deployments the 100-page cap silently truncated — events past page
    100 never made it to ``full_neo4j_sync``, exactly the
    ``EdgeGuardSyncCoverageGap`` failure mode the alert was built to
    catch (the gap was UPSTREAM of the accounting, so the alert never
    fired).

    The PyMISP and ``/events/restSearch`` fallback paths already use
    this convention (see lines ~977 + ~997). This brings the index
    path into parity. Older MISP versions that ignore the ``timestamp``
    param degrade gracefully — the client-side ``_event_covers_since``
    filter at the post-loop comprehension stays as defense-in-depth.
    2026-10: MISP 2.5.45 ignores this query-string ``timestamp`` (see
    above), so on that version only the client-side filter narrows.
    """
    base = misp_base.rstrip("/")
    INDEX_FETCH_STATE["truncated"] = False
    for path in ("/events/index", "/events"):
        pages: List[Dict[str, Any]] = []
        seen_ids: set = set()
        path_unusable = False
        truncated = False
        for page in range(1, MISP_EVENTS_INDEX_MAX_PAGES + 1):
            try:
                params: dict = {"limit": MISP_EVENTS_INDEX_PAGE_SIZE, "page": page}
                # Server-side narrowing — see docstring above for context.
                if since is not None:
                    params["timestamp"] = int(since.timestamp())
                resp = session.get(
                    f"{base}{path}",
                    params=params,
                    verify=SSL_VERIFY,
                    timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
                )
            except requests.RequestException as exc:
                logger.warning("[FETCH] GET %s page=%s: %s", path, page, exc)
                if page == 1:
                    path_unusable = True
                    break
                # A later page failing leaves the listing incomplete: never hand back the pages read
                # so far as the whole listing. Transient errors re-run the listing (@retry_with_backoff).
                if isinstance(
                    exc,
                    (
                        requests.exceptions.ConnectionError,
                        requests.exceptions.Timeout,
                        requests.exceptions.ChunkedEncodingError,
                    ),
                ):
                    raise
                raise _MispFallbackHardError(f"MISP index {path} page {page}: {exc}") from exc
            failure = None
            payload = None
            if resp.status_code != 200:
                failure = f"HTTP {resp.status_code}"
            else:
                try:
                    payload = resp.json()
                except ValueError:
                    failure = "a non-JSON answer"
            if failure is None and not _is_misp_index_listing(payload):
                # e.g. HTTP 200 with {"errors": ...}: an error object, not an empty listing.
                failure = f"a {type(payload).__name__} that is not an event listing"
            if failure is not None:
                if page == 1:
                    path_unusable = True
                    break
                raise _MispFallbackHardError(
                    f"MISP index {path} answered {failure} on page {page} after {page - 1} good page(s) "
                    f"({len(pages)} rows): the listing is incomplete"
                )
            norm = normalize_misp_event_index_payload(payload)
            if not norm:
                break
            new_rows = []
            for ev in norm:
                eid = ev.get("id")
                if eid is None:
                    # Kept: run() counts a row without an id as a failed event.
                    new_rows.append(ev)
                elif str(eid) not in seen_ids:
                    seen_ids.add(str(eid))
                    new_rows.append(ev)
            if page > 1 and not any(ev.get("id") is not None for ev in new_rows):
                # Only events already listed: the server ignored ``page`` and answered the whole
                # listing again, so the listing is complete.
                break
            pages.extend(new_rows)
            if len(norm) > MISP_EVENTS_INDEX_PAGE_SIZE:
                # More rows than the requested ``limit``: the server ignored it and answered the
                # whole listing, so a next page would only repeat it.
                break
            if len(norm) < MISP_EVENTS_INDEX_PAGE_SIZE:
                break
            if page == MISP_EVENTS_INDEX_MAX_PAGES:
                # The last allowed page was full: the listing most likely continues.
                truncated = True
        if path_unusable:
            continue
        if truncated:
            INDEX_FETCH_STATE["truncated"] = True
            logger.warning(
                "[FETCH] Index %s stopped at the page cap (%d pages × %d rows = %d events): events beyond the cap "
                "were not listed and the run is reported as failed — raise EDGEGUARD_MISP_MAX_PAGES",
                path,
                MISP_EVENTS_INDEX_MAX_PAGES,
                MISP_EVENTS_INDEX_PAGE_SIZE,
                len(pages),
            )
        filtered = [ev for ev in pages if _is_edgeguard_index_event(ev) and _event_covers_since(ev, since)]
        logger.info(
            "[FETCH] Index %s: %s event(s) from API, %s after EdgeGuard filter (since=%s)",
            path,
            len(pages),
            len(filtered),
            since,
        )
        return filtered
    return None


def _warn_neo4j_sync_single_pass(n_items: int, raw_setting: str) -> None:
    """Advise operators that 0/all disables Python-side chunking (expert / debugging only)."""
    if n_items > NEO4J_SYNC_SINGLE_PASS_STRONG_WARN_THRESHOLD:
        logger.warning(
            "EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%r — single-pass MISP→Neo4j sync for %s items "
            "(very high OOM risk on typical Airflow workers; use only with ample RAM or for debugging).",
            raw_setting,
            n_items,
        )
    elif n_items > NEO4J_SYNC_SINGLE_PASS_WARN_THRESHOLD:
        logger.warning(
            "EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%r — single-pass sync for %s items; ensure the worker "
            "has enough memory (default chunking is safer for large backfills).",
            raw_setting,
            n_items,
        )
    else:
        logger.info(
            "EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%r — single-pass sync (%s items; no Python-side chunking).",
            raw_setting,
            n_items,
        )


def _parse_neo4j_sync_chunk_size(raw: Optional[str], n_items: int) -> Tuple[int, str, bool]:
    """
    Parse ``EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE`` into an effective chunk size.

    Returns:
        ``(chunk_size, label_for_logs, explicit_single_pass)``.
        ``explicit_single_pass`` is True when the operator set ``0`` or ``all`` (not merely
        "one chunk because item count is small").

    Semantics (documented in docs/CONFIGURATION.md / AIRFLOW_DAGS.md):

    - **Unset / empty:** ``500`` (``NEO4J_SYNC_CHUNK_SIZE_DEFAULT``).
    - **``0`` or ``all``** (case-insensitive, stripped): one Python chunk for the entire sorted
      list — same memory profile as pre-chunking sync (**OOM risk** on large attribute counts).
      For experts, large-RAM workers, or A/B debugging only.
    - **Positive integer:** max items per chunk (``max(1, int)``).
    - **Invalid / negative:** fall back to default with a warning.

    ``Neo4jClient.merge_indicators_batch`` / ``merge_cves_batch`` still UNWIND in
    sub-batches regardless of this setting.
    """
    raw_in = (raw or "").strip()
    if not raw_in:
        return NEO4J_SYNC_CHUNK_SIZE_DEFAULT, str(NEO4J_SYNC_CHUNK_SIZE_DEFAULT), False

    lowered = raw_in.lower()
    if lowered == "all" or lowered == "0":
        _warn_neo4j_sync_single_pass(n_items, raw_in)
        return max(1, n_items), raw_in, True

    try:
        v = int(raw_in, 10)
    except ValueError:
        logger.warning(
            "Invalid EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%r — using default %s",
            raw_in,
            NEO4J_SYNC_CHUNK_SIZE_DEFAULT,
        )
        return (
            NEO4J_SYNC_CHUNK_SIZE_DEFAULT,
            f"{raw_in!r} (invalid → {NEO4J_SYNC_CHUNK_SIZE_DEFAULT})",
            False,
        )

    if v == 0:
        _warn_neo4j_sync_single_pass(n_items, raw_in)
        return max(1, n_items), raw_in, True

    if v < 0:
        logger.warning(
            "Invalid EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%r (negative) — using default %s",
            raw_in,
            NEO4J_SYNC_CHUNK_SIZE_DEFAULT,
        )
        return (
            NEO4J_SYNC_CHUNK_SIZE_DEFAULT,
            f"{raw_in!r} (negative → {NEO4J_SYNC_CHUNK_SIZE_DEFAULT})",
            False,
        )

    return max(1, v), raw_in, False


def _item_is_vulnerability_sync_bucket(item: Dict) -> bool:
    """
    True if the item belongs in the vulnerability/CVE merge path (batch or single).

    Avoids treating ``'cve_id' in item`` with a null ``cve_id`` value as a vulnerability (bad bucket).
    """
    if item.get("type") == "vulnerability":
        return True
    cid = item.get("cve_id")
    return cid is not None and bool(str(cid).strip())


_URLHAUS_ENTRY_RE = re.compile(r"urlhaus\.abuse\.ch/url/(\d+)", re.IGNORECASE)

# 2026-10: an attribute comment that is a metadata block — ``NVD_META:``, ``OTX_META:``, ``TF_META:`` or
# any other ``*_META:`` block, ``MITRE_USES_TECHNIQUES:`` and ``MITRE_TACTIC_PHASES:`` (MISPWriter),
# ``CURATED_CLAIMS:`` (the curated-package importer). The block is data for the sync, never text for a
# node; MISPWriter writes an entity's description on the line after a ``MITRE_*`` block's JSON.
_METADATA_COMMENT_RE = re.compile(
    r"^\s*(?P<prefix>[A-Z][A-Z0-9_]*_META|MITRE_USES_TECHNIQUES|MITRE_TACTIC_PHASES|"
    + re.escape(CURATED_CLAIMS_PREFIX.rstrip(":"))
    + r"):"
)

# 2026-10: plain vulnerability comments that say where a CVE was seen, not what it is: the OTX
# collector's pulse reference ("Referenced in OTX pulse: <name>", a ``cve_references`` item) and
# MISPWriter's placeholder for a CVE item without text ("CVE from <source>"). Neither is a description:
# taken as one, OTX's note would describe a CVE that no NVD, KEV or CISA ICS record describes (OTX ranks
# below them, ``description_ranking``, 2026-10-16; until then the first such note to reach a CVE without
# an NVD record stayed there and CISA's KEV text never replaced it). The note stays the comment of the
# MISP attribute, which the node's ``misp_attribute_ids`` name.
# The placeholder names a source id (lowercase, as MISPWriter writes the item's tag), so a text such as
# "CVE from Microsoft" is kept (2026-10, the rule the entity placeholders follow).
_CVE_PROVENANCE_NOTE_RE = re.compile(r"^\s*(?:Referenced in OTX pulse:.*|CVE from [a-z0-9_-]+\s*)$", re.DOTALL)


def _comment_description(raw_comment: Any) -> Optional[str]:
    """The description an attribute comment gives, or None (2026-10).

    A plain comment is the description. A metadata block (``_METADATA_COMMENT_RE``) gives its own
    ``description`` field when its JSON has one, else the text MISPWriter writes after the JSON (the
    entity description that follows a ``MITRE_*`` block), else nothing; its raw text never becomes a
    description. Before 2026-10 the vulnerability branch stored the whole block: a CVE that an OTX pulse
    listed as an indicator showed ``OTX_META:{"attack_ids": [...], ...}`` as its description.
    """
    if not isinstance(raw_comment, str) or not raw_comment.strip():
        return None
    match = _METADATA_COMMENT_RE.match(raw_comment)
    if not match:
        return raw_comment
    rest = raw_comment[match.end() :].lstrip()
    try:
        meta, end = json.JSONDecoder().raw_decode(rest)
    except ValueError:
        logger.debug("Unreadable %s comment — no description taken from it", match.group("prefix"))
        return None
    description = meta.get("description") if isinstance(meta, dict) else None
    if isinstance(description, str) and description.strip():
        return description
    return rest[end:].strip() or None


def _vulnerability_report_ids(raw_comment: Any, ref: str = "") -> Dict[str, Any]:
    """``{"pulse_id", "report_ids"}`` of a vulnerability attribute whose comment is an ``OTX_META`` block
    (2026-10-18), each key only when the block gives it as a non-blank string / a list of them; ``{}``
    for any other comment. An unreadable block names no pulse."""
    if not isinstance(raw_comment, str) or not raw_comment.startswith("OTX_META:"):
        return {}
    try:
        meta = _meta_object(json.loads(raw_comment[len("OTX_META:") :]), "OTX_META", ref)
    except ValueError:
        logger.debug("Unreadable OTX_META comment of vulnerability attribute %s — no pulse taken from it", ref)
        return {}
    out: Dict[str, Any] = {}
    pulse_id = meta.get("pulse_id")
    if isinstance(pulse_id, str) and pulse_id.strip():
        out["pulse_id"] = pulse_id.strip()
    report_ids = [str(x).strip() for x in _meta_list(meta, "report_ids") if str(x).strip()]
    if report_ids:
        out["report_ids"] = report_ids
    return out


def _vulnerability_comment_description(raw_comment: Any) -> Optional[str]:
    """The description a vulnerability attribute's comment gives, or None (2026-10):
    ``_comment_description``, except a note that says where the CVE was seen (``_CVE_PROVENANCE_NOTE_RE``)."""
    description = _comment_description(raw_comment)
    if description is None or _CVE_PROVENANCE_NOTE_RE.match(description):
        return None
    return description


# 2026-10: MISPWriter's comment for a malware, actor, technique, tactic or tool item without text — "Malware
# from <source>", "Threat actor from <source>", "MITRE ATT&CK technique from <source>", "MITRE ATT&CK
# tactic", "MITRE ATT&CK tool: <name>". It names the writer, not the entity; taken as a description it would
# describe a node no other record describes, and keep a lower-ranked source's text off it (the source
# ranking, ``description_ranking``, 2026-10-16; until then any record but MITRE's only filled).
# <source> is the item's tag, a lowercase source id ("alienvault_otx", "mitre_attck", "unknown"), so a
# partner's or a MISP-native text such as "Threat actor from Iran" or "Malware from APT28" stays a description.
_ENTITY_PLACEHOLDER_COMMENT_RE = re.compile(
    r"^\s*(?:(?:Malware|Threat actor|MITRE ATT&CK technique) from [a-z0-9_-]+|MITRE ATT&CK tactic|"
    r"MITRE ATT&CK tool: [^\n]+)\s*$"
)

# 2026-10: a metadata block anywhere in a text. The actor and tool branches find a ``MITRE_USES_TECHNIQUES``
# block anywhere in the comment, ``_comment_description`` only at its start, so a comment with text before
# the block would otherwise hand the block on as part of the description.
_EMBEDDED_METADATA_RE = re.compile(
    r"\b(?:[A-Z][A-Z0-9_]*_META|MITRE_USES_TECHNIQUES|MITRE_TACTIC_PHASES|"
    + re.escape(CURATED_CLAIMS_PREFIX.rstrip(":"))
    + r"):\s*[\[{]"
)

# 2026-10: sources whose malware and actor attributes carry a report's text, not the entity's. Until
# 2026-10 the OTX collector gave every malware family and adversary of a pulse the pulse's description,
# which MISPWriter wrote after the attribute's ``MITRE_USES_TECHNIQUES`` block; MISP keeps those attributes,
# since MISPWriter writes a family or adversary once per source and skips it in later pulses. The OTX
# collector gives such items no description since then.
_REPORT_TEXT_ENTITY_SOURCES = frozenset({"alienvault_otx"})


def _entity_comment_description(raw_comment: Any, source_id: str) -> Optional[str]:
    """The description a malware, actor, technique, tactic or tool attribute's comment gives, or None (2026-10).

    ``_comment_description`` (never a metadata block's raw text; the text MISPWriter writes after a
    ``MITRE_*`` block's JSON), except MISPWriter's placeholder for an item without text
    (``_ENTITY_PLACEHOLDER_COMMENT_RE``), a text that still holds a metadata block
    (``_EMBEDDED_METADATA_RE``) and the comment of an attribute from a source in
    ``_REPORT_TEXT_ENTITY_SOURCES`` (OTX: a pulse's description). Before 2026-10 the malware branch
    stored a comment that was only a ``MITRE_USES_TECHNIQUES`` block (an OTX family from a pulse without
    a description) as the Malware description, and the branches that read a block stored the raw comment
    when it did not parse.
    """
    if source_id in _REPORT_TEXT_ENTITY_SOURCES:
        return None
    description = _comment_description(raw_comment)
    if description is None:
        return None
    if _ENTITY_PLACEHOLDER_COMMENT_RE.match(description) or _EMBEDDED_METADATA_RE.search(description):
        return None
    return description


def _item_source_refs(item: Dict, source: str) -> List[str]:
    """The feed's own record ids behind ``item``, each as ``"<source>:<id>"`` (2026-10).

    Covers the feeds that give a record id of their own: the OTX pulse (``pulse_id`` plus
    the other pulses of the run in ``report_ids``), the ThreatFox IOC ids (the primary record's
    ``ioc_id``, then every record of a merged value in ``ioc_ids``), the URLhaus entry,
    the MITRE ATT&CK id and (2026-10-16) the CISA ICS advisories that name the CVE
    (``advisory_ids`` from ``NVD_META``, e.g. ``cisa_ics:ICSA-24-123-01``). Feeds keyed by the
    value itself (NVD and KEV by CVE id, MalwareBazaar and VirusTotal by hash, Feodo Tracker
    and AbuseIPDB by IP, SSL Blacklist by certificate hash) need none: the node is the record.
    """
    record_ids: List[object] = []
    if source == "alienvault_otx":
        record_ids = [item.get("pulse_id")] + list(item.get("report_ids") or [])
    elif source == "threatfox":
        # 2026-11-28: every record of a merged value (``ioc_ids``, ``feed_facts.parse``), the primary first.
        record_ids = [item.get("ioc_id")] + list(item.get("ioc_ids") or [])
    elif source == "urlhaus":
        match = _URLHAUS_ENTRY_RE.search(str(item.get("reference") or ""))
        record_ids = [match.group(1)] if match else []
    elif source == "mitre_attck":
        record_ids = [item.get("mitre_id")]
    elif source == "cisa_ics":
        record_ids = list(item.get("advisory_ids") or [])
    refs: List[str] = []
    for record_id in record_ids:
        ref = format_source_ref(source, record_id)
        if ref and ref not in refs:
            refs.append(ref)
    return refs


def _item_zone_refs(item: Dict, source: str) -> Dict[str, List[str]]:
    """Zone → the feed's record references behind ``item`` that stated that zone (2026-10-16).

    Only for a feed whose records state zones themselves (``sector_evidence.stated_refs`` keeps the zones
    of the item that are stated). CISA ICS: the CVE item unites the advisories that name the CVE
    (``advisory_zones`` from ``NVD_META``, advisory id → its zones), and each sector cites only the
    advisories that name it. OTX (2026-10-18): the item's pulse (``pulse_id``) for each zone its own
    industries (``otx_industries``) map to, and each later pulse of the run that listed the item for the
    zones its industries state (``report_stated_zones``, ``"<zone>|<pulse id>"``, of the pulses in
    ``report_ids``). A zone no record of the item stated is not in the map: its sector link cites all of the
    item's references (``source_refs``: for OTX every pulse of the item, since EdgeGuard records no
    per-pulse reference for a keyword hit). ``{}`` for every other feed.
    """
    if source == "alienvault_otx":
        out: Dict[str, List[str]] = {}
        own = format_source_ref(source, item.get("pulse_id"))
        if own:
            for zone in sector_industry_zones(item.get("otx_industries")):
                out.setdefault(zone, []).append(own)
        reports = {str(x).strip() for x in (item.get("report_ids") or []) if str(x).strip()}
        for zone, report in sector_report_zone_pairs(item.get("report_stated_zones")):
            ref = format_source_ref(source, report) if report in reports else None
            if ref and ref not in out.get(zone, []):
                out.setdefault(zone, []).append(ref)
        return out
    if source != "cisa_ics":
        return {}
    advisory_zones = item.get("advisory_zones")
    if not isinstance(advisory_zones, dict):
        return {}
    out: Dict[str, List[str]] = {}
    for advisory in sorted(advisory_zones):
        ref = format_source_ref(source, advisory)
        if not ref:
            continue
        for zone in advisory_zones[advisory]:
            out.setdefault(zone, []).append(ref)
    return out


def _tag_sector_evidence(source: Optional[str], sector: str, rel_type: str) -> Tuple[str, float]:
    """``(label, confidence)`` of the row a ``sector:`` / ``target-sector:`` tag gives (2026-10-18).

    EdgeGuard's writers never set such a tag; a partner's attribute may. The tag is no statement EdgeGuard
    tracks, so the row is ``zone_classification`` at the table's confidence (``sector_evidence``), whatever
    the attribute's ``confidence:`` tag says: at that tag's 0.8 a row outweighed a stated link (the batched
    writer keeps the label of the row whose confidence reaches the stored one) and left the link at a
    confidence its label does not give. A ``sector:`` tag of a tracked zone is also one of the item's zones
    (``extract_zones_from_tags``), whose row follows the rule of the item's feed.
    """
    return sector_link_evidence(source, sector, None, rel_type)


def _meta_advisory_zones(meta: Dict[str, Any]) -> Dict[str, List[str]]:
    """``NVD_META.advisory_zones`` (2026-10-16): advisory id → its sorted, lower-case specific zones; ``{}``
    when absent or not a map. A value that is not a list gives the advisory no zone."""
    value = meta.get("advisory_zones")
    if not isinstance(value, dict):
        return {}
    out: Dict[str, List[str]] = {}
    for advisory in sorted(k for k in value if isinstance(k, str) and k.strip()):
        zones = value[advisory]
        listed = _scalar_strings(zones) if isinstance(zones, list) else []
        out[advisory.strip()] = sorted(
            {z.strip().lower() for z in listed if z.strip() and z.strip().lower() != "global"}
        )
    return out


# ---------------------------------------------------------------------------
# Curated packages (2026-10)
# ---------------------------------------------------------------------------
# A curated package is imported once into MISP as its own event (``scripts/
# import_curated_package.py``). Each actor / malware attribute names an existing node and
# carries that node's claims in its comment:
#
#   CURATED_CLAIMS:{"c": [{"p": "uses_technique", "o": "T1566", "src": "<source id>", "id": "<id>"}]}
#
# ``p`` is the predicate, ``o`` the object's key (ATT&CK id, malware name, Tool S-id, CVE id),
# ``src`` the source that asserts the claim (defaults to the package's source) and ``id`` that
# source's record id. Every claim is a fact on its subject, with the package's curated label (its
# source's ``curated_label``, else ``curated_other``) at 0.85. The link compiler writes the link when
# both ends exist: the open assertion with the highest confidence labels it. A curated
# attribute is not merged as a node (``sync_to_neo4j`` skips it): a package never creates nodes and
# never changes the node it names. The item still carries no description, types, zones or TLP, so
# nothing leaks if it ever reached a merge.
_CURATED_MAX_CLAIMS_PER_ATTRIBUTE = 2000
_CURATED_PREDICATES = CURATED_PREDICATES


def _parse_curated_claims(raw_comment: str) -> Optional[List[Dict]]:
    """The claims of a ``CURATED_CLAIMS:`` comment; ``None`` when the comment is not one."""
    text = (raw_comment or "").strip()
    if not text.startswith(CURATED_CLAIMS_PREFIX):
        return None
    rest = text[len(CURATED_CLAIMS_PREFIX) :].lstrip()
    newline = rest.find("\n")
    json_part = rest if newline < 0 else rest[:newline]
    try:
        meta = json.loads(json_part)
    except (ValueError, TypeError):
        logger.warning("Unreadable %s comment — the attribute's claims were not taken", CURATED_CLAIMS_PREFIX)
        return []
    claims = meta.get("c") if isinstance(meta, dict) else None
    if not isinstance(claims, list):
        return []
    if len(claims) > _CURATED_MAX_CLAIMS_PER_ATTRIBUTE:
        logger.warning(
            "%s: %d claims on one attribute, taking the first %d",
            CURATED_CLAIMS_PREFIX,
            len(claims),
            _CURATED_MAX_CLAIMS_PER_ATTRIBUTE,
        )
    return [c for c in claims[:_CURATED_MAX_CLAIMS_PER_ATTRIBUTE] if isinstance(c, dict)]


def _curated_claims_tlp(tags: List[Dict[str, Any]], event_info: Dict, ref: str = "") -> str:
    """The TLP level of a curated attribute's claims: the most restrictive ``tlp:`` tag of the attribute and its
    event (2026-12-19, S1b, build spec S1-4.5, O-D4; a ``tlp:`` tag of no known level counts as amber). Until then
    the first tag found, the attribute's before the event's.

    The importer tags every curated attribute with the package's level; an event imported
    before that carries the level on the event only. With neither, the deployment default
    applies (``_extract_tlp_tag``). The level marks each claim's link (``r.tlp``) and its fact on the curated claim
    edge (``link_facts``), so the STIX relationship is as restricted as the package.
    """
    names = [
        t.get("name") if isinstance(t, dict) else t
        for t in list(tags) + normalize_misp_tag_list(event_info.get("Tag", []))
    ]
    strictest = report_records.most_restrictive_tlp_tag(names)
    return strictest if strictest else _extract_tlp_tag([], ref)


def _curated_claim_rows(
    claims: List[Dict],
    subject_type: str,
    subject_key: Dict[str, str],
    package_source: str,
    evt_id: str,
    tlp: str = "",
) -> List[Dict]:
    """Relationship rows for one curated subject's claims (see ``CURATED_CLAIMS_PREFIX``).

    ``tlp`` is the package's TLP level (``_curated_claims_tlp``), carried on every row with ``kind`` "C"
    (2026-11-29: the writer keeps the level per claim in ``claim_tlps``, ``link_tlp``). A technique
    id ATT&CK revoked is translated to its successor (2026-10, ``attack_revoked``) and logged; the
    row keeps the id the claim named in ``cited_ids`` (``r.cited_ids`` on the link).
    """
    label = curated_label_for(package_source)
    revoked = load_revoked_ids()
    rows: List[Dict] = []
    skipped = 0
    unregistered = 0
    translated: List[str] = []
    for claim in claims:
        target = _CURATED_PREDICATES.get(str(claim.get("p") or "").strip().lower(), {}).get(subject_type)
        obj = str(claim.get("o") or "").strip()
        if target is None or not obj:
            skipped += 1
            continue
        rel_type, to_type, key = target
        cited: List[str] = []
        if key == "cve_id":
            obj = normalize_cve_id_for_graph(obj) or ""
        elif key == "mitre_id":
            obj = obj.upper()
            successor = revoked.technique_successor(obj) if to_type == "Technique" else None
            if successor is not None:
                translated.append(f"{obj} -> {successor}")
                cited = [obj]
                obj = successor
        if not obj:
            skipped += 1
            continue
        source = canonical_source_id(claim.get("src")) or package_source
        # 2026-10: only a registered curated source may assert a claim (the importer refuses any
        # other). A claim that still names another source — an event written by hand or by an
        # older importer — is marked ``curated_other``: it writes no fact
        # (``_curated_claim_facts``), so the link compiler writes no link for it.
        if not is_curated_source(source):
            source = CURATED_OTHER_LABEL
            unregistered += 1
        ref = format_source_ref(source, claim.get("id"))
        rows.append(
            {
                "rel_type": rel_type,
                "from_type": subject_type,
                "from_key": dict(subject_key),
                "to_type": to_type,
                "to_key": {key: obj},
                "confidence": CURATED_CLAIM_CONFIDENCE,
                "match_type": label,
                "source": source,
                "source_refs": [ref] if ref else [],
                "misp_event_id": evt_id,
                "tlp": tlp or None,
                # 2026-11-29: a curated claim (``link_tlp``): its level goes to the link's ``claim_tlps``
                "kind": "C",
                # 2026-10: the revoked id the claim named, when it was translated (r.cited_ids)
                "cited_ids": cited,
            }
        )
    # 2026-12-19 (S1b): counts, the event and ATT&CK ids only; the subject's name is not logged (its node may not be
    # open, build spec B3 rule 6).
    if skipped:
        logger.info(
            "Curated %s claims of event %s: %d claim(s) skipped (unknown predicate for this subject, or no object)",
            subject_type,
            evt_id,
            skipped,
        )
    if translated:
        logger.info(
            "Curated %s claims of event %s: %d claim(s) name a technique id ATT&CK revoked, linked to its successor "
            "(%s)",
            subject_type,
            evt_id,
            len(translated),
            # 2026-12-27: which techniques the claims name is said for an open package only.
            ", ".join(sorted(set(translated))[:10]) if link_tlp.is_open(tlp) else "ids not named: a restricted package",
        )
    if unregistered:
        logger.warning(
            "Curated %s claims of event %s: %d claim(s) name a source that is not a registered curated source (%s); "
            "no fact and no link is written for them",
            subject_type,
            evt_id,
            unregistered,
            ", ".join(curated_source_ids()),
        )
    return rows


# 2026-12-19 (S1b): a record map's count of its dates that did not parse (``link_records.record_dates``); a private
# key the entry never holds (``link_records.record_entry`` takes the keys of build spec 0.2.2 only), counted as
# ``record_dates_unparsed`` when the item is written (``_count_record_inputs``).
RECORD_DATES_UNPARSED_KEY = "_dates_unparsed"


# 2026-12-19 (S1b): the end labels of a curated claim keyed by an id (ATT&CK, CVE), which ``[CURATED]`` names; an end
# keyed by its name is logged by its label only.
_CURATED_ID_KEYED_ENDS = frozenset({"Technique", "Tool", "CVE"})
# 2026-10 (curated packages): how many missing ends ``[CURATED]`` names.
CURATED_MISSING_SAMPLE = 20

# 2026-12-19 (S1b, build spec 0.2.3, S1-4.1): the mark of a tag row (an attribute tag naming the other end of a link:
# the actor technique tag, malware actor tag, indicator malware and sector tags, ``cve_tag`` and the CVE sector tag),
# which is also a fact on the subject's edge to the item's feed. ``_with_provenance`` takes it off every row.
TAG_FACT_KEY = "_tag_fact"
# S1-4.2 (O-D2): the tool sector tag rows an item did not build, kept in its record map (a private key the entry never
# holds) and counted as ``tool_sector_tag_rows_dropped`` when the item is written (``_count_record_inputs``).
TOOL_SECTOR_DROPPED_KEY = "_tool_sector_rows_dropped"
# 2026-12-19 (S1b): the record keys of copies of another source that ``_dedupe_parsed_items`` dropped (an open owner
# point of 0.2.1/0.2.2: such a copy writes no edge of its own), kept in the kept item's first record map (never written:
# ``link_records.record_entry`` takes its own keys only) and counted as ``records_other_source_copy_dropped``.
OTHER_SOURCE_COPY_DROPPED_KEY = "_other_source_copies_dropped"
# 2026-12-19 (S1b, S1-4.3): the curated attributes of one subject in one event that ``_dedupe_parsed_items`` folded
# into the kept item, each ``{"misp_attribute_id", "curated_facts"}``; written by ``_write_curated_claim_facts``.
CURATED_COPIES_KEY = "curated_copies"


def _end_key(rel: Mapping[str, Any]) -> Optional[str]:
    """The end key of a link row (a name, an ATT&CK id, a CVE id or a sector) in the form its node carries, as the link
    writer keys a row (``canonicalize_merge_key``: a malware's or an actor's name in lower case), or None. The link
    compiler compares it with the node's name as it stands."""
    to_key = rel.get("to_key")
    if not isinstance(to_key, dict) or len(to_key) != 1:
        return None
    (value,) = canonicalize_merge_key(str(rel.get("to_type") or ""), to_key).values()
    return value if isinstance(value, str) and value else None


def _row_fact(a: str, rel: Mapping[str, Any], kind: str, feed: str, level: str, event: str) -> Optional[Dict[str, Any]]:
    """The fact map of one link row (build spec 0.2.3), or None for a row without a type, end label or end key."""
    rel_type, to_type, key = rel.get("rel_type"), rel.get("to_type"), _end_key(rel)
    if not (isinstance(rel_type, str) and rel_type and isinstance(to_type, str) and to_type and key):
        return None
    return {
        "a": a,
        "t": rel_type,
        "to": to_type,
        "k": key,
        "q": kind,
        "f": feed,
        "r": [str(x) for x in (rel.get("source_refs") or []) if x],
        "l": level,
        "e": event,
        "m": rel.get("match_type"),
        "c": rel.get("confidence"),
        "ci": [str(x) for x in (rel.get("cited_ids") or []) if x],
    }


def _row_kind_key(rel: Mapping[str, Any]) -> Tuple[str, str, str]:
    """A link row's ``(type, start label, end label)`` (``link_tlp.Kind``)."""
    return (str(rel.get("rel_type") or ""), str(rel.get("from_type") or ""), str(rel.get("to_type") or ""))


def _report_rows_without_a_kind(relationships: Optional[List[Dict]]) -> None:
    """Log the link rows of a kind the link compiler does not write (``link_tlp.COMPILED_KINDS``): nothing writes such a
    link, so the parser must not state one."""
    unknown: Dict[str, int] = {}
    for rel in relationships or []:
        kind = _row_kind_key(rel)
        if kind not in link_tlp.COMPILED_KINDS:
            unknown["/".join(kind)] = unknown.get("/".join(kind), 0) + 1
    for name, rows in sorted(unknown.items()):
        logger.error("[REL-UNKNOWN-TYPE] %s: %d rows no link kind takes", name, rows)


def _tag_facts(record: Optional[Mapping[str, Any]], relationships: List[Dict]) -> List[Dict[str, Any]]:
    """The facts of an item's tag rows (2026-12-19, S1b, build spec 0.2.3, S1-4.1): one per row marked
    ``TAG_FACT_KEY`` (the mark is taken off every row), keyed by the item's record ``a``, with its level ``l`` (the
    attribute's F level) and event; ``q`` is ``link_tlp.row_kind`` of the row's feed and refs, ``f`` the feed. None
    without a record (a curated subject, or an attribute without a record key)."""
    facts: List[Dict[str, Any]] = []
    for rel in relationships:
        if not rel.pop(TAG_FACT_KEY, False) or record is None:
            continue
        feed = str(rel.get("source") or "")
        refs = [str(x) for x in (rel.get("source_refs") or []) if x]
        event = str(rel.get("misp_event_id") or record.get("e") or "")
        fact = _row_fact(str(record["a"]), rel, link_tlp.row_kind(feed, refs), feed, str(record["l"]), event)
        if fact is not None and feed and event:
            facts.append(fact)
    return facts


def _curated_claim_facts(item: Mapping[str, Any], relationships: List[Dict]) -> Dict[str, Any]:
    """A curated attribute's claims as facts (2026-12-19, S1b, build spec 0.2.3, S1-4.3-4.5): ``subject`` the node
    the claims name (label, key, value; the value as its node carries it, ``canonicalize_merge_key``), ``facts`` one per
    claim row (``q`` "C", ``f`` the claim's curated source, ``r`` its ref, ``l`` the claim level of
    ``_curated_claims_tlp``), and ``unregistered`` the claims under a source that is not a registered curated source
    (``curated_other``: no ``Source`` node), which write no fact."""
    a = item.get("misp_attribute_id")
    label = {"actor": "ThreatActor", "malware": "Malware"}.get(str(item.get("type") or ""))
    name = item.get("name")
    out: Dict[str, Any] = {"subject": None, "facts": [], "unregistered": 0}
    if not link_records.is_record_key(a) or label is None or not isinstance(name, str) or not name:
        return out
    out["subject"] = [label, "name", canonicalize_merge_key(label, {"name": name})["name"]]
    for rel in relationships:
        if rel.get("kind") != "C":
            continue
        feed = str(rel.get("source") or "")
        if not is_curated_source(feed):
            out["unregistered"] += 1
            continue
        level = link_tlp.level_of(rel.get("tlp"))  # a claim without a level counts as amber
        fact = _row_fact(
            str(a), rel, "C", feed, level, str(rel.get("misp_event_id") or item.get("misp_event_id") or "")
        )
        if fact is not None and fact["e"]:
            out["facts"].append(fact)
    return out


def _item_record(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The record of one parsed item (2026-12-19, S1b, build spec 0.2.1-0.2.2), as a map of the entry keys, or None
    when the item has no record key (``attribute_record_key``).

    ``a`` the record key (``misp_attribute_id``); ``e`` the MISP event id; ``l`` the attribute's own F level (the most
    restrictive ``tlp:`` tag of the attribute and its event, never below the item's level, ``link_tlp.F_TLP_KEY``;
    unknown read as amber), not folded with the copies of the value; ``r`` the item's refs; ``z``, ``sz`` and ``sr`` its
    zones, stated zones and stated refs; ``mf`` its malware family; ``pf``, ``pp`` and ``sa`` its pulse families, pulse
    pairs and several-actor marks (the node compile, ``node_view``, writes the node's lists from the entries); ``fs`` and ``ls`` its first and last
    seen dates, composed by ``link_records.record_dates``. ``link_records.record_entry`` sorts the lists and leaves
    out every empty optional key."""
    a = item.get("misp_attribute_id")
    if not link_records.is_record_key(a):
        return None
    from config import EDGEGUARD_DEFAULT_TLP

    dates, unparsed = link_records.record_dates(
        item.get("first_seen_at_source"),
        item.get("last_seen_at_source"),
        item.get("reported_at"),
        item.get("recorded_at"),
    )
    family = item.get("malware_family")
    record: Dict[str, Any] = {
        "a": a,
        "e": str(item.get("misp_event_id") or ""),
        "l": link_tlp.level_of(item.get(link_tlp.F_TLP_KEY) or item.get("tlp") or EDGEGUARD_DEFAULT_TLP),
        "r": [str(x) for x in (item.get("source_refs") or []) if x],
        "z": list(item.get("zone") or []),
        "sz": list(item.get("stated_zones") or []),
        "sr": list(item.get("stated_refs") or []),
        "pf": [str(x) for x in (item.get("pulse_malware_families") or []) if x],
        "pp": [str(x) for x in (item.get("pulse_malware_actor_pairs") or []) if x],
        "sa": [str(x) for x in (item.get("several_actor_pulses") or []) if x],
        **dates,
        RECORD_DATES_UNPARSED_KEY: unparsed,
    }
    if isinstance(family, str) and family.strip():
        record["mf"] = family.strip()
    return record


def _merge_duplicate_report(kept: Dict[str, Any], dup: Dict[str, Any]) -> None:
    """Fold the report of ``dup`` (the same indicator and source as ``kept``) into ``kept``: the
    later report time with its reference and kind (an equal time goes to the smaller reference),
    the later MISP record time, and the higher confidence (2026-10-16)."""
    dup_key, kept_key = _report_key(dup), _report_key(kept)
    if dup_key is not None and (
        kept_key is None or dup_key[0] > kept_key[0] or (dup_key[0] == kept_key[0] and dup_key[1:] < kept_key[1:])
    ):
        for field in ("reported_at", "report_ref", "reported_basis"):
            kept[field] = dup.get(field)
    kept["recorded_at"] = _later_iso(kept.get("recorded_at"), dup.get("recorded_at"))
    dup_conf, kept_conf = dup.get("confidence_score"), kept.get("confidence_score")
    if isinstance(dup_conf, (int, float)) and (not isinstance(kept_conf, (int, float)) or dup_conf > kept_conf):
        kept["confidence_score"] = dup_conf


def _dedupe_parsed_items(items: List[Dict]) -> List[Dict]:
    """
    Deduplicate parsed items within a single MISP event (keys match former global dedupe).

    One row per logical entity per event reaches the merges. Of the copies one source holds, the first open one is the
    row (2026-12-24, S5): its values are the node's, and a closed copy gives its record only, never a value
    (``node_view.values_open``).
    """
    seen = set()
    unique_items: List[Dict] = []
    _kept_by_key: Dict[str, Dict] = {}  # 2026-10: first item per key, to collect extra report ids
    _place_by_key: Dict[str, int] = {}  # its place in ``unique_items``
    # PR #33 round 13: track drop reasons separately so the Prometheus counter
    # has labelled buckets ("missing_cve_id" vs "missing_key") for alerting.
    _dropped_by_reason: Dict[str, int] = {}
    for item in items:
        tag = item.get("tag", "default")
        if _item_is_vulnerability_sync_bucket(item):
            cid = resolve_vulnerability_cve_id(item)
            if cid:
                key = f"cve:{cid}"  # no tag — CVE merges on cve_id only
            else:
                logger.debug("Dedup: dropping vulnerability with unresolvable CVE ID (tag=%s)", tag)
                _dropped_by_reason["missing_cve_id"] = _dropped_by_reason.get("missing_cve_id", 0) + 1
                continue
        elif item.get("value"):
            # Indicators merge on (indicator_type, value) — no tag
            key = f"{item.get('indicator_type', 'unknown')}:{item['value']}"
        elif item.get("type") in ("actor", "malware") and item.get("name"):
            # Actors, malware merge on name only (2026-11: a MITRE one also carries its ATT&CK id)
            key = f"{item['type']}:{item['name']}"
        elif item.get("mitre_id"):
            # Techniques, tactics, tools merge on mitre_id — check BEFORE name
            key = f"{item.get('type', 'technique')}:{item['mitre_id']}"
        elif item.get("name"):
            key = f"{item['type']}:{item['name']}"
        else:
            logger.debug("Dedup: dropping item with no identifiable key (type=%s, tag=%s)", item.get("type"), tag)
            _dropped_by_reason["missing_key"] = _dropped_by_reason.get("missing_key", 0) + 1
            continue

        if key not in seen:
            seen.add(key)
            _place_by_key[key] = len(unique_items)
            unique_items.append(item)
            _kept_by_key[key] = item
        else:
            # 2026-10: the same entity listed in several OTX pulses of one event keeps
            # every report id (``pulse_id`` + ``report_ids``), so its record cites all of them.
            kept = _kept_by_key.get(key)
            if kept is not None:
                same_source = canonical_source_id(item.get("tag")) == canonical_source_id(kept.get("tag"))
                if same_source and node_view.values_open(item) and not node_view.values_open(kept):
                    # The open copy takes the closed one's place, with what the closed one collected so far.
                    unique_items[_place_by_key[key]] = _kept_by_key[key] = item
                    if kept.get(CURATED_COPIES_KEY):
                        item.setdefault(CURATED_COPIES_KEY, []).extend(kept.pop(CURATED_COPIES_KEY))
                    kept, item = item, kept
                values_of_both = node_view.values_open(item) or not node_view.values_open(kept)
                # the duplicate's own pulse id plus any report ids it already carried
                for rid in [item.get("pulse_id")] + list(item.get("report_ids") or []):
                    if rid and rid != kept.get("pulse_id"):
                        extra = kept.setdefault("report_ids", [])
                        if rid not in extra:
                            extra.append(rid)
                # ... and every feed record id the duplicate carried (``source_refs``)
                for ref in item.get("source_refs") or []:
                    kept_refs = kept.setdefault("source_refs", [])
                    if ref not in kept_refs:
                        kept_refs.append(ref)
                # ... and, from a copy of the same source, its record (2026-12-19, S1b, build spec S1-2.3): every
                # attribute of the value keeps its own entry, its own level and event, on the source's edge. A copy of
                # another source writes no edge of its own here, so its record is not kept (as its node write).
                # Open owner point (0.2.1/0.2.2): until it is decided, the dropped copy's record keys are counted
                # (``records_other_source_copy_dropped``), carried on the kept item's first record, never written.
                if not same_source and item.get("records") and kept.get("records"):
                    noted = kept["records"][0].setdefault(OTHER_SOURCE_COPY_DROPPED_KEY, [])
                    for record in item["records"]:
                        if record.get("a") not in noted:
                            noted.append(record.get("a"))
                # 2026-12-19 (S1b, S1-4.3): a second curated attribute of one subject keeps its claims: a row of its
                # own (its own key and prefix) for ``_write_curated_claim_facts``, never a node write.
                if item.get("curated") and isinstance(item.get("curated_facts"), dict):
                    kept.setdefault(CURATED_COPIES_KEY, []).append(
                        {"misp_attribute_id": item.get("misp_attribute_id"), "curated_facts": item["curated_facts"]}
                    )
                if same_source and item.get("records") and isinstance(kept.get("records"), list):
                    kept_keys = {r.get("a") for r in kept["records"]}
                    added = set()
                    for record in item["records"]:
                        if record.get("a") not in kept_keys:
                            kept["records"].append(record)
                            kept_keys.add(record.get("a"))
                            added.add(record.get("a"))
                    # ... with the facts of its tag rows (S1-4.1): each attribute's own, on the same edge.
                    copy_facts = [f for f in item.get("facts") or () if f.get("a") in added]
                    if copy_facts:
                        kept.setdefault("facts", []).extend(copy_facts)
                # ... and, from a copy of the same source, the most restrictive F level (2026-11-29,
                # ``link_tlp.F_TLP_KEY``): the source's edge then holds the stricter copy's level. The records are per
                # copy.
                if item.get(link_tlp.F_TLP_KEY) and same_source:
                    folded = [lvl for lvl in (kept.get(link_tlp.F_TLP_KEY), item[link_tlp.F_TLP_KEY]) if lvl]
                    kept[link_tlp.F_TLP_KEY] = link_tlp.most_restrictive(folded)
                # ... and the pulses among them that name several actors (2026-10), judged with the
                # canonical reference or, without it, by name
                for marks_field in ("several_actor_pulses", "several_actor_pulses_by_name"):
                    for pid in item.get(marks_field) or []:
                        kept_several = kept.setdefault(marks_field, [])
                        if pid not in kept_several:
                            kept_several.append(pid)
                # 2026-10-16 (indicator aging): the latest report of the same source and the highest
                # confidence, whichever duplicate came first, so either order writes the same node
                # (``indicator_aging``). A duplicate of another source is dropped as before.
                # 2026-12-24 (S5): nothing of a closed copy joins an open one's values.
                same_tag = item.get("tag") == kept.get("tag")
                if values_of_both and same_tag and item.get("indicator_type") and kept.get("indicator_type"):
                    _merge_duplicate_report(kept, item)
                    # 2026-11-28: and its list-source facts (``feed_facts.fold``): an ``ip-src`` and an
                    # ``ip-dst`` copy of one address, or a second MISP copy of a value in one event.
                    feed_facts_fold(kept, item, canonical_source_id(kept.get("tag")) or "misp")
    _dropped = sum(_dropped_by_reason.values())
    _dupes = len(items) - len(unique_items) - _dropped
    if _dropped or _dupes:
        logger.info(
            "Dedup: %s items → %s unique (%s duplicates removed, %s dropped: %s)",
            len(items),
            len(unique_items),
            _dupes,
            _dropped,
            _dropped_by_reason or "{}",
        )
    # PR #33 round 13: emit per-reason drop counter so an operator can graph
    # the silent-skip rate (e.g. spikes in missing_cve_id signal upstream
    # parsing regressions). Wrap in try/except so a metrics outage doesn't
    # break ingest.
    #
    # NB (PR #33 round 15): the import is inline (inside try/except) so the
    # metrics_server module isn't a hard dependency for the ingest path —
    # bugbot's static analysis flagged record_misp_attribute_dropped as
    # "unused" because it doesn't follow inline-import call chains. This is
    # the canonical call site; pinned by
    # test_misp_attributes_dropped_metric_exists_and_is_emitted.
    if _dropped_by_reason:
        try:
            from metrics_server import record_misp_attribute_dropped

            for reason, count in _dropped_by_reason.items():
                record_misp_attribute_dropped(reason, count)
        except Exception:
            logger.debug("Metrics recording for dropped attributes failed", exc_info=True)
    return unique_items


# Default of ``EDGEGUARD_SYNC_MIN_EVENTS``: a sync window must hold at least one EdgeGuard event.
# Scheduled syncs run daily (a window of about 25 h, from the last sync's start minus the overlap) and the
# collectors write to MISP every day (OTX every 30 minutes), so an empty window means nothing was collected; as
# a success it would also move the sync cursor past the gap. A day with every collector paused and the sync
# unpaused therefore fails that sync run.
_SYNC_MIN_EVENTS_DEFAULT = 1


def _sync_min_events() -> int:
    """Parse ``EDGEGUARD_SYNC_MIN_EVENTS`` (non-negative integer, default 1; 0 disables the guard).

    ``MISPToNeo4jSync.run`` treats a fetch window that returns fewer than N events as a failed
    run instead of an empty success. Unset or empty selects the default; a value that is not a
    non-negative integer is rejected with a WARNING and treated as the default. Read per call so
    Airflow tasks pick up the environment at fork time.
    """
    raw = (os.environ.get("EDGEGUARD_SYNC_MIN_EVENTS") or "").strip()
    if not raw:
        return _SYNC_MIN_EVENTS_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "Invalid EDGEGUARD_SYNC_MIN_EVENTS=%r — expected a non-negative integer; using default %d",
            raw,
            _SYNC_MIN_EVENTS_DEFAULT,
        )
        return _SYNC_MIN_EVENTS_DEFAULT
    if value < 0:
        logger.warning("EDGEGUARD_SYNC_MIN_EVENTS=%s is negative; using default %d", value, _SYNC_MIN_EVENTS_DEFAULT)
        return _SYNC_MIN_EVENTS_DEFAULT
    return value


# Cap how many exception-failed events we retry. Beyond this, MISP is almost
# certainly broken and retrying more events just burns wall-clock against the
# Airflow execution_timeout (NVD sync DAG = 2h). The remaining events are
# counted as failed immediately so operators see the real damage.
_MAX_RETRY_FAILED_EVENTS = 20


def _event_sort_key(ev: Dict) -> int:
    """Estimate event size from index metadata (attribute_count or 0); ``run()`` syncs the smallest first."""
    for key in ("attribute_count", "Attribute_count", "num_attributes"):
        val = ev.get(key)
        if val is not None:
            try:
                return int(val)
            except (ValueError, TypeError):
                pass
    return 0  # unknown size → process first (safe default)


def _event_tag_names(ev: Dict[str, Any]) -> List[str]:
    """The tag names of an event listing row (2026-11-28): ``EventTag[].Tag`` as ``/events/index`` answers them,
    ``Tag`` as a restSearch metadata row and the event view do."""
    names = [str(tag.get("name") or "").strip() for tag in normalize_misp_tag_list(ev.get("Tag"))]
    event_tags = ev.get("EventTag")
    for row in event_tags if isinstance(event_tags, list) else []:
        tag = row.get("Tag") if isinstance(row, dict) else None
        if isinstance(tag, dict):
            names.append(str(tag.get("name") or "").strip())
    return [name for name in names if name]


def _read_max_attr_value_bytes() -> int:
    """Resolve ``EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES`` once at module load.

    PR #40 commit X (bugbot MED): the previous code called
    ``int(os.getenv("EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES", "4096"))`` INSIDE
    ``parse_attribute`` — invoked per attribute, i.e. millions of times per
    baseline run. Reading once at import time also gives operators a clear
    startup warning if they typo the value, instead of silent per-row spam.
    The reading and its clamp (default 4096, floor 64) are
    ``graph_member_keys.read_max_attr_value_bytes`` (2026-11-28), whose
    ``indicator_graph_key`` refuses the same values for the report links.
    """
    return read_max_attr_value_bytes()


_MAX_ATTR_VALUE_BYTES = _read_max_attr_value_bytes()


class MispTransientServerError(TransientServerError):
    """Raised manually for HTTP 5xx from MISP so @retry_with_backoff can catch
    it selectively. Inherits from ``collector_utils.TransientServerError`` so
    both the local ``retry_with_backoff`` in this module and the shared one
    in ``collector_utils`` (used by ``MISPWriter._push_batch``) retry it.
    Other ``HTTPError`` paths — e.g. 4xx raised via
    ``response.raise_for_status()`` — remain permanent failures."""


def _neo4j_sync_item_sort_rank(item: Dict) -> int:
    """Order items so tactics/techniques/malware/actors land before vulns/indicators when chunking."""
    t = item.get("type", "")
    if t == "tactic":
        return 0
    # 2026-11: malware and actors before the ``mitre_id`` test, since a MITRE one carries its ATT&CK id.
    if t == "malware":
        return 2
    if t == "actor":
        return 3
    if t == "technique" or item.get("mitre_id"):
        return 1
    if _item_is_vulnerability_sync_bucket(item):
        return 4
    if item.get("indicator_type") and item.get("value"):
        return 5
    return 6


def retry_with_backoff(max_retries: int = MAX_RETRIES, base_delay: float = RETRY_DELAY_BASE):
    """Decorator for retry logic with exponential backoff."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            last_exception = None
            for attempt in range(max_retries + 1):  # +1: first attempt + max_retries retries (matches collector_utils)
                try:
                    return func(*args, **kwargs)
                except (
                    requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout,
                    requests.exceptions.ReadTimeout,
                    requests.exceptions.ChunkedEncodingError,
                    # Our own subclass for MISP 5xx. Subclassing HTTPError
                    # means future raise_for_status() calls on 4xx are NOT
                    # accidentally retried — only code that explicitly opts
                    # in by raising MispTransientServerError is retried.
                    MispTransientServerError,
                ) as e:
                    last_exception = e
                    if attempt >= max_retries:
                        break  # exhausted all retries
                    delay = base_delay * (2**attempt)
                    logger.warning(
                        f"{func.__name__} failed (attempt {attempt + 1}/{max_retries + 1}): {e}. Retrying in {delay}s..."
                    )
                    time.sleep(delay)
                except Exception as e:
                    # Non-retryable exception
                    logger.error(f"{func.__name__} failed with non-retryable error: {type(e).__name__}: {e}")
                    raise

            logger.error(f"{func.__name__} failed after {max_retries + 1} attempts")
            raise last_exception

        return wrapper

    return decorator


def _unwrap_single_misp_event_row(obj: Any) -> Optional[Dict[str, Any]]:
    """
    MISP REST and PyMISP often wrap events as ``{'Event': {id, info, Attribute, ...}}``.
    The sync loops expect a **flat** event dict so ``event.get('id')`` works.

    Delegates to ``misp_event_object_to_event_dict`` which is the canonical implementation.
    """
    return misp_event_object_to_event_dict(obj)


def normalize_misp_event_index_payload(raw: Any) -> List[Dict[str, Any]]:
    """
    Turn MISP ``events`` search / ``/events/restSearch`` / ``/events/index`` payloads into a list of flat event dicts.

    Handles:
    - ``[{'Event': {...}}, ...]`` (common)
    - ``{'response': [...]}`` / ``{'events': [...]}`` wrappers
    - single ``{'Event': {...}}`` object
    """
    if raw is None:
        return []
    if isinstance(raw, dict):
        if isinstance(raw.get("response"), list):
            raw = raw["response"]
        elif isinstance(raw.get("events"), list):
            raw = raw["events"]
        elif isinstance(raw.get("Event"), dict):
            raw = [raw]
        else:
            logger.warning(
                "MISP events payload is a dict with unexpected shape (keys: %s) — no events extracted",
                list(raw.keys())[:15],
            )
            return []
    if not isinstance(raw, (list, tuple)):
        logger.warning("MISP events payload type %s — expected list", error_for_log(raw))
        return []
    out: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        ev = _unwrap_single_misp_event_row(item)
        if ev is not None:
            out.append(ev)
        else:
            logger.warning(
                "Skipping unparseable MISP event row #%s (type=%s)",
                i,
                error_for_log(item),
            )
    return out


def misp_event_object_to_event_dict(obj: Any) -> Optional[Dict[str, Any]]:
    """
    Normalize a single MISP event from PyMISP or REST ``/events/view`` into a flat Event dict.

    PyMISP ``get_event`` may return a ``MISPEvent`` instance, ``{'Event': {...}}``, or a flat dict.
    Using a non-dict without converting caused ``.get('Attribute')`` failures and empty Neo4j syncs.
    """
    if obj is None:
        return None
    if isinstance(obj, dict):
        inner = obj.get("Event")
        if isinstance(inner, dict):
            return inner
        if "id" in obj or "info" in obj or "uuid" in obj or "Attribute" in obj:
            return obj
        return None
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        try:
            d = to_dict()
            if isinstance(d, dict):
                inner = d.get("Event")
                if isinstance(inner, dict):
                    return inner
                if "id" in d or "info" in d or "uuid" in d or "Attribute" in d:
                    return d
        except Exception as e:
            logger.debug("to_dict() failed on MISP event object (type=%s): %s", type(obj).__name__, e)
    return None


def coerce_misp_attribute_list(attrs: Any) -> List[Dict[str, Any]]:
    """MISP may return one attribute as a dict or many as a list; normalize to a list of dicts."""
    if attrs is None:
        return []
    if isinstance(attrs, dict):
        return [attrs]
    if isinstance(attrs, list):
        return [a for a in attrs if isinstance(a, dict)]
    return []


def normalize_misp_tag_list(tags: Any) -> List[Dict[str, Any]]:
    """
    MISP tags are usually ``[{'name': 'source:otx', ...}, ...]`` but some APIs return
    bare strings or a single dict — normalize so ``tag.get('name')`` is safe everywhere.
    """
    if tags is None:
        return []
    if isinstance(tags, dict):
        return [tags]
    if isinstance(tags, str):
        return [{"name": tags}]
    if not isinstance(tags, list):
        return [{"name": str(tags)}]
    out: List[Dict[str, Any]] = []
    for t in tags:
        if isinstance(t, dict):
            out.append(t)
        elif isinstance(t, str):
            out.append({"name": t})
        else:
            out.append({"name": str(t)})
    return out


def _meta_object(parsed: Any, prefix: str, ref: str = "") -> Dict[str, Any]:
    """A parsed ``<PREFIX>:`` comment as a dict; any other JSON value is treated as absent (2026-10).

    MISPWriter writes a JSON object after the prefix. A comment written by anyone else (a MISP
    user, a federated instance) can hold ``null``, a list, a number or a string there; ``.get``
    on such a value raised ``AttributeError``, which escaped the attribute's parse and failed its
    event, the run and every later incremental run. The attribute is kept without the metadata
    and the attribute's UUID (``ref``) is logged.
    """
    if isinstance(parsed, dict):
        return parsed
    logger.warning(
        "[META] %s comment of attribute %s holds a JSON %s, not an object — the metadata is ignored",
        prefix,
        ref or "?",
        error_for_log(parsed),
    )
    return {}


def _scalar_strings(values: List[Any]) -> List[str]:
    """The strings and numbers of a JSON list, numbers as strings; other elements dropped (2026-10).

    The lists reach node properties (``n.attack_ids``, ``n.targeted_countries``, ``uses_techniques``),
    and Neo4j refuses a property list holding a map, a list, a null or mixed types: the whole
    ``UNWIND`` batch then failed, and with it the run and every later incremental run. The lists
    MISPWriter writes hold strings only and pass unchanged.
    """
    return [
        x if isinstance(x, str) else str(x)
        for x in values
        if isinstance(x, str) or (isinstance(x, (int, float)) and not isinstance(x, bool))
    ]


def _meta_list(meta: Dict[str, Any], key: str) -> List[str]:
    """``meta[key]`` when it is a JSON list, as ``_scalar_strings``; otherwise ``[]`` (2026-10).

    A string such as ``"T1059"`` in a list-valued key is ignored instead of being iterated into
    its characters (``T``, ``1``, ``0``, ``5``, ``9``).
    """
    value = meta.get(key)
    return _scalar_strings(value) if isinstance(value, list) else []


def _meta_report_stated_zones(meta: Dict[str, Any], key: str, report_ids: List[str]) -> List[str]:
    """The ``"<zone>|<pulse id>"`` entries of ``meta[key]`` (``OTX_META.report_stated_zones``,
    ``MITRE_USES_TECHNIQUES.rsz``, 2026-10-18), normalised (``sector_evidence.report_zone_pairs``), of the
    pulses in ``report_ids`` only: a zone never rests on a pulse the item does not name."""
    reports = {str(x).strip() for x in report_ids if str(x).strip()}
    return [
        sector_report_zone_entry(zone, report)
        for zone, report in sector_report_zone_pairs(_meta_list(meta, key))
        if report in reports
    ]


_NEO4J_INT_RANGE = (-(2**63), 2**63 - 1)


# The numeric scores of a CVSS payload (2026-10-17): they must be finite numbers, whatever type the JSON gave.
_CVSS_SCORE_KEYS = frozenset({"base_score", "impact_score", "exploitability_score"})


def _finite_cvss_score(entry: Any) -> Optional[float]:
    """``entry`` as a finite float, or None when it is not a number, or a string that reads as one, or is not finite."""
    if isinstance(entry, bool):
        return None
    try:
        if isinstance(entry, (int, float)):
            number = float(entry)
        elif isinstance(entry, str):
            number = float(entry.strip())
        else:
            return None
    except (ValueError, OverflowError):
        # OverflowError: a JSON integer beyond the float range (json.loads keeps it as an int); it is no
        # usable score, and it must not fail the event's other attributes.
        return None
    return number if math.isfinite(number) else None


def _dropped_entries_for_log(names: List[Any]) -> str:
    """The dropped entries of a CVSS payload for a log line: the CVSS score names, and the others as their number.
    2026-12-27: another name is free text of the attribute's comment: it may be restricted, and one with a newline
    could start a forged marker line."""
    known = sorted({name for name in names if name in _CVSS_SCORE_KEYS})
    others = len(names) - len(known)
    return ", ".join([*known, *([f"{others} other(s)"] if others else [])])


def _meta_cvss_payload(meta: Dict[str, Any], key: str, attr_uuid: str) -> Optional[Dict[str, Any]]:
    """``meta[key]``, a CVSS payload of ``NVD_META`` (``cvss_v31_data`` …), as a CVSS sub-node can hold it;
    None when it is absent or not a JSON object (2026-10).

    ``Neo4jClient._merge_cvss_node`` writes each entry of the payload as a property of the sub-node, so a
    payload that is not an object, a name that is not a property name (letters, digits, underscores) or a
    value that is not a string, a boolean or a number Neo4j can store made that write fail. Since
    ``merge_cve`` counts a failed CVSS sub-write as an error (2026-10), one such attribute would fail every
    sync until its MISP comment is edited. The payload is checked here instead, as ``ssvc`` is: a payload
    that is not an object counts as absent, so the record has no CVSS of that version (an NVD record then
    removes the sub-node only NVD asserted, as a rebuild from the same record gives), and an entry that is
    not a property, or has a name the writer keeps for itself (``CVSS_PAYLOAD_RESERVED_NAMES``: the sub-node's
    ``uuid``, ``timeout`` …), is dropped; both are logged with the attribute's uuid (*attr_uuid*), the dropped
    entries by ``_dropped_entries_for_log`` (2026-12-27: neither the CVE nor free text of the comment, which may be
    restricted). The payloads the collectors write pass unchanged.

    A number that is not finite (``Infinity``, ``-Infinity``, ``NaN`` or ``1e309`` in the JSON, which
    ``json.loads`` reads as such floats) is dropped as well, as a missing value (2026-10-17): the sub-node
    would hold it, the GraphQL API cannot return it (a GraphQL ``Float`` is finite) and a JSON export would
    not be valid JSON. A payload left without a base score is malformed and counts as absent, like one that
    is not an object: a sub-node of it would have no score, and an earlier score of the same version would
    stay on the node. An empty object (``{}``, which an NVD record without the version carries) counts as
    absent without a warning, as before.
    """
    value = meta.get(key)
    if value is None:
        return None
    if not isinstance(value, dict):
        logger.warning(
            "[META] NVD_META.%s of attribute %s is a JSON %s, not an object — the CVE is read without it",
            key,
            attr_uuid,
            error_for_log(value),
        )
        return None
    payload: Dict[str, Any] = {}
    dropped: List[str] = []
    for name, entry in value.items():
        valid_name = (
            isinstance(name, str) and _PROP_NAME_RE.match(name) is not None and name not in CVSS_PAYLOAD_RESERVED_NAMES
        )
        if name in _CVSS_SCORE_KEYS and entry is not None:
            # A score is a finite number (2026-10-17): a string that reads as one ("9.8") becomes that
            # number, and anything else ("1e309", "Infinity", "NaN", "N/A", a boolean) is dropped as a
            # missing value, as a non-finite number is.
            entry = _finite_cvss_score(entry)
            valid_value = entry is not None
        else:
            valid_value = (
                entry is None
                or isinstance(entry, (str, bool))
                or (isinstance(entry, float) and math.isfinite(entry))
                or (isinstance(entry, int) and _NEO4J_INT_RANGE[0] <= entry <= _NEO4J_INT_RANGE[1])
            )
        if valid_name and valid_value:
            payload[name] = entry
        else:
            dropped.append(name)
    if (payload or dropped) and payload.get("base_score") in (None, ""):
        logger.warning(
            "[META] NVD_META.%s of attribute %s has no base score%s — the CVE is read without it",
            key,
            attr_uuid,
            f" (entries dropped: {_dropped_entries_for_log(dropped)})" if dropped else "",
        )
        return None
    if dropped:
        logger.warning(
            "[META] NVD_META.%s of attribute %s: entries that are not CVSS properties dropped: %s",
            key,
            attr_uuid,
            _dropped_entries_for_log(dropped),
        )
    return payload or None


def _extract_tlp_tag(tags: List[Dict[str, Any]], ref: str = "") -> str:
    """Rehydrate the ``tlp:<level>`` MISP tag (2026-10, fresh-baseline PR).

    MISPWriter stamps one ``tlp:<level>`` tag on every attribute (``_tlp_tag``);
    this is the read half. Returns the lower-case level (``white``, ``green``,
    ``amber``, …). An attribute without a TLP tag gets ``EDGEGUARD_DEFAULT_TLP``,
    the level the writer would have stamped: on 2026-10-12 a host reboot
    interrupted a URLhaus push between the attribute insert and its tags, the
    retry kept the existing attribute untagged, and the node synced with no
    ``tlp`` at all, failing the ``tlp_on_every_node`` acceptance check. The merge
    keeps the most restrictive level, so the default never loosens a stricter
    value already on the node.

    The default is logged with ``ref`` (the attribute's UUID): the node then passes
    ``tlp_on_every_node``, and an attribute whose tags were lost may have come
    from a green or amber OTX pulse.
    """
    for tag in tags:
        name = tag.get("name", "") if isinstance(tag, dict) else str(tag)
        if isinstance(name, str) and name.lower().startswith("tlp:"):
            level = name[len("tlp:") :].strip().lower()
            if level:
                return level
    from config import EDGEGUARD_DEFAULT_TLP

    logger.warning(
        "[TLP] MISP attribute %s has no tlp: tag (%d other tags); the default level %r applies",
        ref or "<no uuid>",
        len(tags),
        EDGEGUARD_DEFAULT_TLP,
    )
    return EDGEGUARD_DEFAULT_TLP


# 2026-11-28: the bounds of the ATT&CK node properties the sync lifts (B52): MISPWriter's own for the platforms
# (``misp_writer``: 32 tags of at most 64 characters), so no value MISP holds is left out.
_ATTACK_PLATFORMS_MAX_ITEMS = 32
_ATTACK_PLATFORM_MAX_CHARS = 64
_ATTACK_DOMAINS = ("enterprise", "ics", "mobile")
# ATT&CK's platform for an object it gives no platform (14 ICS techniques of ATT&CK 20.1): no platform (B57).
_ATTACK_NO_PLATFORM = "None"


def _extract_platform_tags(tags: List[Dict[str, Any]]) -> Tuple[List[str], Dict[str, int]]:
    """``(platforms, skipped)``: the ``platform:<name>`` tags in ATT&CK's spelling (``canonical_attack_platforms``,
    whatever casing MISP holds the tag in), order kept (2026-11-28). ATT&CK's ``None`` is no platform: it is dropped
    and counted (``platforms_none``; B57), as is a value over ``_ATTACK_PLATFORM_MAX_CHARS`` and every value beyond
    ``_ATTACK_PLATFORMS_MAX_ITEMS`` (``platforms``)."""
    names = canonical_attack_platforms(
        str(tag.get("name", ""))[len("platform:") :]
        for tag in tags
        if isinstance(tag, dict) and str(tag.get("name", "")).startswith("platform:")
    )
    skipped: Dict[str, int] = {}
    out: List[str] = []
    for name in names:
        if name == _ATTACK_NO_PLATFORM:
            skipped["platforms_none"] = skipped.get("platforms_none", 0) + 1
        elif len(name) > _ATTACK_PLATFORM_MAX_CHARS or len(out) >= _ATTACK_PLATFORMS_MAX_ITEMS:
            skipped["platforms"] = skipped.get("platforms", 0) + 1
        else:
            out.append(name)
    return out, skipped


def _extract_attack_domain_tags(tags: List[Dict[str, Any]]) -> List[str]:
    """Every ``attack-domain:<domain>`` tag (``enterprise``, ``ics``, ``mobile``) in order, each once, with no default
    (2026-11-28): the ATT&CK domains of a group or software (``x_mitre_domains``). Technique and Tactic keep the one
    ``attack_domain`` of ``_extract_attack_domain_tag``."""
    out: List[str] = []
    for tag in tags:
        name = tag.get("name", "") if isinstance(tag, dict) else str(tag)
        if isinstance(name, str) and name.lower().startswith("attack-domain:"):
            domain = name[len("attack-domain:") :].strip().lower()
            if domain in _ATTACK_DOMAINS and domain not in out:
                out.append(domain)
    return out


def _attack_item_props(source_id: str, mitre_id: Any, *, domains: Optional[List[str]] = None) -> Dict[str, Any]:
    """The ATT&CK node properties of a MITRE record's item (2026-11-28): ``attack_url`` from its ATT&CK id and, for a
    group or software, ``attack_domains``; ``{}`` for any other source's record."""
    if canonical_source_id(source_id) != "mitre_attck":
        return {}
    out: Dict[str, Any] = {}
    url = attack_page_url(mitre_id)
    if url:
        out["attack_url"] = url
    if domains is not None:
        out["attack_domains"] = domains
    return out


def _extract_attack_domain_tag(tags: List[Dict[str, Any]]) -> str:
    """Rehydrate the ``attack-domain:<domain>`` MISP tag (2026-10) — ``enterprise`` when absent."""
    for tag in tags:
        name = tag.get("name", "") if isinstance(tag, dict) else str(tag)
        if isinstance(name, str) and name.lower().startswith("attack-domain:"):
            domain = name[len("attack-domain:") :].strip().lower()
            if domain in ("enterprise", "ics", "mobile"):
                return domain
    return "enterprise"


# 2026-10: written by ``MISPWriter`` (``misp_writer.ATTACK_DEPRECATED_TAG``) on an item ATT&CK
# deprecated (``x_mitre_deprecated``: retired, no successor).
_ATTACK_DEPRECATED_TAG = "attack-status:deprecated"


def _extract_deprecated_tag(tags: List[Dict[str, Any]]) -> bool:
    """True when the attribute carries the ``attack-status:deprecated`` tag (2026-10).

    The item then carries ``deprecated: True`` and the merge sets ``n.deprecated = true`` on
    the node: a deprecated ATT&CK object keeps its node and links, marked so consumers can filter.
    """
    for tag in tags:
        name = tag.get("name", "") if isinstance(tag, dict) else str(tag)
        if isinstance(name, str) and name.strip().lower() == _ATTACK_DEPRECATED_TAG:
            return True
    return False


def _dedupe_casefold(values: Any) -> List[str]:
    """Non-empty strings, de-duplicated case-insensitively, first-seen order (2026-10)."""
    out: List[str] = []
    seen: set = set()
    for value in values:
        key = value.casefold()
        if value and key not in seen:
            seen.add(key)
            out.append(value)
    return out


def _pair_without_software_id(pair: str) -> str:
    """``"family::adversary"`` or ``"family::adversary::pulse"`` with the family's ATT&CK software id
    suffix removed (2026-10): ``"Cobalt Strike - S0154::apt29::p1"`` → ``"Cobalt Strike::apt29::p1"``.
    A pair without the separator is returned unchanged."""
    family, sep, rest = pair.partition("::")
    if not sep:
        return pair
    return f"{split_attack_software_id(family)[0]}::{rest}"


def _pulse_family_lists(otx_meta: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """``OTX_META.mf`` / ``.pa`` as the indicator's ``pulse_malware_families`` /
    ``pulse_malware_actor_pairs``: stripped, empty entries and pairs without ``::`` dropped; a value
    that is not a JSON list is no list (``_meta_list``).

    2026-10: family names lose an ATT&CK software id suffix (attributes written before carry
    ``"Cobalt Strike - S0154"``), as the Malware node is named, and the lists are de-duplicated
    case-insensitively; build_relationships 9b / 2d strip the suffix too, for indicators already on
    the graph.
    """
    families = _dedupe_casefold(
        split_attack_software_id(str(x))[0] for x in _meta_list(otx_meta, "mf") if str(x).strip()
    )
    pairs = _dedupe_casefold(
        _pair_without_software_id(str(x).strip()) for x in _meta_list(otx_meta, "pa") if "::" in str(x)
    )
    return families, pairs


def _extract_alias_tags(tags: List[Dict[str, Any]]) -> List[str]:
    """Rehydrate ``alias:<name>`` MISP tags into an aliases list.

    The MISP-side carrier is written by MISPWriter for ThreatActor,
    Malware and Tool attributes (capped at 20 tags / 100 chars each at
    write time); the Tool item reads them since 2026-11-28.
    This is the read half of the alias round-trip (2026-06) — before it
    existed, parse_attribute hardcoded ``aliases: []`` and every
    MISP-sourced actor/malware lost its aliases, disabling the
    alias-matching branches in build_relationships Q2/Q9.

    Entries are NFC-normalized (parity with node_identity name handling —
    build_relationships Q2/Q9 compare via ``toLower(trim(...))`` which does
    NOT unicode-normalize, so a non-NFC alias like NFD "Café" would never
    match an NFC-stored actor name without this). Order-preserving
    case-insensitive dedup. Not otherwise filtered here — merge_actor /
    merge_malware apply the PR-N14 sanitizer (50-item cap, placeholder
    filter, 200-char truncation) downstream, keeping one enforcement point.
    """
    import unicodedata

    aliases: List[str] = []
    seen: set = set()
    for tag in tags:
        tag_name = tag.get("name", "")
        if not isinstance(tag_name, str) or not tag_name.startswith("alias:"):
            continue
        alias = unicodedata.normalize("NFC", tag_name[len("alias:") :]).strip()
        key = alias.lower()
        if alias and key not in seen:
            seen.add(key)
            aliases.append(alias)
    return aliases


# --------------------------------------------------------------------------- #
# Report records (2026-11-28): the sync reads every event's Event Reports right after the event's fetch
# (``_collect_event_reports``) and turns the records among them into report nodes in one phase after all event loops
# (``_run_report_phase``): ``ThreatReport`` for an OTX pulse, ``VulnerabilityAdvisory`` for a CISA ICS advisory.
# --------------------------------------------------------------------------- #

# What became of each report row a run listed; ``listed`` is the sum of the others. ``written`` and ``unchanged``
# count the accepted records, one per node; ``duplicate`` counts a row whose record another listed row of the run
# also holds (MISP keeps one row per uuid, so only a change while the run reads gives one): one of the two is bound.
# An item of a report answer that is no report row is no row: it is counted apart (``report_items_unreadable``).
REPORT_ROW_OUTCOMES: Tuple[str, ...] = (
    "listed",
    "written",
    "unchanged",
    "duplicate",
    "deleted_in_misp",
    "rejected",
    "invalid",
    "not_record",
    "failed",
)
# Why the run deleted a report node: its row is soft-deleted in MISP, its event no longer lists it, its event is gone.
REPORT_DELETE_REASONS: Tuple[str, ...] = ("row_deleted", "absent_in_event", "event_gone")
# Rows of neither report source (a report a MISP user added to another event) are counted under this source.
REPORT_OTHER_SOURCE = "other"
REPORT_STAT_SOURCES: Tuple[str, ...] = report_records.REPORT_SOURCES + (REPORT_OTHER_SOURCE,)
# The members a record names, by kind, that the link pass resolves (``unresolved_<kind>`` on the node).
REPORT_MEMBER_KINDS: Dict[str, Tuple[str, ...]] = {
    report_records.SOURCE_OTX: ("indicators", "cves", "malware", "actors", "techniques", "sectors"),
    report_records.SOURCE_CISA_ICS: ("cves", "sectors"),
}
# full: a full sync (no window, no sector); listed: a sector run; incremental: a windowed run.
REPORT_PHASE_MODES: Tuple[str, ...] = ("full", "listed", "incremental")
# At most this many uuids or refs name the rows of one aggregated log line.
_REPORT_LOG_REFS = 10
# The counts of the re-link pass (``_relink_report_records``): nodes due, records read again, records that could not
# be read, nodes beyond EDGEGUARD_REPORT_RELINK_MAX, and whether the per-event index was read (1) instead of views.
REPORT_RELINK_COUNTS: Tuple[str, ...] = ("due", "read", "failed", "deferred", "by_index")
# The re-link pass stops reading after this many MISP requests in a row failed for MISP as a whole (a 5xx, a timeout,
# a connection error; each request already spent its retries): the records not read count as failed and stay due
# (2026-11-28). A request MISP answered for the one record (a 4xx, no such report) breaks the run of failures.
REPORT_RELINK_MAX_TRANSIENT_FAILURES = 3


class EventReports(NamedTuple):
    """The report rows of one event as the sync read them right after the event's fetch (``_collect_event_reports``).
    The contents are read once (``report_records.read_content``) and not kept."""

    event_id: str
    info: Optional[str]  # ``Event.info``
    orgc: Optional[Dict[str, Any]]  # the event's creator organisation (``id``, ``uuid``, ``name``)
    event_tags: Optional[List[str]]  # the event's tag names; None when the answer carried no ``Tag``
    path: str  # "view" (the event answer's ``EventReport``), "index" (``/eventReports/index``) or "" (not read)
    tags_known: bool  # the rows carry their own tags (the view)
    listing_complete: bool  # every report of the event was listed; False after a failed listing
    rows: Tuple[report_records.ReportRow, ...]  # without their content
    reads: Tuple[report_records.ContentRead, ...]  # one per row
    skipped: int  # items of the answer that were no report rows


class AcceptedReport(NamedTuple):
    """A record that passed binding this run, as the report phase hands it to the link pass."""

    record_ref: str
    label: str
    record: Dict[str, Any]
    node: report_nodes.NodeRow
    event_id: str
    state: Optional[Dict[str, Any]]  # the node's stored state before this run (None: no node)
    selected: bool  # its node was (re)written this run
    written: bool  # the write succeeded


def _listing_unreadable(entry: EventReports) -> Tuple[int, int]:
    """The parts of an event's report listing the sync cannot read: ``(items, rows)``, the items of the answer that
    are no report rows (``EventReports.skipped``) and the rows without a canonical uuid. Either may be the record of
    any node of the event: the reconcile deletes no node of such an event as absent, and the re-link pass reads the
    due records of such an event again as for an event the run did not list (2026-11-28)."""
    no_uuid = sum(1 for row in entry.rows if not report_records.is_canonical_uuid(row.uuid))
    return int(entry.skipped or 0), no_uuid


def _int_or_zero(value: Any) -> int:
    """A stored count as an int: a whole number as it is, anything else (None, a bool, text) 0."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _numeric_key(value: str) -> Tuple[int, str]:
    """Sort key of MISP ids: numbers in numeric order, then any other text. 2026-12-19 (S1b, D5): an id is a number
    only with 1 to 18 ASCII digits, as ``link_tlp.cap_event_ids`` and the Cypher ``capped_event_ids`` read it."""
    text = str(value)
    return (int(text), "") if link_tlp._is_digits(text) else (1 << 62, text)


# The rebuild of open values (``_rebuild_open_values``, 2026-12-26): the nodes of one read and of one write, and the
# attributes of one MISP request.
OPEN_VALUES_READ_BATCH = 5000
OPEN_VALUES_WRITE_BATCH = 500
OPEN_VALUES_MISP_BATCH = 200


_ITEM_LABELS = {
    "actor": "ThreatActor",
    "malware": "Malware",
    "technique": "Technique",
    "tactic": "Tactic",
    "tool": "Tool",
}


def _item_node_uuid(item: Mapping[str, Any]) -> Optional[str]:
    """The uuid of the node a parsed item is written on, None for an item without a key."""
    if _item_is_vulnerability_sync_bucket(dict(item)):
        cve_id = resolve_vulnerability_cve_id(dict(item))
        return compute_node_uuid("CVE", {"cve_id": cve_id}) if cve_id else None
    if item.get("value"):
        key = {"indicator_type": item.get("indicator_type"), "value": item["value"]}
        return compute_node_uuid("Indicator", canonicalize_merge_key("Indicator", key))
    label = _ITEM_LABELS.get(str(item.get("type")))
    prop = "name" if label in ("ThreatActor", "Malware") else "mitre_id"
    if label is None or not item.get(prop):
        return None
    return compute_node_uuid(label, canonicalize_merge_key(label, {prop: item[prop]}))


def _batches(values: List[str], size: int) -> Iterator[List[str]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def _no_links_settled() -> Dict[str, int]:
    """``link_tlp_links_settled`` before a settle: 0 for every feed and campaign link type (the links the settler visits)
    and for every kind the link compiler writes, under its ``link_tlp.kind_label`` (2026-12-21)."""
    names = link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES
    return dict.fromkeys([*names, *(link_tlp.kind_label(kind) for kind in link_tlp.COMPILED_KINDS)], 0)


def _report_phase_stats() -> Dict[str, Any]:
    """The report counters of one run, every key present (``MISPToNeo4jSync.stats``)."""
    return {
        "report_records": {source: dict.fromkeys(REPORT_ROW_OUTCOMES, 0) for source in REPORT_STAT_SOURCES},
        # Report steps that failed (the rule tables, listing, writer organisation, node states, node row, node write,
        # restrict, links, reconcile, the phase itself); a value above 0 fails the run. Never part of
        # ``total_errors`` or ``events_failed``.
        "report_errors": 0,
        "report_nodes_deleted": {
            source: dict.fromkeys(REPORT_DELETE_REASONS, 0) for source in report_records.REPORT_SOURCES
        },
        # Report nodes a run did not delete because of EDGEGUARD_REPORT_SYNC_MAX_DELETIONS.
        "report_deletions_refused": 0,
        # Deleted rows whose node did not exist (nothing to delete).
        "report_rows_seen_deleted": 0,
        "report_records_description_edited": 0,
        "report_records_rejected": {source: {} for source in REPORT_STAT_SOURCES},
        # Items of a report answer that are no report rows (``EventReports.skipped``), by the source the event's name
        # gives: not rows, so in no row outcome; ``report_records_rejected`` counts them as ``invalid/item``.
        "report_items_unreadable": dict.fromkeys(REPORT_STAT_SOURCES, 0),
        "report_tlp_tag_mismatch": 0,
        # 2026-11-29 (``link_tlp``): link rows of a report feed that name no record of it (written as F), and the
        # failed steps of the feed-link levels (the levels map read at the start, the settler's reads, visits and
        # stamp; a value above 0 fails the run). The settler (``_settle_link_tlp``): the links it visited by type, the
        # refs it moved to the restricted list and back to the open list, the refs without a report node by feed, and
        # the visited links of a report-joined kind whose level failed closed (no stating report among their refs).
        "link_rows_report_feed_without_ref": 0,
        "link_tlp_errors": 0,
        "link_tlp_links_settled": _no_links_settled(),
        "link_tlp_refs_restricted": 0,
        "link_tlp_refs_opened": 0,
        "link_tlp_missing_refs": dict.fromkeys(link_tlp.REPORT_FEEDS, 0),
        "link_tlp_unjoined": 0,
        # Records gated without their report tags (read through the reports index, no level carried), by source.
        "report_tags_unread": {source: 0 for source in report_records.REPORT_SOURCES},
        # EdgeGuard report nodes left on another node rule version after the writes (a full sync rewrites them).
        "report_nodes_other_rules": 0,
        # Rows that do not bind whose uuid is an EdgeGuard report node (kept), and those nodes restricted to a stricter
        # TLP MISP now gives them (``_restrict_unbound_report_nodes``).
        "report_unbound_rows_with_node": 0,
        "report_nodes_restricted_unbound": 0,
        # EdgeGuard report nodes this run held out of the re-link pass (2026-11-28, ``report_nodes.RELINK_HELD_AT``):
        # kept for a row that does not bind, or read again by the re-link pass and soft-deleted in MISP.
        "report_relink_held": 0,
        # The link pass (build spec PR5-7 item 4): template rows sent, links created (the capped join's included),
        # deleted (token deletes), linked beyond a capped record's list; members without a target by link type; stated
        # adversary names the chain set aside and ATT&CK values that are no id; records whose node the link write did
        # not find; the re-link pass (records no event of the run held: due, read again, not readable, deferred).
        "report_relink_deferred": 0,
        "report_link_rows_written": 0,
        "report_links_created": 0,
        "report_links_deleted": 0,
        "report_links_beyond_list": 0,
        **{f"report_links_unresolved_{rel_type}": 0 for rel_type in report_links.REPORT_LINK_TYPES},
        "report_actor_names_dropped": 0,
        "report_attack_ids_invalid": 0,
        "report_links_missing_nodes": 0,
        "report_relink": dict.fromkeys(REPORT_RELINK_COUNTS, 0),
        "report_members_unresolved": {source: dict.fromkeys(kinds, 0) for source, kinds in REPORT_MEMBER_KINDS.items()},
        "report_countries_unmapped": 0,
        "ics_sector_values_unknown": 0,
        # CISA ICS remediation categories of the advisories whose ADVISES_ON_CVE links this run wrote (build spec
        # B24): of the stored form but outside CSAF's list (counted for every such advisory; a public advisory's links
        # hold them, a restricted one's withhold them), and not of the form ``^[a-z_]{1,64}$`` (left out, counted).
        "ics_remediation_categories_unknown": 0,
        "ics_remediation_categories_dropped": 0,
        # CVE entries of those advisories naming no CVE of the record's ``cve_ids`` (no link; none expected).
        "ics_entries_outside_cve_ids": 0,
        "report_events": 0,
        "report_phase_mode": None,
        # OTX per-pulse copies on indicators (``_gate_otx_pulse_copies``).
        "pulse_copies_dropped_at_sync": 0,
        "otx_pulse_tlp_unknown": 0,
    }


class MispAnswerNotJson(ValueError):
    """MISP answered a request with a body that is not JSON (the message names the path only, never the body)."""


class MISPToNeo4jSync:
    """
    Synchronizes threat intelligence from MISP to Neo4j.

    Production-ready features:
    - Comprehensive error handling with proper logging
    - Retry logic with exponential backoff
    - Circuit breaker pattern for extended outages
    - Health checks before sync operations
    - Prometheus metrics for alerting
    - Batch processing for better performance
    - Statistics tracking
    """

    # Source mapping from MISP event/tag names to Neo4j source_ids.
    # Every entry must map to the *actual* originating source, not a proxy.
    # PR (S5) (Logic Tracker MED): the canonical Neo4j source_id
    # MUST match the value the collector emits (config.SOURCE_TAGS).
    # CISA collector emits ``cisa_kev`` (via SOURCE_TAGS["cisa"]) — the
    # mapping target here MUST be ``cisa_kev`` to keep all the per-source
    # node properties (n.tags, n.source) using ONE canonical literal
    # rather than two (``cisa`` vs ``cisa_kev``) that won't dedupe via
    # apoc.coll.toSet. Same for any other source whose collector tag
    # differs from a "human" source label here.
    # Derived from ``source_registry`` (2026-10): this used to be a hand-kept copy, so a
    # source registered there but missing here was silently synced as ``misp``.
    SOURCE_MAPPING = misp_tag_to_canonical_map()

    # MISP attribute type to EdgeGuard type mapping: ``graph_member_keys.MISP_TO_GRAPH_TYPE`` (2026-11-28: moved
    # there, beside the report member keys that use it; this is the same dict). ``ip-dst`` / ``ip-src`` hold IPv4 and
    # IPv6 addresses alike: ``parse_attribute`` decides by the value (``graph_member_keys.indicator_graph_type``).
    TYPE_MAPPING = MISP_TO_GRAPH_TYPE

    def __init__(self, misp_url: str = None, misp_api_key: str = None, neo4j_client: Neo4jClient = None):
        self.misp_url = misp_url or MISP_URL
        self.misp_api_key = misp_api_key or MISP_API_KEY
        # Initialize Neo4j client if not provided
        if neo4j_client is None:
            try:
                from neo4j_client import Neo4jClient

                self.neo4j = Neo4jClient()
                self.neo4j.connect()
            except Exception as e:
                logger.warning(f"Could not initialize Neo4j client: {e}")
                self.neo4j = None
        else:
            self.neo4j = neo4j_client

        # Get circuit breakers
        self.misp_circuit = MISP_CIRCUIT_BREAKER
        self.neo4j_circuit = NEO4J_CIRCUIT_BREAKER

        self.session = requests.Session()
        # Match MISPHealthCheck / PyMISP: honor EDGEGUARD_SSL_VERIFY on every request
        # (explicit verify= on individual calls is redundant but safe; default catches any new code paths).
        self.session.verify = SSL_VERIFY
        # MISP often returns HTML (login redirect) without Accept: application/json on API routes.
        self.session.headers.update(
            {
                "Authorization": self.misp_api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )
        apply_misp_http_host_header(self.session)

        self._untrusted_events: Set[str] = set()
        self.stats = {
            "events_processed": 0,
            "events_failed": 0,
            # Subset of events_failed: the event details could not be fetched from MISP.
            "events_unfetchable": 0,
            # 2026-12-24: listed events left out for their creator organisation (``_of_trusted_creators``).
            "events_untrusted_creator": 0,
            "indicators_synced": 0,
            "vulnerabilities_synced": 0,
            "malware_synced": 0,
            "actors_synced": 0,
            "techniques_synced": 0,
            # 2026-10 (curated packages): the claims in the graph after the settle that have their link, and those that
            # do not: the claim's object, or its subject, is not in the graph (``_count_curated_claims``, [CURATED]).
            "curated_claims_attached": 0,
            "curated_claims_unattached": 0,
            # 2026-12-23: the claims the run read (of a registered curated source).
            "curated_claims_read": 0,
            # 2026-11-28: of those, the claims of an event ``run()`` did not hold back to the end of the run (its
            # listing row named no registered curated source tag), and how many of them have a subject that was not in
            # the graph yet ([CURATED-ORDER]).
            "curated_claims_not_held_back": 0,
            "curated_claims_not_held_back_unattached": 0,
            # Items no merge path accepts (unknown type, indicator without a value); reported in
            # the run summary, counted neither as successes nor as errors.
            "items_unroutable": 0,
            # 2026-10-20: ``text`` attributes that start like an ATT&CK id but hold no valid one (a value
            # MISP's Import Regexp rules rewrote), skipped with an [ATTACK-VALUE] warning.
            "attack_values_skipped": 0,
            # 2026-10: events fetched in pages that arrived with fewer attribute rows than the MISP
            # index lists ([PAGED-FETCH-INCOMPLETE]), each event once per run however often it is
            # fetched (``_paged_incomplete_ids``); reported in the run summary, not an error.
            "events_paged_incomplete": 0,
            # 2026-12-24 (S4): the entries taken off the graph because MISP no longer holds them (``_retract_records``)
            "events_incomplete": 0,
            "events_reread_for_tags": 0,
            "events_unread_kept": 0,
            "records_retracted": 0,
            "facts_retracted": 0,
            "records_closed": 0,
            "records_moved_unconfirmed": 0,
            "records_retraction_refused": 0,
            "record_retraction_errors": 0,
            # 2026-11: CVE batches written one CVE at a time after their batched write failed
            # ([CVE-BATCH-FALLBACK]), and the CVEs they held; reported in the run summary, not errors.
            "cve_batch_fallbacks": 0,
            "cve_batch_fallback_cves": 0,
            # 2026-11-28: CVE records the batched write could not take, written alone (``_count_cve_unbatched``;
            # 0 expected), and the CVE source facts left out by a bound per field (``_count_cve_source_skips``).
            "cve_unbatched_records": 0,
            "cve_source_values_skipped": {},
            # 2026-12-19 (S1b, build spec 0.2.1-0.2.4, S1-13): records keyed "<event id>/<attribute id>" (no canonical
            # attribute uuid), record dates that did not parse (left out of their entries) and SOURCED_FROM edges
            # whose record or fact list passed 512 entries (``Neo4jClient.take_link_input_counts``).
            "records_without_uuid": 0,
            "record_dates_unparsed": 0,
            "link_inputs_large": 0,
            # records of copies of another source in one event, not stored (an open owner point of 0.2.1/0.2.2)
            "records_other_source_copy_dropped": 0,
            # 2026-12-19 (S1b, build spec S1-4, S1-13): curated claims under a source that is not a registered curated
            # source (no fact written), curated claims whose subject is not in the graph (written at a later run that
            # finds it; every curated event is re-read in every run) and tool sector tag rows not stored (O-D2).
            "curated_claims_unregistered_source": 0,
            "curated_claims_subject_missing": 0,
            "tool_sector_tag_rows_dropped": 0,
            # 2026-12-23: sector tag facts that name a sector EdgeGuard has no node for (kept as facts, no link).
            "sector_tags_untracked": 0,
            # 2026-12-23: curated package attributes whose facts were not written (a batch that failed for good). The
            # fact is the only carrier of a technique claim, so this count fails the run.
            "curated_facts_failed": 0,
            # 2026-12-19 (S1b, S1-4.6, S1-4.7): attributes of a curated source without claims (no node written;
            # ``sync_to_neo4j``), curated package events outside the window re-read in full, and re-read listings
            # that were truncated or failed (the windowed run goes on; ``_curated_events_not_listed``).
            "curated_source_items_skipped": 0,
            "curated_events_reread": 0,
            "curated_reread_incomplete": 0,
            # 2026-11-28: list-source values ``feed_facts.parse`` did not lift, "<source>|<prop>|<reason>" -> count
            # ([FEED-FACT]); reported in the run summary, not errors (MISP keeps them).
            "feed_facts_dropped": {},
            "errors": 0,
            "start_time": None,
            "end_time": None,
            "circuit_breaker_states": {},
            # 2026-11-28: report records (``_run_report_phase``) and the OTX copy gate (``_gate_otx_pulse_copies``).
            **_report_phase_stats(),
        }
        # 2026-11-28: the report rows of every event of the run, by event id (``_collect_event_reports``; the last
        # fetch of an event wins), and the event index rows by id (their ``Orgc``).
        self._report_inbox: Dict[str, EventReports] = {}
        self._event_index_rows: Dict[str, Dict[str, Any]] = {}
        # Per event: indicators whose OTX copies the gate dropped, and OTX indicators without a known pulse TLP.
        self._otx_gate_notes: Dict[str, Dict[str, int]] = {}
        self._writer_org_failure: Optional[str] = None
        # Set when ``run()`` returns False so callers (e.g. baseline DAG) can surface a short reason.
        self._last_sync_failure_reason: Optional[str] = None
        self._consecutive_conn_failures: int = 0
        # Incremental window for the per-attribute filter (``_attribute_filter_since``); set by ``run()``.
        self._attr_since: Optional[datetime] = None
        # The canonical threat-actor reference; ``run()`` loads it first (``_report_actor_reference``).
        self._actor_reference: Optional[CanonicalReference] = None

    def _report_actor_reference(self) -> CanonicalReference:
        """The canonical threat-actor reference that tells how many actors a report names and which
        threat-actor names were reviewed as no actors. ``run()`` loads it before it reads or writes anything
        and refuses to start without it (2026-12-21); raises ``ReferenceUnavailable``."""
        reference = getattr(self, "_actor_reference", None)
        if reference is None:
            reference = self._actor_reference = load_canonical_reference()
        return reference

    def health_check_misp(self) -> Dict[str, Any]:
        """
        Check MISP health before operations using the shared MISPHealthCheck.

        Returns:
            Dict with health status compatible with resilience.check_service_health
        """
        checker = MISPHealthCheck(url=self.misp_url, api_key=self.misp_api_key, verify_ssl=SSL_VERIFY)
        status = checker.check_health()
        # Sync needs API + DB; workers optional (matches Airflow preflight / healthy_for_collection).
        ok = bool(status.get("healthy_for_collection", False))
        return {
            "healthy": ok,
            "response_time_ms": None,
            "status_code": 200 if ok else None,
            "details": status.to_dict(),
        }

    def health_check_neo4j(self) -> Dict[str, Any]:
        """
        Check Neo4j health before operations.

        Returns:
            Dict with health status
        """
        if not self.neo4j:
            return {"healthy": False, "error": "Neo4j client not initialized"}

        try:
            return self.neo4j.health_check()
        except Exception as e:
            logger.error(f"Neo4j health check failed: {e}")
            return {"healthy": False, "error": str(e)}

    def check_services_available(self) -> Tuple[bool, str]:
        """
        Check if both MISP and Neo4j are available.

        Returns:
            Tuple of (all_available, message)
        """
        # Check MISP circuit breaker and health
        if not self.misp_circuit.can_execute():
            msg = f"MISP circuit breaker is {self.misp_circuit.state.name}"
            logger.warning(msg)
            return False, msg

        misp_health = check_service_health("misp", self.health_check_misp)
        if not misp_health:
            self.misp_circuit.record_failure()
            msg = "MISP health check failed"
            logger.warning(msg)
            return False, msg

        # Check Neo4j circuit breaker and health
        if not self.neo4j_circuit.can_execute():
            msg = f"Neo4j circuit breaker is {self.neo4j_circuit.state.name}"
            logger.warning(msg)
            return False, msg

        neo4j_health = check_service_health("neo4j", self.health_check_neo4j)
        if not neo4j_health:
            self.neo4j_circuit.record_failure()
            msg = "Neo4j health check failed"
            logger.warning(msg)
            return False, msg

        # Both healthy - record success
        self.misp_circuit.record_success()
        self.neo4j_circuit.record_success()

        return True, "All services available"

    def connect(self) -> bool:
        """Connect to both MISP and Neo4j with circuit breaker protection."""
        logger.info("🔌 Starting connection to databases...")

        # Check if services are available
        available, msg = self.check_services_available()
        if not available:
            logger.error(f"[ERR] Service availability check failed: {msg}")
            record_collection_failure("misp_to_neo4j", msg)
            return False

        # Initialize Neo4j if not provided
        if not self.neo4j:
            logger.info("Initializing Neo4j client...")
            self.neo4j = Neo4jClient()

        # Connect to Neo4j
        try:
            neo4j_ok = self.neo4j.connect()
        except Exception as e:
            neo4j_ok = False
            logger.error("[ERR] Neo4j connect raised after retries: %s", e)
        if not neo4j_ok:
            logger.error("[ERR] Failed to connect to Neo4j")
            self.neo4j_circuit.record_failure()
            record_collection_failure("neo4j", "Connection failed")
            return False

        # Run Neo4j health check
        neo4j_health = self.neo4j.health_check()
        logger.info(f"🏥 Neo4j health: {neo4j_health}")

        # Run MISP health check
        misp_health = self.health_check_misp()
        logger.info(f"🏥 MISP health: {misp_health}")

        if not misp_health.get("healthy", False):
            logger.warning(f"[WARN] MISP health check warning: {misp_health.get('error', 'Unknown')}")
            self.misp_circuit.record_failure()

        if not neo4j_health.get("healthy", False):
            logger.warning(f"[WARN] Neo4j health check warning: {neo4j_health.get('error', 'Unknown')}")
            self.neo4j_circuit.record_failure()

        # Ensure schema and sources exist
        logger.info("Setting up Neo4j schema...")
        self.neo4j.create_constraints()
        self.neo4j.create_indexes()
        if not self.neo4j.ensure_sources():
            # 2026-12-24: a record written without its Source node leaves no SOURCED_FROM edge, and from those edges
            # come the node's public fields and its links.
            logger.error("[ERR] The Source nodes could not be created: every record's edge needs them")
            self.neo4j_circuit.record_failure()
            record_collection_failure("neo4j", "Source nodes")
            return False
        if not self.neo4j.ensure_sectors():
            logger.error("[ERR] The Sector nodes could not be created: the reports' sector links need them")
            self.neo4j_circuit.record_failure()
            record_collection_failure("neo4j", "Sector nodes")
            return False

        logger.info("[OK] Database connections established")

        # Record success
        record_collection_success("misp_to_neo4j")
        return True

    @retry_with_backoff(max_retries=MAX_RETRIES)
    def fetch_edgeguard_events(self, since: datetime = None, sector: str = None) -> List[Dict]:
        """
        Fetch EdgeGuard events from MISP.

        Prefers paginated ``/events/index`` (or ``/events``): lightweight list rows without scanning
        all attributes (avoids restSearch timeouts on huge events). Falls back to PyMISP/restSearch
        if index endpoints are unavailable. 2026-10: the fallback asks for event headers only
        (``metadata``), narrows with ``eventinfo`` and keeps the rows ``_is_edgeguard_index_event``
        accepts (see ``_fallback_search_filters``).

        Args:
            since: Only fetch events modified since this datetime
            sector: Sector to fetch events for (applies sector-specific time ranges)

        Returns:
            List of MISP event dicts

        Raises:
            ``_MispFallbackHardError`` when the listing cannot be completed (2026-10: also a failed
            later index page and any unexpected error, which used to return the partial list), and
            the transient ``requests`` errors once ``@retry_with_backoff`` has used its retries.
        """
        events: List[Any] = []

        try:
            # Apply sector-specific time ranges if sector provided and no explicit since
            if sector and not since:
                since_str = get_sector_cutoff_date(sector)
                since = datetime.strptime(since_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                logger.info(f"Applying {sector} sector time range: fetching events since {since_str}")

            logger.info(f"Fetching EdgeGuard events from MISP (since: {since})...")

            indexed = _fetch_edgeguard_events_via_requests_index(self.session, self.misp_url, since)
            if INDEX_FETCH_STATE.get("truncated"):
                self.stats["events_index_truncated"] = True
            if indexed is not None:
                normalized = normalize_misp_event_index_payload(indexed)
                if normalized:
                    logger.info(f"[FETCH] Normalized {len(normalized)} MISP event(s) for processing")
                elif indexed:
                    logger.warning("[FETCH] Index returned rows but normalized to 0 events — check payload shape")
                return self._of_trusted_creators(normalized)

            # PR-N29 (Holistic H3, pre-baseline audit 2026-04-23): pre-N29
            # this fallback used ``limit: 1000`` with NO pagination. For
            # a 730d baseline against a populated MISP (empirically >1000
            # events in the 2026-04-19 incident), the fallback silently
            # truncated. ``EdgeGuardSyncCoverageGap`` alert compares
            # processed vs ``edgeguard_sync_events_index_total`` which IS
            # the truncated count — so no gap was visible. Fix: paginate
            # both the PyMISP and requests-restSearch branches, matching
            # the 500-per-page cadence of the primary index path.
            logger.warning(
                "[MISP-FETCH-FALLBACK-ACTIVE] Event index unavailable — falling "
                "back to PyMISP / restSearch with pagination. This path is slower "
                "than the index; investigate WHY the index failed. Grep this "
                "token in logs to correlate with other failure modes."
            )

            # Pagination bounds (PR-N29 H3):
            _FALLBACK_PAGE_SIZE = 500  # matches the primary index path cadence
            _FALLBACK_MAX_PAGES = 200  # 100K-event safety cap; raise if needed

            # PR-N31: record fallback-engaged metric. Paired with
            # EdgeGuardMispFetchFallbackActive alert in prometheus/alerts.yml.
            # Counter (not Gauge) so rate() over time answers the operator's
            # question "how often are we falling back?" — not just the most
            # recent run's status.
            record_misp_fetch_fallback("pymisp", "engaged")

            # Fallback: PyMISP restSearch (can be expensive on very large instances).
            try:
                from pymisp import PyMISP

                misp = PyMISP(self.misp_url, self.misp_api_key, **_pymisp_client_kwargs())

                events = []
                for page in range(1, _FALLBACK_MAX_PAGES + 1):
                    search_kwargs: dict = {
                        "limit": _FALLBACK_PAGE_SIZE,
                        "page": page,
                        **_fallback_search_filters(),
                    }
                    if since:
                        search_kwargs["timestamp"] = int(since.timestamp())

                    page_result = misp.search(controller="events", **search_kwargs)
                    if not page_result:
                        break
                    # PR-N29 Bugbot round 2 (2026-04-24, MED): PyMISP can
                    # return a list, ``{"response": [...]}``, or
                    # ``{"errors": ...}`` depending on version + error path.
                    # ``list(dict)`` would yield the dict's KEYS as bare
                    # strings ("response", "errors") — those then go into
                    # ``events`` and downstream normalize drops them all
                    # to zero, with the loop logging "successful pagination."
                    # Mirror the requests-restSearch branch's explicit
                    # unwrap below.
                    if isinstance(page_result, dict):
                        if "errors" in page_result:
                            logger.error(
                                "[MISP-FETCH-FALLBACK] PyMISP page %d returned "
                                "errors payload: %s — aborting fallback (%d good "
                                "pages already collected).",
                                page,
                                page_result.get("errors"),
                                page - 1,
                            )
                            raise _MispFallbackHardError(
                                f"MISP fallback PyMISP errors on page {page}: {page_result.get('errors')}"
                            )
                        page_rows = page_result.get("response") or []
                    elif isinstance(page_result, list):
                        page_rows = page_result
                    else:
                        logger.error(
                            "[MISP-FETCH-FALLBACK] PyMISP page %d returned "
                            "unexpected payload type %s — aborting fallback.",
                            page,
                            error_for_log(page_result),
                        )
                        raise _MispFallbackHardError(
                            f"MISP fallback PyMISP unexpected payload type on page {page}: {type(page_result).__name__}"
                        )
                    if not page_rows:
                        break
                    # 2026-10: keep EdgeGuard events only; the short-page test below counts every row.
                    kept_rows = _edgeguard_fallback_rows(page_rows)
                    events.extend(kept_rows)
                    logger.info(
                        "[MISP-FETCH-FALLBACK] PyMISP page %d returned %d row(s), %d EdgeGuard event(s)",
                        page,
                        len(page_rows),
                        len(kept_rows),
                    )
                    if len(page_rows) < _FALLBACK_PAGE_SIZE:
                        # Short read — we're at the end.
                        break
                else:
                    # PR-N29 (multi-agent audit, 2026-04-24, HIGH-2): hitting the
                    # safety cap means we may have legitimately MORE events in
                    # MISP than the cap allows. Pre-fix this only logged; the
                    # outer ``except Exception`` then silently treated the
                    # truncated list as "all" events. Now raise so the operator
                    # SEES the cap-hit. To intentionally raise the cap, edit
                    # ``_FALLBACK_MAX_PAGES`` in this file.
                    logger.error(
                        "[MISP-FETCH-FALLBACK] PyMISP hit _FALLBACK_MAX_PAGES=%d cap "
                        "(~%d events). If MISP legitimately has more events, "
                        "raise the cap in src/run_misp_to_neo4j.py.",
                        _FALLBACK_MAX_PAGES,
                        _FALLBACK_MAX_PAGES * _FALLBACK_PAGE_SIZE,
                    )
                    raise _MispFallbackHardError(
                        f"MISP fallback PyMISP hit _FALLBACK_MAX_PAGES={_FALLBACK_MAX_PAGES} cap "
                        f"(~{_FALLBACK_MAX_PAGES * _FALLBACK_PAGE_SIZE} events collected). "
                        f"Refusing to treat truncated fallback as complete."
                    )

                if events:
                    logger.info(
                        f"[FETCH] PyMISP pagination returned {len(events)} row(s) total "
                        f"across {page} page(s) (since={since}); normalizing"
                    )
                else:
                    logger.info("No events found in MISP")

            except _MispFallbackHardError:
                # PR-N29 (multi-agent audit, 2026-04-24, HIGH-1): the sentinel
                # raised inside the PyMISP loop above (errors payload, unexpected
                # type, cap-hit) MUST escape this try/except — otherwise the
                # broad ``except Exception`` below treats the hard failure as a
                # transient PyMISP issue and falls through to the
                # requests-restSearch path, masking the real underlying problem
                # and producing a partial-success "no events found" outcome.
                # Re-raising hands control to the outer try/except, which has
                # its own sentinel re-raise that lets the failure surface to
                # the calling DAG (retries=0 on critical chain — see PR-N29 H1).
                # PR-N31: record before re-raising so the operator alert fires
                # on the actual hard-failure event.
                record_misp_fetch_fallback("pymisp", "hard_error")
                raise
            except Exception as e:
                # 2026-12-27: the error's class only; PyMISP's text quotes MISP's whole answer.
                logger.error(f"PyMISP error: {error_for_log(e)}, falling back to requests restSearch")
                # PR-N31: PyMISP failed with a non-sentinel exception — counts
                # as fallback-engaged on the requests path now. Pre-fix this
                # path silently fell through; the metric makes the cascade
                # operator-visible.
                record_misp_fetch_fallback("rest_search", "engaged")
                # PR-N29 H3: same pagination for the requests-restSearch path.
                # PR-N31: nested try/except around the loop so a sentinel
                # raised from any of the 4 hard-failure sites below
                # (non-200, errors-payload, unexpected-shape, cap-hit) is
                # attributed to "rest_search/hard_error" before propagating
                # to the outer ``except _MispFallbackHardError`` re-raise.
                # Symmetric with the PyMISP branch's recording above.
                try:
                    events = []
                    for page in range(1, _FALLBACK_MAX_PAGES + 1):
                        rest_body = {
                            "returnFormat": "json",
                            "limit": _FALLBACK_PAGE_SIZE,
                            "page": page,
                            **_fallback_search_filters(),
                        }
                        if since:
                            rest_body["timestamp"] = int(since.timestamp())

                        response = self.session.post(
                            f"{self.misp_url.rstrip('/')}/events/restSearch",
                            json=rest_body,
                            verify=SSL_VERIFY,
                            timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
                        )

                        if response.status_code != 200:
                            # PR-N29 Bugbot round 2 (2026-04-24, MED): pre-fix
                            # this was a silent ``break`` that kept the partial
                            # events list and downstream logged "collected N
                            # rows across M pages" as if successful. A non-200
                            # mid-pagination is a REAL error (3 good pages + a
                            # 500 on page 4 silently dropped 25% of the
                            # baseline). The ``EdgeGuardSyncCoverageGap`` alert
                            # doesn't catch this either because the index path
                            # isn't in play in fallback. Raise so the operator
                            # SEES the failure, can investigate WHY MISP 5xx'd
                            # mid-pagination, and the partial data isn't taken
                            # as ground truth.
                            logger.error(
                                "[MISP-FETCH-FALLBACK] restSearch HTTP %d on page %d "
                                "after %d good pages (%d events collected). NOT silently "
                                "truncating — re-raising so this surfaces as a sync error.",
                                response.status_code,
                                page,
                                page - 1,
                                len(events),
                            )
                            raise _MispFallbackHardError(
                                f"MISP fallback restSearch HTTP {response.status_code} on "
                                f"page {page} after {page - 1} good pages "
                                f"({len(events)} events collected). Investigate MISP backend; "
                                f"do NOT treat partial fallback as complete."
                            )
                        # 2026-10: a non-JSON answer (e.g. a proxy's HTML page with HTTP 200) ended up
                        # in the outer handler, which returned the pages read so far as the listing.
                        try:
                            page_data = response.json()
                        except ValueError as exc:
                            raise _MispFallbackHardError(
                                f"MISP fallback restSearch answered non-JSON on page {page} after {page - 1} "
                                f"good pages ({len(events)} events collected)"
                            ) from exc
                        # PR-N29 (multi-agent audit, 2026-04-24, HIGH-3 / Cross-Checker):
                        # MISP can return HTTP 200 with an ``{"errors": ...}`` body
                        # (e.g. ACL filter matched zero, broken sync user, malformed
                        # query). Pre-fix this silently became ``[]`` via
                        # ``.get("response") or []`` and the loop happily logged
                        # "0 row(s)" → ``break`` → "successful pagination" with
                        # zero events. Mirror the PyMISP branch above: errors is a
                        # hard failure, unexpected payload type is a hard failure,
                        # only list / wrapped-list payloads are accepted.
                        if isinstance(page_data, dict):
                            if "errors" in page_data:
                                logger.error(
                                    "[MISP-FETCH-FALLBACK] restSearch page %d returned "
                                    "errors payload: %s — aborting fallback (%d good "
                                    "pages already collected).",
                                    page,
                                    page_data.get("errors"),
                                    page - 1,
                                )
                                raise _MispFallbackHardError(
                                    f"MISP fallback restSearch errors on page {page}: {page_data.get('errors')}"
                                )
                            page_rows = page_data.get("response") or []
                        elif isinstance(page_data, list):
                            page_rows = page_data
                        else:
                            logger.error(
                                "[MISP-FETCH-FALLBACK] restSearch page %d returned "
                                "unexpected payload type %s — aborting fallback.",
                                page,
                                error_for_log(page_data),
                            )
                            raise _MispFallbackHardError(
                                f"MISP fallback restSearch unexpected payload type on page {page}: {type(page_data).__name__}"
                            )
                        if not page_rows:
                            break
                        # 2026-10: keep EdgeGuard events only; the short-page test below counts every row.
                        kept_rows = _edgeguard_fallback_rows(page_rows)
                        events.extend(kept_rows)
                        logger.info(
                            "[MISP-FETCH-FALLBACK] restSearch page %d returned %d row(s), %d EdgeGuard event(s)",
                            page,
                            len(page_rows),
                            len(kept_rows),
                        )
                        if len(page_rows) < _FALLBACK_PAGE_SIZE:
                            break
                    else:
                        # PR-N29 (multi-agent audit, 2026-04-24, HIGH-2): symmetric
                        # with the PyMISP cap-hit raise above. Hitting the safety
                        # cap means truncated coverage; refuse to treat it as
                        # complete.
                        logger.error(
                            "[MISP-FETCH-FALLBACK] restSearch hit _FALLBACK_MAX_PAGES=%d cap "
                            "(~%d events). If MISP legitimately has more events, "
                            "raise the cap in src/run_misp_to_neo4j.py.",
                            _FALLBACK_MAX_PAGES,
                            _FALLBACK_MAX_PAGES * _FALLBACK_PAGE_SIZE,
                        )
                        raise _MispFallbackHardError(
                            f"MISP fallback restSearch hit _FALLBACK_MAX_PAGES={_FALLBACK_MAX_PAGES} cap "
                            f"(~{_FALLBACK_MAX_PAGES * _FALLBACK_PAGE_SIZE} events collected). "
                            f"Refusing to treat truncated fallback as complete."
                        )
                except _MispFallbackHardError:
                    # PR-N31: symmetric with the PyMISP branch — record before
                    # propagating to the outer ``except _MispFallbackHardError``
                    # re-raise. Without this, restSearch hard errors would be
                    # invisible to Prometheus (only the engaged metric would
                    # increment) and the operator alert couldn't distinguish
                    # "fallback running fine" from "fallback also failing."
                    record_misp_fetch_fallback("rest_search", "hard_error")
                    raise
                except (
                    requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout,
                    requests.exceptions.ChunkedEncodingError,
                ):
                    raise  # transient: @retry_with_backoff re-runs the listing
                except Exception as exc:
                    # 2026-10: any other error here (e.g. a request error that is not transient)
                    # leaves the fallback listing as incomplete as an HTTP 5xx does. It reached the
                    # outer handler without ``hard_error`` being recorded, so only the warning
                    # fallback alert fired, not the critical one.
                    record_misp_fetch_fallback("rest_search", "hard_error")
                    raise _MispFallbackHardError(
                        f"MISP fallback restSearch failed on page {page} ({len(events)} events collected): "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc

                # PR-N29: pagination already collected all events; downstream
                # normalization runs on the ``events`` variable. Pre-N29 this
                # block had an ``if response.status_code == 200: events =
                # response.json()`` re-assign on a single-shot response; now
                # redundant because pagination loop already handled it.
                if events:
                    logger.info(
                        "[FETCH] events/restSearch fallback (paginated): collected %d row(s) across %d page(s)",
                        len(events),
                        page,
                    )

        except (
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
            requests.exceptions.ReadTimeout,
            requests.exceptions.ChunkedEncodingError,
        ):
            raise  # let @retry_with_backoff handle transient errors
        except _MispFallbackHardError:
            # PR-N29 (multi-agent audit, 2026-04-24, HIGH-1): the sentinel
            # marks a non-recoverable failure in the fallback paths
            # (PyMISP errors payload, unexpected payload type, restSearch
            # HTTP 5xx mid-pagination, OR safety-cap hit). Pre-fix the
            # broad ``except Exception`` below caught these as a generic
            # "Error fetching events", logged it, and returned an empty
            # list — the calling DAG's ``EdgeGuardSyncCoverageGap`` alert
            # then compared an empty processed-list to an empty
            # events-index and saw "no gap." Re-raising lets the failure
            # propagate to the DAG (which has retries=0 on the critical
            # chain — see PR-N29 H1) so the operator sees the real error.
            # Intentionally NOT in the @retry_with_backoff retry set:
            # a 500 mid-pagination is not a transient network issue.
            raise
        except Exception as e:
            logger.error(f"Error fetching events: {type(e).__name__}: {e}")
            # 2026-10: a failure after the listing started must not hand back a partial (or empty)
            # list as the complete one: run() would report success and the DAG would stamp last_sync.
            raise _MispFallbackHardError(f"MISP event listing failed: {type(e).__name__}: {e}") from e

        normalized = normalize_misp_event_index_payload(events)
        if normalized:
            logger.info(f"[FETCH] Normalized {len(normalized)} MISP event(s) for processing")
        elif events:
            logger.warning("[FETCH] Had raw MISP payload but normalized to 0 events — check API response shape")
        return self._of_trusted_creators(normalized)

    def _of_trusted_creators(self, events: List[Dict]) -> List[Dict]:
        """Those of the listed *events* whose creator organisation is trusted (2026-12-24), by the rule of the report
        records (``source_trust.is_attribute_creator_trusted``; without an allowlist every creator is).

        An event is listed by its title, which any organisation that can write to this MISP is free to choose.
        """
        kept = []
        for event in events:
            if is_attribute_creator_trusted(event)[0]:
                kept.append(event)
            else:
                self._untrusted_events.add(str(event.get("id")))
        self.stats["events_untrusted_creator"] = len(self._untrusted_events)
        if len(kept) < len(events):
            logger.warning(
                "[FETCH] %d of %d listed event(s) not read: their creator organisation is not in "
                "EDGEGUARD_TRUSTED_MISP_ORG_UUIDS / EDGEGUARD_TRUSTED_MISP_ORG_NAMES (event ids: %s)",
                len(events) - len(kept),
                len(events),
                ", ".join(sorted(self._untrusted_events, key=lambda e: (len(e), e))[:20]),
            )
        return kept

    def _fetch_event_view_without_galaxies(self, event_id: str) -> Optional[Dict]:
        """The event as ``GET /events/view/<id>/excludeGalaxy:1`` answers it, or None (2026-11).

        MISP attaches to every galaxy tag of the event and of its attributes the whole galaxy cluster (an
        ATT&CK card with its relation lists) under ``Galaxy``. The sync reads only the tag names, which MISP
        keeps in the ``Tag`` lists with the parameter. Measured on MISP 2.5.50 for the ATT&CK event (1,889
        attributes): 118 MB in 22 s with the clusters, 13.7 MB in 0.6 s without, with the same attributes in
        the same order and the same event and attribute tags, ``misp-galaxy:*`` tags included.

        None, after a ``[MISP-VIEW-FALLBACK]`` warning, when MISP answers a 4xx or another status that is
        neither 2xx nor 5xx, or a body that is not an event: the caller then reads the event as before, once
        (PyMISP ``get_event``, then REST ``/events/<id>``). A 5xx is raised as ``MispTransientServerError``,
        like transport errors (connection, timeout, a broken body), so that ``retry_with_backoff`` retries
        the light request: a MISP that is struggling gets no read with the clusters, and after the retries
        the event goes to the paged fetch as before.
        """
        path = f"/events/view/{event_id}/excludeGalaxy:1"
        response = self.session.get(
            f"{self.misp_url}{path}",
            verify=SSL_VERIFY,
            timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
        )
        if response.status_code >= 500:
            logger.warning("MISP returned HTTP %s for %s — will retry via backoff", response.status_code, path)
            raise MispTransientServerError(f"MISP {response.status_code} on {path}", response=response)
        if 200 <= response.status_code < 300:
            try:
                plain = misp_event_object_to_event_dict(response.json())
            except ValueError:
                plain = None
            if plain is not None:
                return plain
            reason = "a body that is not an event"
        else:
            reason = f"HTTP {response.status_code}"
        logger.warning(
            "[MISP-VIEW-FALLBACK] Event %s: %s answered %s; reading the event once with its galaxy clusters "
            "(PyMISP get_event, then REST /events/%s)",
            event_id,
            path,
            reason,
            event_id,
        )
        return None

    @retry_with_backoff(max_retries=MAX_RETRIES)
    def fetch_event_details(self, event_id: str) -> Optional[Dict]:
        """
        Fetch one event whole, with its attributes and tags.

        First without the galaxy clusters (``_fetch_event_view_without_galaxies``); when MISP does not answer
        that request with an event, once with them: PyMISP ``get_event``, then REST ``/events/<id>``. The
        retries (``retry_with_backoff``) cover transport errors and HTTP 5xx of either request; each retry
        starts again without the clusters.

        Args:
            event_id: MISP event ID

        Returns:
            Full event dict or None
        """
        try:
            plain = self._fetch_event_view_without_galaxies(event_id)
            if plain is not None:
                return plain
            try:
                from pymisp import PyMISP

                misp = PyMISP(self.misp_url, self.misp_api_key, **_pymisp_client_kwargs())
                event = misp.get_event(event_id)

                if event:
                    plain = misp_event_object_to_event_dict(event)
                    if plain is not None:
                        return plain
                    logger.warning(
                        "PyMISP get_event(%r) returned unparsed type %s — falling back to REST /events/view",
                        event_id,
                        error_for_log(event),
                    )
                else:
                    logger.warning(f"Event {event_id} not returned by PyMISP — trying REST /events/view")

            except Exception as e:
                # 2026-12-27: the error's class only; PyMISP's text quotes MISP's whole answer (every attribute).
                logger.error(f"PyMISP error for event {event_id}: {error_for_log(e)}, falling back to requests")

            response = self.session.get(
                f"{self.misp_url}/events/{event_id}",
                verify=SSL_VERIFY,
                timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
            )

            if response.status_code == 200:
                body = response.json()
                plain = misp_event_object_to_event_dict(body)
                if plain is not None:
                    return plain
                if isinstance(body, dict) and body.get("Event"):
                    return body["Event"]
                logger.warning(
                    "REST /events/%s JSON shape unexpected (keys=%s)",
                    event_id,
                    list(body.keys())[:12] if isinstance(body, dict) else error_for_log(body),
                )
                return None

            # 5xx responses are retriable — raise so @retry_with_backoff
            # gets another shot. Silently returning None here used to cause large
            # events (e.g. NVD ~99K CVEs) to be permanently skipped after a single
            # transient MISP 500, leaving the graph missing entire feeds.
            if response.status_code >= 500:
                logger.warning(
                    "MISP returned HTTP %s for event %s — will retry via backoff",
                    response.status_code,
                    event_id,
                )
                raise MispTransientServerError(
                    f"MISP {response.status_code} fetching event {event_id}",
                    response=response,
                )

            # 4xx: permanent failure, don't retry
            logger.error(f"Failed to fetch event {event_id}: HTTP {response.status_code}")
            return None

        except (
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
            requests.exceptions.ReadTimeout,
            requests.exceptions.ChunkedEncodingError,
            MispTransientServerError,
        ):
            raise  # let @retry_with_backoff handle transient errors
        except Exception as e:
            logger.error(f"Error fetching event {event_id}: {type(e).__name__}: {e}")
            return None

    @retry_with_backoff(max_retries=MAX_RETRIES)
    def _misp_post_json(self, path: str, body: Dict) -> Any:
        """POST a JSON body to MISP; 5xx is raised as transient (retried), 4xx as permanent."""
        response = self.session.post(
            f"{self.misp_url}{path}",
            json=body,
            verify=SSL_VERIFY,
            timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
        )
        if response.status_code >= 500:
            raise MispTransientServerError(f"MISP {response.status_code} on {path}", response=response)
        response.raise_for_status()
        return response.json()

    @retry_with_backoff(max_retries=MAX_RETRIES)
    def _misp_get_json(self, path: str) -> Any:
        """GET a MISP path and return its JSON body (2026-11-28). A 5xx is raised as ``MispTransientServerError``
        (retried), a 4xx as ``HTTPError`` (not retried), a body that is not JSON as ``MispAnswerNotJson``. Every
        message names the path and the status only, never the body (``retry_with_backoff`` logs the message)."""
        response = self.session.get(
            f"{self.misp_url}{path}",
            verify=SSL_VERIFY,
            timeout=(MISP_CONNECT_TIMEOUT, MISP_REQUEST_TIMEOUT),
        )
        if response.status_code >= 500:
            raise MispTransientServerError(f"MISP {response.status_code} on {path}", response=response)
        if response.status_code >= 400:
            raise requests.exceptions.HTTPError(f"MISP {response.status_code} on {path}", response=response)
        try:
            return response.json()
        except ValueError:
            raise MispAnswerNotJson(f"MISP answered {path} with a body that is not JSON") from None

    @staticmethod
    def _http_failure(exc: BaseException) -> str:
        """``HTTP <status>`` of a failed MISP request, else the exception's type name (never its message)."""
        status = getattr(getattr(exc, "response", None), "status_code", None)
        return f"HTTP {status}" if isinstance(status, int) else type(exc).__name__

    @staticmethod
    def _misp_failure_is_transient(exc: BaseException) -> bool:
        """Whether a failed MISP request points at MISP as a whole (a 5xx, a timeout or connection error, an answer
        that is not JSON) rather than at the one record or event asked for (a 4xx answer)."""
        status = getattr(getattr(exc, "response", None), "status_code", None)
        return status >= 500 if isinstance(status, int) else True

    def _report_read_failed(self, relink: bool, transient: bool, detail: str, *args: Any) -> None:
        """Log one failed report read (2026-11-28): ``ERROR [REPORT-SYNC-FAILED] <detail>`` for the listing and the
        reconcile, whose callers count it as a report error; ``WARNING [REPORT-RELINK] <detail>`` for a read of the
        re-link pass (*relink*), which is no report error (the record stays due). *transient* is kept for the
        re-link pass's failure budget (``_report_read_transient``). *detail* holds ids, statuses and type names only."""
        self._report_read_transient = transient
        if relink:
            logger.warning("[REPORT-RELINK] " + detail, *args)
        else:
            logger.error("[REPORT-SYNC-FAILED] " + detail, *args)

    def fetch_event_reports(self, event_id: str, *, relink: bool = False) -> Optional[report_records.ReportRowList]:
        """The report rows of one event from ``GET /eventReports/index/event_id:<id>/context:all`` (2026-11-28).

        Always this named form: ``/eventReports/index?event_id=<id>`` is answered with the reports of every event
        (live check L4), and the default context leaves out the soft-deleted rows. The rows carry no tags
        (``ReportRow.tags`` None). None, after ``[REPORT-SYNC-FAILED] event=<id> stage=listing <status or error
        type>``, when MISP answers a 4xx, a body that is not a list, or keeps failing after the retries; the body is
        never logged. The sync reads the index only for an event whose answer carried no ``EventReport`` list (the
        paged fetch, a PyMISP or REST fallback). The re-link pass reads with *relink*: its failures are logged
        ``WARNING [REPORT-RELINK] event=<id> stage=listing ...`` (no report error, ``_report_read_failed``)."""
        key = str(event_id).strip()
        if not key.isdigit():
            self._report_read_failed(relink, False, "event=? stage=listing the event id is not a number")
            return None
        path = f"/eventReports/index/event_id:{key}/context:all"
        try:
            body = self._misp_get_json(path)
        except Exception as exc:  # noqa: BLE001 — the failure is named by status or type, never by message
            transient = self._misp_failure_is_transient(exc)
            self._report_read_failed(relink, transient, "event=%s stage=listing %s", key, self._http_failure(exc))
            return None
        rows = report_records.report_rows(body)
        if rows is None:
            self._report_read_failed(
                relink, True, "event=%s stage=listing a body that is not a list (%s)", key, type(body).__name__
            )
            return None
        return rows

    def fetch_event_report(self, report_uuid: str, *, relink: bool = False) -> Optional[report_records.ReportRow]:
        """One report row from ``GET /eventReports/view/<uuid>`` (lower-case uuid, live check L2), or None after a
        ``stage=report_view`` line (a uuid that is not canonical, a 4xx, a body that holds no row, retries exhausted):
        ``ERROR [REPORT-SYNC-FAILED]``, or with *relink* (the link pass, for a record its run did not list,
        2026-11-28) ``WARNING [REPORT-RELINK]``. An answer that is no report row is such a body: a failed read of the
        record, never a row."""
        uuid_text = str(report_uuid or "").strip().lower()
        if not report_records.is_canonical_uuid(uuid_text):
            self._report_read_failed(relink, False, "stage=report_view the report uuid is not canonical")
            return None
        try:
            body = self._misp_get_json(f"/eventReports/view/{uuid_text}")
        except Exception as exc:  # noqa: BLE001
            transient = self._misp_failure_is_transient(exc)
            self._report_read_failed(
                relink, transient, "uuid=%s stage=report_view %s", uuid_text, self._http_failure(exc)
            )
            return None
        rows = report_records.report_rows([body]) if isinstance(body, dict) else None
        if not rows or rows[0].uuid != uuid_text:
            self._report_read_failed(
                relink, False, "uuid=%s stage=report_view the answer holds no such report", uuid_text
            )
            return None
        return rows[0]

    def fetch_event_meta(self, event_id: str, *, relink: bool = False) -> Optional[Dict[str, Any]]:
        """An event's metadata from ``POST /events/restSearch {eventid, metadata: true}`` (2026-11-28): ``info``,
        ``orgc_id``, ``Orgc``, ``Tag``. ``{}`` when MISP lists no such event (it is gone, live check L12); None, after
        a ``stage=event_meta`` line (``ERROR [REPORT-SYNC-FAILED]``, or ``WARNING [REPORT-RELINK]`` with *relink*),
        when the request failed. Read by the reconcile to confirm that an event is gone, and by the link pass for a
        record its run did not list."""
        key = str(event_id).strip()
        if not key.isdigit():
            self._report_read_failed(relink, False, "event=? stage=event_meta the event id is not a number")
            return None
        try:
            body = self._misp_post_json(
                "/events/restSearch", {"eventid": key, "metadata": True, "returnFormat": "json"}
            )
        except Exception as exc:  # noqa: BLE001
            transient = self._misp_failure_is_transient(exc)
            self._report_read_failed(relink, transient, "event=%s stage=event_meta %s", key, self._http_failure(exc))
            return None
        rows = body.get("response") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            self._report_read_failed(relink, True, "event=%s stage=event_meta an answer without a response list", key)
            return None
        for row in rows:
            event = misp_event_object_to_event_dict(row)
            if event is not None and str(event.get("id", "")).strip() == key:
                return event
        return {}

    def _read_writer_org(self) -> Optional[Tuple[Optional[str], Optional[str]]]:
        """The writer's organisation ``(org_id, org_uuid)`` from ``GET /users/view/me`` (``MISP_API_KEY`` is the
        writer's and the sync's), or None when it cannot be read or names none; the reason (status or error type)
        is kept in ``_writer_org_failure`` for the report phase's ``[REPORT-SYNC-FAILED] stage=org`` line."""
        try:
            body = self._misp_get_json("/users/view/me")
        except Exception as exc:  # noqa: BLE001
            self._writer_org_failure = self._http_failure(exc)
            return None
        org_id, org_uuid = report_records.org_of_user_answer(body)
        if org_id is None and org_uuid is None:
            self._writer_org_failure = "the answer names no organisation"
            return None
        return org_id, org_uuid

    def _read_report_node_states(self) -> Optional[List[Dict[str, Any]]]:
        """The stored state of every report node (``Neo4jClient.report_node_states``), or None when it cannot be
        read."""
        neo4j = getattr(self, "neo4j", None)
        if neo4j is None:
            return None
        states = neo4j.report_node_states()
        return states if isinstance(states, list) else None

    def _event_metadata(self, event_id: str) -> Optional[Dict]:
        """The event's fields and tags without its attributes (``/events/restSearch``); None when MISP lists none."""
        body = self._misp_post_json(
            "/events/restSearch", {"eventid": event_id, "metadata": True, "returnFormat": "json"}
        )
        rows = (body.get("response") or []) if isinstance(body, dict) else []
        return misp_event_object_to_event_dict(rows[0]) if rows else None

    def fetch_event_details_paged(self, event_id: str, attribute_count: int = 0) -> Optional[Dict]:
        """Fetch an event as ``fetch_event_details`` does, without one ``/events/view`` (2026-10).

        The event fields and tags come from ``/events/restSearch`` with ``metadata``, the attributes
        from ``/attributes/restSearch`` in pages of ``_ATTR_PAGE_SIZE``, ordered by attribute id so
        that offset paging has a defined order. Only top-level attributes are kept (``object_id``
        0), which is what ``/events/view`` lists under ``Attribute``; the sync reads only those.
        The metadata has no ``Object`` list, so the objects of the object rows are listed under
        ``Object`` by id, and the MISP Object diagnostic of ``_process_single_event`` covers both
        fetch paths.

        Paging stops on an empty page or on a page with no attribute not seen before (MISP ignored
        ``page``). A short page does not end it: MISP removes rows from a page after applying the
        limit (Allowedlist entries, the sync account's default search filters), so more pages can
        follow. ``attribute_count`` is the event's count in the MISP index, top-level and object
        attributes together; when fewer distinct rows arrive, a ``[PAGED-FETCH-INCOMPLETE]``
        warning names the event and both counts and ``stats["events_paged_incomplete"]`` counts the
        event once per run for the run summary (the deferred and retry passes fetch an event again).
        The rows received are synced and the run does not fail for it.

        The metadata is read again after the last page (2026-12-24, S4): offset paging skips a live row for each row
        deleted from an earlier page, and rows added meanwhile make up the count. When the event's timestamp or its
        attribute count is another one, ``CHANGED_WHILE_READ_KEY`` marks the event, and nothing it did not list counts
        as deleted (``_note_event_read``).
        Returns None when MISP lists no such event.
        """
        event = self._event_metadata(event_id)
        if event is None:
            logger.error("Event %s: /events/restSearch metadata returned no event", event_id)
            return None
        attributes: List[Dict] = []
        object_ids: Dict[str, None] = {}  # distinct, in attribute id order
        seen: set = set()
        page = 1
        while True:
            body = self._misp_post_json(
                "/attributes/restSearch",
                {
                    "eventid": event_id,
                    "page": page,
                    "limit": self._ATTR_PAGE_SIZE,
                    "order": "Attribute.id",
                    "returnFormat": "json",
                },
            )
            response = body.get("response") if isinstance(body, dict) else None
            page_rows = coerce_misp_attribute_list((response or {}).get("Attribute"))
            new = [a for a in page_rows if a.get("uuid") not in seen]
            for attr in new:
                seen.add(attr.get("uuid"))
                object_id = str(attr.get("object_id") or "0")
                if object_id == "0":
                    attr.pop("Event", None)  # restSearch adds the parent event; /events/view does not
                    attributes.append(attr)
                else:
                    object_ids.setdefault(object_id, None)
            # An empty page ends the listing; a page with nothing new means MISP ignored ``page``.
            if not page_rows or not new:
                break
            page += 1
        state = ("timestamp", "attribute_count")
        after = self._event_metadata(event_id) or {}
        if any(str(after.get(k)) != str(event.get(k)) for k in state):
            logger.warning(
                "Event %s changed in MISP while its pages were read: it counts as read incompletely", event_id
            )
            event[CHANGED_WHILE_READ_KEY] = True
        event["Attribute"] = attributes
        event[OBJECT_ROWS_KEY] = len(seen) - len(attributes)
        if object_ids:
            event["Object"] = [{"id": oid} for oid in object_ids]
        received = len(seen)
        logger.info(
            "Event %s: fetched %s top-level attributes (%s rows with object attributes) in %s request(s) of %s",
            event_id,
            len(attributes),
            received,
            page,
            self._ATTR_PAGE_SIZE,
        )
        if attribute_count > 0 and received < attribute_count:
            logger.warning(
                "[PAGED-FETCH-INCOMPLETE] Event %s: /attributes/restSearch returned %s attribute rows "
                "(top-level and object), the MISP index lists %s. MISP may have removed rows (an "
                "Allowedlist entry or a default search filter of the sync account), or the event "
                "changed after the index was read. The rows received are synced; the run does not "
                "fail for this.",
                event_id,
                received,
                attribute_count,
            )
            stats = getattr(self, "stats", None)
            counted: set = self.__dict__.setdefault("_paged_incomplete_ids", set())
            if isinstance(stats, dict) and str(event_id) not in counted:
                counted.add(str(event_id))
                stats["events_paged_incomplete"] = int(stats.get("events_paged_incomplete", 0) or 0) + 1
        return event

    # Distinct unmapped ``source:*`` tag names that receive their own
    # Prometheus label value; later names collapse to ``<other>`` so a
    # hostile or misconfigured MISP peer cannot inflate label cardinality.
    _UNMAPPED_SOURCE_TAG_LABEL_CAP = 50
    # 2026-12-27: what the log line and the metric say in place of the ``source:*`` tag of a restricted attribute.
    _RESTRICTED_SOURCE_TAG = "<restricted>"

    def extract_source_from_tags(self, tags: List[Dict], event_tags: Any = None) -> str:
        """Extract source_id from MISP tags.

        A ``source:<name>`` tag whose name is not in ``SOURCE_MAPPING`` (for
        example a tag written by a collector that has since been removed
        from the framework) falls back to ``"misp"``. The fallback is
        logged once per distinct name per sync instance and counted in
        ``edgeguard_misp_unmapped_source_tags_total``, so the attribute is
        still ingested while the unmapped provenance stays visible. The tag's
        name is given only when the strictest ``tlp:`` tag of the attribute and
        its event (*event_tags*) is open.
        """
        tags = normalize_misp_tag_list(tags)
        for tag in tags:
            tag_name = tag.get("name", "")

            # Check for source tags
            if tag_name.startswith("source:"):
                source_name = tag_name.replace("source:", "")
                mapped = self.SOURCE_MAPPING.get(source_name)
                if mapped is None:
                    names = [t.get("name") for t in [*tags, *normalize_misp_tag_list(event_tags or [])]]
                    level = report_records.most_restrictive_tlp_tag(names)
                    if level is None:
                        from config import EDGEGUARD_DEFAULT_TLP

                        level = EDGEGUARD_DEFAULT_TLP
                    self._note_unmapped_source_tag(
                        source_name if link_tlp.is_open(level) else self._RESTRICTED_SOURCE_TAG
                    )
                    return "misp"
                return mapped

            # Check direct mappings
            if tag_name in self.SOURCE_MAPPING:
                return self.SOURCE_MAPPING[tag_name]

        return "misp"

    def _note_unmapped_source_tag(self, source_name: str) -> None:
        """Log (once per distinct name) and count an unmapped ``source:*`` tag.

        The tracking dict is created on first use rather than in ``__init__``
        so instances built without the constructor behave the same way.
        Metric recording is best-effort: a metrics failure must never stop
        the attribute from being ingested.
        """
        name = (source_name or "").strip() or "<empty>"
        seen: Dict[str, str] = self.__dict__.setdefault("_unmapped_source_tags_seen", {})
        label = seen.get(name)
        if label is None:
            label = name if len(seen) < self._UNMAPPED_SOURCE_TAG_LABEL_CAP else "<other>"
            seen[name] = label
            logger.warning(
                "MISP tag %r is not in SOURCE_MAPPING; attributes carrying it are attributed to "
                "source_id='misp' and counted in edgeguard_misp_unmapped_source_tags_total",
                f"source:{name}",
            )
        try:
            from metrics_server import record_misp_unmapped_source_tag

            record_misp_unmapped_source_tag(label)
        except Exception:
            logger.debug("Metrics recording for unmapped source tag failed", exc_info=True)

    def extract_zones_from_tags(self, tags: List[Dict]) -> List[str]:
        """Extract ALL zones/sectors from MISP tags, filtered against the canonical whitelist."""
        from config import VALID_ZONES

        tags = normalize_misp_tag_list(tags)
        zones: set = set()
        for tag in tags:
            tag_name = tag.get("name", "")
            for prefix in ("zone:", "sector:"):
                if tag_name.startswith(prefix):
                    candidate = tag_name[len(prefix) :].strip().lower()
                    if candidate in VALID_ZONES:
                        zones.add(candidate)

        return list(zones) if zones else ["global"]

    def _extract_zone_from_event_name(self, event_info: str) -> Optional[str]:
        """
        Extract zone from MISP event name — always returns None.

        Event names use ``EdgeGuard-{source}-{date}`` (no zone in name).
        Zone data lives exclusively on attribute-level tags (``zone:Finance``).
        This method exists as a no-op stub so call sites don't need changing.
        """
        return None

    def _extract_threat_actor_from_tags(self, tags: List[Dict]) -> Optional[str]:
        """Extract threat actor name from MISP tags."""
        tags = normalize_misp_tag_list(tags)
        for tag in tags:
            tag_name = tag.get("name", "")
            if tag_name.startswith("threat-actor:"):
                return tag_name.replace("threat-actor:", "").strip()
            if "misp-galaxy:threat-actor" in tag_name or 'threat-actor="' in tag_name:
                # Handle formats like: misp-galaxy:threat-actor="Wizard Spider"
                if '"' in tag_name:
                    parts = tag_name.split('"')
                    if len(parts) >= 2:
                        return parts[1].strip()
        return None

    def _extract_malware_from_tags(self, tags: List[Dict]) -> List[str]:
        """Extract malware family names from MISP tags.

        2026-10: a galaxy cluster name that carries the ATT&CK software id
        (``misp-galaxy:mitre-malware="Cobalt Strike - S0154"``) names the family without it, so
        the row links the node the family is merged under (``split_attack_software_id``).
        """
        tags = normalize_misp_tag_list(tags)
        malware_list = []
        for tag in tags:
            tag_name = tag.get("name", "")
            if tag_name.startswith("malware-type:"):
                malware_list.append(tag_name.replace("malware-type:", "").strip())
            elif "misp-galaxy:malware" in tag_name or 'malware="' in tag_name:
                # Handle formats like: misp-galaxy:malware="TrickBot"
                if '"' in tag_name:
                    parts = tag_name.split('"')
                    if len(parts) >= 2:
                        malware_list.append(split_attack_software_id(parts[1])[0])
        return malware_list

    def _extract_techniques_from_tags(self, tags: List[Dict]) -> List[Dict]:
        """Extract MITRE technique IDs and names from MISP tags.

        2026-10: an id ATT&CK revoked is translated to its successor (``attack_revoked``), so the
        ``EMPLOYS_TECHNIQUE`` row it becomes lands on the technique that exists; ``name`` stays the
        tag's. Two tags that translate to the same id give one entry. Each entry lists the revoked
        ids its tags named (``cited_ids``, empty when every tag named the id itself); the row
        carries them to ``r.cited_ids`` (explainability).
        """
        techniques = self._extract_technique_tags(tags)
        revoked = load_revoked_ids()
        out: List[Dict] = []
        by_id: Dict[str, Dict] = {}
        for technique in techniques:
            cited = None
            successor = revoked.technique_successor(technique["mitre_id"])
            if successor is not None:
                logger.debug("Technique tag %s is a revoked ATT&CK id; using %s", technique["mitre_id"], successor)
                cited = technique["mitre_id"]
                technique = {**technique, "mitre_id": successor}
            entry = by_id.get(technique["mitre_id"])
            if entry is None:
                entry = {**technique, "cited_ids": []}
                by_id[technique["mitre_id"]] = entry
                out.append(entry)
            if cited is not None and cited not in entry["cited_ids"]:
                entry["cited_ids"].append(cited)
        return out

    def _extract_technique_tags(self, tags: List[Dict]) -> List[Dict]:
        """The technique ids and names the MISP tags name, as written (no translation)."""
        tags = normalize_misp_tag_list(tags)
        techniques = []
        for tag in tags:
            tag_name = tag.get("name", "")
            # Handle various MITRE ATT&CK tag formats
            if "misp-galaxy:mitre-attack-pattern" in tag_name or 'mitre-attack-pattern="' in tag_name:
                # Extract technique ID like T1059 from tag name
                if "T" in tag_name:
                    # Format: misp-galaxy:mitre-attack-pattern="PowerShell - T1059.001"
                    if '"' in tag_name:
                        parts = tag_name.split('"')
                        if len(parts) >= 2:
                            content = parts[1]
                            # Try to extract T#### from content
                            import re

                            match = re.search(r"(T\d{4}(?:\.\d{3})?)", content)
                            if match:
                                techniques.append(
                                    {
                                        "mitre_id": match.group(1),
                                        "name": content.split(" - ")[0] if " - " in content else content,
                                    }
                                )
            elif tag_name.startswith("mitre-attack:technique:"):
                # Format: mitre-attack:technique="T1059"
                import re

                match = re.search(r"(T\d{4}(?:\.\d{3})?)", tag_name)
                if match:
                    techniques.append({"mitre_id": match.group(1), "name": ""})
        return techniques

    def _extract_sector_from_tags(self, tags: List[Dict]) -> Optional[str]:
        """Extract target sector from MISP tags."""
        tags = normalize_misp_tag_list(tags)
        for tag in tags:
            tag_name = tag.get("name", "")
            if tag_name.startswith("target-sector:"):
                return tag_name.replace("target-sector:", "").strip().lower()
            elif tag_name.startswith("sector:"):
                return tag_name.replace("sector:", "").strip().lower()
        return None

    def _extract_exploits_cve_from_tags(self, tags: List[Dict]) -> List[str]:
        """Extract CVE IDs that this indicator exploits from MISP tags."""
        tags = normalize_misp_tag_list(tags)
        cves = []
        for tag in tags:
            tag_name = tag.get("name", "")
            if tag_name.startswith("exploits:"):
                cve = tag_name.replace("exploits:", "").strip()
                if cve.upper().startswith("CVE-"):
                    cves.append(cve.upper())
            elif "cve:C" in tag_name:
                match = re.search(r"(CVE-\d{4}-\d+)", tag_name, re.IGNORECASE)
                if match:
                    cves.append(match.group(1).upper())
        return cves

    def _count_report_rows_without_ref(self, relationships: List[Dict]) -> None:
        """Count the stated links of a report feed (OTX, CISA ICS) that name no record of the feed
        (``link_rows_report_feed_without_ref``, expected 0): such a fact is one of the attribute, not of a record."""
        rows = sum(
            1
            for rel in relationships
            if rel.get("source") in link_tlp.REPORT_FEEDS
            and link_tlp.row_kind(rel.get("source"), [str(x) for x in (rel.get("source_refs") or []) if x]) != "R"
        )
        if rows:
            stats = self.__dict__.setdefault("stats", {})
            stats["link_rows_report_feed_without_ref"] = (
                int(stats.get("link_rows_report_feed_without_ref", 0) or 0) + rows
            )

    def _with_provenance(
        self,
        item: Dict,
        relationships: List[Dict],
        tags: Optional[List[Any]] = None,
        event_info: Any = None,
    ) -> Dict:
        """Stamp the feed and its record ids on ``item`` and on every link it states (2026-10), and give the item its
        record and facts, which the link compiler reads; returns ``item``.

        ``source`` is the attribute's feed (canonical registry id, from its ``source:*`` tag);
        ``source_refs`` are that feed's own record ids (``_item_source_refs``); ``stated_zones``
        (2026-10-16) the zones the feed states itself (``sector_evidence.stated_zones``, from the item's
        zones and, for OTX, its pulse's ``otx_industries`` and the later pulses' ``report_stated_zones``), and
        ``stated_refs`` which of its records stated which of them (``_item_zone_refs``). The node's
        ``SOURCED_FROM`` edge keeps them and the compiled links cite them, so every link traces back to the feed
        record and, through ``misp_event_ids``, to the MISP event that carried it.
        """
        source = canonical_source_id(item.get("tag")) or "misp"
        refs = _item_source_refs(item, source)
        if refs:
            item["source_refs"] = refs
        # 2026-10-16 (sector evidence): the zones the feed states itself (CISA ICS: every specific zone
        # of the attribute; OTX, 2026-10-18: those the industries of its pulses map to; an inferring feed:
        # none). The writer keeps them on the node's SOURCED_FROM edge of this feed and in the
        # attribute's record there (``z``, ``sz``, ``sr``), which the link compiler reads (K17 to K22).
        stated = sector_stated_zones(
            source, item.get("zone"), item.get("otx_industries"), item.get("report_stated_zones")
        )
        if stated:
            item["stated_zones"] = stated
            # Which record stated which sector (CISA ICS: the advisories that name it; OTX: the pulses whose
            # industries state it), so a sector link cites only those, not every advisory that names the CVE.
            stated_refs = sector_stated_refs(stated, _item_zone_refs(item, source))
            if stated_refs:
                item["stated_refs"] = stated_refs
        attribute_tags = [t.get("name") for t in (tags or []) if isinstance(t, dict)] if tags is not None else None
        event_tags = _event_tags_of(event_info)
        # The item's F level (build spec 0.1, O-9): the most restrictive ``tlp:`` tag of the attribute and its event,
        # never below the item's own level. Its ``SOURCED_FROM`` edge keeps it (``link_tlp.F_TLP_KEY``); an item
        # without a level (a curated subject) sets none. The node's ``tlp`` keeps its own rule.
        if item.get("tlp"):
            tag_level = report_records.most_restrictive_tlp_tag(list(attribute_tags or []) + event_tags)
            item[link_tlp.F_TLP_KEY] = link_tlp.most_restrictive([item["tlp"]] + ([tag_level] if tag_level else []))
        for rel in relationships:
            rel.setdefault("source", source)
            if refs:
                rel.setdefault("source_refs", list(refs))
        self._count_report_rows_without_ref(relationships)
        # 2026-12-19 (S1b, build spec 0.2.1-0.2.2): the item's record, which its node writer stores as the one
        # ``record_tlps`` entry of this attribute on the node's edge to its feed. A curated subject writes no node.
        record: Optional[Dict[str, Any]] = None
        if not item.get("curated"):
            record = _item_record(item)
            item["records"] = [record] if record is not None else []
            dropped = item.pop(TOOL_SECTOR_DROPPED_KEY, 0)
            if record is not None and dropped:
                record[TOOL_SECTOR_DROPPED_KEY] = dropped
        # 2026-12-19 (S1b, build spec 0.2.3, S1-4.1 and S1-4.3): the attribute's tag rows as facts on the node's edge
        # to its feed (the node writer stores them in the same write), and a curated attribute's claims as facts on
        # the subject's edges to the curated sources (``Neo4jClient.merge_curated_claim_facts``). The link
        # compiler writes the links of both (``link_tlp.COMPILED_KINDS``).
        facts = _tag_facts(record, relationships)
        if record is not None:
            item["facts"] = facts
        if item.get("curated"):
            item["curated_facts"] = _curated_claim_facts(item, relationships)
        _report_rows_without_a_kind(relationships)
        return item

    def _note_feed_fact_drops(self, source_id: str, drops: List[Tuple[str, str]], attr_uuid: str) -> None:
        """Keep the list-source values ``feed_facts.parse`` did not lift from one attribute (2026-11-28) until
        the event takes them (``_take_feed_fact_drops``) or discards them (``_flush_feed_fact_drops``)."""
        pending: List[Tuple[str, List[Tuple[str, str]], str]] = self.__dict__.setdefault("_feed_fact_pending", [])
        pending.append((source_id, list(drops), attr_uuid))

    def _take_feed_fact_drops(self) -> List[Tuple[str, List[Tuple[str, str]], str]]:
        """The values noted since the last take or flush, which are no longer pending (2026-11-28): the event
        takes its own after its parse, so a later parse (the context of an incremental run) cannot mix in, and
        counts them once its writes have returned (``_flush_feed_fact_drops(drops=...)``)."""
        taken: List[Tuple[str, List[Tuple[str, str]], str]] = self.__dict__.pop("_feed_fact_pending", [])
        return taken

    def _flush_feed_fact_drops(
        self,
        event_id: Any,
        *,
        count: bool = True,
        drops: Optional[List[Tuple[str, List[Tuple[str, str]], str]]] = None,
    ) -> None:
        """Count and log the list-source values the event's attributes did not lift (2026-11-28).

        ``stats["feed_facts_dropped"]["<source>|<prop>|<reason>"]`` (string keys, JSON-safe), the counter
        ``edgeguard_sync_feed_fact_values_dropped_total{source,reason}`` and one ``[FEED-FACT]`` WARNING per
        event naming the properties, reasons and the first attribute uuids, never a value. Not an error: MISP
        keeps every value, and the run's verdict is unchanged. ``drops`` (``_take_feed_fact_drops``) are counted
        in place of what is pending; ``count=False`` discards what is pending (what an event that failed left).

        The event paths count after the event's writes have returned: an event that raises counts nothing (it
        is a failed event), and its retry in the same run counts its values once.
        """
        pending = self._take_feed_fact_drops() if drops is None else drops
        if not count or not pending:
            return
        by_key: Dict[str, int] = {}
        by_metric: Dict[Tuple[str, str], int] = {}
        uuids: List[str] = []
        for source_id, drops, attr_uuid in pending:
            for prop, reason in drops:
                key = f"{source_id}|{prop}|{reason}"
                by_key[key] = by_key.get(key, 0) + 1
                by_metric[(source_id, reason)] = by_metric.get((source_id, reason), 0) + 1
            if attr_uuid and attr_uuid not in uuids:
                uuids.append(attr_uuid)
        stats = getattr(self, "stats", None)
        if isinstance(stats, dict):
            totals = stats.setdefault("feed_facts_dropped", {})
            for key, n in by_key.items():
                totals[key] = int(totals.get(key, 0) or 0) + n
        try:
            from metrics_server import record_sync_feed_fact_values_dropped

            for (source_id, reason), n in by_metric.items():
                record_sync_feed_fact_values_dropped(source_id, reason, n)
        except Exception:
            logger.debug("Metrics recording for list-source values not lifted failed", exc_info=True)
        parts = ", ".join(
            f"{key.split('|')[0]}.{key.split('|')[1]} {key.split('|')[2]} ×{n}" for key, n in sorted(by_key.items())
        )
        logger.warning(
            "[FEED-FACT] event %s: %d value(s) not lifted (%s; first uuids %s); MISP keeps them",
            event_id,
            sum(by_key.values()),
            parts,
            ", ".join(uuids[:3]) or "-",
        )

    def _skip_unreadable_attack_value(self, attr_uuid: str, event_info: Dict) -> None:
        """Log and count a ``text`` value that starts like an ATT&CK id but holds no valid one (2026-10-20).

        ``stats["attack_values_skipped"]`` and ``edgeguard_misp_attributes_dropped_total{reason=
        "attack_id_invalid"}`` count them; the run summary repeats the count. The skip does not fail
        the run.
        """
        logger.warning(
            "[ATTACK-VALUE] Skipped MISP text attribute %s (event %s): its value starts like an ATT&CK entry but "
            "holds no valid ATT&CK id (technique T1234 or T1234.123, tactic TA1234, software S1234, then "
            "' - ' or ': ' and the name). A MISP Import Regexp rule may have rewritten it; no node is "
            "created from it.",
            attr_uuid or "?",
            event_info.get("id", "?"),
        )
        stats = getattr(self, "stats", None)
        if isinstance(stats, dict):
            stats["attack_values_skipped"] = int(stats.get("attack_values_skipped", 0) or 0) + 1
        try:
            from metrics_server import record_misp_attribute_dropped

            record_misp_attribute_dropped("attack_id_invalid")
        except Exception:
            logger.debug("Metrics recording for a skipped ATT&CK value failed", exc_info=True)

    def _gate_otx_pulse_copies(
        self, item: Dict[str, Any], otx_meta: Dict[str, Any], tags: List[Dict[str, Any]], event_info: Any
    ) -> None:
        """The sync side of the OTX copy gate (2026-11-28, build spec PR4-11, B15).

        An OTX indicator item carries copies of its pulse's text (``report_records.PULSE_COPY_KEYS``: name, tags,
        references, targeted countries) and the IOC's own OTX text (``description``, ``pulse_author``); an OTX item of
        type CVE carries the IOC's description. They are popped from the item (never set empty: the node keeps what a
        public pulse wrote, ``coalesce`` in ``merge_indicators_batch``) unless the pulse's ``pulse_tlp``, the most
        restrictive ``tlp:`` tag of the attribute and the most restrictive ``tlp:`` tag of its event are all white,
        clear or green (an event tag restricts the copies as it restricts the event's report records); an item that
        held one of them counts in ``pulse_copies_dropped_at_sync``. The item's ``tlp`` is raised to the strictest
        known level of the pulse and the attribute's ``tlp:`` tags when that is stricter (the first tag gives the
        item's ``tlp``; a ``tlp:`` tag of no known level counts as amber); an event tag never raises it (node TLPs
        come from attribute tags for every source). A pulse without a known level (every attribute written before the
        writer recorded ``pulse_tlp``) loses the copies but never raises the TLP, and counts in
        ``otx_pulse_tlp_unknown``. One WARNING per event (``_flush_otx_gate_notes``). ``attack_ids``,
        ``otx_industries`` and ``report_stated_zones`` stay: they drive links. Known residuals: a white pulse later
        revised to amber keeps its white-era copies in MISP's ``OTX_META`` and in an indicator's
        ``SOURCED_FROM.raw_data`` (set when the edge is created). The copies already on a node go at the settle, which
        rebuilds the values of a node that has a record that is not open (``_rebuild_open_values``)."""
        pulse_level = report_records.tlp_level(otx_meta.get("pulse_tlp"))
        attribute_tags = [t.get("name") for t in tags if isinstance(t, dict)]
        event_tags: List[Any] = []
        if isinstance(event_info, dict):
            event_tags = [t.get("name") for t in normalize_misp_tag_list(event_info.get("Tag")) if isinstance(t, dict)]
        attribute_level = report_records.most_restrictive_tlp_tag(attribute_tags)
        tag_level = report_records.most_restrictive_tlp_tag(attribute_tags + event_tags)
        event_key = str(event_info.get("id", "")) if isinstance(event_info, dict) else ""
        stats = self.__dict__.setdefault("stats", {})
        notes = self.__dict__.setdefault("_otx_gate_notes", {}).setdefault(event_key, {"dropped": 0, "unknown": 0})
        if pulse_level is None:
            stats["otx_pulse_tlp_unknown"] = int(stats.get("otx_pulse_tlp_unknown", 0) or 0) + 1
            notes["unknown"] += 1
        if pulse_level not in report_records.PUBLIC_TLP or tag_level not in report_records.PUBLIC_TLP:
            held = False
            for key in report_records.OTX_COPY_TEXT_KEYS:
                if item.pop(key, None) not in (None, "", [], {}):
                    held = True
            if held:
                stats["pulse_copies_dropped_at_sync"] = int(stats.get("pulse_copies_dropped_at_sync", 0) or 0) + 1
                notes["dropped"] += 1
        item_level = report_records.tlp_level(item.get("tlp"))
        raise_to = [lvl for lvl in (pulse_level, attribute_level) if lvl in report_records.TLP_RANK]
        if raise_to:
            target = max(raise_to, key=report_records.TLP_RANK.__getitem__)
            if item_level is None:
                # No known level on the item: only a restricted level is set (a public one would claim one).
                if target not in report_records.PUBLIC_TLP:
                    item["tlp"] = target
            elif report_records.TLP_RANK[target] > report_records.TLP_RANK[item_level]:
                item["tlp"] = target

    def _flush_otx_gate_notes(self, event_id: str) -> None:
        """One WARNING per event for the OTX copy gate (``_gate_otx_pulse_copies``): ``[TLP-COPIES-DROPPED] event
        <id>: <n>`` and ``[OTX-PULSE-TLP-UNKNOWN] event <id>: <n>`` (counts only)."""
        notes = (getattr(self, "_otx_gate_notes", None) or {}).pop(str(event_id), None)
        if not notes:
            return
        if notes.get("dropped"):
            logger.warning(
                "[TLP-COPIES-DROPPED] event %s: %d OTX indicator(s) lost their pulse copies, description and author "
                "(the pulse or the attribute's tags are not white, clear or green)",
                event_id,
                notes["dropped"],
            )
        if notes.get("unknown"):
            logger.warning(
                "[OTX-PULSE-TLP-UNKNOWN] event %s: %d OTX indicator(s) state no known pulse TLP (written before "
                "pulse_tlp was recorded): their pulse copies were dropped and their TLP kept",
                event_id,
                notes["unknown"],
            )

    def parse_attribute(self, attr: Dict, event_info: Dict) -> Optional[Dict]:
        """
        Parse a MISP attribute into an EdgeGuard-compatible item.

        Returns the item, or None for an attribute that gives none. What its tags and claims state about links goes
        with the item as facts (``_with_provenance``); the link compiler writes the links.
        """
        attr_type = attr.get("type", "")
        value = attr.get("value", "")
        tags = normalize_misp_tag_list(attr.get("Tag", []))

        # Reject null/empty/whitespace — do not build nodes or edges on unknown values
        if value is None:
            return None
        value = str(value).strip()
        if not value:
            return None

        # PR (security A9) — Red Team Tier A: cap inbound attribute value
        # size. Without this, a poisoned/buggy upstream feed (compromised
        # OTX pulse, hostile feed indicator, malformed NVD item)
        # could stuff a 100MB string into one attribute → sync worker
        # OOMs, MISP cache bloats, Neo4j page cache thrashes once stored.
        # 4 KB is generous: longest legitimate MISP value is a SHA-512
        # (128 chars), an IPv6 address (45 chars), or a long URL (~2KB).
        # 4096 chars is well above the 99.9th percentile.
        # Operators with genuine large-value use cases (rare) can override
        # via EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES.
        #
        # PR #40 commit X (bugbot MED): cap is read ONCE at module load
        # (see ``_read_max_attr_value_bytes`` above), not per row. The
        # previous form re-parsed the env var on every call → measurable
        # CPU on million-attribute baselines, plus malformed env values
        # would re-raise per-row instead of failing fast at startup.
        encoded_len = len(value.encode("utf-8"))
        if encoded_len > _MAX_ATTR_VALUE_BYTES:
            logger.warning(
                "Refusing oversized MISP attribute value (%d bytes > cap %d) — "
                "type=%s event=%s. Set EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES to override.",
                encoded_len,
                _MAX_ATTR_VALUE_BYTES,
                attr_type,
                event_info.get("id", "?"),
            )
            return None

        # MISP attribute UUID — stable cross-instance identifier (unlike attr.id which
        # is a per-instance auto-increment). Captured once and threaded into every
        # item dict so Neo4j nodes carry direct traceability back to the originating
        # MISP attribute. 2026-12-19 (S1b, build spec 0.2.1): the record key, lower case and canonical; an
        # attribute without a canonical uuid gets "<event id>/<attribute id>" (``attribute_record_key``), counted
        # ``records_without_uuid`` when its item is written (``_count_record_inputs``).
        attr_misp_uuid, _ = attribute_record_key(attr, event_info.get("id"))

        # MISP event id — used to stamp provenance on relationships built by this
        # parser so edges carry the originating event back to MISP (mirrors the
        # node-level misp_event_id field). Captured once for use in every
        # relationships.append below.
        _evt_id = str(event_info.get("id", "") or "")

        # 2026-10-20: an ATT&CK technique, tactic or tool is a ``text`` attribute "<id> - <name>" (or the
        # earlier "<id>: <name>"), read by ``attack_values.parse_attack_value``. A value that starts like
        # an ATT&CK id but holds no valid one, such as a value MISP's Import Regexp rules rewrote
        # ("T1059.00%WINDIR%\Command Shell"), is skipped: it made a Technique node with a broken
        # ``mitre_id`` and no name, or an ``unknown`` Indicator.
        attack_value: Optional[AttackValue] = None
        if attr_type == "text" and looks_like_attack_value(value):
            attack_value = parse_attack_value(value)
            if attack_value is None:
                self._skip_unreadable_attack_value(attr_misp_uuid, event_info)
                return None

        source_id = self.extract_source_from_tags(tags, event_info.get("Tag", []))

        # Zone resolution with priority layers:
        #   1. Attribute has its own specific zone tags → use those exclusively (most precise)
        #   2. No specific attr zone → merge event-level Tag zones + event name
        # Fix: previously event-level Tag zones were never consulted; only event NAME was used.
        _zones_from_attr = self.extract_zones_from_tags(tags)
        _specific_from_attr = [_z for _z in _zones_from_attr if _z != "global"]

        if _specific_from_attr:
            # Attribute carries its own zone — use it exclusively
            zones = sorted(_specific_from_attr)
        else:
            # Supplement from event-level sources
            _az: set = set(_zones_from_attr)
            for _z in self.extract_zones_from_tags(event_info.get("Tag", [])):
                _az.add(_z)
            _zone_from_name = self._extract_zone_from_event_name(event_info.get("info", ""))
            if _zone_from_name:
                _az.add(_zone_from_name)
            _specific_az = {_z for _z in _az if _z != "global"}
            zones = sorted(_specific_az) if _specific_az else ["global"]

        # Parse confidence from tags
        confidence = 0.5
        for tag in tags:
            tag_name = tag.get("name", "")
            if tag_name == "confidence:high":
                confidence = 0.8
            elif tag_name == "confidence:medium":
                confidence = 0.5
            elif tag_name == "confidence:low":
                confidence = 0.3

        # Extract relationship metadata from tags
        relationships = []
        threat_actor = self._extract_threat_actor_from_tags(tags)
        malware_list = self._extract_malware_from_tags(tags)
        techniques = self._extract_techniques_from_tags(tags)
        target_sector = self._extract_sector_from_tags(tags)
        exploits_cves = self._extract_exploits_cve_from_tags(tags)

        # Handle CVE/vulnerability
        if attr_type == "vulnerability":
            cve_id = value.upper()

            # Parse NVD_META JSON from comment (written by MISPWriter for NVD-sourced CVEs).
            # This restores the full CVSS/CWE/ref_tags payload so merge_cve() can create
            # CVSSv4/v3.1/v3.0/v2 sub-nodes without calling NVD again.
            raw_comment = attr.get("comment", "") or ""
            nvd_meta: dict = {}
            if raw_comment.startswith("NVD_META:"):
                try:
                    nvd_meta = json.loads(raw_comment[len("NVD_META:") :])
                except ValueError:
                    logger.warning(
                        "Failed to parse NVD_META of attribute %s; reading the CVE without it", attr_misp_uuid
                    )
                if not isinstance(nvd_meta, dict):
                    nvd_meta = {}
            # 2026-10: each CVSS payload as a CVSS sub-node can hold it, before anything reads it
            # (``_meta_cvss_payload``): a malformed one would fail the CVE's CVSS sub-write, which counts
            # as an error, on every sync.
            for _cvss in CVSS_VERSIONS:
                if _cvss.payload_key in nvd_meta:
                    nvd_meta[_cvss.payload_key] = _meta_cvss_payload(nvd_meta, _cvss.payload_key, attr_misp_uuid)

            # 2026-10: score and severity come only from the CVSS payloads in NVD_META, in the
            # order v3.1 → v3.0 → v2 → v4.0 (``cvss_selection.select_cvss``, which applies the
            # PR-N14 clamp). The ``cvss:`` / ``severity:`` tags are not read: MISPWriter tagged an
            # unscored CVE ``cvss:low`` (read back as 3.0 / LOW on 14,451 CVEs of the hosted
            # 730-day baseline), the CISA KEV and ICS records carried values derived from
            # ransomware use or a collector default, and CVSS 3.0 was never read. The CVE node's
            # own values are set by ``Neo4jClient.merge_cve`` from its CVSS sub-nodes; these item
            # values serve the ``:Vulnerability`` paths.
            cvss_score, severity, cvss_version = select_cvss(nvd_meta)
            _rejected_scores = {
                v.payload_key: nvd_meta[v.payload_key].get("base_score")
                for v in CVSS_VERSIONS
                if isinstance(nvd_meta.get(v.payload_key), dict)
                and nvd_meta[v.payload_key].get("base_score") not in (None, "")
                and clamp_cvss_score(nvd_meta[v.payload_key].get("base_score")) is None
            }
            if _rejected_scores:
                # PR-N14: a source claimed a non-finite or out-of-range score (``"1e309"`` from a
                # compromised MISP peer); it is skipped, never stored.
                logger.warning(
                    "CVSS base_score rejected by clamp for attribute %s (%s) — skipped. Compromised feed?",
                    attr_misp_uuid,
                    ", ".join(sorted(_rejected_scores)),
                )
            # 2026-10: the attack vector of the CVSS payload that gives the score, in NVD's words, and
            # None without CVSS (``cvss_selection.cvss_attack_vector``). NVD_META's own
            # ``attack_vector`` is not read: copies written before 2026-10 hold a letter of the
            # vector string ("N", "L", "A", "P") or "UNKNOWN" from NVD and an invented "NETWORK"
            # from KEV and ICS, and an attribute without NVD_META (OTX) got "NETWORK".
            attack_vector = cvss_attack_vector(nvd_meta)
            # 2026-10: NVD_META's own ``description``; a comment that is another metadata block gives its
            # own ``description`` field or none, and a note of where the CVE was seen (an OTX pulse
            # reference, MISPWriter's placeholder) gives none (``_vulnerability_comment_description``).
            # The raw block used to become the description (an OTX pulse indicator stored its
            # ``OTX_META`` JSON on the CVE), and an NVD_META without a description, or one that failed to
            # parse, stored itself.
            if nvd_meta:
                _meta_description = nvd_meta.get("description")
                description = (
                    _meta_description if isinstance(_meta_description, str) and _meta_description.strip() else None
                )
            else:
                description = _vulnerability_comment_description(raw_comment)
            # CISA's knownRansomwareCampaignUse: in NVD_META of the KEV collector's records since
            # 2026-10; older KEV attributes carry only the ``ransomware:known`` tag.
            known_ransomware_use = nvd_meta.get("known_ransomware_use") or (
                "Known" if any(t.get("name") == "ransomware:known" for t in tags) else None
            )

            # Vulnerability → Sector — canonical AFFECTS (PR #33 round 12).
            canon_cve = normalize_cve_id_for_graph(cve_id)
            if target_sector and canon_cve:
                # 2026-10-18: a foreign ``sector:`` / ``target-sector:`` tag is no statement EdgeGuard
                # tracks: ``zone_classification`` at the table's confidence (``_tag_sector_evidence``).
                _label, _conf = _tag_sector_evidence(source_id, target_sector, "AFFECTS")
                relationships.append(
                    {
                        "rel_type": "AFFECTS",
                        "from_type": "Vulnerability",
                        "from_key": {"cve_id": canon_cve},
                        "to_type": "Sector",
                        "to_key": {"name": target_sector},
                        "confidence": _conf,
                        "match_type": _label,  # 2026-10 audit: every edge carries an evidence label
                        "misp_event_id": _evt_id,
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the CVE's edge to its feed
                    }
                )

            # PR (S5): extract source-truthful first_seen / last_seen via the
            # allowlist + MISP-native + META-fallback resolver. Returns
            # (None, None) for sources not on the reliable allowlist —
            # then n.first_seen_at_source stays NULL ("we don't know"),
            # which the merge MIN-logic handles correctly.
            _fs_at_source, _ls_at_source = extract_source_truthful_timestamps(
                attr, source_id, nvd_meta=nvd_meta, event_info=event_info
            )

            # 2026-11-28: the record's own ``cwe`` as the node write writes it (``_cve_node_props``), which the CWE
            # names follow (B50), and the KEV record flag beside ``nvd_record``.
            record_cwe = cve_source_facts.clean_cwe(nvd_meta.get("cwe"))
            nvd_record = source_id == "nvd" and bool(nvd_meta)
            kev_record = canonical_source_id(source_id) == "cisa_kev" and bool(nvd_meta)
            skipped: Dict[str, int] = {}
            if nvd_record:
                nvd_facts, reference_urls, _skipped = cve_source_facts.nvd_facts(nvd_meta)
                cve_source_facts.merge_skipped(skipped, _skipped)
            else:
                # Another record's own list (CISA ICS: one URL per advisory that names the CVE) within NVD's bound,
                # what is left out counted; MISP keeps the whole list.
                reference_urls, _left_out = cve_source_facts.record_reference_urls(nvd_meta.get("reference_urls"))
                cve_source_facts.merge_skipped(skipped, {"reference_urls": _left_out} if _left_out else {})
            record_cwe_names, _skipped = cve_source_facts.record_cwe_names(nvd_meta, record_cwe, nvd_record)
            cve_source_facts.merge_skipped(skipped, _skipped)

            # Single entry with zone as array for cross-zone queries
            item = {
                "type": "vulnerability",
                "cve_id": cve_id,
                "description": description,
                "zone": zones,
                "tag": source_id,
                "source": [source_id],
                # PR (S5) (user-surfaced semantic gap):
                # the legacy ``item["first_seen"]`` field was polluted
                # by MISP event_info.date (= "when EdgeGuard wrote the
                # MISP event"), not "when the source first observed
                # the IOC". For CVE-2013 imported today, it was setting
                # first_seen=2026-04-18 (today's event date) on a
                # 13-year-old vulnerability. Deleted — consumers
                # should read ``first_seen_at_source`` (source-truth,
                # may be NULL) OR ``first_imported_at`` (EdgeGuard
                # sync time, always set) depending on what they
                # actually need. The Cypher ON CREATE SET path
                # stamps first_imported_at = datetime() in neo4j_client.
                "first_seen_at_source": _fs_at_source,
                "last_seen_at_source": _ls_at_source,
                # 2026-10: NVD's own record (an NVD attribute with NVD_META): merge_cve then sets the
                # data only NVD supplies from it even where it is now empty (``_replace_nvd_owned_cve_data``).
                "nvd_record": nvd_record,
                # 2026-11-28: KEV's own record: merge_cve sets the facts only KEV gives (``_replace_kev_only_cve_data``).
                "kev_record": kev_record,
                "published": nvd_meta.get("published", ""),
                "last_modified": nvd_meta.get("last_modified", ""),
                "confidence_score": confidence,
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_version": cvss_version,
                "known_ransomware_use": known_ransomware_use,
                "attack_vector": attack_vector,
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                "tlp": _extract_tlp_tag(tags, attr_misp_uuid),  # 2026-10: tlp:<level> tag → n.tlp
                # ResilMesh-compatible fields — populated when NVD_META is present. 2026-11-28: NVD's
                # ``reference_urls`` are its references ranked by their tags (``cve_source_facts``); another
                # record's are its own within the same bound (a CISA ICS record's: the URLs of the advisories
                # that name the CVE).
                "cwe": record_cwe,
                # 2026-11-28: the names of the record's ``cwe`` ids (B50): NVD_META's, else the pinned list
                "cwe_names": record_cwe_names,
                "ref_tags": nvd_meta.get("ref_tags", []),
                "reference_urls": reference_urls,
                "cpe_type": nvd_meta.get("cpe_type", []),
                "result_impacts": nvd_meta.get("result_impacts", []),
                "affected_products": nvd_meta.get("affected_products", []),
                # CVSS sub-node payloads — triggers merge_cve() to create CVSS sub-nodes
                "cvss_v40_data": nvd_meta.get("cvss_v40_data"),
                "cvss_v31_data": nvd_meta.get("cvss_v31_data"),
                "cvss_v30_data": nvd_meta.get("cvss_v30_data"),
                "cvss_v2_data": nvd_meta.get("cvss_v2_data"),
                # CISA KEV exploitability intelligence
                "cisa_exploit_add": nvd_meta.get("cisa_exploit_add", ""),
                "cisa_action_due": nvd_meta.get("cisa_action_due", ""),
                "cisa_required_action": nvd_meta.get("cisa_required_action", ""),
                "cisa_vulnerability_name": nvd_meta.get("cisa_vulnerability_name", ""),
                # NVD's record status (``["rejected"]`` / ``["active"]``). 2026-11-28: ``version_constraints``
                # is not read: no writer of the graph uses it, and MISP keeps the version ranges.
                "status": nvd_meta.get("status", []),
                # 2026-10: CISA's SSVC decision points from NVD's record; merge_cve sets them from an
                # NVD record only (``nvd_record``), and validates them there.
                "ssvc": nvd_meta.get("ssvc") if isinstance(nvd_meta.get("ssvc"), dict) else None,
            }
            # 2026-10-16: a CISA ICS record's advisory ids, CISA's own sector names (all 16, the three
            # mapped to zones and the others such as Water) and the zones of each advisory, from
            # NVD_META. They reach the node's SOURCED_FROM edge in ``raw_data`` and give the record
            # references ``cisa_ics:<advisory id>`` (``_item_source_refs``), per sector only those of
            # the advisories that name it (``_item_zone_refs``). Only when the record carries them: NVD
            # and KEV items have none.
            # 2026-11-28: the source facts only NVD's or KEV's record gives (``cve_source_facts``; B51, B52): never
            # from OTX_META or a CISA ICS record (an ICS record's NVD_META vendor and product are not read).
            if nvd_record:
                item.update(nvd_facts)
                payload_keys = [v.payload_key for v in CVSS_VERSIONS if item.get(v.payload_key)]
                scorers, _skipped = cve_source_facts.cvss_scorers(nvd_meta, payload_keys)
                cve_source_facts.merge_skipped(skipped, _skipped)
                item["cvss_scorers"] = scorers
            if kev_record:
                kev_facts, _skipped = cve_source_facts.kev_facts(nvd_meta)
                cve_source_facts.merge_skipped(skipped, _skipped)
                item.update(kev_facts)
            if skipped:
                self._count_cve_source_skips(attr_misp_uuid, skipped)
            for _meta_key in ("advisory_ids", "ics_sectors"):
                _values = _meta_list(nvd_meta, _meta_key)
                if _values:
                    item[_meta_key] = _values
            _advisory_zones = _meta_advisory_zones(nvd_meta)
            if _advisory_zones:
                item["advisory_zones"] = _advisory_zones
            # 2026-10-18: the OTX pulse that names the CVE (``OTX_META.pulse_id`` and the other pulses of the
            # collector run, ``report_ids``): an OTX indicator of type CVE carries the block as every OTX
            # indicator does, and since 2026-10-18 so does a pulse's ``cve_references`` item. The report-scoped
            # build links the pulse's indicators to the CVE (Indicator -> INDICATES -> CVE), and the CVE's
            # record cites the pulse (``source_refs``). A CVE without the block (an older ``cve_references``
            # attribute, "Referenced in OTX pulse: <name>") names no pulse and is linked to no indicator.
            item.update(_vulnerability_report_ids(raw_comment, attr_misp_uuid))
            # 2026-11-28: an OTX indicator of type CVE (``create_attribute``'s block, with the IOC's ``description``
            # and the pulse's ``pulse_tlp``) passes the same copy gate as every OTX indicator: its description stays
            # only for a public pulse whose tags are public, and its TLP is raised to a stricter known level. A
            # pulse's ``cve_references`` block holds no description and no TLP and is not gated.
            if not nvd_meta and raw_comment.startswith("OTX_META:"):
                try:
                    cve_otx_meta = _meta_object(json.loads(raw_comment[len("OTX_META:") :]), "OTX_META", attr_misp_uuid)
                except ValueError:
                    cve_otx_meta = {}
                if "description" in cve_otx_meta or "pulse_tlp" in cve_otx_meta:
                    self._gate_otx_pulse_copies(item, cve_otx_meta, tags, event_info)
                    # The vulnerability item always names its description: None when the gate dropped it.
                    item.setdefault("description", None)
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle threat actor
        elif attr_type == "threat-actor":
            actor_name = value

            # 2026-10 defense in depth: the OTX collector now splits composite
            # adversary strings and drops descriptive phrases before MISP, so a
            # composite or generic name reaching this parser is legacy data (or a
            # foreign MISP writer). A phrase must never become a ThreatActor node;
            # a composite is skipped rather than silently reduced to its first name.
            _cleaned_names = clean_actor_names(actor_name)
            _same_name = len(_cleaned_names) == 1 and (
                " ".join(unicodedata.normalize("NFC", _cleaned_names[0]).split()).casefold()
                == " ".join(unicodedata.normalize("NFC", str(actor_name)).split()).casefold()
            )
            if not _same_name:
                if not _cleaned_names:
                    _reason = "generic phrase, not a name"
                elif len(_cleaned_names) > 1:
                    _reason = "composite name — split at collection"
                else:
                    # 2026-11-06: one name the hygiene rewrites ("black owl (bo team", written before it
                    # balanced parentheses) is no composite.
                    _reason = "not a clean name — cleaned at collection"
                logger.info("Skipping threat-actor attribute %s: %s", attr_misp_uuid, _reason)
                return None
            # 2026-11-05: nor must a name the canonical threat-actor reference lists as no actor (its
            # ``not_actors``: a technique, malware, a kit, a hosting network, a forum, a company or a campaign
            # that a report gave as its adversary). The OTX collector drops such a name before MISP; an
            # attribute MISP already holds (pushed before the name was listed) or that another source wrote is
            # skipped here, whatever its source.
            # Compared as the hygiene compares (the cleaned, whitespace-collapsed name), as the OTX collector does.
            if self._report_actor_reference().is_not_actor(_cleaned_names[0]):
                logger.info(
                    "Skipping threat-actor attribute %s: the canonical threat-actor reference lists its name as no actor",
                    attr_misp_uuid,
                )
                return None

            # Parse uses_techniques from MITRE_USES_TECHNIQUES: comment prefix (same as malware/tool). 2026-12-23: what
            # ATT&CK says of an object ("t", "m", "s", a technique's phases) is taken from an ATT&CK attribute only: the
            # links are stated at the level of the node's own ATT&CK records, so an id another source's attribute put on
            # the list would read as ATT&CK's.
            raw_comment = attr.get("comment", "") or ""
            from_attack = canonical_source_id(source_id) == "mitre_attck"
            uses_techniques = []
            actor_pulse_id = ""
            actor_report_ids: List[str] = []
            actor_several_actor_pulses: List[str] = []
            actor_several_by_name: List[str] = []
            actor_uses_malware: List[str] = []
            actor_uses_tools: List[str] = []
            actor_otx_industries: List[str] = []
            actor_report_stated_zones: List[str] = []
            actor_mitre_id = ""
            # 2026-10: never the block's raw text, a placeholder or an OTX pulse's text
            # (``_entity_comment_description``); the comment used to become the description when the
            # block did not parse.
            actor_description = _entity_comment_description(raw_comment, source_id) or ""
            if "MITRE_USES_TECHNIQUES:" in raw_comment:
                try:
                    uses_json = raw_comment.split("MITRE_USES_TECHNIQUES:", 1)[1].strip()
                    json_part = uses_json.split("\n", 1)[0]
                    parsed = json.loads(json_part)
                    if isinstance(parsed, dict):
                        # 2026-10: list-valued keys accept only lists (``_meta_list``).
                        uses_techniques = _meta_list(parsed, "t") if from_attack else []
                        # 2026-10: the pulse id ("pid") and the pulses de-duplication folded ("rids"), written by
                        # MISPWriter._technique_meta, for the same-run pairing. 2026-11-30 (build spec L4-2): the
                        # pulse-level technique ids ("rt") stay in MISP and are not read: build_relationships step 1c
                        # takes a node's techniques from its open reports.
                        actor_pulse_id = str(parsed.get("pid") or "").strip()
                        actor_report_ids = [str(x).strip() for x in _meta_list(parsed, "rids") if str(x).strip()]
                        actor_several_actor_pulses = [
                            str(x).strip() for x in _meta_list(parsed, "sap") if str(x).strip()
                        ]
                        actor_several_by_name = [str(x).strip() for x in _meta_list(parsed, "sapn") if str(x).strip()]
                        if from_attack:
                            actor_uses_malware = [str(x).strip() for x in _meta_list(parsed, "m") if str(x).strip()]
                            actor_uses_tools = [str(x).strip() for x in _meta_list(parsed, "s") if str(x).strip()]
                        # 2026-10-18: the OTX pulse's own industries ("ind"), its sector statement
                        # (``sector_evidence.stated_zones``, in ``_with_provenance``).
                        actor_otx_industries = [str(x).strip() for x in _meta_list(parsed, "ind") if str(x).strip()]
                        actor_report_stated_zones = _meta_report_stated_zones(parsed, "rsz", actor_report_ids)
                        # 2026-11: the group's ATT&CK id ("aid"), taken from an ATT&CK attribute only.
                        if from_attack:
                            actor_mitre_id = attack_object_id("actor", parsed.get("aid"))
                    elif isinstance(parsed, list) and from_attack:
                        uses_techniques = _scalar_strings(parsed)
                except (ValueError, IndexError):
                    logger.warning(
                        "Unreadable MITRE_USES_TECHNIQUES block of actor attribute %s — no techniques taken",
                        attr_misp_uuid,
                    )

            # 2026-10: a curated package's attribute carries claims, not a profile (see
            # CURATED_CLAIMS_PREFIX); it names the node and must not change it.
            curated_claims = _parse_curated_claims(raw_comment)
            if curated_claims is not None:
                actor_description = ""
                relationships.extend(
                    _curated_claim_rows(
                        curated_claims,
                        "ThreatActor",
                        {"name": actor_name},
                        source_id,
                        _evt_id,
                        tlp=_curated_claims_tlp(tags, event_info, attr_misp_uuid),
                    )
                )

            # Build EMPLOYS_TECHNIQUE relationships to techniques.
            # Attribution edge (who uses the TTP), distinct from the capability edge
            # IMPLEMENTS_TECHNIQUE of Malware/Tool (2026-04 split of a generic USES).
            for technique in techniques:
                relationships.append(
                    {
                        "rel_type": "EMPLOYS_TECHNIQUE",
                        "from_type": "ThreatActor",
                        "from_key": {"name": actor_name},
                        "match_type": "misp_attribute_tag",
                        "to_type": "Technique",
                        "to_key": {"mitre_id": technique["mitre_id"]},
                        "confidence": confidence,
                        "technique_name": technique.get("name", ""),
                        "misp_event_id": _evt_id,
                        # 2026-10: revoked ids the tags named for this technique (r.cited_ids)
                        "cited_ids": technique.get("cited_ids") or [],
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the actor's edge to its feed
                    }
                )

            # Alias round-trip (2026-06): MISPWriter exports actor aliases as
            # ``alias:<name>`` tags, but this parser used to hardcode
            # ``aliases: []`` — every MISP-sourced actor reached Neo4j with
            # zero aliases (0/917 on the 2026-04 baseline), silently disabling
            # the alias-matching branches in build_relationships Q2 and any
            # alias-based lookup ("Cozy Bear" → APT29). Rehydrate here;
            # merge_actor sanitizes downstream (PR-N14: 50-item cap,
            # placeholder filter, 200-char truncation).
            actor_aliases = _extract_alias_tags(tags)

            # PR (S5): source-truthful timestamps when source is on the
            # reliable allowlist (NVD/CISA/MITRE/etc.). Returns (None, None)
            # for unreliable sources so first_seen_at_source stays NULL.
            _fs_at_source, _ls_at_source = extract_source_truthful_timestamps(attr, source_id, event_info=event_info)
            item = {
                "type": "actor",
                "name": actor_name,
                "aliases": actor_aliases,
                "deprecated": _extract_deprecated_tag(tags),  # 2026-10: ATT&CK x_mitre_deprecated
                "description": actor_description,
                "uses_techniques": uses_techniques,
                "pulse_id": actor_pulse_id,
                "report_ids": actor_report_ids,
                "several_actor_pulses": actor_several_actor_pulses,
                "several_actor_pulses_by_name": actor_several_by_name,
                "uses_malware": actor_uses_malware,
                "uses_tools": actor_uses_tools,
                # 2026-10: a curated attribute is not merged as a node (see sync_to_neo4j)
                "curated": curated_claims is not None,
                "zone": [] if curated_claims is not None else zones,
                "tag": source_id,
                "source": [source_id],
                # PR (S5): legacy first_seen removed —
                # was polluted by MISP event_info.date. Read
                # first_seen_at_source (source-truth) OR
                # first_imported_at (DB-local) instead.
                "first_seen_at_source": _fs_at_source,
                "last_seen_at_source": _ls_at_source,
                "confidence_score": confidence,
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                # 2026-10: tlp:<level> tag → n.tlp; a curated attribute leaves the node's own TLP
                "tlp": "" if curated_claims is not None else _extract_tlp_tag(tags, attr_misp_uuid),
            }
            if actor_otx_industries:
                item["otx_industries"] = actor_otx_industries
            if actor_report_stated_zones:
                item["report_stated_zones"] = actor_report_stated_zones
            if actor_mitre_id:
                # 2026-11: n.mitre_id and the ``mitre_attck:<id>`` reference (``_item_source_refs``)
                item["mitre_id"] = actor_mitre_id
            # 2026-11-28: ATT&CK's domains and page of the group (MITRE records only)
            item.update(_attack_item_props(source_id, actor_mitre_id, domains=_extract_attack_domain_tags(tags)))
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle malware
        elif attr_type == "malware-type":
            malware_types = []
            for tag in tags:
                tag_name = tag.get("name", "")
                if tag_name.startswith("malware-type:"):
                    malware_types.append(tag_name.replace("malware-type:", ""))

            # 2026-10: a family name that carries its ATT&CK software id ("Cobalt Strike - S0154",
            # the MISP galaxy naming; OTX attributes written before 2026-10, or another writer) is
            # merged under the base name, the node ATT&CK delivered, and kept as an alias below.
            # Merged as given, it became a Malware node of its own beside the ATT&CK one.
            malware_name, _attack_software_id = split_attack_software_id(value)

            raw_comment = attr.get("comment", "") or ""
            uses_techniques: List[str] = []
            malware_pulse_id = ""
            malware_report_ids: List[str] = []
            malware_several_actor_pulses: List[str] = []
            malware_several_by_name: List[str] = []
            malware_otx_industries: List[str] = []
            malware_report_stated_zones: List[str] = []
            malware_mitre_id = ""
            # 2026-10: never the block's raw text, a placeholder or an OTX pulse's text
            # (``_entity_comment_description``). The comment used to become the description when it was
            # only the block (``tail or description``: an OTX family from a pulse without a description
            # stored ``MITRE_USES_TECHNIQUES:{...}``) and when the block did not parse.
            description = _entity_comment_description(raw_comment, source_id) or ""
            if raw_comment.strip().startswith("MITRE_USES_TECHNIQUES:"):
                try:
                    rest = raw_comment.split("MITRE_USES_TECHNIQUES:", 1)[1].lstrip()
                    nl = rest.find("\n")
                    json_part = rest if nl < 0 else rest[:nl]
                    # 2026-10: a value other than a JSON object counts as no metadata, and list-valued
                    # keys accept only lists (``{"t": "T1059"}`` gave ['T', '1', '0', '5', '9']).
                    meta = _meta_object(json.loads(json_part), "MITRE_USES_TECHNIQUES", attr_misp_uuid)
                    # 2026-12-23: ATT&CK's list, from an ATT&CK attribute only (see the actor's above).
                    from_attack = canonical_source_id(source_id) == "mitre_attck"
                    uses_techniques = [str(x) for x in _meta_list(meta, "t")] if from_attack else []
                    # 2026-10: the pulse id ("pid") and the folded pulses ("rids"), see MISPWriter._technique_meta,
                    # for the same-run pairing. 2026-11-30 (build spec L4-2): "rt" stays in MISP and is not read.
                    malware_pulse_id = str(meta.get("pid") or "").strip()
                    malware_report_ids = [str(x).strip() for x in _meta_list(meta, "rids") if str(x).strip()]
                    malware_several_actor_pulses = [str(x).strip() for x in _meta_list(meta, "sap") if str(x).strip()]
                    malware_several_by_name = [str(x).strip() for x in _meta_list(meta, "sapn") if str(x).strip()]
                    # 2026-10-18: the OTX pulse's own industries ("ind"), its sector statement.
                    malware_otx_industries = [str(x).strip() for x in _meta_list(meta, "ind") if str(x).strip()]
                    malware_report_stated_zones = _meta_report_stated_zones(meta, "rsz", malware_report_ids)
                    # 2026-11: the software's ATT&CK id ("aid"), taken from an ATT&CK attribute only.
                    if from_attack:
                        malware_mitre_id = attack_object_id("malware", meta.get("aid"))
                except (ValueError, TypeError, json.JSONDecodeError):
                    logger.warning(
                        "Failed to parse MITRE_USES_TECHNIQUES of malware attribute %s; no techniques taken",
                        attr_misp_uuid,
                    )

            # 2026-10: curated package claims (see CURATED_CLAIMS_PREFIX) — the node is named, not changed.
            curated_claims = _parse_curated_claims(raw_comment)
            if curated_claims is not None:
                description = ""
                malware_types = []
                relationships.extend(
                    _curated_claim_rows(
                        curated_claims,
                        "Malware",
                        {"name": malware_name},
                        source_id,
                        _evt_id,
                        tlp=_curated_claims_tlp(tags, event_info, attr_misp_uuid),
                    )
                )

            # Build ATTRIBUTED_TO relationship to threat actor
            if threat_actor:
                relationships.append(
                    {
                        "rel_type": "ATTRIBUTED_TO",
                        "from_type": "Malware",
                        "from_key": {"name": malware_name},
                        "match_type": "misp_attribute_tag",
                        "to_type": "ThreatActor",
                        "to_key": {"name": threat_actor},
                        "confidence": confidence,
                        "misp_event_id": _evt_id,
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the malware's edge to its feed
                    }
                )

            # Alias round-trip (2026-06): same carrier as actors — MISPWriter
            # exports ATT&CK malware aliases (x_mitre_aliases) as ``alias:``
            # tags; rehydrate so build_relationships Q9 INDICATES
            # (i.malware_family ∈ m.aliases) has data. merge_malware
            # sanitizes downstream. (Malware aliases no longer feed actor
            # attribution — the Q2 Branch-3 path was removed as a forgery
            # vector; only the actor's OWN aliases drive ATTRIBUTED_TO.)
            malware_aliases = _extract_alias_tags(tags)
            if _attack_software_id and value.lower() not in {a.lower() for a in malware_aliases}:
                malware_aliases.append(value)

            # PR (S5): source-truthful timestamps via allowlist-gated helper.
            _fs_at_source, _ls_at_source = extract_source_truthful_timestamps(attr, source_id, event_info=event_info)
            item = {
                "type": "malware",
                "name": malware_name,
                "aliases": malware_aliases,
                "deprecated": _extract_deprecated_tag(tags),  # 2026-10: ATT&CK x_mitre_deprecated
                "malware_types": []
                if curated_claims is not None
                else (malware_types if malware_types else ["unknown"]),
                "family": malware_name,
                "description": description,
                # 2026-10: a curated attribute is not merged as a node (see sync_to_neo4j)
                "curated": curated_claims is not None,
                "zone": [] if curated_claims is not None else zones,  # zone is now an array
                "tag": source_id,
                "source": [source_id],
                # PR (S5): legacy first_seen removed —
                # was polluted by MISP event_info.date. Read
                # first_seen_at_source (source-truth) OR
                # first_imported_at (DB-local) instead.
                "first_seen_at_source": _fs_at_source,
                "last_seen_at_source": _ls_at_source,
                "confidence_score": confidence,
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                # 2026-10: tlp:<level> tag → n.tlp; a curated attribute leaves the node's own TLP
                "tlp": "" if curated_claims is not None else _extract_tlp_tag(tags, attr_misp_uuid),
                "uses_techniques": uses_techniques,
                "pulse_id": malware_pulse_id,
                "report_ids": malware_report_ids,
                "several_actor_pulses": malware_several_actor_pulses,
                "several_actor_pulses_by_name": malware_several_by_name,
            }
            if malware_otx_industries:
                item["otx_industries"] = malware_otx_industries
            if malware_report_stated_zones:
                item["report_stated_zones"] = malware_report_stated_zones
            if malware_mitre_id:
                # 2026-11: n.mitre_id and the ``mitre_attck:<id>`` reference (``_item_source_refs``)
                item["mitre_id"] = malware_mitre_id
            # 2026-11-28: ATT&CK's platforms, domains and page of the software (MITRE records only)
            attack_props = _attack_item_props(source_id, malware_mitre_id, domains=_extract_attack_domain_tags(tags))
            if attack_props:
                platforms, skipped = _extract_platform_tags(tags)
                self._count_attack_skips(attr_misp_uuid, skipped)
                item.update(attack_props, platforms=platforms)
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle MITRE technique (text "T1059.001 - PowerShell"; ``attack_values``)
        elif attack_value is not None and attack_value.kind == "technique":
            mitre_id = attack_value.mitre_id
            name = attack_value.name

            # 2026-10: a technique ATT&CK revoked (an id the revoked-id map lists) is not a node any
            # more; the MITRE collector stopped writing it, and an attribute written before that would
            # bring the node back. Links that cite the id land on its successor (build_relationships).
            if load_revoked_ids().technique_successor(mitre_id) is not None:
                logger.debug("Skipping technique attribute %s: a revoked ATT&CK id", mitre_id)
                return None

            # 2026-11-07: in ATT&CK's spelling whatever casing MISP holds the tag in (``attack_platforms``).
            # 2026-11-28: ATT&CK's ``None`` is no platform (dropped and counted, B57).
            platforms, platform_skips = _extract_platform_tags(tags)
            self._count_attack_skips(attr_misp_uuid, platform_skips)

            # Parse tactic_phases from MITRE_TACTIC_PHASES: comment prefix
            raw_comment = attr.get("comment", "") or ""
            tactic_phases = []
            # 2026-10: never the block's raw text or a placeholder (``_entity_comment_description``); the
            # comment used to become the description when the block did not parse.
            technique_description = _entity_comment_description(raw_comment, source_id) or ""
            # 2026-12-23: from an ATT&CK attribute only (see the actor's lists above).
            if "MITRE_TACTIC_PHASES:" in raw_comment and canonical_source_id(source_id) == "mitre_attck":
                try:
                    phases_json = raw_comment.split("MITRE_TACTIC_PHASES:", 1)[1].strip()
                    json_part = phases_json.split("\n", 1)[0]
                    parsed = json.loads(json_part)
                    # 2026-10: through the META guards of the other blocks. ``{"p": "initial-access"}``
                    # became a string of phases, and a list holding a map, a list or a null reached the
                    # node property, which Neo4j refuses (the whole batch failed). A bare list, which no
                    # writer produces, is still read; only its strings and numbers are kept.
                    if isinstance(parsed, list):
                        tactic_phases = _scalar_strings(parsed)
                    else:
                        tactic_phases = _meta_list(_meta_object(parsed, "MITRE_TACTIC_PHASES", attr_misp_uuid), "p")
                except (ValueError, IndexError):
                    logger.warning(
                        "Unreadable MITRE_TACTIC_PHASES block of technique attribute %s — no tactics taken",
                        attr_misp_uuid,
                    )

            # PR (S5): source-truthful timestamps. Once the MITRE collector
            # commit (8/10) extracts STIX created/modified, these become
            # populated for MITRE entities; until then NULL is the honest
            # answer.
            _fs_at_source, _ls_at_source = extract_source_truthful_timestamps(attr, source_id, event_info=event_info)
            item = {
                "type": "technique",
                "attack_domain": _extract_attack_domain_tag(tags),  # 2026-10: enterprise | ics
                "deprecated": _extract_deprecated_tag(tags),  # 2026-10: ATT&CK x_mitre_deprecated
                "mitre_id": mitre_id,
                "name": name,
                "description": technique_description,
                "tactic_phases": tactic_phases,
                "zone": zones,
                "tag": source_id,
                "source": [source_id],
                "platforms": platforms,
                # PR (S5): legacy first_seen removed —
                # was polluted by MISP event_info.date. Read
                # first_seen_at_source (source-truth) OR
                # first_imported_at (DB-local) instead.
                "first_seen_at_source": _fs_at_source,
                "last_seen_at_source": _ls_at_source,
                "confidence_score": 0.8,
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                "tlp": _extract_tlp_tag(tags, attr_misp_uuid),  # 2026-10: tlp:<level> tag → n.tlp
            }
            item.update(_attack_item_props(source_id, mitre_id))  # 2026-11-28: ATT&CK's page
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle MITRE tactic (text "TA0001 - Initial Access"; ``attack_values``)
        elif attack_value is not None and attack_value.kind == "tactic":
            mitre_id = attack_value.mitre_id
            name = attack_value.name

            shortname = ""
            for tag in tags:
                tag_name = tag.get("name", "")
                if tag_name.startswith("mitre-tactic:"):
                    shortname = tag_name.replace("mitre-tactic:", "")
                    break

            # PR (S5): source-truthful timestamps via allowlist-gated helper.
            _fs_at_source, _ls_at_source = extract_source_truthful_timestamps(attr, source_id, event_info=event_info)
            item = {
                "type": "tactic",
                "attack_domain": _extract_attack_domain_tag(tags),  # 2026-10: enterprise | ics
                "deprecated": _extract_deprecated_tag(tags),  # 2026-10: ATT&CK x_mitre_deprecated
                "mitre_id": mitre_id,
                "name": name,
                "shortname": shortname,
                # 2026-10: never a placeholder ("MITRE ATT&CK tactic") or a block (``_entity_comment_description``)
                "description": _entity_comment_description(attr.get("comment"), source_id) or "",
                "zone": zones,
                "tag": source_id,
                "source": [source_id],
                # PR (S5): legacy first_seen removed —
                # was polluted by MISP event_info.date. Read
                # first_seen_at_source (source-truth) OR
                # first_imported_at (DB-local) instead.
                "first_seen_at_source": _fs_at_source,
                "last_seen_at_source": _ls_at_source,
                "confidence_score": 0.95,  # MITRE ATT&CK range
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                "tlp": _extract_tlp_tag(tags, attr_misp_uuid),  # 2026-10: tlp:<level> tag → n.tlp
            }
            item.update(_attack_item_props(source_id, mitre_id))  # 2026-11-28: ATT&CK's page
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle MITRE tool (text "S0154 - Cobalt Strike"; ``attack_values``)
        elif attack_value is not None and attack_value.kind == "tool":
            mitre_id = attack_value.mitre_id
            name = attack_value.name

            # Extract uses_techniques from MITRE_USES_TECHNIQUES comment
            # Format: "MITRE_USES_TECHNIQUES:{"t":["T1059","T1071"]}\nDescription..."
            uses_techniques = []
            raw_comment = attr.get("comment", "") or ""
            # 2026-10: never the block's raw text or a placeholder ("MITRE ATT&CK tool: <name>",
            # ``_entity_comment_description``); the comment used to become the description when the block
            # did not parse, and the placeholder whenever the tool had no techniques.
            description = _entity_comment_description(raw_comment, source_id) or ""
            # 2026-12-23: from an ATT&CK attribute only (see the actor's lists above).
            if "MITRE_USES_TECHNIQUES:" in raw_comment and canonical_source_id(source_id) == "mitre_attck":
                try:
                    uses_json = raw_comment.split("MITRE_USES_TECHNIQUES:", 1)[1].strip()
                    json_part = uses_json.split("\n", 1)[0]
                    parsed = json.loads(json_part)
                    if isinstance(parsed, dict):
                        uses_techniques = _meta_list(parsed, "t")  # 2026-10: lists only
                    elif isinstance(parsed, list):
                        uses_techniques = _scalar_strings(parsed)
                except (ValueError, IndexError):
                    logger.warning(
                        "Unreadable MITRE_USES_TECHNIQUES block of tool attribute %s — no techniques taken",
                        attr_misp_uuid,
                    )

            tool_types = []
            for tag in tags:
                tag_name = tag.get("name", "")
                if tag_name.startswith("tool-type:"):
                    tool_types.append(tag_name.replace("tool-type:", ""))

            # 2026-12-19 (S1b, build spec S1-4.2, O-D2): the sector tag of a tool is not stored: the graph has no
            # TARGETS link that starts at a tool. The item counts it (``tool_sector_tag_rows_dropped``, when the item is
            # written).
            tool_sector_rows_dropped = 1 if target_sector else 0

            # PR (S5): source-truthful timestamps via allowlist-gated helper.
            _fs_at_source_tool, _ls_at_source_tool = extract_source_truthful_timestamps(
                attr, source_id, event_info=event_info
            )
            item = {
                "type": "tool",
                "mitre_id": mitre_id,
                "name": name,
                "deprecated": _extract_deprecated_tag(tags),  # 2026-10: ATT&CK x_mitre_deprecated
                "description": description,
                "zone": zones,
                "tag": source_id,
                "source": [source_id],
                "tool_types": tool_types,
                "uses_techniques": uses_techniques,
                # PR (S5): legacy first_seen removed (see
                # vulnerability site for the rationale).
                "first_seen_at_source": _fs_at_source_tool,
                "last_seen_at_source": _ls_at_source_tool,
                "confidence_score": 0.9,
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                "tlp": _extract_tlp_tag(tags, attr_misp_uuid),  # 2026-10: tlp:<level> tag → n.tlp
                # 2026-11-28: the ``alias:`` tags MISPWriter writes for a tool; merge_tool accumulates them
                "aliases": _extract_alias_tags(tags),
            }
            if tool_sector_rows_dropped:
                item[TOOL_SECTOR_DROPPED_KEY] = tool_sector_rows_dropped
            # 2026-11-28: ATT&CK's platforms, domains and page of the tool (MITRE records only)
            attack_props = _attack_item_props(source_id, mitre_id, domains=_extract_attack_domain_tags(tags))
            if attack_props:
                platforms, skipped = _extract_platform_tags(tags)
                self._count_attack_skips(attr_misp_uuid, skipped)
                item.update(attack_props, platforms=platforms)
            return self._with_provenance(item, relationships, tags, event_info)

        # Handle indicators (IP, domain, hash, etc.)
        else:
            # The graph type of the MISP type; for ``ip-dst`` / ``ip-src`` the address decides (2026-10: MISP sends
            # IPv4 and IPv6 addresses alike; before, every IPv6 IOC was stored and exported as ``ipv4``). The report
            # link phase keys a record's pairs by the same rule (``graph_member_keys``, 2026-11-28).
            indicator_type = indicator_graph_type(attr_type, value)

            # Build INDICATES relationships to malware families
            for malware_name in malware_list:
                relationships.append(
                    {
                        "rel_type": "INDICATES",
                        "from_type": "Indicator",
                        "from_key": {"value": value, "indicator_type": indicator_type},
                        "to_type": "Malware",
                        "to_key": {"name": malware_name},
                        "confidence": confidence,
                        "match_type": "misp_attribute_tag",  # 2026-10 audit: every edge carries an evidence label
                        "misp_event_id": _evt_id,
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the indicator's edge to its feed
                    }
                )

            # Build TARGETS relationship to sector
            if target_sector:
                _label, _conf = _tag_sector_evidence(source_id, target_sector, "TARGETS")
                relationships.append(
                    {
                        "rel_type": "TARGETS",
                        "from_type": "Indicator",
                        "from_key": {"value": value, "indicator_type": indicator_type},
                        "to_type": "Sector",
                        "to_key": {"name": target_sector},
                        "confidence": _conf,
                        "match_type": _label,  # 2026-10 audit: every edge carries an evidence label
                        "misp_event_id": _evt_id,
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the indicator's edge to its feed
                    }
                )

            # Build EXPLOITS relationships to CVEs (skip null/blank CVE ids)
            for raw_cve in exploits_cves:
                exp_cve = normalize_cve_id_for_graph(raw_cve)
                if not exp_cve:
                    logger.debug("Skipping malformed CVE reference in EXPLOITS of attribute %s", attr_misp_uuid)
                    continue
                relationships.append(
                    {
                        "rel_type": "EXPLOITS",
                        "from_type": "Indicator",
                        "from_key": {"value": value, "indicator_type": indicator_type},
                        "to_type": "Vulnerability",
                        "to_key": {"cve_id": exp_cve},
                        "confidence": max(
                            confidence, 0.7
                        ),  # explicit CVE tag match floors at 0.7, respects tag confidence
                        "misp_event_id": _evt_id,
                        "match_type": "cve_tag",  # 2026-10 audit: every edge carries an evidence label
                        TAG_FACT_KEY: True,  # 2026-12-19 (S1b): also a fact on the indicator's edge to its feed
                    }
                )

            # Parse OTX_META or TF_META JSON from comment (written by MISPWriter).
            # Mirrors the NVD_META pattern for vulnerability attributes.
            raw_comment = attr.get("comment", "") or ""
            otx_meta: dict = {}
            tf_meta: dict = {}
            # 2026-10: a value other than a JSON object (``OTX_META:null``, ``TF_META:"s"``) counts as
            # no metadata (``_meta_object``) instead of failing the event on ``.get``.
            if raw_comment.startswith("OTX_META:"):
                try:
                    otx_meta = _meta_object(json.loads(raw_comment[len("OTX_META:") :]), "OTX_META", attr_misp_uuid)
                except ValueError:
                    logger.debug("Failed to parse OTX_META of attribute %s", attr_misp_uuid)
            elif raw_comment.startswith("TF_META:"):
                try:
                    tf_meta = _meta_object(json.loads(raw_comment[len("TF_META:") :]), "TF_META", attr_misp_uuid)
                except ValueError:
                    logger.debug("Failed to parse TF_META of attribute %s", attr_misp_uuid)

            # PR (S5): source-truthful timestamps. The helper consults
            # MISP-native attr.first_seen first (lossless round-trip path
            # populated by MISPWriter:664), then falls back to the
            # source-specific META JSON (TF_META.first_seen for ThreatFox).
            # Returns (None, None) for sources NOT on the reliable
            # allowlist (OTX pulse-created is excluded — it's
            # publish-date, not IOC first-observed).
            _fs_at_source_ind, _ls_at_source_ind = extract_source_truthful_timestamps(
                attr, source_id, tf_meta=tf_meta, event_info=event_info
            )

            item = {
                "indicator_type": indicator_type,
                "value": value,
                "first_seen_at_source": _fs_at_source_ind,
                "last_seen_at_source": _ls_at_source_ind,
                "zone": zones,  # zone is now an array
                "tag": source_id,
                "source": [source_id],
                # PR (S5): legacy first_seen removed (see
                # vulnerability site for the rationale).
                "confidence_score": confidence,
                # 2026-11-07: a metadata block is never the fallback. The sync item reaches the SOURCED_FROM
                # edge's ``raw_data``, so the whole block would carry the fields that stay in MISP into the graph.
                # 2026-11-28: OTX only (the pulse's name, else a plain comment); every other source gets no
                # ``pulse_name``: a list source's family is on its edge (``feed_facts``), and a plain comment
                # of another source (an analyst's comment under ``misp`` included) stays in MISP.
                **(
                    {
                        "pulse_name": otx_meta.get("pulse_name")
                        or ("" if _METADATA_COMMENT_RE.match(raw_comment) else raw_comment)
                    }
                    if source_id == "alienvault_otx"
                    else {}
                ),
                "misp_event_id": str(event_info.get("id", "")),
                "misp_attribute_id": attr_misp_uuid,
                "tlp": _extract_tlp_tag(tags, attr_misp_uuid),  # 2026-10: tlp:<level> tag → n.tlp
                # 2026-10-16: the report this attribute makes (recorded_at, reported_at, report_ref,
                # reported_basis), the time the indicator ages from (``indicator_aging``).
                **misp_report_times(attr, event_info),
            }

            # Enrich indicator with OTX pulse metadata
            if otx_meta:
                # 2026-10: list-valued keys accept only lists (``_meta_list``).
                item["attack_ids"] = _meta_list(otx_meta, "attack_ids")
                item["targeted_countries"] = _meta_list(otx_meta, "targeted_countries")
                item["pulse_tags"] = _meta_list(otx_meta, "pulse_tags")
                item["pulse_references"] = _meta_list(otx_meta, "pulse_references")
                item["pulse_author"] = otx_meta.get("pulse_author", "")
                item["pulse_tlp"] = otx_meta.get("pulse_tlp", "")
                item["otx_industries"] = _meta_list(otx_meta, "otx_industries")
                item["description"] = otx_meta.get("description", "")
                # PR-N10 Fix #3: ``malware_family`` and ``attributed_to``
                # of OTX_META. 2026-10: both are always empty, because the
                # OTX collector puts neither key on an indicator, so an OTX
                # attribute gives the indicator no ``malware_family`` (what
                # Q9 matches); read for compatibility.
                # A pulse's families arrive as OTX_META.mf
                # (``pulse_malware_families``, below), which
                # build_relationships step 9b links.
                item["malware_family"] = otx_meta.get("malware_family", "")
                if isinstance(item["malware_family"], str):  # 2026-10: without an ATT&CK software id suffix
                    item["malware_family"] = split_attack_software_id(item["malware_family"])[0]
                item["attributed_to"] = otx_meta.get("attributed_to", "")
                # PR-N13 Fix #5 rehydration: pull ``pulse_id``,
                # ``indicator_role``, ``is_active`` out of OTX_META now
                # that misp_writer.py serializes them. Pre-PR-N13 all
                # three were dropped on the round-trip; ``indicator_role``
                # in particular is LIVE-WIRED at
                # ``neo4j_client.merge_indicators_batch:~L2169`` which
                # silently received None for every OTX-sourced row.
                item["pulse_id"] = otx_meta.get("pulse_id", "")
                # 2026-10: other pulses of the same run that listed the IOC (OTX_META.report_ids).
                rids = [str(x).strip() for x in _meta_list(otx_meta, "report_ids") if str(x).strip()]
                if rids:
                    item["report_ids"] = rids
                # 2026-10 (regular-update linking): OTX_META.mf / .adv → lists on the indicator
                # (family names without an ATT&CK software id suffix, see _pulse_family_lists).
                _fams, _pairs = _pulse_family_lists(otx_meta)
                if _fams:
                    item["pulse_malware_families"] = _fams
                if _pairs:
                    item["pulse_malware_actor_pairs"] = _pairs
                # 2026-10: the IOC's pulses whose adversaries are several actors (OTX collector). ``sap``
                # is judged with the canonical reference and is stored on the node (step 2d reads it);
                # ``sapn`` is judged by name without it and serves this run's linking only.
                _several = [str(x).strip() for x in _meta_list(otx_meta, "sap") if str(x).strip()]
                if _several:
                    item["several_actor_pulses"] = _several
                _several_by_name = [str(x).strip() for x in _meta_list(otx_meta, "sapn") if str(x).strip()]
                if _several_by_name:
                    item["several_actor_pulses_by_name"] = _several_by_name
                item["indicator_role"] = otx_meta.get("indicator_role", "")
                item["is_active"] = otx_meta.get("is_active", True)
                # 2026-10-18: the zones the industries of the other pulses in ``report_ids`` state (their
                # sector statement, ``sector_evidence.stated_zones``).
                _stated_by_reports = _meta_report_stated_zones(otx_meta, "report_stated_zones", rids)
                if _stated_by_reports:
                    item["report_stated_zones"] = _stated_by_reports
                # 2026-11-28: the pulse's text and the IOC's own OTX text only from a white, clear or green pulse
                # whose tags are public too; the item's TLP raised to a known stricter pulse level (build spec PR4-11).
                self._gate_otx_pulse_copies(item, otx_meta, tags, event_info)

            # Enrich indicator with ThreatFox metadata
            if tf_meta:
                item["malware_malpedia"] = tf_meta.get("malware_malpedia", "")
                item["reference"] = tf_meta.get("reference", "")
                item["tf_tags"] = tf_meta.get("tags", [])
                item["last_seen"] = tf_meta.get("last_seen", "")
                item["threat_type_desc"] = tf_meta.get("threat_type_desc", "")
                item["malware_family"] = tf_meta.get("malware_family", "")
                item["reporter"] = tf_meta.get("reporter", "")
                # PR-N10 Fix #3: mirror OTX_META ``attributed_to`` pull-out.
                item["attributed_to"] = tf_meta.get("attributed_to", "")
                # PR-N13 Fix #4 rehydration: pull ``threat_type``,
                # ``ioc_id``, ``malware_alias`` out of TF_META. Pre-PR-N13
                # all three were dropped on round-trip; losing ``ioc_id``
                # specifically broke cross-day ThreatFox dedup.
                item["threat_type"] = tf_meta.get("threat_type", "")
                item["ioc_id"] = tf_meta.get("ioc_id", "")
                item["malware_alias"] = tf_meta.get("malware_alias", "")
                # 2026-10: optional feed-metadata keys → the Indicator properties of the same
                # name that ``merge_indicators_batch`` writes and the REST / GraphQL APIs expose.
                # Set only when present, so a source that does not report them never overwrites
                # another source's value on the shared node.
                for _opt in ("url_status", "last_online", "threat_label"):
                    _opt_val = tf_meta.get(_opt)
                    if isinstance(_opt_val, str) and _opt_val.strip():
                        item[_opt] = _opt_val.strip()[:200]
                for _opt in ("yara_rules", "sigma_rules"):
                    _opt_list = tf_meta.get(_opt)
                    if isinstance(_opt_list, list):
                        _clean = [str(x).strip()[:200] for x in _opt_list if isinstance(x, str) and x.strip()][:20]
                        if _clean:
                            item[_opt] = _clean
                # 2026-11-28: the list-source facts of the registry (``feed_facts``): the edge facts, the
                # file facts of the node and the ThreatFox record ids, each key set only with a value (one
                # mixed or empty list fails a whole UNWIND batch). A value not lifted is counted, never an
                # error: MISP keeps it whole.
                _facts = feed_facts_parse(tf_meta, source_id)
                if _facts.edge:
                    item["feed_facts"] = _facts.edge
                if _facts.node:
                    item["file_facts"] = _facts.node
                if _facts.record_ids and source_id == "threatfox":
                    item["ioc_ids"] = _facts.record_ids
                if _facts.drops:
                    self._note_feed_fact_drops(source_id, _facts.drops, attr_misp_uuid)

            return self._with_provenance(item, relationships, tags, event_info)

    def _merge_cves(self, vulns: List[Dict]) -> List[Any]:
        """``merge_cve``'s result for each CVE item, in order: True, False or the exception it raised.

        2026-11: written by ``Neo4jClient.merge_cves_batch``, which writes the CVEs of a chunk in batches
        and leaves each CVE as ``merge_cve`` leaves it; before, the loops below called ``merge_cve`` once
        per item (about 8 NVD CVEs per second in the 7-day baseline of 2026-11-01 on the test instance,
        about 35 per second on a local Neo4j). Each item's source is its ``tag`` (``misp`` without one).
        Should ``merge_cves_batch`` itself raise, the CVEs are written one at a time by ``merge_cve``, so an
        error never stops the rest of the chunk (its other items). Either fallback, a batch whose transaction
        failed or the whole list, is logged as ``[CVE-BATCH-FALLBACK]`` at WARNING (every CVE is still
        written) and counted in the run summary (``cve_batch_fallbacks``, ``cve_batch_fallback_cves``).
        """
        records = [(v, v.get("tag", "misp")) for v in vulns]
        try:
            results = list(
                self.neo4j.merge_cves_batch(
                    records, on_fallback=self._count_cve_batch_fallback, on_unbatched=self._count_cve_unbatched
                )
            )
        except Exception as exc:
            logger.warning(
                "[CVE-BATCH-FALLBACK] merge_cves_batch raised %s — writing the %d CVEs one at a time",
                error_for_log(exc),
                len(records),
            )
            self._count_cve_batch_fallback(len(records))
            _emit_cve_batch_fallback("batch_writer_error")
            results = []
            for data, source_id in records:
                try:
                    results.append(self.neo4j.merge_cve(data, source_id=source_id))
                except Exception as item_exc:  # noqa: BLE001 - counted per CVE by the caller, as before
                    results.append(item_exc)
        if len(results) != len(vulns):
            raise RuntimeError(f"merge_cves_batch returned {len(results)} results for {len(vulns)} CVEs")
        return results

    def _count_cve_source_skips(self, attr_uuid: str, skipped: Dict[str, int]) -> None:
        """Count the source facts of one CVE record left out by a bound (2026-11-28, ``cve_source_facts``; B52):
        ``stats["cve_source_values_skipped"][field]``, with the first MISP attribute uuid per field for the run's one
        summary line (2026-12-27; until then the CVE id). Ids and counts only (C10)."""
        stats = getattr(self, "stats", None)
        if not isinstance(stats, dict):
            return
        counts = stats.setdefault("cve_source_values_skipped", {})
        first = stats.setdefault("cve_source_values_skipped_first", {})
        for field, n in skipped.items():
            counts[field] = int(counts.get(field, 0)) + int(n)
            first.setdefault(field, attr_uuid)

    def _count_attack_skips(self, ref: Any, skipped: Dict[str, int]) -> None:
        """Count the ATT&CK property values of one record left out (2026-11-28): ``platform:None`` (no platform, B57)
        and values over a bound (B52), ``stats["attack_property_values_skipped"][field]`` with the first MISP
        attribute uuid per field for the run's one summary line; no ATT&CK id, which a restricted record can state."""
        stats = getattr(self, "stats", None)
        if not skipped or not isinstance(stats, dict):
            return
        counts = stats.setdefault("attack_property_values_skipped", {})
        first = stats.setdefault("attack_property_values_skipped_first", {})
        for field, n in skipped.items():
            counts[field] = int(counts.get(field, 0)) + int(n)
            first.setdefault(field, str(ref))

    def _count_cve_unbatched(self, record_id: str) -> None:
        """Count one CVE record the batched write could not take (2026-11-28, ``merge_cves_batch``'s
        ``on_unbatched``): written alone, at the per-record rate; a record the sync built is a code defect. The run
        summary reports the count and the first record's MISP attribute uuid at WARNING."""
        stats = getattr(self, "stats", None)
        if not isinstance(stats, dict):
            return
        stats["cve_unbatched_records"] = int(stats.get("cve_unbatched_records", 0) or 0) + 1
        stats.setdefault("cve_unbatched_first", record_id)

    def _count_cve_batch_fallback(self, cves: int) -> None:
        """Count one batch of ``cves`` CVEs written one at a time after its batched write failed (2026-11).

        Nothing is lost, but such a batch takes the per-CVE write time; the run summary reports both counts,
        0 when no batch fell back."""
        self.stats["cve_batch_fallbacks"] = int(self.stats.get("cve_batch_fallbacks", 0) or 0) + 1
        self.stats["cve_batch_fallback_cves"] = int(self.stats.get("cve_batch_fallback_cves", 0) or 0) + int(cves)

    def _sync_to_neo4j_chunk(self, items: List[Dict]) -> Tuple[int, int]:
        """
        Merge one chunk of parsed items to Neo4j (partition by type, same order as before).

        Returns (success, errors). ``errors`` counts only REAL failures (terminal
        Neo4j exceptions, malformed items). PR-N28 (Bravo's 2026-04-23
        post-mortem): PR-N10 placeholder-name rejections (e.g. Malware
        ``name="unknown"``) are graph-safe DEFENSIVE behaviour, NOT real
        errors — they're tracked separately in ``self.stats[
        "placeholder_rejections"]`` and surfaced via the
        ``edgeguard_merge_reject_placeholder_total`` Prometheus counter (with
        a paired ``EdgeGuardMergeRejectPlaceholderSpike`` alert) but they
        no longer increment ``errors`` and therefore don't fail the sync.

        Pre-N28: 4 alienvault_otx placeholder rejections in the
        2026-04-22 21:56 UTC baseline failed the entire ``full_neo4j_sync``
        Airflow task → cascade of ``upstream_failed`` → silent Campaign=0.
        """
        success = 0
        errors = 0

        error: Optional[Exception] = None  # what the last failed write raised

        def answered(entries: Iterable) -> Iterator:
            """*entries* one by one, as long as Neo4j answers: asked after an entry whose write failed (2026-12-25)."""
            for entry in entries:
                before = errors
                yield entry
                if errors > before:
                    self._raise_if_neo4j_is_gone(error)

        # PR-N28: tracked alongside ``errors`` but kept separate so the
        # final ``return total_errors == 0`` verdict isn't poisoned by
        # safe rejections.
        if "placeholder_rejections" not in self.stats:
            self.stats["placeholder_rejections"] = 0

        indicators = []
        vulnerabilities = []
        techniques = []
        tactics = []
        malware_items = []
        actors = []
        tools = []

        for item in items:
            item_type = item.get("type", "")

            if _item_is_vulnerability_sync_bucket(item):
                vulnerabilities.append(item)
            elif item_type == "tactic":
                tactics.append(item)
            elif item_type == "tool":
                tools.append(item)
            # 2026-11: malware and actors before the ``mitre_id`` test, since a MITRE one carries its ATT&CK id.
            elif item_type == "malware":
                malware_items.append(item)
            elif item_type == "actor":
                actors.append(item)
            elif item_type == "technique" or item.get("mitre_id"):
                techniques.append(item)
            elif item.get("indicator_type") and item.get("value"):
                indicators.append(item)
            else:
                try:
                    # ``_sync_single_item`` catches its own exceptions (counting them in
                    # ``self.stats["errors"]``) and returns False for an item that no merge
                    # path accepts. Such items (unknown type, indicator without a value) used
                    # to be counted as successes; they are now reported as unroutable in the
                    # run summary. They do not fail the run: one malformed attribute in a
                    # shared MISP event must not turn every scheduled sync red.
                    if self._sync_single_item(item):
                        success += 1
                    else:
                        # 2026-12-19 (S1b, B3 rule 6): the attribute's record key, never the value or name.
                        logger.warning(
                            "[ITEM-UNROUTABLE] Item not synced (%s, attribute=%s): no merge path accepted it",
                            item_type or "unknown",
                            item.get("misp_attribute_id") or "N/A",
                        )
                        self.stats["items_unroutable"] = int(self.stats.get("items_unroutable", 0) or 0) + 1
                except Exception as e:
                    item_type = item.get("type", "unknown")
                    # 2026-12-19 (S1b, B3 rule 6): the attribute's record key and the error's class, never the value
                    # or name. No slice of a value that may be None (a present-but-None key) in this path.
                    logger.warning(
                        "[WARN] Error syncing %s (attribute=%s): %s",
                        item_type,
                        item.get("misp_attribute_id") or "N/A",
                        error_for_log(e),
                    )
                    errors += 1

        if indicators:
            logger.info(f"Batch processing {len(indicators)} indicators...")
            by_source = {}
            for ind in indicators:
                src = ind.get("tag", "misp")
                if src not in by_source:
                    by_source[src] = []
                by_source[src].append(ind)

            for source_id, source_indicators in answered(by_source.items()):
                try:
                    batch_success, batch_errors = self.neo4j.merge_indicators_batch(
                        source_indicators, source_id=source_id
                    )
                    success += batch_success
                    errors += batch_errors
                    self.stats["indicators_synced"] += batch_success
                    logger.info(f"  ✓ {source_id}: {batch_success} indicators")
                except Exception as e:
                    logger.error("Batch indicator sync error for %s: %s", source_id, error_for_log(e))
                    errors += len(source_indicators)
                    error = e

        if vulnerabilities:
            logger.info(f"Batch processing {len(vulnerabilities)} vulnerabilities...")

            def _is_rich_cve(v: Dict) -> bool:
                return bool(
                    v.get("cvss_v40_data") or v.get("cvss_v31_data") or v.get("cvss_v30_data") or v.get("cvss_v2_data")
                )

            rich_vulns = [v for v in vulnerabilities if _is_rich_cve(v)]
            plain_vulns = [v for v in vulnerabilities if not _is_rich_cve(v)]

            if rich_vulns:
                logger.info(f"  Processing {len(rich_vulns)} NVD-rich CVEs (with CVSS sub-nodes)...")
                for vuln, outcome in answered(zip(rich_vulns, self._merge_cves(rich_vulns), strict=True)):
                    src = vuln.get("tag", "misp")
                    try:
                        if isinstance(outcome, Exception):
                            raise outcome
                        # PR-N19 Fix #3 follow-up: pre-PR-N19 this loop
                        # did not check merge_cve's return value —
                        # CVEs that silently failed via return-False
                        # (e.g. unresolvable cve_id) were counted as
                        # success. Mirrors the plain_vulns loop below.
                        if outcome:
                            success += 1
                            self.stats["vulnerabilities_synced"] += 1
                        else:
                            # 2026-12-27 (B3 rule 6): the attribute's record key; the CVE id with its feed would say
                            # that a restricted record names it.
                            logger.warning(
                                "[MERGE-RETURNED-FALSE] rich CVE (attribute=%s) source=%s — merge_cve returned False. "
                                "Likely cause: resolve_vulnerability_cve_id returned falsy (missing/empty "
                                "cve_id), or the underlying merge_node_with_source or a CVE sub-write (CVSS "
                                "sub-node, NVD data, CVE score) hit a terminal error.",
                                vuln.get("misp_attribute_id") or "?",
                                src,
                            )
                            errors += 1
                    except Exception as e:
                        logger.warning(
                            "merge_cve error (attribute=%s): %s", vuln.get("misp_attribute_id"), error_for_log(e)
                        )
                        errors += 1
                        error = e

            if plain_vulns:
                # Plain CVEs (no CVSS sub-nodes) are written as merge_cve() writes them, :CVE like the
                # others. ``Vulnerability`` is ResilMesh's scanner finding; EdgeGuard writes none.
                logger.info(f"  Processing {len(plain_vulns)} plain CVEs (no CVSS sub-nodes)...")
                for vuln, outcome in answered(zip(plain_vulns, self._merge_cves(plain_vulns), strict=True)):
                    src = vuln.get("tag", "misp")
                    try:
                        if isinstance(outcome, Exception):
                            raise outcome
                        if outcome:
                            self.stats["vulnerabilities_synced"] += 1
                            success += 1
                        else:
                            # PR-N19 Fix #3 (post-baseline 2026-04-22, from
                            # Bravo's report): identify which CVE failed so
                            # the operator can trace the "N merge/load errors"
                            # summary to specific entities. Pre-PR-N19 the
                            # count was anonymous — the "4 errors" mystery
                            # in Event 3 was exactly this.
                            logger.warning(
                                "[MERGE-RETURNED-FALSE] plain CVE (attribute=%s) source=%s — merge_cve returned False. "
                                "Likely cause: resolve_vulnerability_cve_id returned falsy, or "
                                "merge_node_with_source or a CVE sub-write (NVD data, CVE score) hit a "
                                "terminal error. See earlier logs.",
                                vuln.get("misp_attribute_id") or "?",
                                src,
                            )
                            errors += 1
                    except Exception as e:
                        logger.warning(
                            "[WARN] Error syncing plain CVE (attribute=%s): %s",
                            vuln.get("misp_attribute_id"),
                            error_for_log(e),
                        )
                        errors += 1
                        error = e

        if tactics:
            logger.info(f"Processing {len(tactics)} tactics...")
            for tactic in answered(tactics):
                try:
                    source_id = tactic.get("tag", "misp")
                    if self.neo4j.merge_tactic(tactic, source_id=source_id):
                        self.stats.setdefault("tactics_synced", 0)
                        self.stats["tactics_synced"] += 1
                        success += 1
                    else:
                        # PR-N19 Fix #3: identify the tactic on merge-returned-False.
                        logger.warning(
                            "[MERGE-RETURNED-FALSE] Tactic (attribute=%s) source=%s — merge_tactic returned False. "
                            "Likely cause: missing/empty mitre_id (PR-N13 None-guard), or terminal Neo4j error.",
                            tactic.get("misp_attribute_id") or "?",
                            source_id,
                        )
                        errors += 1
                except Exception as e:
                    logger.warning(
                        "Error syncing tactic (attribute=%s): %s", tactic.get("misp_attribute_id"), error_for_log(e)
                    )
                    errors += 1
                    error = e
            logger.info(f"  ✓ {len(tactics)} tactics")

        if techniques:
            logger.info(f"Processing {len(techniques)} techniques...")
            for technique in answered(techniques):
                try:
                    source_id = technique.get("tag", "misp")
                    if self.neo4j.merge_technique(technique, source_id=source_id):
                        self.stats["techniques_synced"] += 1
                        success += 1
                    else:
                        # PR-N19 Fix #3: identify the technique on merge-returned-False.
                        logger.warning(
                            "[MERGE-RETURNED-FALSE] Technique (attribute=%s) source=%s — merge_technique returned False. "
                            "Likely cause: missing/empty mitre_id (PR-N13 None-guard), or terminal Neo4j error.",
                            technique.get("misp_attribute_id") or "?",
                            source_id,
                        )
                        errors += 1
                except Exception as e:
                    logger.warning(
                        "Error syncing technique (attribute=%s): %s",
                        technique.get("misp_attribute_id"),
                        error_for_log(e),
                    )
                    errors += 1
                    error = e
            logger.info(f"  ✓ {len(techniques)} techniques")

        if malware_items:
            logger.info(f"Processing {len(malware_items)} malware...")
            for malware in answered(malware_items):
                try:
                    source_id = malware.get("tag", "misp")
                    raw_name = malware.get("name")
                    # PR-N28 (Bravo's 2026-04-23 post-mortem): PRE-CHECK for
                    # PR-N10 placeholder names so we can DISTINGUISH safe
                    # rejections from real failures. Pre-N28 both paths
                    # incremented ``errors`` and 4 placeholder rejections
                    # could fail the entire baseline sync (cascading to
                    # upstream_failed on every downstream task).
                    if is_placeholder_name(raw_name):
                        self._note_refused_item(malware)
                        m_name = (raw_name or "?")[:30]
                        # Single info-level log at the SYNC boundary; the
                        # underlying merge_malware also logs WARN +
                        # increments the Prometheus counter.
                        logger.info(
                            "[MERGE-PLACEHOLDER-REJECTED] Malware name=%s source=%s — "
                            "PR-N10 defensive reject (graph safe, not a sync error). "
                            "Spike alert: EdgeGuardMergeRejectPlaceholderSpike (>10/15min).",
                            m_name,
                            source_id,
                        )
                        self.stats["placeholder_rejections"] += 1
                        # Still call merge_malware so the metric counter
                        # increments (defense in depth + observability).
                        # PR-N26 multi-agent audit round 2 (Bug Hunter H-2 +
                        # Red Team M3, 2-agent corroboration): this call
                        # MUST be wrapped in its own narrow try/except —
                        # without it, a Neo4j deadlock/transient error on
                        # the placeholder branch would bubble to the outer
                        # ``except Exception as e: errors += 1`` and
                        # re-introduce the exact PR-N28 cascade-fail bug
                        # this branch was meant to prevent. Metric failure
                        # must not poison the sync; log at WARN so the
                        # operator sees it but no error counter increment.
                        try:
                            self.neo4j.merge_malware(malware, source_id=source_id)
                        except Exception as _metric_err:
                            logger.warning(
                                "[MERGE-PLACEHOLDER-METRIC-FAIL] Malware name=%s source=%s: "
                                "%s: %s — observability call failed, NOT counted as sync error.",
                                m_name,
                                source_id,
                                type(_metric_err).__name__,
                                _metric_err,
                            )
                        continue
                    if self.neo4j.merge_malware(malware, source_id=source_id):
                        self.stats["malware_synced"] += 1
                        success += 1
                    else:
                        # PR-N19 Fix #3: identify the malware on merge-returned-False.
                        # PR-N28: this branch now ONLY fires for non-placeholder
                        # returned-False cases (terminal Neo4j errors, malformed
                        # data). Real errors. Increment ``errors`` so the sync
                        # task fails appropriately.
                        # 2026-12-19 (S1b, B3 rule 6): the attribute's record key, never the name.
                        logger.warning(
                            "[MERGE-RETURNED-FALSE] Malware attribute=%s source=%s — merge_malware returned False "
                            "AFTER placeholder pre-check (so this is a TERMINAL error, not a defensive reject). "
                            "Investigate Neo4j logs.",
                            malware.get("misp_attribute_id") or "?",
                            source_id,
                        )
                        errors += 1
                except Exception as e:
                    logger.warning(
                        "Error syncing malware (attribute=%s): %s", malware.get("misp_attribute_id"), error_for_log(e)
                    )
                    errors += 1
                    error = e
            logger.info(f"  ✓ {len(malware_items)} malware")

        if actors:
            logger.info(f"Processing {len(actors)} threat actors...")
            for actor in answered(actors):
                try:
                    source_id = actor.get("tag", "misp")
                    raw_name = actor.get("name")
                    # PR-N28: same placeholder pre-check as the malware loop.
                    # ThreatActor placeholders ("unknown", "N/A") were the OTHER
                    # PR-N10 reject site flagged in Bravo's post-mortem.
                    if is_placeholder_name(raw_name):
                        self._note_refused_item(actor)
                        a_name = (raw_name or "?")[:30]
                        logger.info(
                            "[MERGE-PLACEHOLDER-REJECTED] ThreatActor name=%s source=%s — "
                            "PR-N10 defensive reject (graph safe, not a sync error).",
                            a_name,
                            source_id,
                        )
                        self.stats["placeholder_rejections"] += 1
                        # PR-N26 multi-agent audit round 2 Bug Hunter H-2:
                        # same defense-in-depth wrap as the malware loop —
                        # metric-only call must not poison the error counter.
                        try:
                            self.neo4j.merge_actor(actor, source_id=source_id)
                        except Exception as _metric_err:
                            logger.warning(
                                "[MERGE-PLACEHOLDER-METRIC-FAIL] ThreatActor name=%s source=%s: "
                                "%s: %s — observability call failed, NOT counted as sync error.",
                                a_name,
                                source_id,
                                type(_metric_err).__name__,
                                _metric_err,
                            )
                        continue
                    if self.neo4j.merge_actor(actor, source_id=source_id):
                        self.stats["actors_synced"] += 1
                        success += 1
                    else:
                        # PR-N19 Fix #3: identify the actor on merge-returned-False.
                        # PR-N28: terminal-error-only branch (placeholder pre-check
                        # already filtered defensive rejects above).
                        # 2026-12-19 (S1b, B3 rule 6): the attribute's record key, never the name.
                        logger.warning(
                            "[MERGE-RETURNED-FALSE] ThreatActor attribute=%s source=%s — merge_actor returned False "
                            "AFTER placeholder pre-check (TERMINAL error, not a defensive reject).",
                            actor.get("misp_attribute_id") or "?",
                            source_id,
                        )
                        errors += 1
                except Exception as e:
                    # 2026-12-19 (S1b, B3 rule 6): the attribute's record key and the error's class, never the name.
                    logger.warning(
                        "[WARN] Error syncing actor (attribute=%s): %s",
                        actor.get("misp_attribute_id"),
                        error_for_log(e),
                    )
                    errors += 1
                    error = e
            logger.info(f"  ✓ {len(actors)} actors")

        if tools:
            logger.info(f"Processing {len(tools)} tools...")
            for tool in answered(tools):
                try:
                    source_id = tool.get("tag", "misp")
                    if self.neo4j.merge_tool(tool, source_id=source_id):
                        self.stats.setdefault("tools_synced", 0)
                        self.stats["tools_synced"] += 1
                        success += 1
                    else:
                        # PR-N19 Fix #3: identify the tool on merge-returned-False.
                        # 2026-12-19 (S1b, B3 rule 6): the attribute's record key, never the name or the ATT&CK id.
                        logger.warning(
                            "[MERGE-RETURNED-FALSE] Tool (attribute=%s) source=%s — merge_tool returned False. "
                            "Likely cause: missing/empty mitre_id (PR-N13 None-guard), or terminal Neo4j error.",
                            tool.get("misp_attribute_id") or "?",
                            source_id,
                        )
                        errors += 1
                except Exception as e:
                    # 2026-12-19 (S1b, B3 rule 6): the attribute's record key and the error's class, never the name.
                    logger.warning(
                        "[WARN] Error syncing tool (attribute=%s): %s", tool.get("misp_attribute_id"), error_for_log(e)
                    )
                    errors += 1
                    error = e
            logger.info(f"  ✓ {len(tools)} tools")

        return success, errors

    def sync_to_neo4j(self, items: List[Dict]) -> Tuple[int, int]:
        """
        Sync parsed items to Neo4j with chunked processing to limit peak memory (OOM on
        tens of thousands of attributes).

        Items are sorted so tactics/techniques/malware/actors are written before
        vulnerabilities/indicators when split across chunks. Each chunk runs the same
        merge logic as before; ``merge_indicators_batch`` / ``merge_cves_batch``
        still UNWIND in sub-batches inside ``Neo4jClient``.

        Returns ``(success, errors)``, as ``_sync_to_neo4j_chunk`` counts them. Raises ``ConnectionError`` when a write
        failed and Neo4j does not answer any more (``_raise_if_neo4j_is_gone``).

        Env:
            EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE: max items per Python-side chunk (default **500**).
            **``0``** or **``all``** (case-insensitive): single pass — all items in one chunk
            (OOM risk on large backfills; see module constants and docs).
            EDGEGUARD_DEBUG_GC: if ``1``/``true``/``yes``, run ``gc.collect()`` after each chunk
            (not recommended in small Airflow workers — can spike RAM).
        """
        if not items:
            # PR #33 round 13: emit a clear log when the sync window is empty.
            # Previously a silent early return — operators couldn't distinguish
            # "MISP returned 0 events" from "sync_to_neo4j was never called".
            logger.info("[NEO4J SYNC] no items received — skipping (empty MISP window or no parsable attributes)")
            return 0, 0

        # 2026-10 (curated packages): a curated attribute only names an existing node — it is
        # never merged (MERGE would create the node if the package named one the graph lacks).
        # Its claims are written by the caller as MATCH-only relationships.
        curated = [i for i in items if i.get("curated")]
        # 2026-12-19 (S1b, build spec S1-4.3): the curated attributes ``_dedupe_parsed_items`` folded into a kept item
        # (CURATED_COPIES_KEY) write their claims too; the key never reaches a node write.
        carriers = [i for i in items if i.get("curated") or i.get(CURATED_COPIES_KEY)]
        if carriers:
            # their claims as facts on the subjects' curated claim edges
            self._write_curated_claim_facts(carriers)
            for i in carriers:
                i.pop(CURATED_COPIES_KEY, None)
        if curated:
            items = [i for i in items if not i.get("curated")]
            logger.info(
                "[NEO4J SYNC] %d curated package attribute(s): relationships and claim facts only, no node merge",
                len(curated),
            )
        # 2026-12-19 (S1b, build spec 0.2.1, S1-4.6): an attribute of a curated source without claims (no
        # CURATED_CLAIMS comment) writes no node: a node never lists a curated source in n.source, and a curated
        # edge holds facts only, never a record entry. Counted (``curated_source_items_skipped``), record keys only.
        stray = [i for i in items if canonical_source_id(i.get("tag")) in curated_source_ids()]
        if stray:
            items = [i for i in items if canonical_source_id(i.get("tag")) not in curated_source_ids()]
            stats = self.__dict__.setdefault("stats", {})
            stats["curated_source_items_skipped"] = int(stats.get("curated_source_items_skipped", 0) or 0) + len(stray)
            logger.warning(
                "[CURATED-FACTS] %d attribute(s) of a curated source without claims: no node written (first: %s)",
                len(stray),
                ", ".join(str(i.get("misp_attribute_id") or "?") for i in stray[:5]),
            )
        if not items:
            return 0, 0

        self._count_record_inputs(items)

        indexed = list(enumerate(items))
        indexed.sort(key=lambda iv: (_neo4j_sync_item_sort_rank(iv[1]), iv[0]))
        sorted_items = [iv[1] for iv in indexed]

        n = len(sorted_items)
        raw_env = os.environ.get("EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE", "")
        chunk_size, chunk_label, explicit_single_pass = _parse_neo4j_sync_chunk_size(raw_env, n)

        total_success = 0
        total_errors = 0
        n_chunks = (n + chunk_size - 1) // chunk_size
        mode_note = " — explicit single-pass (0 or all)" if explicit_single_pass else ""
        logger.info(
            "Neo4j sync: %s items in %s chunk(s), up to %s items per chunk (EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE=%s)%s",
            n,
            n_chunks,
            chunk_size,
            chunk_label,
            mode_note,
        )

        for ci, start in enumerate(range(0, n, chunk_size)):
            chunk = sorted_items[start : start + chunk_size]
            logger.info("Neo4j sync chunk %s/%s (%s items)...", ci + 1, n_chunks, len(chunk))
            s, e = self._sync_to_neo4j_chunk(chunk)
            total_success += s
            total_errors += e
            # Pause between chunks to let Neo4j flush transactions
            # PR #40: env-gated to 0 by default (was hardcoded 3s × ~880 chunks
            # at baseline scale = ~44min of pure idle time per baseline). Set
            # ``EDGEGUARD_QUERY_PAUSE_SECONDS=1`` to re-enable on memory-constrained Neo4j.
            if ci < n_chunks - 1:  # Skip delay after the last chunk
                query_pause()
            # Forced full GC on huge graphs can spike RAM in small workers (OOM/SIGKILL).
            # Opt-in only: EDGEGUARD_DEBUG_GC=1
            if os.environ.get("EDGEGUARD_DEBUG_GC", "").strip().lower() in ("1", "true", "yes"):
                gc.collect()

        return total_success, total_errors

    def _write_curated_claim_facts(self, items: List[Dict]) -> None:
        """Write the claims of curated package attributes as facts (2026-12-19, S1b, build spec S1-4.3-4.5): one row per
        attribute (``Neo4jClient.merge_curated_claim_facts``), which replaces all facts of the attribute on every
        ``SOURCED_FROM`` edge of its subject and adds the new ones on the subject's edges to their curated sources. The
        subject is matched, never created. Claims under an unregistered source write no fact
        (``curated_claims_unregistered_source``, WARNING); claims whose subject is not in the graph are counted
        (``curated_claims_subject_missing``, INFO) and land at a later run that finds it. Attributes of a batch that
        failed for good are counted (``curated_facts_failed``, WARNING) and fail the run: the fact is the only carrier
        of a technique claim. Counts only."""
        stats = self.__dict__.setdefault("stats", {})
        rows: List[Dict[str, Any]] = []
        unregistered = 0
        for item in items:
            own = [item] if item.get("curated") else []
            for attribute in own + list(item.get(CURATED_COPIES_KEY) or ()):
                data = attribute.get("curated_facts")
                if not isinstance(data, dict):
                    continue
                unregistered += int(data.get("unregistered") or 0)
                if data.get("subject"):
                    rows.append(
                        {"a": attribute.get("misp_attribute_id"), "subject": data["subject"], "facts": data["facts"]}
                    )
        if unregistered:
            stats["curated_claims_unregistered_source"] = (
                int(stats.get("curated_claims_unregistered_source", 0) or 0) + unregistered
            )
            logger.warning(
                "[CURATED-FACTS] %d curated claim(s) under a source that is not a registered curated source: no fact "
                "written (the importer refuses such claims)",
                unregistered,
            )
        writer = getattr(getattr(self, "neo4j", None), "merge_curated_claim_facts", None)
        if not rows or not callable(writer):
            return
        stats["curated_claims_read"] = int(stats.get("curated_claims_read", 0) or 0) + sum(
            len(r["facts"]) for r in rows
        )
        try:
            result = writer(rows)
        except Exception as error:
            self._raise_if_neo4j_is_gone(error)
            raise
        failed = result.get("attributes_failed") if isinstance(result, dict) else None
        if isinstance(failed, int) and not isinstance(failed, bool) and failed > 0:
            self._raise_if_neo4j_is_gone()
            stats["curated_facts_failed"] = int(stats.get("curated_facts_failed", 0) or 0) + failed
            logger.warning(
                "[CURATED-FACTS] the facts of %d of %d curated attribute(s) were not written (permanent batch "
                "failures; grep -F '[BATCH-PERMANENT-FAILURE]'); the run fails",
                failed,
                len(rows),
            )
        missing = result.get("claims_subject_missing") if isinstance(result, dict) else None
        if isinstance(missing, int) and not isinstance(missing, bool) and missing > 0:
            stats["curated_claims_subject_missing"] = int(stats.get("curated_claims_subject_missing", 0) or 0) + missing
            logger.info(
                "[CURATED-FACTS] %d curated claim(s) of %d attribute(s) name a subject that is not in the graph: no "
                "fact written; they land at a later run that finds it",
                missing,
                int(result.get("attributes_subject_missing", 0) or 0),
            )

    def _count_record_inputs(self, items: List[Dict]) -> None:
        """Count the records the writes of *items* store (2026-12-19, S1b, build spec 0.2.1, S1-13): those keyed
        ``"<event id>/<attribute id>"`` (no canonical attribute uuid; ``records_without_uuid``, one WARNING per call
        with the count and the first keys), the record dates that did not parse (``record_dates_unparsed``, left
        out of their entries) and the sector tags that name a sector EdgeGuard has no node for
        (``sector_tags_untracked``, 2026-12-23: the fact is stored, the compiler gives it no link). Counts and record
        keys only."""
        stats = self.__dict__.setdefault("stats", {})
        without_uuid: List[str] = []
        unparsed = 0
        tool_sector = 0
        untracked_sectors = 0
        other_source: set = set()
        for item in items:
            untracked_sectors += sum(
                1
                for fact in item.get("facts") or ()
                if isinstance(fact, dict)
                and fact.get("to") == "Sector"
                and fact.get("k") not in (*SECTOR_ZONES, "global")
            )
            for record in item.get("records") or ():
                if not isinstance(record, dict):
                    continue
                if not link_records.is_uuid_key(record.get("a")):
                    without_uuid.append(str(record.get("a")))
                unparsed += int(record.get(RECORD_DATES_UNPARSED_KEY) or 0)
                tool_sector += int(record.get(TOOL_SECTOR_DROPPED_KEY) or 0)
                other_source.update(str(a) for a in record.get(OTHER_SOURCE_COPY_DROPPED_KEY) or ())
        if other_source:
            stats["records_other_source_copy_dropped"] = int(
                stats.get("records_other_source_copy_dropped", 0) or 0
            ) + len(other_source)
        if tool_sector:
            stats["tool_sector_tag_rows_dropped"] = int(stats.get("tool_sector_tag_rows_dropped", 0) or 0) + tool_sector
        if untracked_sectors:
            stats["sector_tags_untracked"] = int(stats.get("sector_tags_untracked", 0) or 0) + untracked_sectors
        if without_uuid:
            stats["records_without_uuid"] = int(stats.get("records_without_uuid", 0) or 0) + len(without_uuid)
            logger.warning(
                "[RECORD-KEY] %d record(s) without a canonical attribute uuid, keyed <event id>/<attribute id> "
                "(first: %s)",
                len(without_uuid),
                ", ".join(without_uuid[:5]),
            )
        if unparsed:
            stats["record_dates_unparsed"] = int(stats.get("record_dates_unparsed", 0) or 0) + unparsed

    def _log_record_inputs(self) -> None:
        """The run summary line of the record inputs (2026-12-19, S1b): the counts of ``_count_record_inputs`` and the
        writer's count of ``SOURCED_FROM`` lists above 512 entries (``Neo4jClient.take_link_input_counts``; each such
        edge is also logged by the writer, with its uuid). WARNING when any is above 0."""
        stats = self.__dict__.setdefault("stats", {})
        take = getattr(getattr(self, "neo4j", None), "take_link_input_counts", None)
        counts = take() if callable(take) else None
        if isinstance(counts, dict):
            large = counts.get("link_inputs_large")
            if isinstance(large, int):
                stats["link_inputs_large"] = int(stats.get("link_inputs_large", 0) or 0) + large
        values = [
            int(stats.get(k, 0) or 0) for k in ("records_without_uuid", "record_dates_unparsed", "link_inputs_large")
        ]
        (logger.warning if any(values) else logger.info)(
            "[LINK-INPUTS] records without a canonical attribute uuid: %d; record dates not parsed: %d; "
            "SOURCED_FROM lists above 512 entries: %d; records of copies of another source not stored: %d",
            *values,
            int(stats.get("records_other_source_copy_dropped", 0) or 0),
        )
        # 2026-12-19 (S1b, S1-4, S1-13): the facts' counts; WARNING when a curated claim had no registered source.
        unregistered, missing, tool_sector, skipped, untracked = (
            int(stats.get(k, 0) or 0)
            for k in (
                "curated_claims_unregistered_source",
                "curated_claims_subject_missing",
                "tool_sector_tag_rows_dropped",
                "curated_source_items_skipped",
                "sector_tags_untracked",
            )
        )
        (logger.warning if unregistered or skipped else logger.info)(
            "[LINK-FACTS] curated claims under an unregistered source (no fact): %d; curated claims whose subject is "
            "not in the graph: %d; tool sector tag rows not stored: %d; curated source attributes without claims "
            "(no node): %d; tags of a sector without a node (no link): %d",
            unregistered,
            missing,
            tool_sector,
            skipped,
            untracked,
        )

    def _sync_single_item(self, item: Dict) -> bool:
        """Sync a single item to Neo4j and create its relationships."""
        item_type = item.get("type", "")
        source_id = item.get("tag", "misp")
        try:
            if _item_is_vulnerability_sync_bucket(item):
                # 2026-11-28: every CVE item is a :CVE, with or without CVSS data (merge_cve writes the CVSS
                # sub-nodes when it has them), as the chunk path writes it; ``Vulnerability`` is ResilMesh's
                # scanner finding and EdgeGuard writes none. The chunk path sends every such item to its CVE
                # batch, so no sync reaches this branch.
                if self.neo4j.merge_cve(item, source_id=source_id):
                    self.stats["vulnerabilities_synced"] += 1

            elif item_type == "malware":
                if self.neo4j.merge_malware(item, source_id=source_id):
                    self.stats["malware_synced"] += 1

            elif item_type == "actor":
                if self.neo4j.merge_actor(item, source_id=source_id):
                    self.stats["actors_synced"] += 1

            elif item_type == "technique":
                if self.neo4j.merge_technique(item, source_id=source_id):
                    self.stats["techniques_synced"] += 1

            elif item_type == "tactic":
                if self.neo4j.merge_tactic(item, source_id=source_id):
                    self.stats.setdefault("tactics_synced", 0)
                    self.stats["tactics_synced"] += 1
            else:
                self._note_refused_item(item)
                return False

            return True

        except Exception as e:
            logger.warning(
                "Error syncing single item (attribute=%s): %s", item.get("misp_attribute_id"), error_for_log(e)
            )
            self.stats["errors"] += 1
            return False

    def _count_curated_claims(self) -> None:
        """Count and log the curated claims that have their link after the settle (2026-10; 2026-12-23: read from the
        graph, ``link_kinds.read_curated_claims``, for every kind a claim can state).

        A claim whose subject is not in the graph writes no fact (``curated_claims_subject_missing``), and one whose
        object is not there by its exact name or id gives no link. Such a claim is not an error (the package may name
        entities a later baseline lacks); it is counted and logged with a sample of the missing objects (ids; an object
        keyed by its name by its label, 2026-12-19; an object only a restricted claim names is counted, not named,
        2026-12-27). Runs once per sync that read a claim. A failed read is a WARNING: the links are written, only the
        count is missing."""
        if not int(self.stats.get("curated_claims_read", 0) or 0) or not callable(
            getattr(self.neo4j, "run_strict", None)
        ):
            return
        try:
            found = link_kinds.read_curated_claims(self.neo4j, CURATED_MISSING_SAMPLE)
        except Exception as exc:  # noqa: BLE001 — named by its type only
            logger.warning("[CURATED] the curated claims could not be counted (%s)", error_for_log(exc))
            return
        linked = int(found["linked"])
        without_subject = int(self.stats.get("curated_claims_subject_missing", 0) or 0)
        claims = int(found["claims"]) + without_subject
        unattached = claims - linked
        self.stats["curated_claims_attached"] = linked
        self.stats["curated_claims_unattached"] = unattached
        if not unattached:
            logger.info("[CURATED] %d of %d curated claim(s) have their link", linked, claims)
            return
        # 2026-12-19 (S1b, build spec B3 rule 6): an object keyed by its ATT&CK or CVE id is named; one keyed by its name
        # (a malware, whose node may not be open) by its label only.
        ends = [
            f"{label} {end!r}" if label in _CURATED_ID_KEYED_ENDS else f"{label} (name not logged)"
            for label, end in found["ends"]
        ]
        logger.warning(
            "[CURATED] %d of %d curated claim(s) have their link; %d do not: the subject (%d) or the object is not in "
            "the graph by its exact name or id, or this run did not compile the link (see [LINK-COMPILE]). Objects "
            "without a link (sample): %s; claims whose object is not named here because they are restricted: %d",
            linked,
            claims,
            unattached,
            without_subject,
            ", ".join(dict.fromkeys(ends)) or "-",
            int(found.get("withheld", 0) or 0),
        )

    # Page size of the ``/attributes/restSearch`` fetch and chunk size of the Neo4j writes of a large event.
    _ATTR_PAGE_SIZE = 5000

    def _collect_event_reports(
        self,
        event_id: str,
        event_info: Any,
        full_event: Dict[str, Any],
        index_row: Optional[Dict[str, Any]],
    ) -> None:
        """Read the report rows of a fetched event into the report inbox (2026-11-28, build spec PR4-3).

        ``EventReport`` is popped from *full_event*, so that its contents (20-40 MB for a companion event) never
        reach ``parse_attribute``. A list there (the event view, PyMISP or REST answer) gives the rows with their tags
        (``path`` "view"); without one (the paged fetch, or an answer without the key) the rows come from
        ``fetch_event_reports`` (``path`` "index", no tags). Each row's content is read once
        (``report_records.read_content``; a soft-deleted row's content is not parsed) and dropped.

        The entry (``EventReports``) holds the event's name, its creator organisation (the ``/events/index`` row's
        ``Orgc``, else the answer's) and tag names, and ``listing_complete``. A failed listing is not counted here:
        the report phase counts the entries of the final inbox, so an event that recovers on the retry pass is no
        error. A retry overwrites the entry (the last fetch wins). Never raises: an error leaves an entry with
        ``listing_complete`` False, logged with its stage and type, and the attributes are processed as before."""
        key = str(event_id)
        inbox = self.__dict__.setdefault("_report_inbox", {})
        stage = "view"
        info: Optional[str] = None
        orgc: Optional[Dict[str, Any]] = None
        event_tags: Optional[List[str]] = None
        try:
            raw = full_event.pop("EventReport", None) if isinstance(full_event, dict) else None
            event = full_event if isinstance(full_event, dict) else {}
            index = index_row if isinstance(index_row, dict) else {}
            for candidate in (event.get("info"), index.get("info"), event_info):
                if isinstance(candidate, str):
                    info = candidate
                    break
            orgc = self._event_orgc(index, event)
            if "Tag" in event:
                names = (t.get("name") for t in normalize_misp_tag_list(event.get("Tag")))
                event_tags = [n for n in names if isinstance(n, str)]
            if isinstance(raw, list):
                rows = report_records.report_rows(raw)
                path, tags_known = "view", True
            else:
                stage = "listing"
                rows = self.fetch_event_reports(key)
                path, tags_known = "index", False
            if rows is None:
                inbox[key] = EventReports(key, info, orgc, event_tags, path, tags_known, False, (), (), 0)
                return
            skipped = int(getattr(rows, "skipped", 0) or 0)
            reads = tuple(report_records.read_content(r.content, parse=r.deleted is False) for r in rows)
            kept = tuple(r._replace(content=None) for r in rows)
            inbox[key] = EventReports(key, info, orgc, event_tags, path, tags_known, True, kept, reads, skipped)
        except Exception as exc:  # noqa: BLE001 — the reports never stop the event's attributes
            logger.error("[REPORT-SYNC-FAILED] event=%s stage=%s %s", key, stage, error_for_log(exc))
            inbox[key] = EventReports(key, info, orgc, event_tags, "", False, False, (), (), 0)

    def _read_run_start(self) -> Any:
        """The run start on Neo4j's clock (2026-12-19, S2c; ``link_compiler.read_run_start``). A failed read is read
        once more (WARNING ``[LINK-TLP] the run start could not be read from Neo4j: <type>; reading it once more``); a
        second failure is raised (``RunStartUnreadable``, the error type only): ``run`` then ends the run before it
        fetches any event, so no record is written that no settle would carry to its links.

        The settle starts from the first run since the last settle that succeeded, when that is earlier
        (``link_compiler.open_settle``, 2026-12-26): what a run wrote that ended before its settle is visited too
        (``_settle_was_due``).

        A client that is no ``Neo4jClient`` (a test double) gives None when it has no strict reads or its read fails
        (WARNING): the settle then compiles nothing, or fails at its touched read (``[LINK-TLP-FAILED] stage=touched``)
        and closes nothing."""
        neo4j = getattr(self, "neo4j", None)
        if not callable(getattr(neo4j, "run_strict", None)):
            return None
        if not isinstance(neo4j, neo4j_client_module.Neo4jClient):
            try:
                return link_compiler.read_run_start(neo4j)
            except Exception as exc:  # noqa: BLE001 — named by its type only
                logger.warning("[LINK-TLP] the run start could not be read from Neo4j: %s", error_for_log(exc))
                return None
        for attempt in (1, 2):
            try:
                now = link_compiler.read_run_start(neo4j)
                start = link_compiler.open_settle(neo4j, now)
                self._settle_was_due = start != now
                return start
            except Exception as exc:  # noqa: BLE001 — named by its type only
                if attempt == 2:
                    raise RunStartUnreadable(error_for_log(exc)) from None
                logger.warning(
                    "[LINK-TLP] the run start could not be read from Neo4j: %s; reading it once more",
                    error_for_log(exc),
                )
        return None

    def _note_report_refs_relinked(self, refs: Iterable[str]) -> None:
        """Keep the refs of the report records whose links this run wrote, rebuilt or deleted, their nodes included
        (2026-12-19, S2c): the settle visits the ends of their report links and the own compiled links that cite
        them (``link_compiler.read_touched``)."""
        kept: Set[str] = self.__dict__.setdefault("_report_refs_relinked", set())
        kept.update(str(r) for r in refs if r)

    def _note_report_nodes_changed(self, refs: Iterable[str]) -> None:
        """Keep the refs of the reports whose node this run created or deleted (2026-12-23). A ref without a node reads
        the level of a missing report, may explain the level of a record that cites it, and leaves the record's own
        families to the record; so the settle visits every node whose records cite one, whatever the report names
        (``_settle_compiled_kinds``)."""
        kept: Set[str] = self.__dict__.setdefault("_report_nodes_changed", set())
        kept.update(str(r) for r in refs if r)

    def _link_tlp_failed(self, stage: str, error_type: str, rel_type: Optional[str] = None) -> None:
        """Count one failed step of the feed-link levels (``link_tlp_errors``, which fails the run) and log it:
        ``[LINK-TLP-FAILED] stage=<run_start|levels|visit|stamp|node_view|values|compile> <error type>`` (and the link type of
        a visit), never a message."""
        stats = self.__dict__.setdefault("stats", {})
        stats["link_tlp_errors"] = int(stats.get("link_tlp_errors", 0) or 0) + 1
        if rel_type:
            logger.error("[LINK-TLP-FAILED] stage=%s %s rel_type=%s", stage, error_type, rel_type)
        else:
            logger.error("[LINK-TLP-FAILED] stage=%s %s", stage, error_type)

    def _read_changed_report_refs(self, neo4j: Any) -> Any:
        """The refs of the report nodes whose level was not yet carried to their links (``read_link_tlp_changed``;
        2026-12-19, S2c review). A failed read is read once more (WARNING ``[LINK-TLP] the unsettled report nodes could
        not be read: <type>; reading them once more``); a second failure counts ``[LINK-TLP-FAILED] stage=levels <type>``
        and gives ``_CHANGED_REFS_UNREAD``. Otherwise returns what the client answered: a test double may answer no
        list, None included (2026-12-20, S2c follow-up: a None answer is not a failed read)."""
        for attempt in (1, 2):
            try:
                return neo4j.read_link_tlp_changed()
            except Exception as exc:  # noqa: BLE001 — named by its type only
                if attempt == 2:
                    self._link_tlp_failed("levels", error_for_log(exc))
                    break
                logger.warning(
                    "[LINK-TLP] the unsettled report nodes could not be read: %s; reading them once more",
                    error_for_log(exc),
                )
        return _CHANGED_REFS_UNREAD

    def _read_settle_inputs(
        self, neo4j: Any, reader: Callable[[], Any]
    ) -> Optional[Tuple[Optional["link_tlp.LinkLevels"], Optional[List[str]], List[str], bool]]:
        """Step 1 of the settle (``_settle_link_tlp``; 2026-12-19, S2c review): the levels map, the changed report refs
        and the report feeds without report nodes that have refs, each read apart, so a failed read loses only its own
        value. Returns ``(levels, changed, without_nodes, reads_ok)``: *levels* None when the map could not be read,
        *changed* None when the changed refs could not be read twice, *reads_ok* False when any read failed (each failed
        read counted once, ``stage=levels``). None for a client that answers no levels map, or a map but no list of
        changed refs, None included (a test double; the real client answers a list or raises): the settle then does
        nothing. The reports a former run wrote that ended before its settle join those this run keeps in its memory
        (``link_tlp.REPORTS_DUE_QUERY``, 2026-12-26)."""
        reads_ok = True
        levels: Optional[link_tlp.LinkLevels] = None
        try:
            read = reader()
        except Exception as exc:  # noqa: BLE001 — named by its type only
            self._link_tlp_failed("levels", error_for_log(exc))
            reads_ok = False
        else:
            if not isinstance(read, link_tlp.LinkLevels):
                return None
            levels = read
        answer = self._read_changed_report_refs(neo4j)
        changed: Optional[List[str]] = None
        if answer is _CHANGED_REFS_UNREAD:
            reads_ok = False
        elif isinstance(answer, list):
            changed = [str(ref) for ref in answer]
        elif levels is not None:
            return None
        else:
            changed = []
        if isinstance(neo4j, neo4j_client_module.Neo4jClient):
            try:
                since = self._run_start if self.__dict__.get("_settle_was_due") else None
                due = neo4j.run_strict(link_tlp.REPORTS_DUE_QUERY, {"since": since})
                self._note_report_nodes_changed(str(row["record_ref"]) for row in due if row["node"])
                self._note_report_refs_relinked(str(row["record_ref"]) for row in due if not row["node"])
            except Exception as exc:  # noqa: BLE001 — named by its type only
                self._link_tlp_failed("levels", error_for_log(exc))
                reads_ok = False
        without_nodes: List[str] = []
        if levels is not None:
            try:
                without_nodes = [
                    feed for feed in levels.feeds_without_nodes if neo4j.report_feed_has_refs(feed) is True
                ]
            except Exception as exc:  # noqa: BLE001 — named by its type only
                self._link_tlp_failed("levels", error_for_log(exc))
                reads_ok = False
        return levels, changed, without_nodes, reads_ok

    def _settle_link_tlp(self) -> None:
        """The settle (2026-11-29, build spec L1-6; 2026-12-19, S2c, build spec 0.7 and S2-8): carry each report
        record's current level to the feed and campaign links that cite it, and compile the kinds of the link compiler
        (``link_tlp.COMPILED_KINDS``) over the nodes the run touched. Runs once per sync, after the report phase and
        before the sector labels, in a full and in an incremental run alike.

        1. Read again, after the report phase, each apart from the others (``_read_settle_inputs``): the levels map
           (``Neo4jClient.read_link_levels``: a report node the reconcile deleted this run is now missing, so its ref
           counts as amber), the report nodes whose level was not yet carried to their links
           (``read_link_tlp_changed``: the stamp ``link_tlp_settled`` differs from ``tlp``; it needs no map, and a
           failed read is read once more) and, for each report feed without report nodes, whether it has refs: such a
           feed is logged ``[LINK-TLP-NO-REPORT-NODES]`` (ERROR) and its refs keep their write level.
        2. Visit (``Neo4jClient.settle_link_tlp``) every feed and campaign link of the kinds the compiler does not
           write with a restricted R entry or a ref of a changed node or a missing ref in ``source_refs``: each R ref
           takes its level from the map and moves between the lists; ``sources``, the events and ``tlp`` follow. F and
           C entries are never re-levelled.
        3. Compile the compiled kinds (``_settle_compiled_kinds``, ``link_compiler.settle_kinds``), each over its
           visit set, in build order; a kind that fails does not stop the next.
        4. Stamp the changed nodes and every node without a stamp (``stamp_link_tlp_settled``), only when every type
           was settled and every compiled kind succeeded, and note that no settle is due (``close_settle``, 2026-12-26).

        A failed step counts ``link_tlp_errors`` (the run is then not ok, ``last_sync`` stays and the next run settles
        again; nothing is stamped) and is logged ``[LINK-TLP-FAILED]`` with its stage and error type. A failed read of
        step 1 (``stage=levels``, one count per read; 2026-12-19, S2c review) skips steps 2 and 4: the feed and
        campaign links keep their levels until the next settle. Step 3 still runs with what was read (build spec 0.8):
        without the levels map each compiled kind closes the own links of its visit set, which holds the own links
        citing a changed report ref: each takes the closed form (no ref of the report in ``source_refs``, ``tlp``
        amber at least; a report tightened to red leaves the link at amber until the next settle, build spec 0.6.3);
        with the map but without the changed refs every report ref above white stands in for them, so the kinds
        compile, against the map, every own link citing a report at green or above (a report whose level tightened
        is among them; a loosened one only leaves its links more closed than fresh; an OTX report above white makes
        ``ATTRIBUTED_TO`` settle the whole kind, ``link_kinds.k5_otx_inputs_touched``). Two faults in one settle
        (2026-12-20, S2c follow-up): when a compiled kind also fails in that settle, the own links it closes (its
        whole visit set when its plan fails) can be those of unchanged reports, as the visit set then holds every own
        link of the kind citing a report at green or above; the next clean settle visits only the changed refs and
        the touched nodes, so it does not open them again; the next settle that visits them, or the next build, does.
        They are never more open than fresh. When both reads fail, nothing names the re-levelled reports: an own link citing one that nothing else touched
        keeps its level until the next settle (the report node is not stamped, so the next settle reads it again).

        The counts go to ``stats`` (``link_tlp_*``; after a failed read of step 1 too, the compiled kinds' links and
        the settle's seconds) and one INFO line ``[LINK-TLP] settled ...``, which ends with the seconds of the
        touched read (``link_compile_touched_seconds``) and of the whole settle (``link_tlp_settle_seconds``;
        2026-12-19, S2c). A Neo4j client without the settler (a test double) is skipped."""
        neo4j = getattr(self, "neo4j", None)
        reader = getattr(neo4j, "read_link_levels", None)
        settle = getattr(neo4j, "settle_link_tlp", None)
        if not callable(reader) or not callable(settle):
            return
        stats = self.__dict__.setdefault("stats", {})
        t0 = time.monotonic()
        inputs = self._read_settle_inputs(neo4j, reader)
        if inputs is None:
            return
        levels, changed, without_nodes, reads_ok = inputs
        for feed in without_nodes:
            logger.error("[LINK-TLP-NO-REPORT-NODES] %s: its refs keep their write level", feed)
        missing_refs = set() if levels is None else {ref for refs in levels.missing.values() for ref in refs}
        settled = _no_links_settled()
        if not reads_ok or levels is None or changed is None:
            # 2026-12-19 (S2c review): a failed read (counted) leaves the feed and campaign links at their levels and
            # writes no stamp; the compiled kinds still run over what was read (0.8): the changed refs are visited the
            # way a good settle visits them and, without the map, closed. Without the changed refs but with the map,
            # every report ref above white stands in for them: a report whose level tightened is among them (a
            # loosened one only leaves its links more closed than fresh until the next settle). The forced refs need
            # no union here: ``load_link_levels`` puts them among the missing refs, which join *refs* below.
            if changed is not None:
                known = sorted(set(changed))
            elif levels is not None:
                known = sorted(levels.levels)
            else:
                known = []
            # 2026-12-20 (S2c follow-up): the compiled links and the seconds are kept, as after a failed visit.
            compiled = self._settle_compiled_kinds(levels, sorted(set(known) | missing_refs), known)
            self._keep_settled(settled, compiled, t0)
            return
        missing = {feed: len(levels.missing.get(feed) or []) for feed in link_tlp.REPORT_FEEDS}
        stats["link_tlp_missing_refs"] = missing
        # 2026-12-26: after a run that ended before its settle also the reports it wrote: such a run may have carried a
        # level to the links that was set back since.
        written = self.__dict__.get("_report_nodes_changed") or () if self.__dict__.get("_settle_was_due") else ()
        visit = sorted(set(changed) | missing_refs | set(written))
        l1_ok = True
        try:
            result = settle(levels, visit)
        except Exception as exc:  # noqa: BLE001 — named by its type only
            self._link_tlp_failed("visit", error_for_log(exc))
            result, l1_ok = None, False
        if isinstance(result, LinkTlpSettleResult):
            settled.update({str(k): int(v or 0) for k, v in result.settled.items()})
            stats["link_tlp_refs_restricted"] = int(result.refs_restricted or 0)
            stats["link_tlp_refs_opened"] = int(result.refs_opened or 0)
            for rel_type, error_type in result.failed:
                self._link_tlp_failed("visit", error_type, rel_type)
            l1_ok = not result.failed
        elif l1_ok:
            return
        compiled = self._settle_compiled_kinds(levels, visit, sorted(set(changed)))
        self._keep_settled(settled, compiled, t0)
        if result is None:
            # The settler raised: its ERROR line stands alone (no summary of a settle that did not run).
            return
        logger.info(
            "[LINK-TLP] settled %d link(s) over %d kinds; %d nodes visited; %d ref(s) restricted; %d opened; "
            "%d missing ref(s) by feed (%s); %d link(s) without a stating report (fail closed); "
            "%d report-feed row(s) without a ref (attribute level); touched read %.2f s; settle %.2f s",
            sum(settled.values()),
            int(stats.get("link_compile_kinds", 0) or 0),
            int(stats.get("link_compile_visited", 0) or 0),
            int(stats.get("link_tlp_refs_restricted", 0) or 0),
            int(stats.get("link_tlp_refs_opened", 0) or 0),
            sum(missing.values()),
            ", ".join(f"{feed} {missing[feed]}" for feed in link_tlp.REPORT_FEEDS),
            int(stats.get("link_tlp_unjoined", 0) or 0),
            int(stats.get("link_rows_report_feed_without_ref", 0) or 0),
            float(stats.get("link_compile_touched_seconds", 0.0) or 0.0),
            float(stats["link_tlp_settle_seconds"]),
        )
        if not l1_ok or self.__dict__.get("_compiled_settle_ok") is not True:
            return
        try:
            neo4j.stamp_link_tlp_settled(changed)
            if isinstance(neo4j, neo4j_client_module.Neo4jClient):
                link_compiler.close_settle(neo4j)
        except Exception as exc:  # noqa: BLE001 — named by its type only
            self._link_tlp_failed("stamp", error_for_log(exc))

    def _keep_settled(self, settled: Dict[str, int], compiled: Dict[str, int], t0: float) -> None:
        """Keep the settled links per type and the compiled kinds' (``_settle_compiled_kinds``), under each kind's own
        name (``link_tlp_links_settled``), with the settle's seconds since *t0* (``link_tlp_settle_seconds``)."""
        settled.update(compiled)
        stats = self.__dict__.setdefault("stats", {})
        stats["link_tlp_links_settled"] = settled
        stats["link_tlp_settle_seconds"] = round(time.monotonic() - t0, 3)

    def _settle_compiled_kinds(
        self, levels: Optional["link_tlp.LinkLevels"], refs: List[str], changed: List[str]
    ) -> Dict[str, int]:
        """Compile the link compiler's kinds over the nodes the run touched (2026-12-19, S2c, build spec 0.7, S2-8):
        ``link_compiler.settle_kinds`` with the levels map (None when it could not be read: each kind closes the own
        links of its visit set), the run start (``_run_start``), *refs* (the changed and missing report refs; when the
        changed refs could not be read, every report ref above white and the missing refs) and, as the report refs
        whose own links are visited, *changed* (the refs whose level changed, or what stands in for them), the missing
        refs and the refs whose links the run wrote or deleted (``_report_refs_relinked``); the refs of the reports whose
        node the run created or deleted (``_report_nodes_changed``, 2026-12-23), those of a former run that ended before
        its settle included (2026-12-26), join *refs*; input health from this run's report
        phase. A failed touched read or a failed kind counts ``link_tlp_errors`` (``stage=touched`` /
        ``stage=compile`` with the link type) and blocks the stamp (``_compiled_settle_ok``). Returns the links
        written, deleted or closed per kind (``link_tlp.kind_label``). A Neo4j client without strict reads (a test double) compiles
        nothing."""
        self._compiled_settle_ok = True
        neo4j = getattr(self, "neo4j", None)
        if not callable(getattr(neo4j, "run_strict", None)):
            return {}
        refs = sorted(set(refs) | set(self.__dict__.get("_report_nodes_changed") or ()))
        # The missing refs (in *refs*) too: a report deleted outside this run's memory leaves own links that cite it.
        report_refs = sorted(set(changed) | set(refs) | set(self.__dict__.get("_report_refs_relinked") or ()))
        try:
            phase_failed = self.report_phase_failed_feeds()
        except Exception as exc:  # noqa: BLE001 — input health then comes from the graph (0.6.1)
            # 2026-12-19 (S2c review): said, not silent; the stored result of the last report phase stands in.
            logger.warning(
                "[LINK-TLP] this run's report phase result could not be read (%s): the compiled kinds' input health "
                "reads the stored one",
                error_for_log(exc),
            )
            phase_failed = None
        result = link_compiler.settle_kinds(
            neo4j,
            levels,
            run_start=self.__dict__.get("_run_start"),
            refs=refs,
            report_refs=report_refs,
            report_phase_failed=phase_failed,
            rebuild_values=self._rebuild_open_values,
        )
        stats = self.__dict__.setdefault("stats", {})
        stats["link_compile_touched_seconds"] = round(result.touched_seconds, 3)
        if result.touched_failed:
            # ``settle_kinds`` logged ``[LINK-TLP-FAILED] stage=touched``; it is counted here.
            stats["link_tlp_errors"] = int(stats.get("link_tlp_errors", 0) or 0) + 1
            self._compiled_settle_ok = False
            return {}
        if result.nodes is not None:
            stats["nodes_restricted_only"] = result.nodes.total("restricted")
            stats["node_fields_written"] = result.nodes.total("written")
            stats["node_view_seconds"] = round(result.nodes.seconds, 3)
            if not result.nodes.ok:
                self._compiled_settle_ok = False
                self._link_tlp_failed("node_view", "failed", "nodes")
        out: Dict[str, int] = {}
        # 2026-12-23: the links whose level failed closed (no cited report states them); only compiled kinds have the join.
        stats["link_tlp_unjoined"] = sum(int(r.stats.get("unjoined") or 0) for r in result.results)
        for kind_result in result.results:
            counts = kind_result.stats
            out[kind_result.kind] = counts["written"] + counts["deleted"] + counts["closed"]
            if not kind_result.ok:
                self._compiled_settle_ok = False
                self._link_tlp_failed("compile", "/".join(kind_result.failed) or "failed", kind_result.kind)
        stats["link_compile_touched"] = result.touched
        stats["link_compile_visited"] = result.visited
        stats["link_compile_kinds"] = len(result.results)
        return out

    def _read_held_values(self) -> None:
        """Before the events are read (2026-12-26): the records whose values their node leaves out, since they are not open
        while another record keeps the node open (``link_records.VALUES_LEFT_OUT``), and the records of a node the settle
        rebuilds anyway (``VALUES_STALE``), with the uuid of that node.
        ``parse_attribute``'s items of them are marked ``VALUES_HELD``. Read twice at most, then ``RunStartUnreadable``:
        a run that does not know them would put their values on a node readers serve."""
        self._held_values: Dict[str, Set[str]] = {}
        neo4j = getattr(self, "neo4j", None)
        if not isinstance(neo4j, neo4j_client_module.Neo4jClient):
            return
        for attempt in (1, 2):
            try:
                held: Dict[str, Set[str]] = {}
                for label in node_view.NODE_LABELS:
                    for row in neo4j.run_strict(node_view.left_out_statement(label), dict(link_records.ENTRY_PARAMS)):
                        held.setdefault(str(row["a"]), set()).add(str(row["uuid"]))
                self._held_values = held
                return
            except Exception as exc:  # noqa: BLE001 - named by its type only
                if attempt == 2:
                    raise RunStartUnreadable(error_for_log(exc)) from None
                logger.warning(
                    "[OPEN-VALUES] the records a node leaves out could not be read: %s; reading them once more",
                    error_for_log(exc),
                )

    def _hold_values(self, item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """*item*, its record marked ``VALUES_HELD`` when ``_read_held_values`` names it on the node the item is of. On
        another node (its value was edited in MISP) it is the only record, and its values wait there unserved."""
        held = self.__dict__.get("_held_values")
        if held and item:
            for record in item.get("records") or ():
                nodes = held.get(record.get("a"))
                if nodes and _item_node_uuid(item) in nodes:
                    record[node_view.VALUES_HELD] = True
        return item

    def _rebuild_open_values(
        self, levels: "link_tlp.LinkLevels", touched: Mapping[str, Iterable[str]]
    ) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
        """Give an open node the values of its open records only (2026-12-26), before the settle's node compile
        (``link_compiler.settle_kinds``), which opens it.

        A value a record gives (``node_view.GATED_PROPERTIES``) is written when the record is open at its own level. When
        that record is made stricter, closed by its report or deleted in MISP while another keeps the node open, the
        value would stay and be served. So the values of the nodes ``node_view.mixed_statement`` finds among *touched*
        and those of ``node_view.stale_statement`` are taken off, and their open records are read from MISP again and
        written as a sync writes them: the node is then what a fresh build gives. The records that are not open are
        listed on the node (``VALUES_LEFT_OUT``), so the settle that finds one open again, in this run or a later one,
        gives its values back, and a node whose list is right is not written. Only nodes and their ``SOURCED_FROM`` edges
        are written, no link.

        Returns the nodes rebuilt and those closed instead, element ids per label. A failure counts as one of the settle
        (``stage=values``): the run fails, keeps ``last_sync`` and stamps no report, so the next run rebuilds what this
        one could not. When a node's records could not be judged or its values not taken off, it is closed and marked
        ``VALUES_STALE``; when they could not be written again (MISP is down), it stays without them, marked."""
        neo4j = self.neo4j
        t0 = time.monotonic()
        nodes: Dict[str, Dict[str, Dict[str, Any]]] = {}
        closed: Dict[str, Set[str]] = {}
        ok = True

        def strict(label: str, statement: str, params: Dict[str, Any], close: Iterable[str] = ()) -> Any:
            """The rows of *statement*, tried twice; None when it failed: the nodes *close* are then closed."""
            for attempt in (1, 2):
                try:
                    return list(neo4j.run_strict(statement, params))
                except Exception as exc:  # noqa: BLE001 - named by its type only
                    if attempt == 1:
                        logger.warning("[OPEN-VALUES] %s: %s; trying once more", label, error_for_log(exc))
                        continue
                    self._link_tlp_failed("values", error_for_log(exc), label)
            if close:
                closed.setdefault(label, set()).update(close)
                strict(label, node_view.close_statement(label, stale=True), {"nv_ids": list(close)})
            return None

        for label in node_view.NODE_LABELS:
            params = node_view.view_params(label, levels)
            marked = strict(label, node_view.stale_statement(label), {})
            ok &= marked is not None
            ids = {str(x) for x in touched.get(label, ()) if x} | {str(row["id"]) for row in marked or ()}
            for batch in _batches(sorted(ids), OPEN_VALUES_READ_BATCH):
                rows = strict(label, node_view.mixed_statement(label), {**params, "nv_ids": batch}, batch)
                ok &= rows is not None
                nodes.setdefault(label, {}).update({str(row["id"]): row for row in rows or ()})
        stats = self.stats
        stats["open_values_nodes"] = sum(len(rows) for rows in nodes.values())
        records = missing = 0
        events: Dict[str, Dict[str, Any]] = {}
        self._events_not_given: Set[str] = set()
        for label, by_id in nodes.items():
            for batch in _batches(sorted(by_id), OPEN_VALUES_WRITE_BATCH):
                if strict(label, node_view.reset_values_statement(label), {"nv_ids": batch}, batch) is None:
                    ok = False
                    continue
                try:
                    read, lost, names = self._write_open_records(label, {node: by_id[node] for node in batch}, events)
                    records, missing = records + read, missing + sum(map(len, lost.values()))
                    given = [
                        {
                            "id": node,
                            "names": sorted(names.get(node, ())),
                            "left": sorted({*by_id[node]["left"], *lost.get(node, ())}),
                        }
                        for node in batch
                    ]
                    neo4j.run_strict(node_view.rebuilt_statement(label), {"nv_rows": given})
                except Exception as exc:  # noqa: BLE001 - named by its type only; the values stay off
                    self._link_tlp_failed("values", error_for_log(exc), label)
                    ok = False
        stats["open_values_seconds"] = round(time.monotonic() - t0, 3)
        if stats["open_values_nodes"] or not ok:
            logger.log(
                logging.WARNING if missing or not ok else logging.INFO,
                "[OPEN-VALUES] %d node(s) with a record that closed, opened again or is gone (%s): values from %d open "
                "record(s) of MISP; %d more not found there; %d node(s) closed; %.2f s",
                stats["open_values_nodes"],
                ", ".join(f"{label} {len(rows)}" for label, rows in nodes.items() if rows),
                records,
                missing,
                sum(len(ids) for ids in closed.values()),
                stats["open_values_seconds"],
            )
        if not ok:
            self._compiled_settle_ok = False
        return {label: set(rows) - closed.get(label, set()) for label, rows in nodes.items()}, closed

    def _write_open_records(
        self, label: str, nodes: Mapping[str, Mapping[str, Any]], events: Dict[str, Dict[str, Any]]
    ) -> Tuple[int, Dict[str, Set[str]], Dict[str, Set[str]]]:
        """Read the records of *nodes* (rows of ``node_view.mixed_statement`` by id) from MISP by their attribute uuids
        and write them on their nodes, event by event in the order of a full sync; first those of the names folded into an
        actor or malware, whose single values its own records then replace, as the merge keeps the canonical's. *events*
        keeps the event metadata read. A record the search does not give is looked for in its event
        (``_attributes_of_event``). Returns the records read and, per node, those not found (MISP returned none, or one
        that is of another object or cites other reports now: the next sync that reads its event judges it) and the
        folded names an open record gives. The run's counts stay what they were: these attributes were counted when their
        events were synced."""
        wanted: Dict[str, str] = {}
        cited: Dict[str, Set[str]] = {}
        event_of: Dict[str, str] = {}
        lost: Dict[str, Set[str]] = {}
        for node_id, row in nodes.items():
            for record in row["records"]:
                key = str(record.get("a") or "")
                if not link_records.is_uuid_key(key):
                    lost.setdefault("", set()).add(key)  # MISP cannot be asked for it: counted, on no node's list
                    continue
                lost.setdefault(node_id, set()).add(key)
                wanted[key] = node_id
                cited[key] = {str(ref) for ref in record.get("r") or ()}
                event_of[key] = str(record.get("e") or "")
        attributes: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for batch in _batches(sorted(wanted), OPEN_VALUES_MISP_BATCH):
            for attr in self._fetch_attributes_by_uuid(batch):
                key = str(attr.get("uuid") or "").lower()
                if key in wanted:
                    attributes.setdefault(str(attr.get("event_id") or ""), {})[key] = attr
        unanswered: Dict[str, Set[str]] = {}
        for key in wanted.keys() - {key for rows in attributes.values() for key in rows}:
            unanswered.setdefault(event_of[key], set()).add(key)
        for event_id in sorted(unanswered.keys() - {""}, key=_numeric_key):
            for key, attr in self._attributes_of_event(event_id, unanswered[event_id], events).items():
                attributes.setdefault(event_id, {})[key] = attr
        for event_id in attributes:
            event = events.get(event_id) or self._event_metadata(event_id)
            if event is None:
                raise RuntimeError("an event MISP no longer lists")
            events[event_id] = event
        found = 0
        names: Dict[str, Set[str]] = {}
        folded: List[List[Dict[str, Any]]] = []
        own: List[List[Dict[str, Any]]] = []
        counts = copy.deepcopy(self.stats)
        try:
            for event_id in sorted(attributes, key=lambda e: (_event_sort_key(events[e]), _numeric_key(e))):
                items: List[Dict[str, Any]] = []
                for key, attr in sorted(
                    attributes[event_id].items(), key=lambda pair: _numeric_key(str(pair[1].get("id") or ""))
                ):
                    item = self.parse_attribute(attr, events[event_id])
                    if item is None or not self._is_of_node(label, item, nodes[wanted[key]]):
                        continue
                    if {str(ref) for ref in item["records"][0].get("r") or ()} != cited[key]:
                        continue
                    found += 1
                    lost[wanted[key]].discard(key)
                    if node_view.values_open(item):
                        items.append(item)
                of_names: List[Dict[str, Any]] = []
                of_nodes: List[Dict[str, Any]] = []
                for item in _dedupe_parsed_items(items):
                    node_id = wanted[str(item["records"][0]["a"])]
                    name = self._under_node_name(label, item, nodes[node_id])
                    (of_names if name else of_nodes).append(item)
                    if name and nodes[node_id].get("open"):
                        names.setdefault(node_id, set()).add(name)
                folded.append(of_names)
                own.append(of_nodes)
            self._write_all(label, folded)
            named = {item["name"] for items in folded for item in items}
            if named:
                named &= {
                    canonicalize_merge_key(label, {"name": x.get("name")})["name"] for items in own for x in items
                }
                self.neo4j.run_strict(node_view.own_confidence_statement(label), {"nv_names": sorted(named)})
            self._write_all(label, own)
        finally:
            self._take_feed_fact_drops()
            for event_id in attributes:
                (self.__dict__.get("_otx_gate_notes") or {}).pop(event_id, None)
            self.stats.clear()
            self.stats.update(counts)
        return found, lost, names

    def _write_all(self, label: str, batches: Iterable[List[Dict[str, Any]]]) -> None:
        for items in batches:
            failed = self._write_node_items(label, items)
            if failed:
                raise RuntimeError(f"{failed} write(s) failed")

    @staticmethod
    def _folded_name(label: str, item: Mapping[str, Any], node: Mapping[str, Any]) -> Optional[str]:
        """The name of *item* in the graph's form when the enrichment folded it into its *node*, an actor or malware."""
        if not node.get("name"):
            return None
        own = canonicalize_merge_key(label, {"name": item.get("name")})["name"]
        return own if own != node["name"] and own in (node.get("merged") or ()) else None

    @classmethod
    def _is_of_node(cls, label: str, item: Mapping[str, Any], node: Mapping[str, Any]) -> bool:
        return _item_node_uuid(item) == node.get("uuid") or cls._folded_name(label, item, node) is not None

    @classmethod
    def _under_node_name(cls, label: str, item: Dict[str, Any], node: Mapping[str, Any]) -> Optional[str]:
        """Give *item* the name of its *node*: the record of a name the enrichment folded into an actor or malware is
        written on the node that holds it, its own name as an alias, as the merge left it. Returns that name."""
        own = cls._folded_name(label, item, node)
        if own:
            item["name"] = node["name"]
            item["aliases"] = [*(item.get("aliases") or []), own]
        return own

    def _attributes_of_event(
        self, event_id: str, uuids: Collection[str], events: Dict[str, Dict[str, Any]]
    ) -> Dict[str, Dict[str, Any]]:
        """The attributes *uuids* of the event *event_id*, by uuid, as the sync reads a whole event, for those a search by
        uuid did not give: MISP takes rows out of that answer (Allowedlist entries, the sync account's default search
        filters) which the event itself lists. None of an event the sync reads by search too (above
        ``EDGEGUARD_MISP_PAGED_FETCH_ABOVE`` attributes), that MISP cannot give whole, in time (asked once per settle: each
        call tries for minutes), or that is gone."""
        event = events.get(event_id) or self._event_metadata(event_id)
        if event is None:
            return {}
        events[event_id] = event
        paged_above = _paged_fetch_above()
        if event_id in self._events_not_given or 0 < paged_above < int(event.get("attribute_count") or 0):
            return {}
        try:
            whole = self.fetch_event_details(event_id) or {}
        except (MispTransientServerError, requests.exceptions.RequestException):
            self._events_not_given.add(event_id)
            return {}
        rows = {str(a.get("uuid") or "").lower(): a for a in coerce_misp_attribute_list(whole.get("Attribute"))}
        return {uuid: rows[uuid] for uuid in uuids if uuid in rows and not rows[uuid].get("deleted")}

    def _fetch_attributes_by_uuid(self, uuids: List[str]) -> List[Dict[str, Any]]:
        """The live attributes *uuids* of MISP (``POST /attributes/restSearch``), with their tags and ``event_id``."""
        body = self._misp_post_json(
            "/attributes/restSearch", {"uuid": list(uuids), "limit": len(uuids), "page": 1, "returnFormat": "json"}
        )
        response = body.get("response") if isinstance(body, dict) else None
        if response == []:  # MISP's other form of "none of them"
            return []
        if not isinstance(response, dict):
            raise ValueError("an answer without a response")
        rows = coerce_misp_attribute_list(response.get("Attribute"))
        for attr in rows:
            attr.pop("Event", None)  # restSearch adds the parent event; ``parse_attribute`` gets it apart
        return rows

    def _write_node_items(self, label: str, items: List[Dict[str, Any]]) -> int:
        """Write parsed *items* of one *label* on their nodes, no link. Returns how many failed."""
        if label == "CVE":
            return sum(1 for outcome in self._merge_cves(items) if outcome is not True) if items else 0
        if label == "Indicator":
            by_source: Dict[str, List[Dict[str, Any]]] = {}
            for item in items:
                by_source.setdefault(item.get("tag", "misp"), []).append(item)
            return sum(self.neo4j.merge_indicators_batch(rows, source_id=src)[1] for src, rows in by_source.items())
        write = {
            "Malware": self.neo4j.merge_malware,
            "ThreatActor": self.neo4j.merge_actor,
            "Technique": self.neo4j.merge_technique,
            "Tactic": self.neo4j.merge_tactic,
            "Tool": self.neo4j.merge_tool,
        }[label]
        return sum(1 for item in items if not write(item, source_id=item.get("tag", "misp")))

    @staticmethod
    def _event_orgc(index_row: Dict[str, Any], event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The event's creator organisation (``id``, ``uuid``, ``name``): the ``/events/index`` row's ``Orgc``,
        completed from the event answer's ``Orgc`` and ``orgc_id``; None when neither names one."""
        out: Dict[str, Any] = {}
        for holder in (index_row, event):
            orgc = holder.get("Orgc")
            if isinstance(orgc, dict):
                for field in ("id", "uuid", "name"):
                    if out.get(field) in (None, "") and orgc.get(field) not in (None, ""):
                        out[field] = orgc.get(field)
            if out.get("id") in (None, "") and holder.get("orgc_id") not in (None, ""):
                out["id"] = holder.get("orgc_id")
        return out or None

    def _process_single_event(self, event_id: str, event_info: str, attribute_count: int = 0) -> Tuple[int, int]:
        """Process one MISP event: fetch → parse → merge.

        Events over ``EDGEGUARD_MISP_PAGED_FETCH_ABOVE`` attributes (``attribute_count``, from the
        MISP index) are fetched as ``/events/restSearch`` metadata plus ``/attributes/restSearch``
        pages of ``_ATTR_PAGE_SIZE`` (``fetch_event_details_paged``), joined into one attribute
        list; smaller events are fetched whole (``fetch_event_details``), and a whole-event fetch
        that still answers 5xx after its retries falls back to pages. An event with more than
        ``_ATTR_PAGE_SIZE`` attributes is then parsed and written to Neo4j in chunks of that size
        (``_process_large_event_paged``).

        Returns:
            (parsed_items_count, error_count)

        Raises on unrecoverable errors so the caller can catch and continue.
        """
        # 2026-12-27: the event's id, not its title: an analyst's event may be restricted, and its title says of what.
        logger.info(f"Processing event {event_id}")

        paged_above = _paged_fetch_above()
        if paged_above > 0 and attribute_count > paged_above:
            full_event = self.fetch_event_details_paged(event_id, attribute_count)
        else:
            try:
                full_event = self.fetch_event_details(event_id)
            except MispTransientServerError as exc:
                logger.warning(
                    "Event %s: whole-event fetch failed after retries (%s) — fetching in pages", event_id, exc
                )
                full_event = self.fetch_event_details_paged(event_id, attribute_count)
        if not full_event:
            # ``fetch_event_details`` returns None only after its retries are exhausted or on
            # a permanent (4xx / unparsable) failure. Count the event as failed so the
            # coverage-gap invariant ``events_index_total == events_processed + events_failed``
            # holds and the error count fails the run instead of reporting a silent skip.
            logger.error(
                "Event %s skipped — event details could not be fetched after retries; counted as failed",
                event_id,
            )
            self.stats["events_failed"] += 1
            self.stats["events_unfetchable"] = int(self.stats.get("events_unfetchable", 0) or 0) + 1
            return 0, 1

        # 2026-11-28: the event's reports, right after the fetch and before any return below (an incremental run in
        # which no attribute changed, an event without items, the large-event path); the rows go into the report
        # inbox, the report phase of ``run()`` writes them (build spec PR4-3). ``EventReport`` leaves the event here.
        index_rows = getattr(self, "_event_index_rows", None) or {}
        self._collect_event_reports(event_id, event_info, full_event, index_rows.get(str(event_id)))
        try:
            return self._process_fetched_event(event_id, full_event)
        finally:
            self._flush_otx_gate_notes(str(event_id))

    def _process_fetched_event(self, event_id: str, full_event: Dict[str, Any]) -> Tuple[int, int]:
        """The attributes of a fetched event (``_process_single_event``): parse, merge; on an
        incremental run only the attributes changed since the window start. When it raises, the counts are again what
        they were before (2026-12-25): the event is tried again, or fails as a whole."""
        attributes = coerce_misp_attribute_list(full_event.get("Attribute"))
        read = self._note_event_read(event_id, full_event, attributes)
        before = copy.deepcopy(self.stats)
        try:
            return self._write_fetched_event(event_id, full_event, attributes, read)
        except Exception:
            self.stats.clear()
            self.stats.update(before)
            raise

    def _write_fetched_event(
        self, event_id: str, full_event: Dict[str, Any], attributes: List, read: EventRead
    ) -> Tuple[int, int]:
        attr_count = len(attributes)

        # MISP Object diagnostic for both fetch paths: ``/events/view`` lists the objects, and
        # ``fetch_event_details_paged`` lists the objects of its object rows by id.
        obj_count = len(full_event.get("Object") or [])
        if obj_count and not attributes:
            logger.warning(
                "Event %s has %s MISP Object(s) but no top-level Attribute list — "
                "sync uses flat attributes only; object attributes are not ingested yet",
                event_id,
                obj_count,
            )
        elif obj_count:
            logger.debug(
                "Event %s has %s MISP Object(s); only top-level Attribute rows are synced", event_id, obj_count
            )

        # Incremental run: write only the attributes changed since the window start. The
        # event index keeps whole events modified in the window; right after a baseline that
        # is every baseline event, and re-merging all of them made the "incremental" run as
        # long as a full sync. 2026-12-19 (S2c): the unchanged attributes are not parsed (they were the report
        # context of the links the link compiler now writes from the graph).
        since = self._attribute_filter_since()
        digest = event_tag_digest(full_event)
        self._forget_saved_tags(event_id, digest, read)
        known_tags = getattr(self, "known_event_tags", None)
        if since is not None and known_tags is not None and known_tags.get(str(event_id)) != digest:
            # 2026-12-24 (S4): the event's own tags changed (or are not known yet): every attribute is written again.
            self.stats["events_reread_for_tags"] = int(self.stats.get("events_reread_for_tags", 0) or 0) + 1
            logger.info("Event %s: its tags changed since the last read, or were not recorded: read in full", event_id)
            since = None
        if since is not None:
            changed: List = [attr for attr in attributes if _attribute_changed_since(attr, since)]
            logger.info(
                "Event %s: %s of %s attributes changed since %s",
                event_id,
                len(changed),
                attr_count,
                since.isoformat(),
            )
            if not changed:
                self.stats["events_processed"] += 1
                self._note_event_tags(event_id, digest, read)
                return 0, 0
            attributes = changed
            attr_count = len(changed)

        # 2026-12-24 (S4): until the writes below have all succeeded, nothing of this event is taken off the graph.
        read.written = False
        result = self._write_event_attributes(event_id, full_event, attributes)
        _items, write_errors = result
        read.written = write_errors == 0
        self._note_event_tags(event_id, digest, read)
        return result

    def _forget_saved_tags(self, event_id: str, digest: str, read: EventRead) -> None:
        """Before the run writes the event: take its digest out of the state file (``sync_state_file``) when the graph is
        about to differ from it, because the event's tags are others now or it was read incompletely (2026-12-24, S4;
        ``sync_state``). A run that fails later then leaves no digest the graph does not match. A file that cannot be
        written raises, so the event counts as failed and nothing of it is written."""
        path = getattr(self, "sync_state_file", None)
        if not path:
            return
        if self.__dict__.get("_saved_event_tags") is None:
            self._saved_event_tags = sync_state.event_tags(path)
        key = str(event_id)
        saved = self._saved_event_tags.get(key)
        if saved is not None and (saved != digest or not read.complete):
            sync_state.forget_event_tags(path, key)
            del self._saved_event_tags[key]

    def _note_event_tags(self, event_id: str, digest: str, read: EventRead) -> None:
        """Record the event's tag digest for the next run (``event_tag_digests``), only of an event read completely and
        written without an error: any other is read in full the next time MISP lists it, which also opens the entries
        an incomplete read closed."""
        digests: Dict[str, Optional[str]] = self.__dict__.setdefault("event_tag_digests", {})
        digests[str(event_id)] = digest if read.complete and read.written else None

    def event_tags_after(self) -> Dict[str, str]:
        """The digests to keep for the next run: the known ones with this run's in their place."""
        merged: Dict[str, Optional[str]] = {**(getattr(self, "known_event_tags", None) or {})}
        merged.update(self.__dict__.get("event_tag_digests") or {})
        return {event_id: digest for event_id, digest in sorted(merged.items()) if digest}

    def _write_event_attributes(self, event_id: str, full_event: Dict[str, Any], attributes: List) -> Tuple[int, int]:
        """Parse and write the *attributes* of an event, a large list in pages (``_process_fetched_event``)."""
        attr_count = len(attributes)
        # For large events: stream attributes in pages to avoid OOM
        if attr_count > self._ATTR_PAGE_SIZE:
            logger.info(
                "Event %s has %s attributes — streaming in pages of %s to manage memory",
                event_id,
                attr_count,
                self._ATTR_PAGE_SIZE,
            )
            return self._process_large_event_paged(event_id, full_event, attributes)

        # Normal path: process all attributes in memory (small/medium events)
        return self._process_event_attributes(event_id, full_event, attributes)

    def _note_event_read(self, event_id: str, full_event: Dict[str, Any], attributes: List) -> EventRead:
        """Keep what this run read of an event for the retraction (2026-12-24, S4, ``_retract_records``): the record
        keys of its live attributes and whether the listing was complete. It is not when fewer rows arrived (attributes
        and object attributes) than the event index counts, or when the index gave no count; such an event is counted
        once per run (``events_incomplete``). Nor is an event that changed while its pages were read
        (``CHANGED_WHILE_READ_KEY``): a deletion shifts the pages, so a live attribute may be missing although the
        count fits. A later read of the event in the run replaces the earlier one."""
        reads: Dict[str, EventRead] = self.__dict__.setdefault("_event_reads", {})
        key = str(event_id)
        rows = len(attributes) + int(full_event.get(OBJECT_ROWS_KEY, 0) or 0)
        for obj in full_event.get("Object") or []:
            if isinstance(obj, dict):
                rows += len(coerce_misp_attribute_list(obj.get("Attribute")))
        listed = _index_attribute_count((getattr(self, "_event_index_rows", None) or {}).get(key))
        live = {attribute_record_key(attr, event_id)[0] for attr in attributes}
        complete = listed is not None and rows >= listed and not full_event.get(CHANGED_WHILE_READ_KEY)
        read = EventRead(live=live - {""}, complete=complete)
        incomplete: set = self.__dict__.setdefault("_events_incomplete_ids", set())
        (incomplete.discard if read.complete else incomplete.add)(key)
        self.stats["events_incomplete"] = len(incomplete)
        reads[key] = read
        return read

    def _note_parsed_attribute(self, event_id: str, attr: Dict, item: Optional[Dict]) -> None:
        """Note that the run parsed an attribute, and whether it gave an item (``_note_event_read``)."""
        read = (self.__dict__.get("_event_reads") or {}).get(str(event_id))
        if read is None:
            return
        key = attribute_record_key(attr, event_id)[0]
        if key:
            read.parsed.add(key)
            if not item:
                read.empty.add(key)

    def _note_refused_item(self, item: Dict) -> None:
        """Note that an item the graph takes on no node (a placeholder name, a type without a merge path) was dealt with
        (2026-12-24, S4): what its attribute stated before it was edited to this then goes (``_retract_records``)."""
        writes = self.__dict__.get("_record_writes")
        key = item.get("misp_attribute_id")
        if isinstance(writes, dict) and link_records.is_record_key(key):
            writes.setdefault(str(key), set())

    def _retract_records(self, mode: str) -> None:
        """Take off the graph what MISP no longer holds (2026-12-24, S4; the rules are ``record_retraction.plan``'s): the
        entries of attributes deleted from the events this run read, of attributes that moved to another node or feed,
        and, on a full sync, of events MISP confirms gone. The settle after it removes the links nothing states any more.

        Skipped in a sector sync (*mode* ``listed``: it writes part of each event). Above
        ``EDGEGUARD_RECORD_RETRACTION_MAX`` nothing is removed: the entries are closed and the run fails
        (``[RECORD-RETRACT-REFUSED]``), so ``last_sync`` stays and the next run finds them again. With 0 they are closed
        and the run goes on. A failed read or write counts ``record_retraction_errors`` and fails the run."""
        reads: Dict[str, EventRead] = self.__dict__.get("_event_reads") or {}
        neo4j = getattr(self, "neo4j", None)
        if mode == "listed" or neo4j is None or not (reads or mode == "full"):
            return
        stats = self.stats
        try:
            owners = neo4j.record_entry_owners(None if mode == "full" else sorted(reads))
            edges = [
                record_retraction.EdgeEntries(
                    str(row["edge"]),
                    str(row["node"]),
                    str(row["source"]),
                    tuple((a, e) for a, e in row["pairs"]),
                    row.get("name"),
                    frozenset(row.get("merged_from") or ()),
                )
                for row in owners
            ]
            gone = (
                self._events_gone({e for edge in edges for _a, e in edge.entries} - set(reads))
                if mode == "full"
                else set()
            )
            plan = record_retraction.plan(edges, reads, self.__dict__.get("_record_writes") or {}, gone)
            limit = record_retraction_max()
            found = plan.removals
            refused = found > limit
            if refused:
                plan.refuse()
                stats["records_retraction_refused"] = found
                feeds = ", ".join(f"{feed} {n}" for feed, n in sorted(plan.by_feed.items()))
                if limit:
                    stats["record_retraction_errors"] = int(stats.get("record_retraction_errors", 0) or 0) + 1
                    logger.error(
                        "[RECORD-RETRACT-REFUSED] MISP no longer holds %d entries of the graph (%s), limit %d: nothing "
                        "removed, they are closed (restricted) and the run fails. If the feeds explain it, raise "
                        "EDGEGUARD_RECORD_RETRACTION_MAX for one run",
                        found,
                        feeds,
                        limit,
                    )
                else:
                    logger.warning(
                        "[RECORD-RETRACT] removal is off (EDGEGUARD_RECORD_RETRACTION_MAX=0): %d entries closed (%s)",
                        found,
                        feeds,
                    )
            by_edge = {edge.edge: edge for edge in edges}
            removed = self._write_retraction(neo4j, by_edge, plan.removed_keys(), close=False)
            closed = self._write_retraction(neo4j, by_edge, plan.close, close=True)
        except Exception as exc:  # noqa: BLE001 - counted, and the run fails; the type only, never a value
            stats["record_retraction_errors"] = int(stats.get("record_retraction_errors", 0) or 0) + 1
            logger.error("[RECORD-RETRACT-FAILED] %s: what is left is retracted by the next run", error_for_log(exc))
            return
        stats["records_retracted"] = removed["records"]
        stats["facts_retracted"] = removed["facts"]
        stats["records_closed"] = sum(len(keys) for keys in plan.close.values())
        stats["records_moved_unconfirmed"] = plan.moved_unconfirmed
        failed = removed["failed"] + closed["failed"]
        if failed:
            stats["record_retraction_errors"] = int(stats.get("record_retraction_errors", 0) or 0) + failed
        incomplete = int(stats.get("events_incomplete", 0) or 0)
        logger.log(
            logging.WARNING if (incomplete or plan.moved_unconfirmed or failed) else logging.INFO,
            "[RECORD-RETRACT] %d record(s), %d fact(s) retracted over %d event(s) (%d deleted, %d moved, %d of gone "
            "events); %d back on a duplicate the enrichment had merged; %d closed; %d edge(s) deleted; %d event(s) read "
            "incompletely; %d moved but not found where written (kept)",
            removed["records"],
            removed["facts"],
            0 if refused else len(plan.events),
            0 if refused else plan.deleted,
            0 if refused else plan.moved,
            0 if refused else plan.gone,
            plan.unmerged,
            stats["records_closed"],
            removed["deleted"],
            incomplete,
            plan.moved_unconfirmed,
        )
        if incomplete * 100 > len(reads):
            logger.warning(
                "[RECORD-RETRACT-INCOMPLETE] %d of %d events brought fewer attributes than the MISP index counts, or "
                "changed while they were read: what was deleted from them is closed, not removed",
                incomplete,
                len(reads),
            )

    def _write_retraction(
        self, neo4j: Any, edges: Dict[str, record_retraction.EdgeEntries], keys: Dict[str, set], *, close: bool
    ) -> Dict[str, int]:
        """Remove, or with *close* close, the entries of *keys* (per edge id) and give the counts of
        ``Neo4jClient.replace_record_entries``. An entry closed before is not written again."""
        texts = neo4j.record_entry_texts(sorted(keys)) if close and keys else {}
        rows = []
        for edge in sorted(keys):
            recs: List[str] = []
            facts: List[str] = []
            if close:
                stored = texts.get(edge)
                if stored is None:
                    continue
                recs, facts = record_retraction.close_lists(stored[0], stored[1], keys[edge])
                if set(recs) <= set(stored[0]) and set(facts) <= set(stored[1]):
                    continue
            rows.append(
                {
                    "edge": edge,
                    "node": edges[edge].node,
                    "source": edges[edge].source,
                    "prefixes": [link_records.record_prefix(a) for a in sorted(keys[edge])],
                    "recs": recs,
                    "facts": facts,
                }
            )
        if not rows:
            return {"edges": 0, "records": 0, "facts": 0, "deleted": 0, "failed": 0}
        return neo4j.replace_record_entries(rows)

    def _events_gone(self, unread: set) -> set:
        """Those of the events *unread* (entries in the graph, not read by this full sync) that MISP confirms gone
        (``fetch_event_meta``), and those whose creator organisation the allowlist no longer holds
        (``_untrusted_events``). None when the listing was cut or an event failed: absence then says nothing. An event the
        index listed, that MISP still holds or that could not be asked about keeps its entries; each is counted in
        ``events_unread_kept``."""
        stats = self.stats
        listed = set(getattr(self, "_event_index_rows", None) or {})
        if stats.get("events_index_truncated") or int(stats.get("events_failed", 0) or 0):
            return set()
        gone = unread & self._untrusted_events
        for event_id in sorted(unread - listed - gone, key=_numeric_key):
            meta = self.fetch_event_meta(event_id, relink=True)
            if meta is not None and not meta:
                gone.add(event_id)
        kept = len(unread) - len(gone)
        stats["events_unread_kept"] = kept
        if kept:
            logger.warning(
                "[RECORD-RETRACT] %d event(s) with entries in the graph were not read by this full sync and are not "
                "confirmed gone: their entries are kept",
                kept,
            )
        return gone

    def _attribute_filter_since(self) -> Optional[datetime]:
        """Window start for the per-attribute filter, or None for whole-event processing.

        None on a full sync, on a sector sync, and when ``EDGEGUARD_SYNC_ATTRIBUTE_FILTER``
        is false. An edit of the event's own tags bumps no attribute timestamp:
        ``_process_fetched_event`` finds it by ``event_tag_digest`` and reads the event in full.
        """
        since = getattr(self, "_attr_since", None)
        if since is None:
            return None
        if os.getenv("EDGEGUARD_SYNC_ATTRIBUTE_FILTER", "true").strip().lower() in ("0", "false", "no", "off"):
            return None
        return since

    def _process_event_attributes(self, event_id: str, full_event: Dict, attributes: List) -> Tuple[int, int]:
        """Process a list of attributes: parse, dedupe, write."""
        event_items: List[Dict] = []
        # 2026-11-28: values left pending by an event that failed before it counted them are that event's (its
        # retry counts its own parse), never this event's.
        self._flush_feed_fact_drops(event_id, count=False)

        for attr in attributes:
            item = self._hold_values(self.parse_attribute(attr, full_event))
            self._note_parsed_attribute(event_id, attr, item)
            if item:
                event_items.append(item)
        # 2026-11-28: the event's list-source values not lifted, counted (one [FEED-FACT] line) once its writes
        # have returned, so a retry of an event that raised in them counts them once.
        feed_fact_drops = self._take_feed_fact_drops()

        if not event_items:
            logger.debug("Event %s: no parsed items, skipping Neo4j writes", event_id)
            self._flush_feed_fact_drops(event_id, drops=feed_fact_drops)
            # Count empty-but-valid events so the invariant
            # `events_index_total == events_processed + events_failed`
            # holds for the coverage-gap alert.
            self.stats["events_processed"] += 1
            return 0, 0

        unique_event_items = _dedupe_parsed_items(event_items)

        logger.info(
            "Event %s: %s parsed -> %s unique items",
            event_id,
            len(event_items),
            len(unique_event_items),
        )

        _s, ev_errors = self.sync_to_neo4j(unique_event_items)
        # Increment events_processed only AFTER sync_to_neo4j returns. If
        # sync_to_neo4j raises, the outer run() loop will append the event
        # to failed_events and count it as events_failed — without this
        # ordering we'd double-count events that fail during sync (both
        # processed and failed), violating the coverage-gap invariant and
        # making `EdgeGuardSyncCoverageGap` fire with a negative value.
        self.stats["events_processed"] += 1

        self._flush_feed_fact_drops(event_id, drops=feed_fact_drops)

        return len(event_items), ev_errors

    def _process_large_event_paged(self, event_id: str, full_event: Dict, all_attributes: List) -> Tuple[int, int]:
        """Process a large event by chunking its attributes into pages.

        Each chunk of ``_ATTR_PAGE_SIZE`` attributes is parsed, synced to Neo4j and discarded before
        the next chunk is parsed, so the parsed items held at once are bounded by the chunk size.
        The event's attribute list (``all_attributes``) stays in memory for the whole call.
        """
        import gc

        total_parsed = 0
        total_errors = 0
        page_size = self._ATTR_PAGE_SIZE

        total_attrs = len(all_attributes)
        num_pages = (total_attrs + page_size - 1) // page_size
        self._flush_feed_fact_drops(event_id, count=False)  # 2026-11-28: nothing pending of another event

        for page_num in range(num_pages):
            start = page_num * page_size
            end = min(start + page_size, total_attrs)
            page_attrs = all_attributes[start:end]

            logger.info(
                "Event %s: processing page %s/%s (attributes %s-%s of %s)",
                event_id,
                page_num + 1,
                num_pages,
                start + 1,
                end,
                total_attrs,
            )

            page_items: List[Dict] = []

            for attr in page_attrs:
                item = self._hold_values(self.parse_attribute(attr, full_event))
                self._note_parsed_attribute(event_id, attr, item)
                if item:
                    page_items.append(item)

            if page_items:
                unique_items = _dedupe_parsed_items(page_items)
                _s, page_errors = self.sync_to_neo4j(unique_items)
                total_parsed += len(page_items)
                total_errors += page_errors

                # Release page memory and pause before next page
                # PR #40: env-gated via EDGEGUARD_QUERY_PAUSE_SECONDS (default 0).
                del page_items, unique_items
                gc.collect()
                query_pause()  # Let Neo4j flush transactions between pages

            logger.info(
                "Event %s: page %s/%s done — %s items synced so far",
                event_id,
                page_num + 1,
                num_pages,
                total_parsed,
            )

        # Free the full attribute list now that all pages are processed
        del all_attributes
        gc.collect()

        # 2026-11-28: the list-source values the event's pages did not lift, counted (one [FEED-FACT] line) once
        # the event's writes have returned.
        feed_fact_drops = self._take_feed_fact_drops()
        self._flush_feed_fact_drops(event_id, drops=feed_fact_drops)

        self.stats["events_processed"] += 1
        logger.info(
            "Event %s: large-event streaming complete — %s total items, %s errors",
            event_id,
            total_parsed,
            total_errors,
        )

        return total_parsed, total_errors

    # ------------------------------------------------------------------ #
    # The report phase (2026-11-28, build spec PR4-4, PR4-5, §3.1-§3.8)
    # ------------------------------------------------------------------ #

    def _report_error(self, stage: str, detail: str) -> None:
        """Count one failed report step (``report_errors``, which fails the run) and log it: ``[REPORT-SYNC-FAILED]
        stage=<stage> <detail>``. *detail* holds ids, counts and error type names only."""
        self.stats["report_errors"] = int(self.stats.get("report_errors", 0) or 0) + 1
        logger.error("[REPORT-SYNC-FAILED] stage=%s %s", stage, detail)

    def _refuse_run(self, stage: str, reason: str) -> bool:
        """End ``run`` before any MISP read or Neo4j write (``[REPORT-SYNC-FAILED] stage=<stage>``): False."""
        self._report_error(stage, reason)
        self._last_sync_failure_reason = reason
        self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
        record_collection_failure("misp_to_neo4j", reason)
        return False

    def _report_link_rules(self) -> Dict[str, str]:
        """The current ``link_rules`` of each report label (``report_links.link_rules_string`` of the rule versions of
        this run's actor reference, revoked ATT&CK id map and industry table)."""
        versions = report_links.rule_versions(self._report_actor_reference(), load_revoked_ids())
        return {label: report_links.link_rules_string(versions, label) for label in report_links.LINK_TYPES}

    def _report_relink_candidates(
        self,
        states: List[Dict[str, Any]],
        inbox: Dict[str, EventReports],
        accepted: List[AcceptedReport],
    ) -> List[Dict[str, Any]]:
        """The stored states of the EdgeGuard report nodes due for re-linking whose record this run did not read
        (build spec PR5-7 item 2, ``report_links.relink_due``: links pending, link rules not the current ones of the
        node's label, or unresolved members past their retry time; never a node held out of the pass because its row
        did not bind when last read), pending ones first, then by ``record_ref``.

        Left out: a node whose uuid a row of the run names (bound or not), a record accepted this run, and a node
        naming an event the run listed completely and readably (its record was read, or the reconcile decides about
        it). An event whose complete listing holds an item that is no report row or a row without a canonical uuid
        (``_listing_unreadable``) does not count as listed here: such an item may be a due record, which is neither
        read nor deleted as absent there, so it is read again as for an event the run did not list. The stored
        states are the ones the phase read at its start (``report_node_states``: every report node with the fields
        the predicate needs), so no second read is made."""
        now = datetime.now(timezone.utc)
        rules = self._report_link_rules()
        listed_uuids = {str(row.uuid).lower() for entry in inbox.values() for row in entry.rows if row.uuid}
        listed_events = {
            str(key) for key, entry in inbox.items() if entry.listing_complete and not any(_listing_unreadable(entry))
        }
        taken = {a.record_ref for a in accepted}
        due: List[Dict[str, Any]] = []
        for state in self._managed_report_states(states):
            uuid = str(state.get("uuid") or "").lower()
            if not report_records.is_canonical_uuid(uuid) or uuid in listed_uuids or state["record_ref"] in taken:
                continue
            if any(str(e) in listed_events for e in (state.get("misp_event_ids") or [])):
                continue
            if report_links.relink_due(state, rules, now):
                due.append(state)
        due.sort(key=lambda s: (s.get("links_pending") is not True, str(s["record_ref"])))
        return due

    def _report_relink_due(self, states: List[Dict[str, Any]]) -> bool:
        """Whether a report node is due for re-linking although the run listed no event (build spec PR4-4 step 2 with
        PR5-7): any node ``_report_relink_candidates`` gives."""
        return bool(self._report_relink_candidates(states, {}, []))

    def _reread_report_records(
        self, due: List[Dict[str, Any]], counted_events: Optional[set] = None
    ) -> Tuple[List[EventReports], Dict[str, int]]:
        """Read the records of the nodes *due* for re-linking again from MISP (build spec PR5-7 item 2), as inbox
        entries of their events for the binding and the node write.

        Up to ``EDGEGUARD_REPORT_RELINK_VIEW_MAX`` (200) records are read one by one (``fetch_event_report``,
        ``/eventReports/view/<uuid>``); more are read per event (``fetch_event_reports``, the named index of each
        event the nodes name, one request for all of its records). The event's name, creator organisation and tags
        come from ``fetch_event_meta``. A record that cannot be read (a failed request, no such report, its event gone
        or not confirmed) is counted in ``failed`` and logged by uuid (``WARNING [REPORT-RELINK]``, the fetchers'
        *relink* lines); it stays due and is tried again next run (not a report error: a record deleted from MISP is
        removed by the reconcile of its event, not here). After ``REPORT_RELINK_MAX_TRANSIENT_FAILURES`` requests in a
        row that failed for MISP as a whole (each after its retries) the pass sends no further request: the records not
        read count as failed (one WARNING), so a MISP outage after the listing cannot hold the link pass for hours.

        An item of an event's reports index that is no report row (``ReportRowList.skipped``) is no row here either:
        the event's entry carries it (an event with such items and none of the due records gets an entry of its own),
        so ``_bind_report_rows`` counts it in ``report_items_unreadable`` and as ``invalid/item``, logged
        ``[REPORT-SYNC-ITEM]``, exactly as for a listed event; a due record it may hide is not found and counts as
        failed. The items of an event the run listed (*counted_events*: the run's inbox, whose binding counted them
        already; a due record of such an event is read again when its listing held an item the sync cannot read) are
        not counted again. A view answer that holds no report row is a failed read of its record
        (``fetch_event_report``).
        Returns the entries and the counts ``read`` (rows read), ``failed`` and ``by_index`` (1 when the per-event path
        was used)."""
        import config

        counts = {"read": 0, "failed": 0, "by_index": 0}
        rows_by_event: Dict[str, Dict[str, report_records.ReportRow]] = {}
        # Per event of the per-event path: the items of its index answer that are no report rows.
        items_by_event: Dict[str, int] = {}
        failed: List[str] = []
        uuids = [str(s.get("uuid") or "").lower() for s in due]
        counted = {str(e) for e in (counted_events or ())}
        streak = [0]

        def spent() -> bool:
            return streak[0] >= REPORT_RELINK_MAX_TRANSIENT_FAILURES

        def note(ok: bool) -> None:
            transient = not ok and bool(getattr(self, "_report_read_transient", False))
            streak[0] = streak[0] + 1 if transient else 0

        if len(due) <= config.report_relink_view_max():
            for uuid in uuids:
                if spent():
                    failed.append(uuid)
                    continue
                row = self.fetch_event_report(uuid, relink=True)
                note(row is not None)
                if row is None:
                    failed.append(uuid)
                    continue
                rows_by_event.setdefault(str(row.event_id), {})[row.uuid] = row
        else:
            counts["by_index"] = 1
            wanted = set(uuids)
            found: set = set()
            events = sorted({str(e) for s in due for e in (s.get("misp_event_ids") or [])}, key=_numeric_key)
            for event_id in events:
                if spent():
                    break
                rows = self.fetch_event_reports(event_id, relink=True)
                note(rows is not None)
                if rows is not None and rows.skipped and event_id not in counted:
                    items_by_event[event_id] = int(rows.skipped)
                for row in rows or ():
                    if row.uuid in wanted:
                        rows_by_event.setdefault(event_id, {})[row.uuid] = row
                        found.add(row.uuid)
            failed.extend(sorted(wanted - found))
        entries: List[EventReports] = []
        for event_id in sorted(set(rows_by_event) | set(items_by_event), key=_numeric_key):
            rows = list(rows_by_event.get(event_id, {}).values())
            meta = None if spent() else self.fetch_event_meta(event_id, relink=True)
            if meta is not None:
                note(True)
            elif not spent():
                note(False)
            if not meta:
                # None: the request failed (or was not sent); {}: MISP lists no such event (gone). Both are tried
                # again next run; the event's items that are no rows are not counted, as its rows are not.
                failed.extend(row.uuid for row in rows if row.uuid)
                continue
            info = meta.get("info") if isinstance(meta.get("info"), str) else None
            event_tags: Optional[List[str]] = None
            if "Tag" in meta:
                names = (t.get("name") for t in normalize_misp_tag_list(meta.get("Tag")))
                event_tags = [n for n in names if isinstance(n, str)]
            reads = tuple(report_records.read_content(r.content, parse=r.deleted is False) for r in rows)
            kept = tuple(r._replace(content=None) for r in rows)
            orgc = self._event_orgc({}, meta)
            items = items_by_event.get(event_id, 0)
            entries.append(EventReports(event_id, info, orgc, event_tags, "relink", False, False, kept, reads, items))
            counts["read"] += len(rows)
        counts["failed"] = len(failed)
        if spent():
            logger.warning(
                "[REPORT-RELINK] MISP failed %d requests in a row (a server error, timeout or connection error after "
                "the retries): the re-link pass sent no further request this run",
                streak[0],
            )
        if failed:
            logger.warning(
                "[REPORT-RELINK] %d record(s) due for re-linking could not be read from MISP (tried again next run): "
                "%s",
                len(failed),
                ", ".join(failed[:_REPORT_LOG_REFS]) + (" ..." if len(failed) > _REPORT_LOG_REFS else ""),
            )
        return entries, counts

    def _relink_report_records(
        self,
        states: List[Dict[str, Any]],
        inbox: Dict[str, EventReports],
        accepted: List[AcceptedReport],
    ) -> Tuple[List[AcceptedReport], Dict[str, int]]:
        """The re-link pass (build spec PR5-7 item 2): the records due for re-linking that no event of the run held
        (``_report_relink_candidates``), at most ``EDGEGUARD_REPORT_RELINK_MAX`` (500) per run, read again from MISP
        (``_reread_report_records``), bound and written as the listed ones are (``_bind_report_rows``,
        ``_write_report_nodes`` with the state comparison of an incremental run, ``_restrict_unbound_report_nodes``),
        and returned for the link pass. The rows count in ``report_records`` like listed rows. A node whose row read
        again does not bind, or is soft-deleted in MISP (``_hold_deleted_relinks``), is held out of the pass
        (``report_nodes.RELINK_HELD_AT``): it is not read and counted again on every run, only once its event is
        listed again or on a full sync. Nodes beyond the bound are counted (``report_relink_deferred``) and wait for
        the next run (WARNING ``[REPORT-RELINK]``)."""
        import config

        counts = {"due": 0, "read": 0, "failed": 0, "deferred": 0, "by_index": 0}
        due = self._report_relink_candidates(states, inbox, accepted)
        counts["due"] = len(due)
        if not due:
            return [], counts
        limit = config.report_relink_max()
        counts["deferred"] = max(0, len(due) - limit)
        if counts["deferred"]:
            logger.warning(
                "[REPORT-RELINK] %d report record(s) are due for re-linking and no event of this run holds them; %d "
                "are read again now, %d wait for the next run (EDGEGUARD_REPORT_RELINK_MAX=%d)",
                len(due),
                min(len(due), limit),
                counts["deferred"],
                limit,
            )
        due = due[:limit]
        if not due:
            return [], counts
        entries, reread = self._reread_report_records(due, set(inbox))
        counts.update(read=reread["read"], failed=reread["failed"], by_index=reread["by_index"])
        if not entries:
            return [], counts
        by_ref = {s["record_ref"]: s for s in states if isinstance(s, dict) and isinstance(s.get("record_ref"), str)}
        stored_uuids = {str(s.get("uuid") or "").lower() for s in self._managed_report_states(states)}
        bound = self._bind_report_rows(
            {entry.event_id: entry for entry in entries}, mode="incremental", stored_uuids=stored_uuids
        )
        if bound is None:
            return [], counts
        relinked = self._write_report_nodes(bound, by_ref, "incremental")
        self._restrict_unbound_report_nodes(states, relinked)
        self._hold_deleted_relinks(states, relinked)
        logger.info(
            "[REPORT-RELINK] %d record(s) read again for their links (%s): %d bound, %d written",
            counts["read"],
            "by event index" if counts["by_index"] else "one by one",
            len(relinked),
            sum(1 for a in relinked if a.written),
        )
        return relinked, counts

    def _hold_deleted_relinks(self, states: List[Dict[str, Any]], relinked: List[AcceptedReport]) -> None:
        """The records the re-link pass read again whose rows are soft-deleted in MISP (``deleted_in_misp``,
        2026-11-28): the pass runs no reconcile, so their nodes stay until the reconcile of their event deletes them
        (the event listed again, or a full sync). They are held out of the re-link pass (``_hold_report_relinks``) so
        that they are not read and counted again on every run until then; one WARNING ``[REPORT-RELINK]`` names
        their ``record_ref``."""
        rows = list(getattr(self, "_report_deleted_rows", None) or [])
        if not rows:
            return
        by_uuid = {str(s.get("uuid") or "").lower(): s for s in self._managed_report_states(states) if s.get("uuid")}
        taken = {str(a.node.uuid).lower() for a in relinked}
        held: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            uuid = str(row.uuid or "").lower()
            if uuid in by_uuid and uuid not in taken:
                held.setdefault(uuid, by_uuid[uuid])
        if not held:
            return
        refs = sorted(str(s["record_ref"]) for s in held.values())
        logger.warning(
            "[REPORT-RELINK] %d record(s) read again for their links are soft-deleted in MISP: their nodes are kept "
            "until the reconcile of their event and held out of the re-link pass until it is listed again: %s",
            len(refs),
            ", ".join(refs[:_REPORT_LOG_REFS]) + (" ..." if len(refs) > _REPORT_LOG_REFS else ""),
        )
        self._hold_report_relinks(list(held.values()))

    def _run_report_link_pass(self, accepted: List[AcceptedReport], mode: str) -> Dict[str, Any]:
        """The link pass (build spec PR5-5 to PR5-7): one pass after all event loops, so that every target a record
        names is in the graph, over every record accepted this run (written or not) and the records the re-link pass
        reads again (``_relink_report_records``).

        A record whose node write failed this run is not linked (it keeps its links and ``links_pending``). For every
        other record the plan (``report_links.plan_links``, at the node's gating TLP and with its MISP events, under one
        link context: ``report_links.load_link_context``) decides per link type what to rebuild
        (``report_links.link_rebuild``): every type on a full sync (B10), of a new node or of a node whose links are
        pending; else the types whose ``link_versions`` entry changed, and those with unresolved members once the
        node's retry time is reached. ``Neo4jClient.write_report_links`` writes them; then the capped join outside a
        rebuild (``join_capped_report_indicators``, PR5-6 mode ii) for the capped reports linked before and not rebuilt
        now. A context that cannot be read, a plan that cannot be made, a link write or a capped join that fails each
        count as report errors (``errors``); a member without a target is no error.

        Returns ``rows_written``, ``created``, ``deleted``, ``beyond_list``, ``deferred`` (re-links beyond the run's
        bound), ``errors``, ``unresolved`` (by source and kind), ``unresolved_by_type``, ``actor_names_dropped``,
        ``attack_ids_invalid``, ``missing`` (records whose node the link write did not find),
        ``remediation_categories_unknown`` / ``remediation_categories_dropped`` (CISA ICS remediation categories of
        the advisories whose ADVISES_ON_CVE links were written: outside CSAF's list, or not of the stored form),
        ``entries_outside_cve_ids`` (their CVE entries naming no CVE of ``cve_ids``) and ``relink`` (the re-link pass's
        counts)."""
        out: Dict[str, Any] = {
            "rows_written": 0,
            "created": 0,
            "deleted": 0,
            "beyond_list": 0,
            "deferred": 0,
            "errors": 0,
            "unresolved": {source: dict.fromkeys(kinds, 0) for source, kinds in REPORT_MEMBER_KINDS.items()},
            "unresolved_by_type": dict.fromkeys(report_links.REPORT_LINK_TYPES, 0),
            "actor_names_dropped": 0,
            "attack_ids_invalid": 0,
            "missing": 0,
            "remediation_categories_unknown": 0,
            "remediation_categories_dropped": 0,
            "entries_outside_cve_ids": 0,
            "relink": {"due": 0, "read": 0, "failed": 0, "deferred": 0, "by_index": 0},
        }
        states: List[Dict[str, Any]] = list(getattr(self, "_report_phase_states", None) or [])
        inbox: Dict[str, EventReports] = dict(getattr(self, "_report_inbox", None) or {})
        relinked, relink = self._relink_report_records(states, inbox, accepted)
        out["relink"] = relink
        out["deferred"] = relink["deferred"]
        candidates = [a for a in list(accepted) + relinked if a.written or not a.selected]
        self._note_report_nodes_changed(
            a.record_ref for a in candidates if a.written and (a.state or {}).get("edgeguard_managed") is not True
        )
        neo4j = getattr(self, "neo4j", None)
        rebuilt_indicators: set = set()
        if candidates:
            ctx = report_links.load_link_context(
                neo4j, reference=self._report_actor_reference(), max_value_bytes=_MAX_ATTR_VALUE_BYTES
            )
            if ctx is None:
                out["errors"] += 1
                logger.error(
                    "[REPORT-SYNC-FAILED] stage=links the link context could not be read: %d record(s) not linked",
                    len(candidates),
                )
            else:
                rebuilt_indicators = self._write_planned_report_links(candidates, ctx, mode, out)
        capped_due = any(
            s.get("label") == report_nodes.THREAT_REPORT
            and _int_or_zero(s.get("indicator_count")) > _int_or_zero(s.get("indicators_listed"))
            and s.get("links_write_id_indicators")
            and _int_or_zero(s.get("unresolved_indicators")) == 0
            and s["record_ref"] not in rebuilt_indicators
            for s in self._managed_report_states(states)
        )
        if capped_due:
            # A capped report linked before (its node holds the token of its last REPORTS_INDICATOR rebuild) that this
            # run did not rebuild, all of whose listed members are linked: the indicators synced since then that cite
            # it are joined now (one with unresolved listed members waits for its retry rebuild, mode i).
            joined = neo4j.join_capped_report_indicators(sorted(rebuilt_indicators))  # type: ignore[union-attr]
            if not joined.ok:
                out["errors"] += 1
            else:
                out["created"] += int(joined.created)
                out["beyond_list"] += int(joined.created)
                self._note_report_refs_relinked(joined.reports)
        return out

    def _write_planned_report_links(
        self,
        candidates: List[AcceptedReport],
        ctx: "report_links.LinkContext",
        mode: str,
        out: Dict[str, Any],
    ) -> set:
        """Plan the links of *candidates*, select the types due (``report_links.link_rebuild``) and write them
        (``Neo4jClient.write_report_links``); the counts go to *out*. Returns the refs whose REPORTS_INDICATOR was
        rebuilt (their transaction committed)."""
        now = datetime.now(timezone.utc)
        plans: List[report_links.ReportLinkPlan] = []
        rebuild: Dict[str, Tuple[str, ...]] = {}
        for a in candidates:
            try:
                plan = report_links.plan_links(
                    a.record, ctx, tlp=a.node.props.get("tlp"), misp_event_ids=a.node.props.get("misp_event_ids")
                )
            except Exception as exc:  # noqa: BLE001 — a defect of one record's plan; counted, never its text
                out["errors"] += 1
                logger.error("[REPORT-SYNC-FAILED] stage=links %s: %s", a.record_ref, error_for_log(exc))
                continue
            state = a.state
            pending = (state or {}).get("links_pending") is True or (
                a.written and report_nodes.content_changed(a.node.props, state)
            )
            types = report_links.link_rebuild(plan, state, full=mode == "full", pending=pending, now=now)
            if types is None:
                continue
            plans.append(plan)
            if types != tuple(plan.types):
                rebuild[plan.record_ref] = types
        if not plans:
            return set()
        neo4j = getattr(self, "neo4j", None)
        self._note_report_refs_relinked(p.record_ref for p in plans)
        try:
            result = neo4j.write_report_links(plans, rebuild=rebuild)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001 — every plan counts as failed; its text by ``error_for_log``'s rule
            out["errors"] += len(plans)
            logger.error(
                "[REPORT-SYNC-FAILED] stage=links the link write of %d record(s) failed: %s",
                len(plans),
                error_for_log(exc),
            )
            return set()
        out["errors"] += int(result.errors)
        out["rows_written"] += int(result.rows_written)
        out["created"] += int(result.created)
        out["deleted"] += int(result.deleted)
        out["beyond_list"] += int(result.beyond_list)
        out["missing"] += len(result.missing)
        out["actor_names_dropped"] += int(result.actor_names_dropped)
        out["attack_ids_invalid"] += int(result.attack_ids_invalid)
        for rel_type, n in (result.unresolved or {}).items():
            out["unresolved_by_type"][rel_type] = out["unresolved_by_type"].get(rel_type, 0) + int(n or 0)
        for source, kinds in (result.unresolved_by_source or {}).items():
            bucket = out["unresolved"].setdefault(source, {})
            for kind, n in kinds.items():
                bucket[kind] = bucket.get(kind, 0) + int(n or 0)
        written = set(result.written)
        self._count_advisory_notes(
            [
                p
                for p in plans
                if p.record_ref in written and report_links.ADVISES_ON_CVE in rebuild.get(p.record_ref, tuple(p.types))
            ],
            out,
        )
        return {
            p.record_ref
            for p in plans
            if p.record_ref in written and report_links.REPORTS_INDICATOR in rebuild.get(p.record_ref, tuple(p.types))
        }

    # The notes of an ADVISES_ON_CVE plan counted per run: (note, level, log token, what).
    _ADVISORY_NOTES: Tuple[Tuple[str, int, str, str], ...] = (
        (
            "remediation_categories_unknown",
            logging.INFO,
            "[ICS-REMEDIATION-CATEGORY]",
            "remediation categories outside CSAF's list (kept on a public advisory's links)",
        ),
        (
            "remediation_categories_dropped",
            logging.WARNING,
            "[ICS-REMEDIATION-CATEGORY]",
            "remediation categories not of the form ^[a-z_]{1,64}$ (left out)",
        ),
        (
            "entries_outside_cve_ids",
            logging.WARNING,
            "[ICS-ENTRY-OUTSIDE-CVES]",
            "CVE entries naming no CVE of the advisory's cve_ids (no link)",
        ),
    )

    @classmethod
    def _count_advisory_notes(cls, plans: List["report_links.ReportLinkPlan"], out: Dict[str, Any]) -> None:
        """Add the notes of the ADVISES_ON_CVE links of *plans* (advisories whose links this run wrote) to *out*: the
        remediation categories outside CSAF's list (build spec B24; counted for a restricted advisory too, whose links
        withhold them, so that a change of CSAF's list shows) and those not of the form ``^[a-z_]{1,64}$`` (left out),
        and the CVE entries naming no CVE of the record's ``cve_ids`` (no link). One line each, with counts and up to 10
        record refs (never the values)."""
        for note, level, token, what in cls._ADVISORY_NOTES:
            refs = []
            total = 0
            for plan in plans:
                n = int(plan.types[report_links.ADVISES_ON_CVE].notes.get(note) or 0)
                if n:
                    total += n
                    refs.append(plan.record_ref)
            out[note] = int(out.get(note, 0) or 0) + total
            if total:
                logger.log(
                    level,
                    "%s %d %s in %d advisories: %s",
                    token,
                    total,
                    what,
                    len(refs),
                    ", ".join(sorted(refs)[:_REPORT_LOG_REFS]),
                )

    def _run_report_phase(self, mode: str) -> None:
        """Turn the report rows of the run's inbox into report nodes (2026-11-28, build spec PR4-4).

        Runs once, after every event of the run (the first pass, the deferred large events and the retry pass of the
        other events, then those of the curated package events), and before ``apply_sector_labels``. *mode*: ``full``
        (no window, no sector: every accepted record is written, and the global sweep may delete nodes whose event is
        gone), ``listed`` (a sector run) or ``incremental`` (a record is written when its node is absent or its stored
        state differs). Steps, in order:

        1. Neo4j unavailable (3 consecutive connection failures): one report error, nothing else;
        2. nothing listed and nothing due for re-linking on a run that is not full: nothing to do;
        3. every event whose reports could not be listed counts one report error (its nodes are kept);
        4. one read of the stored node states (``Neo4jClient.report_node_states``); a failure is a report error;
        5./6. binding of every row (``report_records.classify_report``), the writer's organisation read once and only
           when a row reaches that step; an organisation that cannot be read is a report error and nothing is written
           or deleted;
        7. a source whose rows were all rejected for their organisation is a report error (``[REPORT-BINDING-ORG]``);
        8. the gating TLP (``report_records.sync_gating_tlp``) and node row (``report_nodes.node_row``) per record;
        9. the selection (above), 10. the node writes; the count of nodes left on another node rule version
           (``_count_report_nodes_of_other_rules``); a node whose row no longer binds held out of the re-link pass and
           restricted when MISP now gives it a stricter TLP (``_restrict_unbound_report_nodes``, tighten only); the
           link pass
           (``_run_report_link_pass``); the reconcile of deleted and gone records (``_reconcile_reports``).

        Counts go to ``stats`` (``report_records`` by source and outcome, ``report_errors`` and the rest of
        ``_report_phase_stats``); the run summary logs them and ``run()`` exports them. An exception stops the phase as
        one report error (its type only). Logs hold event ids, uuids, record refs of accepted records, counts, reason
        codes and error types; never a report's text, an answer body or an error message."""
        if mode not in REPORT_PHASE_MODES:
            raise ValueError(f"unknown report phase mode {mode!r}")
        self.stats["report_phase_mode"] = mode
        self._writer_org_cache = {}
        self._report_phase_states = []
        errors_before = int(self.stats.get("report_errors", 0) or 0)
        self._report_feed_errors = dict.fromkeys(link_tlp.REPORT_FEEDS, 0)
        try:
            self._report_phase(mode)
        except Exception as exc:  # noqa: BLE001 — counted; its text by ``error_for_log``'s rule
            self._report_error("phase", f"{error_for_log(exc)}: the report phase stopped")
        self._record_report_phase_result(errors_before)

    def _count_report_feed_error(self, source: Any, n: int = 1) -> None:
        """Name the report feed *n* report errors of this phase belong to (2026-12-19, S2a, S2-15): a listing of one of
        its events, its records' organisation, a write of its records. An error no feed is named for fails every feed
        (``_record_report_phase_result``)."""
        feed_errors = getattr(self, "_report_feed_errors", None)
        if isinstance(feed_errors, dict) and source in feed_errors and n > 0:
            feed_errors[source] += n

    def _record_report_phase_result(self, errors_before: int) -> None:
        """The report phase's result per report feed (2026-12-19, S2a, build spec S2-15, O-C9): failed for a feed when
        an error of this phase was named for it, and for every feed when an error was named for none (the phase
        stopped, Neo4j unavailable, the stored node states or the writer's organisation not readable, the restrict,
        link or reconcile steps). Kept for this run's settle (``report_phase_failed_feeds``) and stored as
        ``Source.report_phase_failed_at`` (now when failed, null when it succeeded) for the build
        (``Neo4jClient.write_report_phase_result``). A failed store is one more report error (the run fails). The INFO
        line ``[REPORT-SYNC] phase result`` names feeds only."""
        errors = int(self.stats.get("report_errors", 0) or 0) - int(errors_before)
        feed_errors = getattr(self, "_report_feed_errors", None) or {}
        named = sum(int(n) for n in feed_errors.values())
        if errors > named:
            failed = set(link_tlp.REPORT_FEEDS)
        else:
            failed = {feed for feed, n in feed_errors.items() if n}
        self._report_phase_failed = {feed: feed in failed for feed in link_tlp.REPORT_FEEDS}
        logger.info(
            "[REPORT-SYNC] phase result: failed for %s; succeeded for %s",
            ", ".join(sorted(failed)) or "no feed",
            ", ".join(feed for feed in link_tlp.REPORT_FEEDS if feed not in failed) or "no feed",
        )
        writer = getattr(getattr(self, "neo4j", None), "write_report_phase_result", None)
        if writer is None:
            logger.warning("[REPORT-SYNC] the Neo4j client cannot store the report phase result: not stored")
            return
        try:
            writer(sorted(failed))
        except Exception as exc:  # noqa: BLE001 — counted; its text by ``error_for_log``'s rule
            self._report_error("result", f"{error_for_log(exc)}: the report phase result was not stored")

    def report_phase_failed_feeds(self) -> Optional[Dict[str, bool]]:
        """This run's report phase result per report feed (2026-12-19, S2a, build spec S2-15): True when the phase
        failed for the feed. None before the phase ran in this run. The settle's input health reads it (build spec
        0.6.1); the build reads the stored value (``Neo4jClient.read_report_phase_failed``)."""
        result = getattr(self, "_report_phase_failed", None)
        return dict(result) if isinstance(result, dict) else None

    def _report_phase(self, mode: str) -> None:
        stats = self.stats
        inbox: Dict[str, EventReports] = dict(getattr(self, "_report_inbox", None) or {})
        stats["report_events"] = sum(1 for entry in inbox.values() if entry.rows)
        if int(getattr(self, "_consecutive_conn_failures", 0) or 0) >= 3:
            self._report_error("phase", "Neo4j unavailable: no report node written or deleted")
            return
        prefetched: Optional[List[Dict[str, Any]]] = None
        if not inbox and mode != "full":
            # Nothing listed: only records due for re-linking (PR5-7) can need the phase.
            prefetched = self._read_report_node_states()
            if prefetched is None:
                self._report_error("node_states", "the stored report node states could not be read: no report linked")
                return
            if not self._report_relink_due(prefetched):
                return
        incomplete = sorted((key for key, entry in inbox.items() if not entry.listing_complete), key=_numeric_key)
        if incomplete:
            stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + len(incomplete)
            for key in incomplete:
                self._count_report_feed_error(report_records.event_source(inbox[key].info))
            logger.error(
                "[REPORT-SYNC-FAILED] stage=listing %d event(s) whose reports could not be listed; their report "
                "nodes are kept: %s",
                len(incomplete),
                ", ".join(incomplete[:20]) + (" ..." if len(incomplete) > 20 else ""),
            )
        states = prefetched if prefetched is not None else self._read_report_node_states()
        if states is None:
            self._report_error("node_states", "the stored report node states could not be read: no report node written")
            return
        self._report_phase_states = states
        by_ref = {s["record_ref"]: s for s in states if isinstance(s, dict) and isinstance(s.get("record_ref"), str)}
        stored_uuids = {
            str(s.get("uuid") or "").lower()
            for s in states
            if isinstance(s, dict) and s.get("edgeguard_managed") is True and s.get("uuid")
        }
        bound = self._bind_report_rows(inbox, mode=mode, stored_uuids=stored_uuids)
        if bound is None:
            return
        accepted = self._write_report_nodes(bound, by_ref, mode)
        self._count_report_nodes_of_other_rules(states, accepted)
        self._restrict_unbound_report_nodes(states, accepted)
        links = self._run_report_link_pass(accepted, mode)
        self._store_report_link_stats(links)
        self._reconcile_reports(inbox, states, mode)

    def _store_report_link_stats(self, links: Dict[str, Any]) -> None:
        """The link pass's counts in ``stats`` (build spec PR5-7 item 4); its errors join ``report_errors``."""
        stats = self.stats
        stats["report_link_rows_written"] = int(links.get("rows_written", 0) or 0)
        stats["report_links_created"] = int(links.get("created", 0) or 0)
        stats["report_links_deleted"] = int(links.get("deleted", 0) or 0)
        stats["report_links_beyond_list"] = int(links.get("beyond_list", 0) or 0)
        stats["report_relink_deferred"] = int(links.get("deferred", 0) or 0)
        stats["report_actor_names_dropped"] = int(links.get("actor_names_dropped", 0) or 0)
        stats["report_attack_ids_invalid"] = int(links.get("attack_ids_invalid", 0) or 0)
        stats["report_links_missing_nodes"] = int(links.get("missing", 0) or 0)
        stats["ics_remediation_categories_unknown"] = int(links.get("remediation_categories_unknown", 0) or 0)
        stats["ics_remediation_categories_dropped"] = int(links.get("remediation_categories_dropped", 0) or 0)
        stats["ics_entries_outside_cve_ids"] = int(links.get("entries_outside_cve_ids", 0) or 0)
        for rel_type in report_links.REPORT_LINK_TYPES:
            stats[f"report_links_unresolved_{rel_type}"] = int((links.get("unresolved_by_type") or {}).get(rel_type, 0))
        relink = links.get("relink") or {}
        stats["report_relink"] = {key: int(relink.get(key, 0) or 0) for key in REPORT_RELINK_COUNTS}
        stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + int(links.get("errors", 0) or 0)
        for source, kinds in (links.get("unresolved") or {}).items():
            stats["report_members_unresolved"].setdefault(source, {}).update(kinds)

    @staticmethod
    def _report_row_source(read: report_records.ContentRead, entry: EventReports) -> str:
        """The source a row counts under: its record's, else the one its event's name gives, else ``other``."""
        record = read.record
        if isinstance(record, dict) and record.get("source") in report_records.REPORT_SOURCES:
            return str(record["source"])
        return report_records.event_source(entry.info) or REPORT_OTHER_SOURCE

    def _bind_report_rows(
        self,
        inbox: Dict[str, EventReports],
        *,
        mode: str = "full",
        stored_uuids: Optional[set] = None,
    ) -> Optional[List[Tuple[EventReports, report_records.ReportRow, report_records.ReportRead]]]:
        """Steps 5 to 7 of the report phase: bind every row, count it, log the rejected and invalid ones per event,
        and return the accepted records (one per ``record_ref``: of two listings, the newer report timestamp, else the
        later event; the other row counts ``duplicate``, ``[REPORT-SYNC-DUPLICATE]``). None when the writer's
        organisation could not be read (a report error; nothing is written).

        An item of a report answer that is no report row (``EventReports.skipped``) is no row: it counts in
        ``report_items_unreadable`` (and as ``invalid/item`` in ``report_records_rejected``) under the source its
        event's name gives, logged per event (``[REPORT-SYNC-ITEM]``). The rows that do not bind (invalid, rejected,
        not a record) are kept in ``_report_unbound`` for ``_restrict_unbound_report_nodes``, the soft-deleted ones in
        ``_report_deleted_rows``.

        A systematic organisation mismatch (step 7) fails the run: a source of which no record was accepted and whose
        rows were all rejected for their organisation. On an incremental run, whose window may hold only another
        organisation's copy, it fails only when one of those rows is a node EdgeGuard wrote (*stored_uuids*: a record
        this deployment wrote, now seen under another organisation); otherwise it is a WARNING (the ``rejected``
        counter and its alert still count the rows)."""
        stats = self.stats
        records = stats["report_records"]
        rejected_counter = stats["report_records_rejected"]
        unreadable_items = stats.setdefault("report_items_unreadable", {})
        # One read of the writer's organisation per phase (§3.3), shared by the re-link pass's binding.
        org_cache: Dict[str, Any] = self.__dict__.setdefault("_writer_org_cache", {})
        unbound: List[Tuple[EventReports, report_records.ReportRow, report_records.ReportRead]] = []
        self._report_unbound = unbound
        # The soft-deleted rows (``deleted_in_misp``), for the re-link pass's hold (``_relink_report_records``).
        deleted_rows: List[report_records.ReportRow] = []
        self._report_deleted_rows = deleted_rows
        stored = stored_uuids or set()

        def writer_org() -> Tuple[Optional[str], Optional[str]]:
            if "org" not in org_cache:
                org_cache["org"] = self._read_writer_org()
            org = org_cache["org"]
            if org is None:
                raise report_records.WriterOrgUnknown("no writer organisation")
            return org

        not_bound = 0
        accepted_by_source: Dict[str, int] = {}
        org_rejected_by_source: Dict[str, int] = {}
        org_rejected_stored: Dict[str, int] = {}
        chosen: Dict[str, Tuple[EventReports, report_records.ReportRow, report_records.ReportRead]] = {}
        for entry in inbox.values():
            if not entry.rows and not entry.skipped:
                continue
            tallies: Dict[str, Dict[str, int]] = {report_records.KIND_REJECTED: {}, report_records.KIND_INVALID: {}}
            first: Dict[str, List[str]] = {report_records.KIND_REJECTED: [], report_records.KIND_INVALID: []}
            if entry.skipped:
                items = int(entry.skipped)
                item_source = report_records.event_source(entry.info) or REPORT_OTHER_SOURCE
                unreadable_items[item_source] = int(unreadable_items.get(item_source, 0) or 0) + items
                item_reasons = rejected_counter.setdefault(item_source, {})
                item_reasons["invalid/item"] = item_reasons.get("invalid/item", 0) + items
                logger.warning(
                    "[REPORT-SYNC-ITEM] event=%s: %d item(s) of the report answer are no report rows (not read, no row "
                    "outcome; counted invalid/item)",
                    entry.event_id,
                    items,
                )
            trusted = bool(is_attribute_creator_trusted({"Orgc": entry.orgc or {}})[0])
            for row, content in zip(entry.rows, entry.reads, strict=True):
                source = self._report_row_source(content, entry)
                counts = records.setdefault(source, dict.fromkeys(REPORT_ROW_OUTCOMES, 0))
                counts["listed"] += 1
                try:
                    read = report_records.classify_report(
                        row,
                        event_id=entry.event_id,
                        event_info=entry.info,
                        event_orgc=entry.orgc,
                        writer_org=writer_org,
                        trusted=trusted,
                        content_read=content,
                    )
                except report_records.WriterOrgUnknown:
                    not_bound += 1
                    counts["failed"] += 1
                    continue
                if read.kind == report_records.KIND_RECORD and read.record is not None:
                    accepted_by_source[source] = accepted_by_source.get(source, 0) + 1
                    ref = str(read.record["record_ref"])
                    prior = chosen.get(ref)
                    if prior is not None:
                        newer = (row.timestamp or -1) >= (prior[1].timestamp or -1)
                        logger.warning(
                            "[REPORT-SYNC-DUPLICATE] %s is listed in events %s and %s; the row of event %s is kept, "
                            "the other counts duplicate",
                            ref,
                            prior[0].event_id,
                            entry.event_id,
                            entry.event_id if newer else prior[0].event_id,
                        )
                        # One of the two rows is bound (one node); the other is no node, so never written or
                        # unchanged (INV-7 compares those with the nodes).
                        counts["duplicate"] += 1
                        if not newer:
                            continue
                    chosen[ref] = (entry, row, read)
                elif read.kind == report_records.KIND_DELETED:
                    counts["deleted_in_misp"] += 1
                    deleted_rows.append(row)
                elif read.kind == report_records.KIND_NOT_RECORD:
                    counts["not_record"] += 1
                    unbound.append((entry, row, read))
                else:
                    kind, reason = read.kind, str(read.reason)
                    counts[kind] += 1
                    unbound.append((entry, row, read))
                    by_reason = rejected_counter.setdefault(source, {})
                    by_reason[f"{kind}/{reason}"] = by_reason.get(f"{kind}/{reason}", 0) + 1
                    tallies[kind][reason] = tallies[kind].get(reason, 0) + 1
                    if read.uuid and len(first[kind]) < _REPORT_LOG_REFS:
                        first[kind].append(read.uuid)
                    if kind == report_records.KIND_REJECTED and reason in ("org", "org_untrusted"):
                        org_rejected_by_source[source] = org_rejected_by_source.get(source, 0) + 1
                        if row.uuid in stored:
                            org_rejected_stored[source] = org_rejected_stored.get(source, 0) + 1
            for kind, token in ((report_records.KIND_REJECTED, "REJECTED"), (report_records.KIND_INVALID, "INVALID")):
                if tallies[kind]:
                    logger.error(
                        "[REPORT-SYNC-%s] event=%s %s first uuids: %s",
                        token,
                        entry.event_id,
                        " ".join(f"{reason}={n}" for reason, n in sorted(tallies[kind].items())),
                        ", ".join(first[kind]) or "-",
                    )
        if not_bound:
            self._report_error(
                "org",
                f"the writer's organisation could not be read from /users/view/me "
                f"({self._writer_org_failure or 'no answer'}): {not_bound} report row(s) not bound; no report node "
                "written or deleted",
            )
            return None
        for source, n in sorted(org_rejected_by_source.items()):
            if not n or accepted_by_source.get(source):
                continue
            if mode != "incremental":
                stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + 1
                self._count_report_feed_error(source)
                logger.error(
                    "[REPORT-BINDING-ORG] %s: %d report row(s) rejected because their event's creator organisation "
                    "is not the writer's (/users/view/me) or not on EDGEGUARD_TRUSTED_MISP_ORG_*, and no record of "
                    "the source was accepted: check MISP_API_KEY and the events' Orgc",
                    source,
                    n,
                )
            elif org_rejected_stored.get(source):
                stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + 1
                self._count_report_feed_error(source)
                logger.error(
                    "[REPORT-BINDING-ORG] %s: %d report row(s) rejected because their event's creator organisation "
                    "is not the writer's (/users/view/me) or not on EDGEGUARD_TRUSTED_MISP_ORG_*, %d of them records "
                    "EdgeGuard wrote before (their nodes are kept): check MISP_API_KEY and the events' Orgc",
                    source,
                    n,
                    org_rejected_stored[source],
                )
            else:
                logger.warning(
                    "[REPORT-BINDING-ORG] %s: %d report row(s) rejected because their event's creator organisation "
                    "is not the writer's, and the run's window holds no accepted record of the source; none is a "
                    "record EdgeGuard wrote (another organisation's copy), so the run does not fail",
                    source,
                    n,
                )
        for _entry, row, read in chosen.values():
            if read.description_edited and read.record is not None:
                stats["report_records_description_edited"] = (
                    int(stats.get("report_records_description_edited", 0) or 0) + 1
                )
                logger.info(
                    "[REPORT-SYNC-EDITED] uuid=%s record_ref=%s: the description was edited in MISP after the "
                    "record was written (accepted; the block's digest no longer covers it)",
                    row.uuid,
                    read.record["record_ref"],
                )
        return list(chosen.values())

    @staticmethod
    def _report_state_equal(props: Dict[str, Any], state: Optional[Dict[str, Any]]) -> bool:
        """Whether a node's stored state equals its row's state key (build spec PR4-4 step 9): the report timestamp,
        the record digest, the gating TLP, the report tags' TLP, the event ids and the node rule version. A node held
        out of the re-link pass (``report_nodes.RELINK_HELD_AT``, 2026-11-28) never equals its row: its row binds
        again, and the node write removes the hold."""
        if state is None or state.get(report_nodes.RELINK_HELD_AT) is not None:
            return False
        stored = (
            state.get("misp_report_timestamp"),
            state.get("record_digest"),
            state.get("tlp"),
            state.get("report_tag_tlp"),
            [str(x) for x in (state.get("misp_event_ids") or [])],
            state.get("node_rules_version"),
        )
        current = (
            props.get("misp_report_timestamp"),
            props.get("record_digest"),
            props.get("tlp"),
            props.get("report_tag_tlp"),
            [str(x) for x in (props.get("misp_event_ids") or [])],
            props.get("node_rules_version"),
        )
        return stored == current

    def _write_report_nodes(
        self,
        bound: List[Tuple[EventReports, report_records.ReportRow, report_records.ReportRead]],
        by_ref: Dict[str, Dict[str, Any]],
        mode: str,
    ) -> List[AcceptedReport]:
        """Steps 8 to 10 (node part) of the report phase: the gating TLP and node row of every accepted record, the
        selection, and the writes (``Neo4jClient.merge_reports_batch``, per label). A record whose row cannot be built
        or whose write fails counts ``failed`` and one report error."""
        stats = self.stats
        records = stats["report_records"]
        prepared: List[Tuple[str, Dict[str, Any], report_nodes.NodeRow, str, Optional[Dict[str, Any]], bool]] = []
        mismatched: List[str] = []
        unmapped_countries: List[str] = []
        unknown_sectors: List[Tuple[str, str]] = []
        tags_unread: Dict[str, int] = {}  # event id -> records gated without their report tags
        unread_by_source = stats.setdefault("report_tags_unread", {})
        for entry, row, read in bound:
            record = read.record or {}
            ref, source = str(record.get("record_ref")), str(record.get("source"))
            state = by_ref.get(ref)
            carried = state.get("report_tag_tlp") if state else None
            if row.tags is None and report_records.tlp_level(carried) is None:
                # Read through the reports index (no Tag on MISP 2.5.50, nor on /eventReports/view) and no level
                # carried from a view read: the block and the event's tags gate it, a report tag is not known.
                tags_unread[entry.event_id] = tags_unread.get(entry.event_id, 0) + 1
                unread_by_source[source] = int(unread_by_source.get(source, 0) or 0) + 1
            tlp, report_tag_tlp = report_records.sync_gating_tlp(record.get("tlp"), entry.event_tags, row.tags, carried)
            if report_records.report_tlp_tag_mismatch(record.get("tlp"), report_tag_tlp):
                mismatched.append(ref)
            try:
                node = report_nodes.node_row(
                    record,
                    misp_event_id=entry.event_id,
                    misp_report_timestamp=row.timestamp,
                    tlp=tlp,
                    report_tag_tlp=report_tag_tlp,
                    description_edited=read.description_edited,
                )
            except Exception as exc:  # noqa: BLE001 — a defect of one record's row; counted, never its text
                records[source]["failed"] += 1
                self._report_error("node_row", f"{ref}: {error_for_log(exc)}")
                continue
            unmapped_countries.extend(node.unmapped.get("countries", ()))
            unknown_sectors.extend((ref, value) for value in node.unmapped.get("ics_sectors", ()))
            selected = mode != "incremental" or not self._report_state_equal(node.props, state)
            prepared.append((source, record, node, entry.event_id, state, selected))
        for event_id, n in sorted(tags_unread.items(), key=lambda kv: _numeric_key(kv[0])):
            logger.warning(
                "[REPORT-TAGS-UNREAD] event=%s: %d record(s) gated without their report tags (read through the "
                "reports index, no report tag level stored on the node); a report-level tlp: tag applies after the "
                "event is read through its view",
                event_id,
                n,
            )
        # Added to: the re-link pass writes the nodes of the records it reads again through here too.
        stats["report_tlp_tag_mismatch"] = int(stats.get("report_tlp_tag_mismatch", 0) or 0) + len(mismatched)
        if mismatched:
            logger.warning(
                "[REPORT-TLP-TAG-MISMATCH] %d record(s) whose report tags state another TLP than their block (the "
                "stricter level gates them): %s",
                len(mismatched),
                ", ".join(mismatched[:_REPORT_LOG_REFS]),
            )
        line = country_codes.unmapped_line(unmapped_countries)
        stats["report_countries_unmapped"] = int(stats.get("report_countries_unmapped", 0) or 0) + len(
            {" ".join(n.split()) for n in unmapped_countries if n.strip()}
        )
        if line:
            logger.warning(line)
        distinct_sectors = sorted(set(unknown_sectors))
        stats["ics_sector_values_unknown"] = int(stats.get("ics_sector_values_unknown", 0) or 0) + len(distinct_sectors)
        for ref, value in distinct_sectors[:50]:
            logger.warning("[ICS-SECTOR-UNKNOWN] %s %s", ref, value)
        if len(distinct_sectors) > 50:
            logger.warning(
                "[ICS-SECTOR-UNKNOWN] %d more sector values outside the CISA names", len(distinct_sectors) - 50
            )

        written: set = set()
        neo4j = getattr(self, "neo4j", None)
        for label in report_nodes.REPORT_NODE_LABELS:
            rows = [node for _s, _r, node, _e, _st, selected in prepared if selected and node.label == label]
            if not rows:
                continue
            try:
                result = neo4j.merge_reports_batch(label, rows, states=by_ref)  # type: ignore[union-attr]
                written |= set(result.written)
            except Exception as exc:  # noqa: BLE001 — every row of the label counts as failed below
                logger.error("[REPORT-SYNC-FAILED] stage=node_write %s: %s", label, error_for_log(exc))
        accepted: List[AcceptedReport] = []
        failed = 0
        for source, record, node, event_id, state, selected in prepared:
            ok = selected and node.record_ref in written
            if not selected:
                records[source]["unchanged"] += 1
            elif ok:
                records[source]["written"] += 1
            else:
                records[source]["failed"] += 1
                failed += 1
                self._count_report_feed_error(source)
            accepted.append(AcceptedReport(node.record_ref, node.label, record, node, event_id, state, selected, ok))
        if failed:
            stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + failed
        return accepted

    @staticmethod
    def _managed_report_states(states: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The stored states of the report nodes EdgeGuard wrote (``edgeguard_managed``, a report label, a
        ``record_ref``)."""
        return [
            s
            for s in states
            if isinstance(s, dict)
            and s.get("edgeguard_managed") is True
            and s.get("label") in report_nodes.REPORT_NODE_LABELS
            and isinstance(s.get("record_ref"), str)
            and s.get("record_ref")
        ]

    def _count_report_nodes_of_other_rules(self, states: List[Dict[str, Any]], accepted: List[AcceptedReport]) -> None:
        """Count the EdgeGuard report nodes still on another node rule version after the node writes
        (``report_nodes_other_rules``; 2026-11-28). An incremental run writes again only the records of the events it
        lists, so after a change of the node rules (zone tables and keywords, ``EDGEGUARD_ZONE_DETECT_THRESHOLD``, the
        ICS sector and country tables, the text caps, the schema) the others keep the old values until a full sync
        writes them: one WARNING ``[REPORT-SYNC-RULES]`` with the count by label (counts only)."""
        current = report_nodes.node_rules_version()
        rewritten = {a.record_ref for a in accepted if a.written}
        by_label: Dict[str, int] = {}
        for state in self._managed_report_states(states):
            if state.get("node_rules_version") != current and state["record_ref"] not in rewritten:
                by_label[str(state["label"])] = by_label.get(str(state["label"]), 0) + 1
        total = sum(by_label.values())
        self.stats["report_nodes_other_rules"] = total
        if total:
            logger.warning(
                "[REPORT-SYNC-RULES] %d report node(s) were written under another node rule version (%s); an "
                "incremental run writes again only the records of the events it lists; a full sync "
                "(NEO4J_FULL_SYNC=true) writes them all",
                total,
                ", ".join(f"{label} {n}" for label, n in sorted(by_label.items())),
            )

    def _restrict_unbound_report_nodes(self, states: List[Dict[str, Any]], accepted: List[AcceptedReport]) -> None:
        """A row that no longer binds keeps its node, never at a TLP looser than MISP now gives it (2026-11-28).

        A row of the run that is invalid (with a canonical uuid), rejected or not a record (``_report_unbound``) and
        whose uuid is an EdgeGuard node no record accepted this run wrote keeps that node, which is not deleted for it
        (``_reconcile_reports``). Such rows are counted (``report_unbound_rows_with_node``) and named, uuid and the
        node's ``record_ref`` only, in one WARNING per event (``[REPORT-SYNC-UNBOUND]``). The node is held out of the
        re-link pass (``_hold_report_relinks``), for the rows of a listed event and those the re-link pass read again
        alike, so a row that does not bind is not read and counted again on every run while its event is not listed;
        a node write (the row binds again) removes the hold. When the most restrictive of
        the event's ``tlp:`` tags, the report's own (the view's tags, else the level the node carries) and the node's
        stored ``tlp`` is restricted and stricter than the stored ``tlp``, the node is rewritten in place at that
        level as a restricted node (``Neo4jClient.restrict_report_nodes``: only ``RESTRICTED_KEEP`` stays, no sector
        label), counted in ``report_nodes_restricted_unbound`` and logged ``[REPORT-SYNC-TLP-TIGHTENED]``. It never
        loosens a TLP and never deletes; a failed rewrite is a report error (``stage=restrict``)."""
        unbound = list(getattr(self, "_report_unbound", None) or [])
        stats = self.stats
        stats.setdefault("report_unbound_rows_with_node", 0)
        stats.setdefault("report_nodes_restricted_unbound", 0)
        if not unbound:
            return
        by_uuid = {str(s.get("uuid") or "").lower(): s for s in self._managed_report_states(states) if s.get("uuid")}
        taken = {str(a.node.uuid).lower() for a in accepted}
        seen: set = set()
        kept: Dict[str, List[str]] = {}
        plans: Dict[str, Dict[str, Dict[str, Any]]] = {}
        plan_events: Dict[str, Tuple[str, str]] = {}  # record_ref -> (event id, uuid)
        for entry, row, _read in unbound:
            uuid = row.uuid
            if not report_records.is_canonical_uuid(uuid) or uuid in taken or uuid in seen:
                continue
            state = by_uuid.get(uuid)
            if state is None:
                continue
            seen.add(uuid)
            ref = str(state["record_ref"])
            stats["report_unbound_rows_with_node"] += 1
            kept.setdefault(entry.event_id, []).append(f"{uuid}={ref}")
            stored = report_records.tlp_level(state.get("tlp"))
            if row.tags is not None:
                report_level = report_records.most_restrictive_tlp_tag(row.tags)
            else:
                report_level = report_records.tlp_level(state.get("report_tag_tlp"))
            event_level = report_records.most_restrictive_tlp_tag(entry.event_tags or [])
            levels = [lvl for lvl in (stored, event_level, report_level) if lvl in report_records.TLP_RANK]
            if not levels:
                continue
            level = max(levels, key=report_records.TLP_RANK.__getitem__)
            if level in report_records.PUBLIC_TLP:
                continue
            if stored is not None and report_records.TLP_RANK[level] <= report_records.TLP_RANK[stored]:
                continue
            plans.setdefault(str(state["label"]), {})[ref] = {
                "record_ref": ref,
                "tlp": level,
                "report_tag_tlp": report_level,
            }
            plan_events[ref] = (entry.event_id, uuid)
        for event_id, names in sorted(kept.items(), key=lambda kv: _numeric_key(kv[0])):
            logger.warning(
                "[REPORT-SYNC-UNBOUND] event=%s: %d row(s) that do not bind still have a report node (kept, not "
                "written; held out of the re-link pass until its event is listed again): %s",
                event_id,
                len(names),
                ", ".join(names[:_REPORT_LOG_REFS]) + (" ..." if len(names) > _REPORT_LOG_REFS else ""),
            )
        self._hold_report_relinks([by_uuid[uuid] for uuid in sorted(seen)])
        if not plans:
            return
        neo4j = getattr(self, "neo4j", None)
        tightened: Dict[str, List[str]] = {}
        for label, rows in sorted(plans.items()):
            try:
                result = neo4j.restrict_report_nodes(label, list(rows.values()))  # type: ignore[union-attr]
                written, failed = set(result.written), len(rows) - len(set(result.written) & set(rows))
            except Exception as exc:  # noqa: BLE001 — counted; its text by ``error_for_log``'s rule
                written, failed = set(), len(rows)
                logger.error("[REPORT-SYNC-FAILED] stage=restrict %s: %s", label, error_for_log(exc))
            for ref in sorted(set(rows) & written):
                event_id, uuid = plan_events[ref]
                tightened.setdefault(event_id, []).append(f"{uuid}={ref} ({rows[ref]['tlp']})")
            stats["report_nodes_restricted_unbound"] += len(set(rows) & written)
            if failed:
                self._report_error("restrict", f"{label}: {failed} report node(s) not restricted")
        for event_id, names in sorted(tightened.items(), key=lambda kv: _numeric_key(kv[0])):
            logger.warning(
                "[REPORT-SYNC-TLP-TIGHTENED] event=%s: %d report node(s) whose row does not bind restricted to the "
                "TLP MISP now gives them (title, summary and stated text removed): %s",
                event_id,
                len(names),
                ", ".join(names[:_REPORT_LOG_REFS]) + (" ..." if len(names) > _REPORT_LOG_REFS else ""),
            )

    def _hold_report_relinks(self, held: List[Dict[str, Any]]) -> None:
        """Hold the EdgeGuard report nodes of the stored states *held* out of the re-link pass (2026-11-28,
        ``Neo4jClient.hold_report_relinks``, ``report_nodes.RELINK_HELD_AT``): their rows did not bind when this run
        read them. A node already held keeps its hold and is not written again. Counted in ``report_relink_held``; a
        failed write is a report error (``stage=relink_hold``): the node stays due and is read again next run."""
        by_label: Dict[str, List[str]] = {}
        for state in held:
            if state.get(report_nodes.RELINK_HELD_AT) is not None:
                continue
            by_label.setdefault(str(state["label"]), []).append(str(state["record_ref"]))
        if not by_label:
            return
        neo4j = getattr(self, "neo4j", None)
        for label, refs in sorted(by_label.items()):
            try:
                result = neo4j.hold_report_relinks(label, refs)  # type: ignore[union-attr]
                written = set(result.written) & set(refs)
            except Exception as exc:  # noqa: BLE001 — counted; its text by ``error_for_log``'s rule
                written = set()
                logger.error("[REPORT-SYNC-FAILED] stage=relink_hold %s: %s", label, error_for_log(exc))
            self.stats["report_relink_held"] = int(self.stats.get("report_relink_held", 0) or 0) + len(written)
            if len(written) < len(refs):
                self._report_error(
                    "relink_hold",
                    f"{label}: {len(refs) - len(written)} report node(s) not held out of the re-link pass",
                )

    def _reconcile_reports(self, inbox: Dict[str, EventReports], states: List[Dict[str, Any]], mode: str) -> None:
        """Delete the report nodes of records deleted in MISP or gone from it (2026-11-28, build spec PR4-5, O3).

        *Per event*, for each event whose reports were listed completely: an EdgeGuard node (``edgeguard_managed``)
        whose ``misp_event_ids`` hold the event and whose uuid is a soft-deleted row of it (``row_deleted``: a row of
        the event itself, ``event_id`` the event's) or absent from its rows (``absent_in_event``). A uuid listed live
        anywhere this run is kept (a record moved to another event), and so is a row that could not be read or bound
        (present, whatever its kind). An event whose listing holds an item the sync cannot read (an item that is no
        report row, or a row without a canonical uuid) deletes no node as absent: the unreadable item may be the
        node's record (``[REPORT-SYNC-RECONCILE] ... no report node of this event deleted as absent``).

        *Global sweep*, on a full sync only, with a complete event index, no failed event, every listing complete and
        no report error so far: an EdgeGuard node none of whose ``misp_event_ids`` was listed, once every one of them
        is confirmed gone (``fetch_event_meta`` answers no event); a failed confirmation is a report error and keeps
        that event's nodes.

        Cap: when more than ``EDGEGUARD_REPORT_SYNC_MAX_DELETIONS`` (default 100) nodes would go, none is deleted,
        ``[REPORT-SYNC-RECONCILE-REFUSED]`` is logged and a report error counted; 0 disables deletion. A soft-deleted
        row of its event whose node does not exist counts in ``report_rows_seen_deleted``, and so does a ref a
        delete statement that finished did not delete (its node was already gone); after a failed statement none
        is counted."""
        import config

        stats = self.stats
        live = {row.uuid for entry in inbox.values() for row in entry.rows if row.deleted is not True and row.uuid}
        node_uuids = {str(s.get("uuid") or "").lower() for s in states if isinstance(s, dict)}

        def own_deleted(entry: EventReports) -> set:
            """The canonical uuids of the soft-deleted rows of the event itself (``classify_report`` kind
            ``deleted``); a soft-deleted row naming another event is rejected and counts as present."""
            return {
                row.uuid
                for row in entry.rows
                if row.deleted is True
                and report_records.is_canonical_uuid(row.uuid)
                and str(row.event_id) == str(entry.event_id)
            }

        stats["report_rows_seen_deleted"] = int(stats.get("report_rows_seen_deleted", 0) or 0) + sum(
            1 for entry in inbox.values() for uuid in own_deleted(entry) if uuid not in node_uuids
        )
        managed = self._managed_report_states(states)
        by_event: Dict[str, List[Dict[str, Any]]] = {}
        for s in managed:
            for event_id in {str(x) for x in (s.get("misp_event_ids") or [])}:
                by_event.setdefault(event_id, []).append(s)

        planned: Dict[str, Tuple[Dict[str, Any], str, str]] = {}
        for event_id, entry in inbox.items():
            if not entry.listing_complete:
                continue
            deleted = own_deleted(entry)
            present = {row.uuid for row in entry.rows}
            items, no_uuid = _listing_unreadable(entry)
            unreadable = items + no_uuid
            kept_absent = 0
            for s in by_event.get(event_id, []):
                uuid = str(s.get("uuid") or "").lower()
                if s["record_ref"] in planned or uuid in live:
                    continue
                if uuid in deleted:
                    planned[s["record_ref"]] = (s, "row_deleted", event_id)
                elif uuid not in present:
                    if unreadable:
                        kept_absent += 1
                        continue
                    planned[s["record_ref"]] = (s, "absent_in_event", event_id)
            if unreadable:
                # Its own tag: [REPORT-SYNC-ITEM] and [REPORT-SYNC-INVALID] lines count the items and rows once each.
                logger.warning(
                    "[REPORT-SYNC-RECONCILE] event=%s: %d item(s) that are no report rows and %d row(s) without a "
                    "canonical uuid; no report node of this event deleted as absent (%d kept)",
                    event_id,
                    items,
                    no_uuid,
                    kept_absent,
                )
        per_event = len(planned)

        limit = config.report_sync_max_deletions()
        sweep = (
            mode == "full"
            and not stats.get("events_index_truncated")
            and int(stats.get("events_failed", 0) or 0) == 0
            and all(entry.listing_complete for entry in inbox.values())
            and int(stats.get("report_errors", 0) or 0) == 0
        )
        pending: List[Tuple[Dict[str, Any], List[str]]] = []
        if sweep:
            for s in managed:
                uuid = str(s.get("uuid") or "").lower()
                ids = sorted({str(x) for x in (s.get("misp_event_ids") or [])}, key=_numeric_key)
                if s["record_ref"] in planned or uuid in live or not ids or any(i in inbox for i in ids):
                    continue
                pending.append((s, ids))
        swept: Dict[str, Tuple[Dict[str, Any], str, str]] = {}
        confirmed = False
        if pending and 0 < limit and per_event <= limit:
            confirmed = True
            gone: Dict[str, bool] = {}
            for event_id in sorted({i for _s, ids in pending for i in ids}, key=_numeric_key):
                meta = self.fetch_event_meta(event_id)
                if meta is None:
                    self._report_error(
                        "reconcile", f"event {event_id}: could not confirm that it is gone; its nodes are kept"
                    )
                    gone[event_id] = False
                elif meta:
                    gone[event_id] = False
                    logger.warning(
                        "[REPORT-SYNC-RECONCILE] event %s exists in MISP but the event index did not list it: its "
                        "report nodes are kept",
                        event_id,
                    )
                else:
                    gone[event_id] = True
            for s, ids in pending:
                if all(gone.get(i) for i in ids):
                    swept[s["record_ref"]] = (s, "event_gone", ids[0])
        global_count = len(swept) if confirmed else len(pending)
        total = per_event + global_count
        if total == 0:
            return
        if limit == 0:
            stats["report_deletions_refused"] = int(stats.get("report_deletions_refused", 0) or 0) + total
            logger.warning(
                "[REPORT-SYNC-RECONCILE] report node deletion is disabled (EDGEGUARD_REPORT_SYNC_MAX_DELETIONS=0): "
                "%d + %d nodes kept",
                per_event,
                global_count,
            )
            return
        if total > limit:
            stats["report_deletions_refused"] = int(stats.get("report_deletions_refused", 0) or 0) + total
            stats["report_errors"] = int(stats.get("report_errors", 0) or 0) + 1
            logger.error(
                "[REPORT-SYNC-RECONCILE-REFUSED] %d + %d nodes would be deleted, limit %d; nothing deleted (records "
                "deleted in MISP, or a MISP emptied without a Neo4j wipe: raise EDGEGUARD_REPORT_SYNC_MAX_DELETIONS "
                "for one run, or wipe Neo4j)",
                per_event,
                global_count,
                limit,
            )
            return
        groups: Dict[Tuple[str, str, str], List[str]] = {}
        for ref, (s, reason, event_id) in {**planned, **swept}.items():
            groups.setdefault((str(s["label"]), reason, event_id), []).append(ref)
        source_of = {label: source for source, label in report_records.REPORT_LABELS.items()}
        neo4j = getattr(self, "neo4j", None)
        for (label, reason, event_id), refs in sorted(groups.items()):
            result = neo4j.delete_report_nodes(label, refs, reason, event_id=event_id)  # type: ignore[union-attr]
            self._note_report_refs_relinked(result.deleted)
            self._note_report_nodes_changed(result.deleted)
            source = source_of[label]
            deleted_by = stats["report_nodes_deleted"].setdefault(source, dict.fromkeys(REPORT_DELETE_REASONS, 0))
            deleted_by[reason] = deleted_by.get(reason, 0) + len(result.deleted)
            if result.ok:
                # The statements finished: a ref they did not delete had no node left (deleted by someone else).
                stats["report_rows_seen_deleted"] += max(0, len(set(refs)) - len(result.deleted))
            else:
                # Which refs a failed statement tried is not known (it was rolled back, the next ones never ran):
                # none of the refs not deleted is counted as seen deleted.
                self._report_error("reconcile", f"{label} {reason} event {event_id}: a delete statement failed")

    def _report_summary_line(self) -> Tuple[bool, str]:
        """``(warn, line)``: the run summary's report line (``[REPORT-SYNC]``, build spec §3.7, with the duplicate
        rows and the unreadable items); *warn* when rows were duplicate, rejected, invalid or failed, an item was
        unreadable, or deletions were refused."""
        stats = self.stats
        records = stats.get("report_records") or {}

        def total(outcome: str) -> int:
            return sum(int((counts or {}).get(outcome, 0) or 0) for counts in records.values())

        unresolved = sum(
            int(n or 0) for kinds in (stats.get("report_members_unresolved") or {}).values() for n in kinds.values()
        )
        per_source = ", ".join(
            f"{source} {int((records.get(source) or {}).get('listed', 0) or 0)}"
            for source in REPORT_STAT_SOURCES
            if source != REPORT_OTHER_SOURCE or int((records.get(source) or {}).get("listed", 0) or 0)
        )
        refused = int(stats.get("report_deletions_refused", 0) or 0)
        items = sum(int(n or 0) for n in (stats.get("report_items_unreadable") or {}).values())
        line = (
            f"[REPORT-SYNC] mode={stats.get('report_phase_mode') or 'none'}: {total('listed')} report rows in "
            f"{int(stats.get('report_events', 0) or 0)} events ({per_source}); {total('written')} written, "
            f"{total('unchanged')} unchanged, {total('duplicate')} duplicates, {total('deleted_in_misp')} deleted in "
            f"MISP, {total('rejected')} rejected, {total('invalid')} invalid, {total('not_record')} not records, "
            f"{total('failed')} failed; {items} unreadable items; "
            f"{refused} deletions refused; links: {int(stats.get('report_links_created', 0) or 0)} created, "
            f"{int(stats.get('report_links_deleted', 0) or 0)} deleted, {unresolved} unresolved; "
            f"{int(stats.get('report_relink_deferred', 0) or 0)} re-links deferred"
        )
        warn = (total("duplicate") + total("rejected") + total("invalid") + total("failed") + items + refused) > 0
        return warn, line

    def _report_summary_extra_lines(self) -> List[str]:
        """The run summary's further report lines, each only when its count is above 0 (counts only):
        ``[REPORT-TAGS-UNREAD]`` (records gated without their report tags), ``[REPORT-SYNC-RULES]`` (nodes on another
        node rule version), ``[REPORT-SYNC-UNBOUND]`` (rows that do not bind with a node, the nodes restricted, and the
        nodes newly held out of the re-link pass)."""
        stats = self.stats
        lines: List[str] = []
        unread = stats.get("report_tags_unread") or {}
        total_unread = sum(int(n or 0) for n in unread.values())
        if total_unread:
            lines.append(
                f"[REPORT-TAGS-UNREAD] {total_unread} record(s) gated without their report tags ("
                + ", ".join(f"{source} {int(n or 0)}" for source, n in sorted(unread.items()))
                + "): read through the reports index only; a report-level tlp: tag applies after a view read"
            )
        other = int(stats.get("report_nodes_other_rules", 0) or 0)
        if other:
            lines.append(
                f"[REPORT-SYNC-RULES] {other} report node(s) on another node rule version; a full sync "
                "(NEO4J_FULL_SYNC=true) writes them again"
            )
        unbound = int(stats.get("report_unbound_rows_with_node", 0) or 0)
        held = int(stats.get("report_relink_held", 0) or 0)
        if unbound or held:
            lines.append(
                f"[REPORT-SYNC-UNBOUND] {unbound} row(s) that do not bind still have a report node; "
                f"{int(stats.get('report_nodes_restricted_unbound', 0) or 0)} of those nodes restricted to a stricter "
                f"TLP MISP gives them; {held} node(s) newly held out of the re-link pass until their event is listed "
                "again"
            )
        return lines

    def _report_link_summary_lines(self) -> List[Tuple[bool, str]]:
        """``(warn, line)`` pairs of the run summary's link lines (counts only, build spec PR5-7 item 4):
        ``[REPORT-LINK]`` (link rows written, links beyond a capped list, unresolved members by link type, adversary
        names set aside, ATT&CK values that are no id), when the pass wrote a row or joined a link; ``[REPORT-RELINK]``
        (records due for re-linking that no event of the run held), when any was due, a WARNING when some could not be
        read or wait for the next run."""
        stats = self.stats
        lines: List[Tuple[bool, str]] = []
        rows = int(stats.get("report_link_rows_written", 0) or 0)
        beyond = int(stats.get("report_links_beyond_list", 0) or 0)
        if rows or beyond:
            unresolved = ", ".join(
                f"{rel_type} {int(stats.get(f'report_links_unresolved_{rel_type}', 0) or 0)}"
                for rel_type in report_links.REPORT_LINK_TYPES
            )
            lines.append(
                (
                    False,
                    f"[REPORT-LINK] {rows} link rows written, {beyond} links beyond a capped list; unresolved members: "
                    f"{unresolved}; {int(stats.get('report_actor_names_dropped', 0) or 0)} stated adversary names "
                    f"set aside, {int(stats.get('report_attack_ids_invalid', 0) or 0)} ATT&CK values that are no id",
                )
            )
        relink = stats.get("report_relink") or {}
        if int(relink.get("due", 0) or 0):
            failed, deferred = int(relink.get("failed", 0) or 0), int(relink.get("deferred", 0) or 0)
            lines.append(
                (
                    bool(failed or deferred),
                    f"[REPORT-RELINK] {int(relink.get('due', 0) or 0)} record(s) due for re-linking that no event of "
                    f"the run held: {int(relink.get('read', 0) or 0)} read again"
                    f"{' by event index' if relink.get('by_index') else ''}, {failed} not readable, {deferred} "
                    "deferred to the next run",
                )
            )
        return lines

    def _export_report_metrics(self) -> None:
        """Export the run's report counters (``metrics_server.record_sync_report_records``): every (source, outcome),
        (source, reason) and (source, kind) pair, 0 included, and the rejected rows to their counter; and
        (2026-11-29) the feed-link level counters (``metrics_server.record_sync_link_tlp``); and (2026-12-24) the
        retraction's (``metrics_server.record_sync_retraction``)."""
        if not _METRICS_AVAILABLE:
            return
        stats = self.stats
        try:
            record_sync_report_records(
                stats.get("report_records") or {},
                stats.get("report_nodes_deleted") or {},
                int(stats.get("report_errors", 0) or 0),
                stats.get("report_members_unresolved") or {},
                rejected=stats.get("report_records_rejected") or {},
            )
        except Exception:
            logger.debug("Report metrics export failed", exc_info=True)
        # 2026-11-29: the feed-link level counters (``_settle_link_tlp``), 0 for every type and feed the run did not
        # reach.
        try:
            record_sync_link_tlp(
                stats.get("link_tlp_links_settled") or {},
                int(stats.get("link_tlp_refs_restricted", 0) or 0),
                int(stats.get("link_tlp_refs_opened", 0) or 0),
                stats.get("link_tlp_missing_refs") or {},
                int(stats.get("link_tlp_unjoined", 0) or 0),
                int(stats.get("link_tlp_errors", 0) or 0),
                report_feed_rows_without_ref=int(stats.get("link_rows_report_feed_without_ref", 0) or 0),
            )
        except Exception:
            logger.debug("Feed-link level metrics export failed", exc_info=True)
        # 2026-12-24: what the run took off the graph (``_retract_records``)
        try:
            record_sync_retraction(
                {
                    "retracted": int(stats.get("records_retracted", 0) or 0),
                    "closed": int(stats.get("records_closed", 0) or 0),
                    "moved_unconfirmed": int(stats.get("records_moved_unconfirmed", 0) or 0),
                    "refused": int(stats.get("records_retraction_refused", 0) or 0),
                },
                int(stats.get("record_retraction_errors", 0) or 0),
                int(stats.get("events_incomplete", 0) or 0),
            )
        except Exception:
            logger.debug("Retraction metrics export failed", exc_info=True)

    def _is_curated_package_event(self, event: Dict[str, Any]) -> bool:
        """True when a row of the event listing is a curated package's event (2026-11-28).

        One of its event tags names a registered curated source (``is_curated_source``: ``source_type="curated"``),
        read through the same tag map as an attribute's source (``SOURCE_MAPPING``, ``extract_source_from_tags``)
        but without its unmapped-tag log and counter, which are about attributes. The importer
        (``scripts/import_curated_package.py``) tags every package event with the package source's ``source:*``
        tag; a collector's event carries only ``EdgeGuard``. The event title is not read.
        """
        for name in _event_tag_names(event):
            mapped = self.SOURCE_MAPPING.get(name[len("source:") :] if name.startswith("source:") else name)
            if mapped and is_curated_source(mapped):
                return True
        return False

    def _process_listed_event(self, event: Dict[str, Any], held_back: bool) -> Tuple[int, int]:
        """``_process_single_event`` for a row of the run's listing (2026-11-28).

        Curated claims of an event that ``run()`` did not hold back to the end of the run (its listing row names
        no registered curated source tag) are counted in ``curated_claims_not_held_back``, those of them whose subject
        was not in the graph yet in ``curated_claims_not_held_back_unattached``, and logged as ``[CURATED-ORDER]``. That
        is what is measured: whether an event that came after it in the run created the subject is not known here. Such
        a claim is written at the next sync that reads its event; the object may come later in the run (the links are
        compiled at its end).
        """
        read_before = int(self.stats.get("curated_claims_read", 0) or 0)
        missing_before = int(self.stats.get("curated_claims_subject_missing", 0) or 0)
        # 2026-12-19 (S1b, build spec S1-4.7): a curated package event is read in full, never filtered to the
        # attributes changed in the window, so every claim is re-read in every run.
        full_read = held_back and self._is_curated_package_event(event)
        attr_since = getattr(self, "_attr_since", None)
        if full_read:
            self._attr_since = None
        try:
            result = self._process_single_event(str(event.get("id")), event.get("info", ""), _event_sort_key(event))
        finally:
            if full_read:
                self._attr_since = attr_since
        sent = int(self.stats.get("curated_claims_read", 0) or 0) - read_before
        if sent > 0 and not held_back:
            unattached = int(self.stats.get("curated_claims_subject_missing", 0) or 0) - missing_before
            for key, add in (
                ("curated_claims_not_held_back", sent),
                ("curated_claims_not_held_back_unattached", unattached),
            ):
                self.stats[key] = int(self.stats.get(key, 0) or 0) + add
            logger.warning(
                "[CURATED-ORDER] event %s holds %d curated claim(s), %d of them of a subject not in the graph, without "
                "being held back to the end of the run: its listing row names no registered curated source tag; a claim "
                "whose subject an event after it creates is written at the next full sync",
                event.get("id"),
                sent,
                unattached,
            )
        return result

    def _raise_if_neo4j_is_gone(self, error: Optional[Exception] = None) -> None:
        """After a failed write: raise ``ConnectionError`` when it raised that Neo4j cannot be reached (*error*), or when
        Neo4j does not answer now (2026-12-25). The writes report their errors as a count, so an event that met a
        database that was gone went on through all its items, each with its retries, and counted as processed: it was
        not tried again in the run, and the event loops' stop after three lost connections in a row never came."""
        if _neo4j_unreachable(error) or self.neo4j.is_reachable() is False:
            raise ConnectionError("Neo4j connection lost while an event was written")

    def _connection_held(self) -> None:
        """An event ended without a lost connection: they are counted in a row, so the count starts again. Not while
        Neo4j is away (2026-12-25): an event with nothing to write, or one MISP did not deliver, ends so too."""
        if self.__dict__.get("_consecutive_conn_failures") and self.neo4j.is_reachable() is False:
            return
        self._consecutive_conn_failures = 0

    def _reconnect_if_lost(self) -> None:
        """Before a group of events, and before an event is tried again: connect, when the last try to do so failed
        (``Neo4jClient.connect`` leaves no driver then). A failure is the next event's own, as in the first pass."""
        if self.neo4j.driver is None:
            try:
                self.neo4j.connect()
            except Exception as exc:  # noqa: BLE001 - the event's writes meet it and answer for it
                logger.error("Neo4j reconnect failed: %s", error_for_log(exc))

    def _curated_events_not_listed(self, listed: List[Dict]) -> List[Dict]:
        """The curated package events a windowed listing did not hold (2026-12-19, S1b, build spec S1-4.7): read from
        a listing without a window (``fetch_edgeguard_events(since=None)``), kept by ``_is_curated_package_event``.
        ``run()`` adds them to the run's events; they are synced after the others, in full (``_process_listed_event``).
        Logs counts and event ids only. The windowed listing was complete, so a re-read listing that is truncated or
        fails does not fail the run (its cursor still moves): WARNING and ``curated_reread_incomplete``; the curated
        events it missed are read at a later run."""
        started = time.monotonic()
        listed_ids = {str(ev.get("id")) for ev in listed if isinstance(ev, dict)}
        window_truncated = self.stats.get("events_index_truncated", False)
        try:
            every = self.fetch_edgeguard_events(since=None)
        except Exception as e:
            self.stats["curated_reread_incomplete"] = int(self.stats.get("curated_reread_incomplete", 0) or 0) + 1
            logger.warning(
                "[CURATED-REREAD] the listing without a window failed (%s): no curated event re-read in this run",
                error_for_log(e),
            )
            return []
        if self.stats.get("events_index_truncated") and not window_truncated:
            self.stats["events_index_truncated"] = window_truncated
            self.stats["curated_reread_incomplete"] = int(self.stats.get("curated_reread_incomplete", 0) or 0) + 1
            logger.warning(
                "[CURATED-REREAD] the listing without a window was truncated at its page limit: the curated events "
                "past it are not re-read in this run (the window itself was complete)"
            )
        extra = [
            ev
            for ev in every
            if isinstance(ev, dict)
            and ev.get("id") is not None
            and str(ev.get("id")) not in listed_ids
            and self._is_curated_package_event(ev)
        ]
        self.stats["curated_events_reread"] = int(self.stats.get("curated_events_reread", 0) or 0) + len(extra)
        logger.info(
            "[CURATED-REREAD] %d curated package event(s) outside the window are re-read in full (%s); listing took "
            "%.1f s",
            len(extra),
            ", ".join(str(ev.get("id")) for ev in extra[:5]) or "-",
            time.monotonic() - started,
        )
        return extra

    def _sync_event_group(
        self,
        events: List[Dict],
        *,
        max_event_attrs: int,
        event_fetch_throttle: float,
        pace_first: bool,
        held_back: bool,
    ) -> Tuple[int, int]:
        """Sync one group of the run's events, already sorted (2026-11-28; the loops ``run()`` held until then).

        The first pass in the given order; the events over ``EDGEGUARD_MAX_EVENT_ATTRIBUTES`` (``max_event_attrs``)
        deferred to after it; then one retry, after a cooldown, of the events that raised (at most
        ``_MAX_RETRY_FAILED_EVENTS`` per group). ``run()`` calls it for the other events first and then for the
        curated package events it holds back (``held_back``), so a package's claims MATCH the nodes every other event
        of the run created, the deferred and retried ones included. ``pace_first`` pauses before the first fetch too
        (an earlier group fetched events). Every event ends as processed or as exactly one failure
        (``events_index_total == events_processed + events_failed``).

        Returns:
            (parsed_items, errors) of the group.
        """
        total_errors = 0
        total_parsed_items = 0
        skipped_large: List[Dict] = []
        # Events that raised a transient error on the first pass. They get
        # one retry after the initial sweep finishes — gives MISP time to
        # recover from memory pressure / transient 5xx without losing the
        # entire feed (see event-4 regression: 99K NVD CVEs lost because a
        # single 500 skipped the event permanently).
        failed_events: List[Dict] = []
        self._reconnect_if_lost()  # 2026-12-25: the group before may have left no connection

        for ev_idx, event in enumerate(events):
            event_id = event.get("id")

            if event_id is None:
                # Count as failed so the coverage-gap invariant holds:
                # events_index_total == events_processed + events_failed.
                # Otherwise the EdgeGuardSyncCoverageGap Prometheus alert
                # fires false positives on every baseline run that hits
                # a malformed MISP index row.
                logger.warning(
                    "Skipping MISP row %d of %d with no event id — check index/search response shape",
                    ev_idx + 1,
                    len(events),
                )
                total_errors += 1
                self.stats["events_failed"] += 1
                continue

            # Check attribute count from index metadata before fetching
            est_attrs = _event_sort_key(event)
            if max_event_attrs > 0 and est_attrs > max_event_attrs:
                logger.warning(
                    "Deferring event %s (~%s attributes) — exceeds "
                    "EDGEGUARD_MAX_EVENT_ATTRIBUTES=%s. Will retry after smaller events.",
                    event_id,
                    est_attrs,
                    max_event_attrs,
                )
                skipped_large.append(event)
                continue

            # Pace event fetches (skip before first)
            if (ev_idx > 0 or pace_first) and event_fetch_throttle > 0:
                time.sleep(event_fetch_throttle)

            try:
                ep, ee = self._process_listed_event(event, held_back)
                total_parsed_items += ep
                total_errors += ee
                self._connection_held()
            except Exception as exc:
                logger.error(
                    "Event %s failed on first pass (%s) — deferring for retry",
                    event_id,
                    error_for_log(exc),
                )

                # Queue for retry pass unconditionally. Accounting (total_errors
                # / events_failed) happens in the retry loop below so we don't
                # double-count recoveries. If the cap is exceeded, count as
                # failed immediately — retrying 50+ events against a broken
                # MISP will blow the Airflow execution_timeout.
                if len(failed_events) < _MAX_RETRY_FAILED_EVENTS:
                    failed_events.append(event)
                else:
                    logger.error(
                        "failed_events cap (%s) reached — counting event %s as permanent failure",
                        _MAX_RETRY_FAILED_EVENTS,
                        event_id,
                    )
                    total_errors += 1
                    self.stats["events_failed"] += 1

                # If this looks like a connection failure, try to reconnect
                _exc_str = str(exc).lower()
                if "connection" in _exc_str or "refused" in _exc_str or "unavailable" in _exc_str:
                    consecutive_conn_failures = getattr(self, "_consecutive_conn_failures", 0) + 1
                    self._consecutive_conn_failures = consecutive_conn_failures
                    if consecutive_conn_failures >= 3:
                        logger.error(
                            "3+ consecutive Neo4j connection failures — aborting sync. "
                            "Check: docker compose ps neo4j / docker compose logs neo4j"
                        )
                        # The retry-pass bail-out below will count everything
                        # in failed_events once and only once. 2026-10: the events
                        # this loop never reached are counted here, so the coverage-gap
                        # invariant (index_total == processed + failed) holds; each of
                        # them would have ended as exactly one failure.
                        for _rem in events[ev_idx + 1 :]:
                            total_errors += 1
                            self.stats["events_failed"] += 1
                        break  # Stop burning through events with a dead Neo4j
                    logger.warning("Attempting Neo4j reconnect after connection failure...")
                    try:
                        if self.neo4j.connect():
                            logger.info("Neo4j reconnected successfully")
                        else:
                            logger.error("Neo4j reconnect failed")
                    except Exception:
                        logger.error("Neo4j reconnect failed")
                else:
                    self._connection_held()

                # Free memory after failed event (OOM recovery)
                import gc

                gc.collect()
                continue

        # Retry deferred large events (only if Neo4j is still alive)
        _conn_failures = getattr(self, "_consecutive_conn_failures", 0)
        if skipped_large and _conn_failures >= 3:
            logger.error(
                "Skipping %s deferred large event(s) — Neo4j connection failed (%s consecutive errors)",
                len(skipped_large),
                _conn_failures,
            )
            # Count the abandoned events as failures so operators (and
            # the Prometheus coverage-gap alert) see the real damage.
            # Every other bail-out path in this function increments
            # total_errors + events_failed; this pre-loop one was the
            # outlier that silently dropped the events from accounting.
            for _rem in skipped_large:
                total_errors += 1
                self.stats["events_failed"] += 1
            skipped_large = []  # Don't retry with a dead Neo4j

        if skipped_large:
            logger.info(
                "Retrying %s deferred large event(s) (>%s attributes)...",
                len(skipped_large),
                max_event_attrs,
            )
            for retry_idx, event in enumerate(skipped_large):
                # Mid-loop bail-out: if Neo4j died while we were processing
                # earlier events, stop burning through remaining ones.
                # Uses enumerate rather than list.index(event) because
                # list.index() returns the FIRST equal element — if two
                # event dicts ever shared identical content (e.g. a MISP
                # API quirk returning duplicate rows) the slice would
                # include already-processed events and double-count them.
                if getattr(self, "_consecutive_conn_failures", 0) >= 3:
                    remaining = len(skipped_large) - retry_idx
                    logger.error(
                        "Neo4j dead mid-retry — counting remaining %s deferred event(s) as failed",
                        remaining,
                    )
                    for _rem in skipped_large[retry_idx:]:
                        total_errors += 1
                        self.stats["events_failed"] += 1
                    break
                event_id = event.get("id")
                if event_fetch_throttle > 0:
                    time.sleep(event_fetch_throttle)
                self._reconnect_if_lost()
                try:
                    ep, ee = self._process_listed_event(event, held_back)
                    total_parsed_items += ep
                    total_errors += ee
                    self._connection_held()
                except Exception as exc:
                    # Defer to the failed_events retry pass below (with
                    # cooldown) instead of burying it here. NVD lives in
                    # skipped_large because it's the largest event — the
                    # whole regression was its single-shot retry, so we
                    # give it the same cooldown+retry as exception-failed
                    # events, subject to the same cap.
                    logger.warning(
                        "Deferred event %s failed on first retry (%s) — re-queueing with cooldown",
                        event_id,
                        error_for_log(exc),
                    )
                    if len(failed_events) < _MAX_RETRY_FAILED_EVENTS:
                        failed_events.append(event)
                    else:
                        logger.error(
                            "failed_events cap (%s) reached — counting deferred event %s as permanent failure",
                            _MAX_RETRY_FAILED_EVENTS,
                            event_id,
                        )
                        total_errors += 1
                        self.stats["events_failed"] += 1
                    # Track Neo4j connection failures across this loop
                    # too. The main event loop above resets the counter
                    # on non-connection errors via an `else:` branch;
                    # mirror that here so a transient MISP 5xx followed
                    # by an unrelated error doesn't leave the counter
                    # stuck and prematurely trigger the 3-strike
                    # Neo4j-dead bail-out.
                    _exc_str = str(exc).lower()
                    if "connection" in _exc_str or "refused" in _exc_str or "unavailable" in _exc_str:
                        self._consecutive_conn_failures = getattr(self, "_consecutive_conn_failures", 0) + 1
                    else:
                        self._connection_held()
                    # Free memory after failed large-event fetch (OOM recovery)
                    import gc

                    gc.collect()

        # ── Retry events that raised on the first pass ──────────────
        # Separate from skipped_large: those were deferred *proactively*
        # by size; these are events that hit a transient error (MISP 5xx,
        # timeout, OOM, …). Give each a single second chance before
        # counting it as a permanent failure. Fixes the regression where
        # a single MISP 500 on a large NVD event caused 99K CVEs to be
        # silently dropped from the graph.
        _conn_failures = getattr(self, "_consecutive_conn_failures", 0)
        if failed_events and _conn_failures >= 3:
            logger.error(
                "Skipping %s event retry(s) — Neo4j connection failed (%s consecutive errors)",
                len(failed_events),
                _conn_failures,
            )
            for _ev in failed_events:
                total_errors += 1
                self.stats["events_failed"] += 1
            failed_events = []

        if failed_events:
            # Short cooldown before retrying: lets MISP memory settle and
            # any broken connection pools recycle. Reuses the existing
            # batch-throttle knob so ops can tune both together.
            try:
                retry_cooldown = float(os.environ.get("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "15.0"))
            except (ValueError, TypeError):
                retry_cooldown = 15.0
            if retry_cooldown > 0:
                logger.info(
                    "Cooling down %.1fs before retrying %s failed event(s)...",
                    retry_cooldown,
                    len(failed_events),
                )
                time.sleep(retry_cooldown)

            logger.info(
                "Retrying %s event(s) that failed on the first pass...",
                len(failed_events),
            )
            for retry_idx, event in enumerate(failed_events):
                # Mid-loop bail-out: if a prior retry just killed Neo4j,
                # stop and count the remaining events without thrashing.
                if getattr(self, "_consecutive_conn_failures", 0) >= 3:
                    remaining = len(failed_events) - retry_idx
                    logger.error(
                        "Neo4j dead mid-retry — counting remaining %s event(s) as failed",
                        remaining,
                    )
                    for _rem in failed_events[retry_idx:]:
                        total_errors += 1
                        self.stats["events_failed"] += 1
                    break
                event_id = event.get("id")
                if event_fetch_throttle > 0:
                    time.sleep(event_fetch_throttle)
                self._reconnect_if_lost()
                try:
                    ep, ee = self._process_listed_event(event, held_back)
                    total_parsed_items += ep
                    total_errors += ee
                    self._connection_held()
                    logger.info("Event %s recovered on retry", event_id)
                except Exception as exc:
                    logger.error(
                        "Event %s still failed on retry (%s) — skipping until next sync run",
                        event_id,
                        error_for_log(exc),
                    )
                    total_errors += 1
                    self.stats["events_failed"] += 1
                    # Same symmetry as the main and skipped_large loops:
                    # increment on connection errors, reset on everything
                    # else so non-consecutive connection errors don't
                    # accumulate and trigger the 3-strike bail-out.
                    _exc_str = str(exc).lower()
                    if "connection" in _exc_str or "refused" in _exc_str or "unavailable" in _exc_str:
                        self._consecutive_conn_failures = getattr(self, "_consecutive_conn_failures", 0) + 1
                    else:
                        self._connection_held()
                    import gc

                    gc.collect()

        return total_parsed_items, total_errors

    def run(self, incremental: bool = True, since: datetime = None, sector: str = None) -> bool:
        """
        Run the full MISP to Neo4j sync with circuit breaker protection.

        Args:
            incremental: If True, only sync events since last run
            since: Specific datetime to sync from (overrides incremental)
            sector: Sector to sync (applies sector-specific time ranges)

        Returns:
            True if successful, False otherwise
        """
        logger.info("=" * 60)
        logger.info("🔄 MISP → Neo4j Sync Started")
        if sector:
            logger.info(f"📍 Sector: {sector}")
        logger.info("=" * 60)

        self._last_sync_failure_reason = None
        # Events already counted in ``events_paged_incomplete`` this run (``fetch_event_details_paged``).
        self._paged_incomplete_ids: set = set()
        # 2026-11-28: the consecutive Neo4j connection failures of this run (the event loops, the check before the
        # curated package events and the report phase read it); an earlier run of the same instance does not count.
        self._consecutive_conn_failures = 0
        # 2026-11-28: the run's report inbox, index rows and report counters start empty.
        self._report_inbox = {}
        self._event_index_rows = {}
        # 2026-12-24 (S4): what the run read of each event and the entries it wrote (``_retract_records``)
        self._event_reads: Dict[str, EventRead] = {}
        self._saved_event_tags: Optional[Dict[str, str]] = None  # read once per run (``_forget_saved_tags``)
        self._events_incomplete_ids: set = set()
        self.event_tag_digests: Dict[str, Optional[str]] = {}
        note_writes = getattr(getattr(self, "neo4j", None), "note_record_writes", None)
        self._record_writes = note_writes() if callable(note_writes) else {}
        self._otx_gate_notes = {}
        self._writer_org_failure = None
        self._report_unbound = []
        self._report_deleted_rows = []
        self.stats.update(_report_phase_stats())
        self.stats["start_time"] = datetime.now(timezone.utc).isoformat()

        # 2026-11-28: the rule tables of the report nodes (the country table, src/reference/country_codes.json, and
        # the other rules of report_nodes.NODE_RULES_VERSION) are read once here, so a broken table fails the run
        # before any MISP read or Neo4j write (build spec PR6b-2) instead of failing every record of the report phase.
        try:
            country_codes.load_table()
            report_nodes.node_rules_version()
        except Exception as exc:  # noqa: BLE001 — named by its type only
            reason = (
                "the country table (src/reference/country_codes.json) or another report node rule table could not "
                f"be loaded ({type(exc).__name__}): nothing was read or written"
            )
            return self._refuse_run("country_table", reason)

        # 2026-12-21: the canonical threat-actor reference too. Without it the link compiler cannot plan ATTRIBUTED_TO
        # Malware->ThreatActor, so the settle of a run that wrote nodes would close those links and fail the run.
        self._actor_reference = None
        try:
            self._report_actor_reference()
        except ReferenceUnavailable as exc:
            return self._refuse_run(
                "actor_reference",
                f"the canonical threat-actor reference is unavailable ({exc}): nothing was read or written. Restore "
                "the file (EDGEGUARD_CANONICAL_THREAT_ACTORS; unset or empty: the shipped "
                "src/reference/canonical_threat_actors.json)",
            )

        # Determine sync window
        self._attr_since = None
        if since:
            logger.info(f"Syncing events since: {since}")
        elif sector:
            since_str = get_sector_cutoff_date(sector)
            logger.info(f"Sector '{sector}' sync: fetching events since {since_str}")
            since = datetime.strptime(since_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        elif incremental:
            # The fixed window (the CLI, and the DAG task when its state file is unreadable or stamped in the
            # future): EDGEGUARD_SYNC_INTERVAL_DAYS (default 3) + 1 day overlap, wider than the daily schedule's window.
            # Overlap is safe: MERGE is idempotent, only new data is added.
            _sync_interval_days = int(os.environ.get("EDGEGUARD_SYNC_INTERVAL_DAYS", "3"))
            _fetch_window_days = _sync_interval_days + 1  # +1 day overlap
            since = datetime.now(timezone.utc) - timedelta(days=_fetch_window_days)
            logger.info(
                f"Incremental sync: events from last {_fetch_window_days} days (interval={_sync_interval_days}d + 1d overlap)"
            )
        else:
            since = None
            logger.info("Full sync: all events")
        if not sector:
            # A sector cutoff is about data age, not write time, so it never filters attributes.
            self._attr_since = since

        # Check service availability before connecting
        available, msg = self.check_services_available()
        if not available:
            self._last_sync_failure_reason = msg
            logger.error(f"Cannot start sync: {msg}")
            self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
            record_collection_failure("misp_to_neo4j", msg)
            return False

        # Connect
        if not self.connect():
            self._last_sync_failure_reason = (
                "connect() failed — check Neo4j from the Airflow worker (NEO4J_URI, NEO4J_PASSWORD, "
                "APOC plugin) and MISP health; see log lines above."
            )
            logger.error("Failed to connect to databases")
            self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
            return False

        self._run_start = None
        self._settle_was_due = False
        self._report_refs_relinked = set()
        self._report_nodes_changed = set()

        # Initialized up-front so the accounting gauges always have a value
        # to read in the finally block — even on early-return or crash
        # paths that exit before sorted_events is built.
        events_index_total = 0

        try:
            # 2026-12-19 (S2c, build spec 0.7.2): the run start on Neo4j's clock, read once at the start, for the
            # settle's touched nodes (the writers set ``updated_at`` with ``datetime()``, so the Python clock is never
            # compared). When it cannot be read (twice), the run ends here, before any event is fetched or written:
            # ERROR ``[LINK-TLP-FAILED] stage=run_start <type>`` (``link_tlp_errors``), the run fails.
            try:
                self._run_start = self._read_run_start()
                self._read_held_values()
            except RunStartUnreadable as exc:
                self._link_tlp_failed("run_start", exc.error_type)
                msg = (
                    "the run start could not be read from Neo4j (grep -F [LINK-TLP-FAILED]); the run ended before "
                    "fetching any event"
                )
                self._last_sync_failure_reason = msg
                self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
                record_collection_failure("misp_to_neo4j", msg)
                return False
            # Fetch events from MISP
            events = self.fetch_edgeguard_events(since=since, sector=sector)

            # Exported by the ``finally`` block below on every exit path so the
            # coverage-gap gauges reflect this run even when it stops here.
            events_index_total = len(events)
            self.stats["events_index_total"] = events_index_total
            # 2026-11-28: the index rows by event id; their ``Orgc`` binds the event's reports (``_collect_event_reports``).
            self._event_index_rows = {
                str(ev.get("id")): ev for ev in events if isinstance(ev, dict) and ev.get("id") is not None
            }

            if not events and self.stats.get("events_index_truncated"):
                # 2026-10: no EdgeGuard event among the rows the cap allowed says nothing about the
                # rows beyond it, so an empty window is not a success here.
                msg = (
                    "MISP event index stopped at the page cap (EDGEGUARD_MISP_MAX_PAGES="
                    f"{MISP_EVENTS_INDEX_MAX_PAGES} x EDGEGUARD_MISP_PAGE_SIZE={MISP_EVENTS_INDEX_PAGE_SIZE}) "
                    "with no EdgeGuard event listed: the listing is incomplete"
                )
                logger.error(msg)
                self._last_sync_failure_reason = msg
                self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
                record_collection_failure("misp_to_neo4j", msg)
                return False

            # EDGEGUARD_SYNC_MIN_EVENTS (default 1): a window returning fewer events is a failed run
            # (ERROR, no success recorded, the state file is not stamped), not an empty success.
            min_events = _sync_min_events()
            if min_events > 0 and events_index_total < min_events:
                msg = (
                    f"MISP returned {events_index_total} event(s) for the sync window but "
                    f"EDGEGUARD_SYNC_MIN_EVENTS={min_events} requires at least {min_events}; "
                    "the run is reported as failed and nothing was processed (since="
                    f"{since.isoformat() if since else 'full'}, sector={sector or 'all'})"
                )
                logger.error(msg)
                self._last_sync_failure_reason = msg
                self.stats["min_events_shortfall"] = True
                self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
                record_collection_failure("misp_to_neo4j", msg)
                # Nothing was attempted: export 0 as the input total so the coverage-gap
                # invariant (``events_index_total == events_processed + events_failed``) holds
                # and ``EdgeGuardSyncCoverageGap`` does not fire on this deliberate abort. The
                # number of events found stays in ``stats["events_index_total"]`` for the summary.
                events_index_total = 0
                return False

            # 2026-12-19 (S1b, build spec S1-4.7): every curated package event is re-read in every run, in full and
            # after the feed events, so a claim whose subject a feed created since lands now. A windowed listing
            # (incremental or sector) adds the curated events it did not list; a full listing holds them all.
            if since is not None:
                events = list(events) + self._curated_events_not_listed(events)
                events_index_total = len(events)
                self.stats["events_index_total"] = events_index_total
                for ev in events:
                    if isinstance(ev, dict) and ev.get("id") is not None:
                        self._event_index_rows.setdefault(str(ev.get("id")), ev)

            if not events:
                logger.warning(
                    "No events to sync — MISP returned zero events for the window (since=%s, sector=%s). "
                    "The run is reported as successful because EDGEGUARD_SYNC_MIN_EVENTS is 0 (disabled); "
                    "set it to 1 or more to fail on an empty window.",
                    since.isoformat() if since else "full",
                    sector or "all",
                )
                self.stats["zero_events"] = True
                if self._settle_was_due:
                    # 2026-12-26: a run that ended before its settle left links and values this one has to carry on.
                    self._settle_link_tlp()
                self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
                if int(self.stats.get("link_tlp_errors", 0) or 0):
                    msg = "no event to sync, and the settle a former run left due failed (grep -F [LINK-TLP-FAILED])"
                    logger.error(msg)
                    self._last_sync_failure_reason = msg
                    record_collection_failure("misp_to_neo4j", msg)
                    return False
                record_collection_success("misp_to_neo4j")
                return True

            total_errors = 0
            total_parsed_items = 0

            # Throttle between event fetches — MISP needs time to free memory
            # after serving large events (e.g. 95K-attribute NVD event).
            try:
                event_fetch_throttle = float(os.environ.get("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "2.0"))
            except (ValueError, TypeError):
                event_fetch_throttle = 2.0

            # ── Fault tolerance: max attribute guard ──────────────────
            # Events with huge attribute counts (e.g. 95K NVD) can OOM-kill
            # the worker.  Skip them on first pass, retry at end if possible.
            try:
                max_event_attrs = int(os.environ.get("EDGEGUARD_MAX_EVENT_ATTRIBUTES", "50000"))
            except (ValueError, TypeError):
                max_event_attrs = 50000

            # ── Order: smallest first, curated packages last ─────────
            # Small events (MITRE, CISA) go before large ones (NVD, OTX) so critical data lands even if a large
            # event later fails. 2026-11-28: the events of curated packages go after every other event of the run,
            # its deferred large events and its retries included: a package's claims MATCH both ends and create
            # nothing, so on a full sync into an empty graph (smallest first) they found none of the nodes the
            # MITRE, NVD and OTX events create, and were never retried.
            ordinary: List[Dict] = []
            held_back: List[Dict] = []
            for event in events:
                (held_back if self._is_curated_package_event(event) else ordinary).append(event)
            sorted_events = sorted(ordinary, key=_event_sort_key)
            held_back.sort(key=_event_sort_key)
            if held_back:
                logger.info(
                    "[EVENT-ORDER] %d curated package event(s) (%s) are synced after the run's %d other event(s), "
                    "whose nodes their claims link",
                    len(held_back),
                    ", ".join(str(ev.get("id")) for ev in held_back),
                    len(sorted_events),
                )
            # ``events_index_total`` (set right after the fetch above) is the total input
            # size used by the coverage-gap alert to catch silently-skipped events (the
            # exact failure mode of the 2026-04-14 NVD regression).

            for group, group_held_back in ((sorted_events, False), (held_back, True)):
                if not group:
                    continue
                _conn_failures = getattr(self, "_consecutive_conn_failures", 0)
                if group_held_back and _conn_failures >= 3:
                    # Neo4j died during the other events: each held-back event is one failure, as in the loops.
                    logger.error(
                        "Skipping %s curated package event(s) — Neo4j connection failed (%s consecutive errors)",
                        len(group),
                        _conn_failures,
                    )
                    for _rem in group:
                        total_errors += 1
                        self.stats["events_failed"] += 1
                    continue
                ep, ee = self._sync_event_group(
                    group,
                    max_event_attrs=max_event_attrs,
                    event_fetch_throttle=event_fetch_throttle,
                    pace_first=group_held_back and bool(sorted_events),
                    held_back=group_held_back,
                )
                total_parsed_items += ep
                total_errors += ee

            # 2026-11-28: the report phase, after every event loop of both groups (each group's first pass, deferred
            # large events and retry pass) and before the sector labels: the report nodes of the records the events
            # listed, their links, and the reconcile of records deleted or gone (build spec PR4-4).
            report_mode = "listed" if sector else ("full" if since is None else "incremental")
            self._run_report_phase(report_mode)
            # 2026-12-24 (S4): what MISP no longer holds leaves the nodes' source edges, before the settle reads them.
            self._retract_records(report_mode)
            # 2026-11-29 (``link_tlp``): the settler, after the report phase and before the sector labels: each report
            # record's current level reaches the feed links that cite it (build spec L1-6).
            self._settle_link_tlp()
            self._count_curated_claims()

            logger.info(
                "Sync totals: %s parsed items across events",
                total_parsed_items,
            )

            # Apply secondary sector labels (:Finance, :Healthcare, etc.) to all
            # nodes that carry a non-'global' zone value. ``apply_sector_labels`` logs its own count
            # (2026-11-02: this line logged it a second time).
            self.neo4j.apply_sector_labels()

            # Print summary
            duration = (datetime.now(timezone.utc) - datetime.fromisoformat(self.stats["start_time"])).total_seconds()
            self.stats["end_time"] = datetime.now(timezone.utc).isoformat()

            if _METRICS_AVAILABLE:
                try:
                    record_pipeline_duration("misp_to_neo4j", duration)
                except Exception:
                    logger.debug("Metrics recording failed", exc_info=True)
                # Per-run event accounting is exported from the `finally`
                # block below so it fires on every exit path (happy path,
                # no-events early return, and unhandled exception) — not
                # only on success. Without that, the gauges retain stale
                # values from the previous run on crashes.

            # Update circuit breaker states in stats
            self.stats["circuit_breaker_states"] = {
                "misp": self.misp_circuit.state.name,
                "neo4j": self.neo4j_circuit.state.name,
            }

            logger.info("\n" + "=" * 60)
            logger.info("[OK] MISP → Neo4j Sync Complete")
            logger.info("=" * 60)
            logger.info(f"Duration: {duration:.2f} seconds")
            if self.stats.get("events_index_truncated"):
                logger.warning(
                    "MISP event index was cut at the page cap this run (EDGEGUARD_MISP_MAX_PAGES=%d × "
                    "EDGEGUARD_MISP_PAGE_SIZE=%d): events beyond the cap were not synced",
                    MISP_EVENTS_INDEX_MAX_PAGES,
                    MISP_EVENTS_INDEX_PAGE_SIZE,
                )
            logger.info(f"Events processed: {self.stats['events_processed']}")
            events_failed = self.stats.get("events_failed", 0)
            if events_failed:
                logger.warning(f"Events failed (skipped): {events_failed}")
            logger.info(f"Indicators synced: {self.stats['indicators_synced']}")
            logger.info(f"Vulnerabilities synced: {self.stats['vulnerabilities_synced']}")
            # 2026-11: CVE batches written one CVE at a time (``_count_cve_batch_fallback``); 0 when none fell back.
            cve_batch_fallbacks = int(self.stats.get("cve_batch_fallbacks", 0) or 0)
            (logger.warning if cve_batch_fallbacks else logger.info)(
                "CVE batches written one CVE at a time after a failed batched write: %d (%d CVEs; grep -F "
                "'[CVE-BATCH-FALLBACK]'; nothing lost, not counted as errors)",
                cve_batch_fallbacks,
                int(self.stats.get("cve_batch_fallback_cves", 0) or 0),
            )
            # 2026-11-28: CVE records the batch could not take (a code defect; ``_count_cve_unbatched``).
            cve_unbatched = int(self.stats.get("cve_unbatched_records", 0) or 0)
            if cve_unbatched:
                logger.warning(
                    "[CVE-UNBATCHED] %d CVE record(s) the batched write could not take were written one at a time "
                    "(first attribute: %s); a record the sync built should always batch",
                    cve_unbatched,
                    self.stats.get("cve_unbatched_first"),
                )
            # 2026-12-19 (S1b): the record inputs of the run (counts only; ``_count_record_inputs``, 0.2.4 bounds).
            self._log_record_inputs()
            # 2026-11-28: CVE source facts left out by a bound (never cut; ``cve_source_facts``), one line per run.
            cve_skips = self.stats.get("cve_source_values_skipped") or {}
            if cve_skips:
                first = self.stats.get("cve_source_values_skipped_first") or {}
                logger.info(
                    "[CVE-SOURCE-FACTS] values left out by a bound (field: count, first attribute): %s",
                    ", ".join(f"{field}: {cve_skips[field]} ({first.get(field)})" for field in sorted(cve_skips)),
                )
            # 2026-11-28: ATT&CK property values left out (``platform:None``, bounds), one line per run.
            attack_skips = self.stats.get("attack_property_values_skipped") or {}
            if attack_skips:
                first = self.stats.get("attack_property_values_skipped_first") or {}
                logger.info(
                    "[ATTACK-PROPERTIES] values left out (field: count, first attribute): %s",
                    ", ".join(f"{field}: {attack_skips[field]} ({first.get(field)})" for field in sorted(attack_skips)),
                )
            logger.info(f"Malware synced: {self.stats['malware_synced']}")
            logger.info(f"Actors synced: {self.stats['actors_synced']}")
            logger.info(f"Techniques synced: {self.stats['techniques_synced']}")
            # 2026-11-28: the report records of the run (``_run_report_phase``).
            report_warn, report_line = self._report_summary_line()
            (logger.warning if report_warn else logger.info)(report_line)
            for extra_line in self._report_summary_extra_lines():
                logger.warning(extra_line)
            for link_warn, link_line in self._report_link_summary_lines():
                (logger.warning if link_warn else logger.info)(link_line)
            curated_attached = int(self.stats.get("curated_claims_attached", 0) or 0)
            curated_unattached = int(self.stats.get("curated_claims_unattached", 0) or 0)
            if curated_attached or curated_unattached:
                logger.info(
                    "Curated package claims: %d attached, %d not attached (subject or object not in the graph; "
                    "grep -F '[CURATED]' for the missing ends)",
                    curated_attached,
                    curated_unattached,
                )
            curated_not_held_back = int(self.stats.get("curated_claims_not_held_back", 0) or 0)
            if curated_not_held_back:
                logger.warning(
                    "Curated package claims of events not held back to the end of the run: %d, %d of them of a subject "
                    "not in the graph (an event's listing row named no registered curated source tag; grep -F "
                    "'[CURATED-ORDER]')",
                    curated_not_held_back,
                    int(self.stats.get("curated_claims_not_held_back_unattached", 0) or 0),
                )
            logger.info(f"Errors: {total_errors}")
            items_unroutable = int(self.stats.get("items_unroutable", 0) or 0)
            if items_unroutable:
                logger.warning(
                    "Items not synced because no merge path accepted them: %d "
                    "(grep -F '[ITEM-UNROUTABLE]'; counted neither as success nor as error)",
                    items_unroutable,
                )
            # 2026-11-28: list-source values of TF_META not lifted into the graph (``_flush_feed_fact_drops``).
            feed_fact_drops = self.stats.get("feed_facts_dropped") or {}
            feed_fact_values = (
                sum(int(v or 0) for v in feed_fact_drops.values()) if isinstance(feed_fact_drops, dict) else 0
            )
            if feed_fact_values:
                logger.warning(
                    "List-source values not lifted into the graph: %d (%s; grep -F '[FEED-FACT]'; "
                    "MISP keeps them; not counted as errors)",
                    feed_fact_values,
                    ", ".join(f"{k} ×{v}" for k, v in sorted(feed_fact_drops.items())[:10]),
                )
            # 2026-10-20: ATT&CK values with no valid ATT&CK id (``_skip_unreadable_attack_value``).
            attack_values_skipped = int(self.stats.get("attack_values_skipped", 0) or 0)
            if attack_values_skipped:
                logger.warning(
                    "ATT&CK values skipped because they hold no valid ATT&CK id: %d (grep -F '[ATTACK-VALUE]'; "
                    "a MISP Import Regexp rule may have rewritten them; not counted as errors)",
                    attack_values_skipped,
                )
            # 2026-10: paged events with fewer attribute rows than the MISP index lists
            # (``fetch_event_details_paged``).
            events_paged_incomplete = int(self.stats.get("events_paged_incomplete", 0) or 0)
            if events_paged_incomplete:
                logger.warning(
                    "Events fetched in pages with fewer attributes than the MISP index lists: %d "
                    "(grep -F '[PAGED-FETCH-INCOMPLETE]'; the rows received were synced; not counted as errors)",
                    events_paged_incomplete,
                )
            # PR-N28: surface placeholder rejections separately so operators
            # can distinguish "graph corrupted by adversarial input" from
            # "PR-N10 working as intended" at-a-glance. Already counted by
            # ``edgeguard_merge_reject_placeholder_total`` (Prometheus) +
            # alerted by ``EdgeGuardMergeRejectPlaceholderSpike``; this is
            # the inline grep-friendly version.
            placeholder_rejections = int(self.stats.get("placeholder_rejections", 0))
            if placeholder_rejections > 0:
                logger.info(
                    "Placeholder-name rejections (PR-N10 defensive, NOT errors): %d "
                    "— grep -F '[MERGE-PLACEHOLDER-REJECTED]' for per-entity detail. "
                    "These do NOT fail the sync.",
                    placeholder_rejections,
                )
            logger.info(
                f"Circuit Breaker States: MISP={self.misp_circuit.state.name}, Neo4j={self.neo4j_circuit.state.name}"
            )

            # Verdict: every skipped or failed unit of work (events that could not be
            # fetched or processed, items whose merge failed, relationship rows dropped
            # by permanent batch failures) marks the run as failed. Success is recorded
            # only when nothing was lost. 2026-10: an event listing cut at the page cap lost the
            # events beyond it, so it fails the run too (the DAG then keeps its cursor).
            index_truncated = bool(self.stats.get("events_index_truncated"))
            # 2026-11-28: failed report steps fail the run too (``report_errors``; never part of total_errors).
            report_errors = int(self.stats.get("report_errors", 0) or 0)
            # 2026-11-29: a failed step of the feed-link levels fails the run too (``link_tlp_errors``), so
            # ``last_sync`` does not move past a level change that did not reach the links.
            link_tlp_errors = int(self.stats.get("link_tlp_errors", 0) or 0)
            # 2026-12-23: curated facts that were not written fail the run too (``curated_facts_failed``).
            curated_facts_failed = int(self.stats.get("curated_facts_failed", 0) or 0)
            # 2026-12-24 (S4): so do entries MISP no longer holds that are still in the graph.
            retraction_errors = int(self.stats.get("record_retraction_errors", 0) or 0)
            run_ok = (
                total_errors == 0
                and not index_truncated
                and report_errors == 0
                and link_tlp_errors == 0
                and curated_facts_failed == 0
                and retraction_errors == 0
            )
            if run_ok:
                record_collection_success("misp_to_neo4j")
            else:
                reasons = []
                if index_truncated:
                    reasons.append(
                        f"the MISP event index stopped at the page cap (EDGEGUARD_MISP_MAX_PAGES="
                        f"{MISP_EVENTS_INDEX_MAX_PAGES} x EDGEGUARD_MISP_PAGE_SIZE={MISP_EVENTS_INDEX_PAGE_SIZE}): "
                        "events beyond the cap were not synced"
                    )
                events_unfetchable = int(self.stats.get("events_unfetchable", 0) or 0)
                if events_unfetchable:
                    reasons.append(
                        f"{events_unfetchable} event(s) could not be fetched from MISP after retries "
                        "(details request failed; nothing of them was processed)"
                    )
                if events_failed - events_unfetchable > 0:
                    reasons.append(
                        f"{events_failed - events_unfetchable} event(s) failed or were skipped after retries"
                    )
                # Every failed event (unfetchable ones included) counts once in total_errors; the
                # merge/load text applies only to errors from sync_to_neo4j itself. 2026-10: only the
                # unfetchable events were subtracted, so retry-exhausted, bailed-out and id-less events
                # were also reported as merge/load errors.
                merge_errors = max(0, total_errors - events_failed)
                if merge_errors:
                    # PR-N19 Fix #3: point operators at the [MERGE-RETURNED-FALSE]
                    # grep token so the "N errors" summary is traceable to specific
                    # entities. Pre-PR-N19 the message said "see logs above" but no
                    # per-entity log actually existed for return-False cases —
                    # only for thrown exceptions.
                    reasons.append(
                        f"sync_to_neo4j reported {merge_errors} merge/load error(s); "
                        "grep -F -e '[MERGE-RETURNED-FALSE]' -e '[MERGE-REJECT]' in the logs above for "
                        "per-entity detail (CVE id / Malware name / Actor name / MITRE id)"
                    )
                if report_errors:
                    reasons.append(
                        f"{report_errors} report record step(s) failed (listing, org, node states, node row, node "
                        "write, restrict, links, reconcile, phase; deletion refused; systematic organisation mismatch; "
                        "grep -F [REPORT-SYNC-FAILED] / [REPORT-SYNC-RECONCILE-REFUSED] / [REPORT-BINDING-ORG])"
                    )
                if link_tlp_errors:
                    reasons.append(f"{link_tlp_errors} feed-link level step(s) failed (grep -F [LINK-TLP-FAILED])")
                if curated_facts_failed:
                    reasons.append(
                        f"the facts of {curated_facts_failed} curated attribute(s) were not written "
                        "(grep -F -e '[CURATED-FACTS]' -e '[BATCH-PERMANENT-FAILURE]')"
                    )
                if retraction_errors:
                    reasons.append(
                        "what MISP no longer holds was not taken off the graph "
                        "(grep -F -e '[RECORD-RETRACT-REFUSED]' -e '[RECORD-RETRACT-FAILED]')"
                    )
                self._last_sync_failure_reason = "; ".join(reasons)
                record_collection_failure("misp_to_neo4j", self._last_sync_failure_reason)

            return run_ok

        except Exception as e:
            self._last_sync_failure_reason = f"{type(e).__name__}: {e}"
            logger.error(f"[ERR] Sync failed with error: {type(e).__name__}: {e}")
            self.stats["end_time"] = datetime.now(timezone.utc).isoformat()
            record_collection_failure("misp_to_neo4j", str(e))

            # Record failure in circuit breakers
            self.misp_circuit.record_failure()
            self.neo4j_circuit.record_failure()

            return False

        finally:
            # Reset per-run accounting gauges on every exit path (happy,
            # no-events early return, unhandled exception). Without this,
            # a run that crashes before the happy-path metrics block would
            # leave the previous run's values in Prometheus, causing
            # `EdgeGuardSyncEventsFailed` to keep firing after a clean
            # rerun or masking a crashing sync entirely.
            if _METRICS_AVAILABLE:
                try:
                    record_sync_event_accounting(
                        events_index_total=int(locals().get("events_index_total", 0) or 0),
                        events_processed=int(self.stats.get("events_processed", 0) or 0),
                        events_failed=int(self.stats.get("events_failed", 0) or 0),
                        # Read by EdgeGuardSyncPagedFetchIncomplete: the run stays green for these events.
                        events_paged_incomplete=int(self.stats.get("events_paged_incomplete", 0) or 0),
                        events_untrusted_creator=int(self.stats.get("events_untrusted_creator", 0) or 0),
                    )
                except Exception:
                    logger.debug("Sync event accounting export failed", exc_info=True)
            # 2026-11-28: the report counters of the run, 0 for every pair the run did not reach.
            self._export_report_metrics()
            if self.neo4j:
                self.neo4j.close()

    def get_stats(self) -> Dict[str, Any]:
        """Get sync statistics."""
        stats = self.stats.copy()
        stats["circuit_breaker_states"] = {"misp": self.misp_circuit.state.name, "neo4j": self.neo4j_circuit.state.name}
        if self._last_sync_failure_reason:
            stats["last_failure_reason"] = self._last_sync_failure_reason
        return stats


def main(argv: Optional[List[str]] = None) -> int:
    """The sync started by hand. An incremental run knows the event tag digests the scheduled sync saved, so an event
    whose own tags changed is read in full here too (2026-12-24). Without saved digests it writes the changed attributes
    only: it saves none itself, so every event would be read in full each time."""
    parser = argparse.ArgumentParser(description="Sync MISP to Neo4j")
    parser.add_argument("--full", "-f", action="store_true", help="Full sync (all events), default is incremental")
    parser.add_argument(
        "--sector",
        "-s",
        type=str,
        choices=list(SECTOR_TIME_RANGES.keys()),
        help="Sector to sync (applies sector-specific time ranges)",
    )
    args = parser.parse_args(argv)

    sync = MISPToNeo4jSync()
    sync.sync_state_file = sync_state.state_file_path()
    if not args.full:
        sync.known_event_tags = sync_state.event_tags(sync.sync_state_file) or None
    return 0 if sync.run(incremental=not args.full, sector=args.sector) else 1


if __name__ == "__main__":
    sys.exit(main())
