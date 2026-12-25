"""Report records: one MISP Event Report per source record (schema ``edgeguard.report.v1``).

A *report record* holds what one source record says, as the source says it: an AlienVault OTX pulse
(graph label ``ThreatReport``) or a CISA ICS CSAF advisory (graph label ``VulnerabilityAdvisory``). MISP
keeps one Event Report per record in the source's day event (``MISPWriter.push_reports``); the
MISP → Neo4j sync reads it back into report nodes (``report_nodes``). This module is the shared, network-free part:

* the record schema v1 and its normalisation (``build_record``, ``otx_pulse_record``): types, caps on list
  sizes and string lengths, characters MISP cannot store removed, lists de-duplicated and sorted, the
  indicator list capped at ``EDGEGUARD_REPORT_MAX_INDICATORS`` in (type, value) order with the exact
  total kept in ``indicator_count``; the items of an OTX pulse's lists as the record keeps them, in the
  pulse's order (``otx_pulse_list``), which the OTX collector copies onto the pulse's items;
* the digest (``compute_digest``): SHA-256 of the canonical JSON of the normalised source facts. Derived
  judgements (zones, canonical actors, country codes) are not in the record; the sync derives them, so a
  change of the derivation rules never changes a digest or rewrites MISP;
* the Event Report content (``render_content`` / ``parse_content``): the description in a code fence
  longer than any backtick run it holds, then the sentinel line ``<!-- edgeguard:report-meta v1 -->``
  and exactly one fenced JSON block (the *meta block*: every field but the description, the digest and
  a self-digest) to the end of the content;
* the report uuid (``report_uuid``): ``node_identity.compute_node_uuid(label, {"record_ref": ...})``, so
  the MISP report uuid, the graph node uuid and the STIX ``report--<uuid>`` id are one value;
* the MISP-side values of a report: its name (``report_name``), distribution (``report_distribution``),
  tags (``report_tags``), the TLP that gates it (``gating_tlp``) and the event names it may live in
  (``report_event_info_pattern``);
* the ``report_pending`` list (``note_report_push``, ``update_report_pending``): per source, the records
  whose push failed, kept in the collector's incremental state on baselines and scheduled runs until a
  push settles them or they are given up (``EDGEGUARD_REPORT_PENDING_MAX_DAYS``, ``[REPORT-GAVE-UP]``); beside it the
  ``report_not_in_misp`` list (``NOT_IN_MISP_STATE_KEY``): the records MISP will not hold (given up, in a foreign
  event, deleted in MISP, failing for good), which the graph's checks exclude from the records items cite;
* what the sync reads back (2026-11-28): the rows of an event's reports as MISP answers them
  (``report_rows``: the event view's flat ``EventReport`` list or the ``/eventReports/index`` answer), whether a
  row is soft-deleted (``report_deleted_state``, three-valued), the writer's organisation in a
  ``/users/view/me`` answer (``org_of_user_answer``), the binding of a row to the event it was listed in
  (``classify_report``: a record is accepted only when its uuid, event, block, event name, creator organisation
  and record uuid agree) and the TLP the graph gates it at (``sync_gating_tlp``: the record's level, tightened by
  ``tlp:`` tags on the event and on the report);
* the OTX pulse text an indicator may carry (``PULSE_COPY_KEYS``, ``OTX_COPY_TEXT_KEYS``,
  ``pulse_copies_allowed``): only a white, clear or green pulse's.

docs/MISP_SOURCES.md, "Report records (Event Reports)", describes the format and the writer's flow.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

logger = logging.getLogger(__name__)

SCHEMA = "edgeguard.report.v1"
SENTINEL = "<!-- edgeguard:report-meta v1 -->"
# The heading between the description and the sentinel line, for a reader of the report in MISP's UI.
META_HEADING = "## EdgeGuard record"

SOURCE_OTX = "alienvault_otx"
SOURCE_CISA_ICS = "cisa_ics"
# The graph label of each source's records.
REPORT_LABELS: Dict[str, str] = {SOURCE_OTX: "ThreatReport", SOURCE_CISA_ICS: "VulnerabilityAdvisory"}
REPORT_SOURCES: Tuple[str, ...] = tuple(REPORT_LABELS)
# The key of each source's collector in the incremental state (``baseline_checkpoint``): the
# ``report_pending`` list lives beside that collector's cursor.
_STATE_SOURCES: Dict[str, str] = {SOURCE_OTX: "otx", SOURCE_CISA_ICS: "cisa_ics"}

# TLP levels a record can state (MISP's ``tlp`` taxonomy, TLP 1.0 and 2.0) and those a report is
# restricted at: an amber or red record gets MISP distribution 0 ("Your organisation only"; the events
# have distribution 1, which every organisation on the MISP reads), and a record that states no known
# level counts as amber.
TLP_LEVELS: Tuple[str, ...] = ("white", "clear", "green", "amber", "amber+strict", "red")
RESTRICTED_TLP = frozenset({"amber", "amber+strict", "red"})
# The levels whose text may be shown: in the graph, on an indicator's copy of a pulse, in an API answer.
PUBLIC_TLP = frozenset({"white", "clear", "green"})
UNKNOWN_TLP_GATES_AS = "amber"
# The order of the levels (``neo4j_client._tlp_rank_case``): white and clear 1, green 2, amber 3, amber+strict 4,
# red 5.
TLP_RANK: Dict[str, int] = {"white": 1, "clear": 1, "green": 2, "amber": 3, "amber+strict": 4, "red": 5}
DISTRIBUTION_INHERIT_EVENT = 5
DISTRIBUTION_OWN_ORGANISATION = 0

# MISP stores ``EventReport.name`` in varchar(255), counted in characters; 256 answered HTTP 500 on
# MISP 2.5.50 with strict SQL (live check L8, 2026-11-07).
REPORT_NAME_MAX_CHARS = 255
# Suffix of the companion event that takes new records when the day event is above the writer's split
# limit (``EDGEGUARD_MISP_EVENT_SPLIT_ABOVE``): ``EdgeGuard-<source>-<date>-reports``.
REPORT_EVENT_SUFFIX = "-reports"

# The hard bound of the indicator list (``EDGEGUARD_REPORT_MAX_INDICATORS`` is clamped to it). A reader
# accepts any list up to it, so a record written under a larger setting still reads.
INDICATORS_HARD_MAX = 20000

# Safety caps of the meta block. They bound what one record can put into MISP and sit well above the real
# records: an OTX description is at most 1,024 characters at the source; the 1,389 CISA ICS advisories of
# 2024-2026 (read 2026-11-07) give at most 85 distinct remediations and 644 affected products for one CVE
# (ICSA-26-113-03, ICSA-24-235-03), 497 products and 486 CVEs for one advisory (ICSA-24-193-05,
# ICSA-25-226-07), a vulnerability summary of 3,998 characters as the record holds it (4,102 with the source's
# CRLF line ends), a product name of 219 characters and a record of about 940 KB (ICSA-26-295-11). A list
# item longer than its cap is left out, never cut (a cut name or URL would be another value); a text longer
# than its cap is cut at a word end; a list longer than its item cap keeps its first items in sort order, and
# ``list_cuts`` names such a list so the caller can log it. The graph's own caps (summary 500, title 255, ...)
# are applied by the sync.
DESCRIPTION_MAX_CHARS = 1_000_000
TITLE_MAX_CHARS = 2000
URL_MAX_CHARS = 2048
NAME_MAX_CHARS = 200
_ID_MAX_CHARS = 200
_ATTACK_ID_MAX_CHARS = 32
_INDICATOR_TYPE_MAX_CHARS = 64
# What MISP's ``value1`` column (TEXT, 65,535 bytes) can hold. Which values a record names is the collector's
# choice: the ones it sends (``EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES``). A reader accepts any of them, so a record
# written under a larger setting still reads (2026-12-25; it was 4,096, the setting's default).
_INDICATOR_VALUE_MAX_CHARS = 65535
_CVE_SUMMARY_MAX_CHARS = 20000
_REMEDIATION_CATEGORY_MAX_CHARS = 64
_REMEDIATION_DETAILS_MAX_CHARS = 8000
_PRODUCT_MAX_CHARS = 300
_CWE_NAME_MAX_CHARS = 300
_MAX_CWES = 20
_MAX_REMEDIATIONS = 500
_MAX_AFFECTED_PRODUCTS = 5000
_MAX_VULNERABILITIES = 1000
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_ID_RE = re.compile(r"^CWE-\d+$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


# --------------------------------------------------------------------------- #
# Field schema
# --------------------------------------------------------------------------- #
#
# Each field: (kind, options). Kinds: "id" (required record id), "text" (one line, cut at a word end),
# "block" (multi-line text, cut at a word end), "url" (left out above its cap), "iso" (ISO 8601 in UTC),
# "int" (whole number >= 0), "tlp" (a known level), "texts" (list of one-line texts), "urls", "cves",
# "pairs" (indicator pairs), "count" (indicator_count) and "vulns" (CISA ICS per-CVE entries). A scalar the
# source does not give is None (the description ""), a list the source does not give is empty.
_COMMON_FIELDS: Tuple[Tuple[str, str, Dict[str, int]], ...] = (
    ("record_id", "id", {"max_chars": _ID_MAX_CHARS}),
    ("url", "url", {"max_chars": URL_MAX_CHARS}),
    ("title", "text", {"max_chars": TITLE_MAX_CHARS}),
    ("description", "block", {"max_chars": DESCRIPTION_MAX_CHARS}),
    ("published", "iso", {}),
    ("last_modified", "iso", {}),
    ("revision", "int", {}),
    ("tlp", "tlp", {}),
)

_SOURCE_FIELDS: Dict[str, Tuple[Tuple[str, str, Dict[str, int]], ...]] = {
    # An OTX pulse as the subscribed list (``tlp``) and the answer by id (``TLP``) give it. ``author`` is
    # ``author_name``; ``tags`` and ``references`` keep OTX's names (the sync stores them as
    # ``report_tags`` and ``reference_urls``); ``cve_ids`` are the values of the pulse's CVE indicators.
    SOURCE_OTX: (
        ("author", "text", {"max_chars": NAME_MAX_CHARS}),
        ("industries", "texts", {"max_items": 200, "max_chars": NAME_MAX_CHARS}),
        ("targeted_countries", "texts", {"max_items": 300, "max_chars": NAME_MAX_CHARS}),
        ("tags", "texts", {"max_items": 500, "max_chars": NAME_MAX_CHARS}),
        ("references", "urls", {"max_items": 500, "max_chars": URL_MAX_CHARS}),
        ("adversary", "text", {"max_chars": 500}),
        ("malware_families", "texts", {"max_items": 500, "max_chars": NAME_MAX_CHARS}),
        ("attack_ids", "texts", {"max_items": 1000, "max_chars": _ATTACK_ID_MAX_CHARS}),
        ("cve_ids", "cves", {"max_items": 5000}),
        ("indicators", "pairs", {}),
        ("indicator_count", "count", {}),
    ),
    # A CISA ICS CSAF advisory (``cisa_ics_collector.parse_advisory_record``). ``kind`` is ICSA or ICSMA;
    # ``revision`` is the number of ``tracking.revision_history`` entries and ``version`` is ``tracking.version``
    # as given (a whole number, or a version such as ``1.0.1``: 72 of the 1,389 advisories of 2024-2026 read on
    # 2026-11-07, where the whole numbers always equalled the count); ``deployment_sectors`` and
    # ``deployment_countries`` are the names the document notes list, ``vendor_headquarters`` the text of its
    # note(s); ``vulnerabilities`` holds one entry per CVE.
    SOURCE_CISA_ICS: (
        ("publisher", "text", {"max_chars": NAME_MAX_CHARS}),
        ("kind", "text", {"max_chars": 16}),
        ("csaf_url", "url", {"max_chars": URL_MAX_CHARS}),
        ("vendors", "texts", {"max_items": 100, "max_chars": NAME_MAX_CHARS}),
        ("products", "texts", {"max_items": 2000, "max_chars": _PRODUCT_MAX_CHARS}),
        ("deployment_sectors", "texts", {"max_items": 100, "max_chars": NAME_MAX_CHARS}),
        ("deployment_countries", "texts", {"max_items": 300, "max_chars": NAME_MAX_CHARS}),
        ("vendor_headquarters", "text", {"max_chars": NAME_MAX_CHARS}),
        ("cve_ids", "cves", {"max_items": 5000}),
        ("version", "text", {"max_chars": 32}),
        ("vulnerabilities", "vulns", {}),
    ),
}

# Keys of a record that are not source fields: the schema name, the source, the record reference and the
# digest. The meta block adds ``self_digest``.
_IDENTITY_KEYS = ("schema", "source", "record_ref")
_DERIVED_KEYS = ("digest",)


def record_fields(source: str) -> Tuple[str, ...]:
    """The source fields of a *source* record, in their order (``ValueError`` for another source)."""
    return tuple(name for name, _kind, _opts in _fields_of(source))


def _fields_of(source: str) -> Tuple[Tuple[str, str, Dict[str, int]], ...]:
    if source not in _SOURCE_FIELDS:
        raise ValueError(f"no report records for source {source!r} (known: {', '.join(REPORT_SOURCES)})")
    return _COMMON_FIELDS + _SOURCE_FIELDS[source]


def report_label(source: str) -> str:
    """The graph label of *source*'s records (``ValueError`` for another source)."""
    if source not in REPORT_LABELS:
        raise ValueError(f"no report records for source {source!r} (known: {', '.join(REPORT_SOURCES)})")
    return REPORT_LABELS[source]


def format_record_ref(source: str, record_id: str) -> str:
    """``"<source>:<record id>"``: the exact ``source_refs`` string of the record (``source_registry.format_source_ref``)."""
    from source_registry import format_source_ref

    ref = format_source_ref(source, record_id)
    if not ref:
        raise ValueError(f"record of {source!r} without a record id")
    return ref


# --------------------------------------------------------------------------- #
# Value normalisation
# --------------------------------------------------------------------------- #


def strip_unstorable(text: str) -> str:
    """*text* without the characters MISP cannot store or JSON cannot carry: those outside the Basic
    Multilingual Plane (4-byte UTF-8, as ``misp_writer._strip_non_bmp`` drops them; a utf8mb3 column
    fails or cuts at them), lone surrogates and NUL."""
    return "".join(ch for ch in text if ord(ch) <= 0xFFFF and not 0xD800 <= ord(ch) <= 0xDFFF and ch != "\x00")


def _line_text(value: Any) -> str:
    """A one-line text: unstorable characters removed, control and line-separator characters as spaces,
    runs of whitespace as one space, trimmed; ``""`` for a value that is not a string."""
    if not isinstance(value, str):
        return ""
    text = strip_unstorable(value)
    text = "".join(" " if unicodedata.category(ch) in ("Cc", "Zl", "Zp") else ch for ch in text)
    return " ".join(text.split())


def _block_text(value: Any) -> str:
    """A multi-line text: unstorable characters removed, line ends as ``\\n``, control characters other
    than ``\\n`` and ``\\t`` removed, trimmed; ``""`` for a value that is not a string."""
    if not isinstance(value, str):
        return ""
    text = strip_unstorable(value).replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch) != "Cc")
    return text.strip()


def cut_at_word_end(text: str, max_chars: int) -> str:
    """*text* when it has at most *max_chars* characters, otherwise its longest start of at most
    *max_chars* characters that ends at a word end (before whitespace), trailing whitespace removed; a
    first word longer than *max_chars* is cut at *max_chars*. Never appends an ellipsis."""
    if len(text) <= max_chars:
        return text
    if text[max_chars].isspace():
        return text[:max_chars].rstrip()
    head = text[:max_chars]
    cut = max((head.rfind(ch) for ch in (" ", "\n", "\t")), default=-1)
    return head[:cut].rstrip() if cut > 0 and head[:cut].strip() else head


def _iso(value: Any) -> Optional[str]:
    """An ISO 8601 date-time as UTC ``isoformat`` (a value without a zone is UTC), or None."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw[-1] in "Zz":
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc).isoformat()
    except (OverflowError, ValueError):  # a date at the end of the calendar whose zone puts it past year 9999
        return None


def iso_datetime(value: Any) -> Optional[datetime]:
    """*value* (ISO 8601, a value without a zone is UTC) as an aware UTC datetime, or None."""
    text = _iso(value)
    return datetime.fromisoformat(text) if text else None


def _int(value: Any) -> Optional[int]:
    """A whole number >= 0 (an int, or a string of digits), or None. A bool is no number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def tlp_level(value: Any) -> Optional[str]:
    """The TLP level *value* names (case and a ``tlp:`` prefix ignored), or None for no known level."""
    if not isinstance(value, str):
        return None
    level = value.strip().lower()
    if level.startswith("tlp:"):
        level = level[4:].strip()
    return level if level in TLP_LEVELS else None


def _url(value: Any, max_chars: int) -> Optional[str]:
    text = _line_text(value)
    if not text or len(text) > max_chars:
        return None
    return text


def _list_text(value: Any, max_chars: int) -> Optional[str]:
    """One item of a list of texts as a record keeps it: its one-line text (``_line_text``), or None when that is
    empty (a blank or whitespace-only string, a value that is not a string) or longer than *max_chars*."""
    text = _line_text(value)
    return text if text and len(text) <= max_chars else None


def _texts(values: Any, max_items: int, max_chars: int) -> List[str]:
    """One-line texts, empty ones and those longer than *max_chars* left out, de-duplicated, sorted, the
    first *max_items*."""
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    kept = {text for text in (_list_text(v, max_chars) for v in values) if text}
    return sorted(kept)[:max_items]


def _urls(values: Any, max_items: int, max_chars: int) -> List[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    kept = {url for url in (_url(v, max_chars) for v in values) if url}
    return sorted(kept)[:max_items]


def _cve(value: Any) -> Optional[str]:
    text = _line_text(value).upper()
    return text if _CVE_ID_RE.match(text) else None


def _cves(values: Any, max_items: int) -> List[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    return sorted({cve for cve in (_cve(v) for v in values) if cve})[:max_items]


def _pairs(values: Any) -> List[List[str]]:
    """Distinct ``[misp_type, value]`` pairs in (type, value) order. A pair whose value is empty, holds a
    character MISP cannot store (the writer never stores such a value) or is longer than an attribute's value
    can be is left out; type and value are trimmed and otherwise kept as given."""
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    kept = set()
    for pair in values:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            continue
        attr_type, value = pair
        if not isinstance(attr_type, str) or not isinstance(value, str):
            continue
        attr_type, value = _line_text(attr_type), value.strip()
        if not attr_type or len(attr_type) > _INDICATOR_TYPE_MAX_CHARS:
            continue
        if not value or len(value) > _INDICATOR_VALUE_MAX_CHARS or strip_unstorable(value) != value:
            continue
        kept.add((attr_type, value))
    return [list(pair) for pair in sorted(kept)]


def _remediations(values: Any, max_items: Optional[int] = None) -> List[Dict[str, str]]:
    """Remediation entries ``{"category", "details"}``, one per distinct pair, sorted, the first *max_items*
    (default ``_MAX_REMEDIATIONS``)."""
    if not isinstance(values, (list, tuple)):
        return []
    kept = {}
    for entry in values:
        if not isinstance(entry, Mapping):
            continue
        category = _line_text(entry.get("category"))
        if not category or len(category) > _REMEDIATION_CATEGORY_MAX_CHARS:
            continue
        details = cut_at_word_end(_block_text(entry.get("details")), _REMEDIATION_DETAILS_MAX_CHARS)
        kept[(category, details)] = {"category": category, "details": details}
    return [kept[key] for key in sorted(kept)][: _MAX_REMEDIATIONS if max_items is None else max_items]


def _cwes(values: Any, max_items: Optional[int] = None) -> List[Dict[str, Optional[str]]]:
    """CWE entries ``{"id": "CWE-<n>", "name": <the advisory's name or None>}``: an entry without a valid id is
    left out, a name longer than 300 characters is None; one entry per id (of several names, the first in sort
    order, so the order given does not matter), sorted by id number, the first *max_items* (default 20)."""
    if not isinstance(values, (list, tuple)):
        return []
    kept: Dict[str, Optional[str]] = {}
    for entry in values:
        if not isinstance(entry, Mapping):
            continue
        cwe_id = _line_text(entry.get("id")).upper()
        if not _CWE_ID_RE.match(cwe_id):
            continue
        name = _line_text(entry.get("name"))
        name_or_none = name if name and len(name) <= _CWE_NAME_MAX_CHARS else None
        given = kept.get(cwe_id)
        if cwe_id not in kept or (name_or_none is not None and (given is None or name_or_none < given)):
            kept[cwe_id] = name_or_none
    ordered = sorted(kept, key=lambda c: (int(c[4:]), c))
    return [{"id": cwe_id, "name": kept[cwe_id]} for cwe_id in ordered][: _MAX_CWES if max_items is None else max_items]


_VULN_KEYS = ("cve_id", "summary", "remediations", "affected_products", "cwes")


def _vulns(values: Any, max_items: Optional[int] = None) -> List[Dict[str, Any]]:
    """CISA ICS per-CVE entries: ``cve_id``, the vulnerability's ``summary`` note, its ``remediations``
    (CSAF ``category`` and ``details``), its ``affected_products`` and its ``cwes`` (``id`` and ``name``,
    ``_cwes``); an entry without a valid CVE id is left out, an entry with another key raises ``ValueError``;
    sorted by CVE id (then by content), the first *max_items* (default 1,000)."""
    if not isinstance(values, (list, tuple)):
        return []
    kept: Dict[str, Dict[str, Any]] = {}
    for entry in values:
        if not isinstance(entry, Mapping):
            continue
        unknown = set(entry) - set(_VULN_KEYS)
        if unknown:
            raise ValueError(f"unknown keys in a vulnerability entry: {sorted(unknown)}")
        cve = _cve(entry.get("cve_id"))
        if not cve:
            continue
        clean = {
            "cve_id": cve,
            "summary": cut_at_word_end(_block_text(entry.get("summary")), _CVE_SUMMARY_MAX_CHARS),
            "remediations": _remediations(entry.get("remediations")),
            "affected_products": _texts(entry.get("affected_products"), _MAX_AFFECTED_PRODUCTS, _PRODUCT_MAX_CHARS),
            "cwes": _cwes(entry.get("cwes")),
        }
        kept[_canonical_json(clean)] = clean
    ordered = [kept[key] for key in sorted(kept, key=lambda k: (kept[k]["cve_id"], k))]
    return ordered[: _MAX_VULNERABILITIES if max_items is None else max_items]


def _normalise_value(kind: str, value: Any, opts: Dict[str, int], max_indicators: int) -> Any:
    if kind == "id":
        text = _line_text(value)
        if len(text) > opts["max_chars"]:
            raise ValueError(f"record id longer than {opts['max_chars']} characters")
        return text
    if kind == "text":
        return cut_at_word_end(_line_text(value), opts["max_chars"]) or None
    if kind == "block":
        return cut_at_word_end(_block_text(value), opts["max_chars"])
    if kind == "url":
        return _url(value, opts["max_chars"])
    if kind == "iso":
        return _iso(value)
    if kind == "int":
        return _int(value)
    if kind == "tlp":
        return tlp_level(value)
    if kind == "texts":
        return _texts(value, opts["max_items"], opts["max_chars"])
    if kind == "urls":
        return _urls(value, opts["max_items"], opts["max_chars"])
    if kind == "cves":
        return _cves(value, opts["max_items"])
    if kind == "pairs":
        return _pairs(value)[:max_indicators]
    if kind == "vulns":
        return _vulns(value)
    raise AssertionError(f"unknown field kind {kind!r}")  # pragma: no cover - the schema is fixed


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def content_sha256(content: str) -> str:
    """SHA-256 (hex) of an Event Report content as MISP stores it (UTF-8)."""
    return _sha256(content)


def max_indicators_setting() -> int:
    """``EDGEGUARD_REPORT_MAX_INDICATORS`` (``config.report_max_indicators``), at most ``INDICATORS_HARD_MAX``."""
    from config import report_max_indicators

    return max(0, min(INDICATORS_HARD_MAX, report_max_indicators()))


def build_record(source: str, fields: Mapping[str, Any], *, max_indicators: Optional[int] = None) -> Dict[str, Any]:
    """The normalised record of *source* (``alienvault_otx`` or ``cisa_ics``) from *fields*.

    *fields* holds the source fields (``record_fields(source)``); a missing field is empty (None, ``""``
    or ``[]``), an unknown one raises ``ValueError``. ``schema``, ``source``, ``record_ref`` and ``digest``
    may be present (a record given again): the first three must match, the digest is computed anew.
    ``record_id`` is required. Values are normalised as the module docstring says; the indicator list
    keeps the first *max_indicators* pairs (default ``EDGEGUARD_REPORT_MAX_INDICATORS``) in (type, value)
    order, and ``indicator_count`` is the number given, at least the number of distinct pairs before the
    cap. The result has every field of the source, ``schema``, ``source``, ``record_ref`` and ``digest``.
    """
    return _normalise(source, fields, max_indicators=max_indicators)


def _normalise(source: str, fields: Mapping[str, Any], *, max_indicators: Optional[int]) -> Dict[str, Any]:
    spec = _fields_of(source)
    if not isinstance(fields, Mapping):
        raise ValueError("record fields must be a mapping")
    known = {name for name, _kind, _opts in spec} | set(_IDENTITY_KEYS) | set(_DERIVED_KEYS)
    unknown = sorted(set(fields) - known)
    if unknown:
        raise ValueError(f"unknown record fields for {source}: {unknown}")
    if "schema" in fields and fields["schema"] != SCHEMA:
        raise ValueError(f"record schema {fields['schema']!r} is not {SCHEMA}")
    if "source" in fields and fields["source"] != source:
        raise ValueError(f"record of {fields['source']!r} given as {source!r}")
    cap = max_indicators_setting() if max_indicators is None else max(0, min(INDICATORS_HARD_MAX, max_indicators))
    record: Dict[str, Any] = {"schema": SCHEMA, "source": source}
    values: Dict[str, Any] = {}
    for name, kind, opts in spec:
        if kind == "count":
            continue
        values[name] = _normalise_value(kind, fields.get(name), opts, cap)
    if not values["record_id"]:
        raise ValueError(f"record of {source!r} without a record id")
    record["record_id"] = values["record_id"]
    record["record_ref"] = format_record_ref(source, values["record_id"])
    if "record_ref" in fields and fields["record_ref"] != record["record_ref"]:
        raise ValueError(f"record_ref {fields['record_ref']!r} does not belong to record id {values['record_id']!r}")
    for name, kind, _opts in spec:
        if name == "record_id":
            continue
        if kind == "count":
            given = _int(fields.get(name))
            distinct = len(_pairs(fields.get("indicators")))
            values[name] = max(given or 0, distinct)
        record[name] = values[name]
    record["digest"] = compute_digest(record)
    return record


def list_cuts(source: str, fields: Mapping[str, Any]) -> List[Tuple[str, int, int]]:
    """The lists of *fields* that ``build_record`` cuts at their item cap, as ``(list, kept, given)``: *given* is
    the number of distinct items after normalisation, *kept* the cap. A CISA ICS per-CVE list is named
    ``vulnerabilities[<CVE id>].<list>``. The indicator list is not named: ``indicator_count`` keeps its total.
    Empty for a record within every cap. Call it with fields ``build_record`` accepts."""
    cuts: List[Tuple[str, int, int]] = []
    unbounded = sys.maxsize
    for name, kind, opts in _fields_of(source):
        value = fields.get(name)
        if kind == "texts":
            given, cap = len(_texts(value, unbounded, opts["max_chars"])), opts["max_items"]
        elif kind == "urls":
            given, cap = len(_urls(value, unbounded, opts["max_chars"])), opts["max_items"]
        elif kind == "cves":
            given, cap = len(_cves(value, unbounded)), opts["max_items"]
        elif kind == "vulns":
            given, cap = len(_vulns(value, unbounded)), _MAX_VULNERABILITIES
            for entry in value if isinstance(value, (list, tuple)) else []:
                cve = _cve(entry.get("cve_id")) if isinstance(entry, Mapping) else None
                if not cve:
                    continue
                for part, count, part_cap in (
                    ("remediations", len(_remediations(entry.get("remediations"), unbounded)), _MAX_REMEDIATIONS),
                    (
                        "affected_products",
                        len(_texts(entry.get("affected_products"), unbounded, _PRODUCT_MAX_CHARS)),
                        _MAX_AFFECTED_PRODUCTS,
                    ),
                    ("cwes", len(_cwes(entry.get("cwes"), unbounded)), _MAX_CWES),
                ):
                    if count > part_cap:
                        cuts.append((f"vulnerabilities[{cve}].{part}", part_cap, count))
        else:
            continue
        if given > cap:
            cuts.append((name, cap, given))
    return cuts


def compute_digest(record: Mapping[str, Any]) -> str:
    """SHA-256 (hex) of the canonical JSON (sorted keys, ASCII, no spaces) of the record's source facts:
    every key but ``schema``, ``digest`` and ``self_digest``, the description included."""
    facts = {k: v for k, v in record.items() if k not in ("schema", "digest", "self_digest")}
    return _sha256(_canonical_json(facts))


def report_uuid(record_ref: str, label: str) -> str:
    """The uuid of the report of *record_ref*: ``node_identity.compute_node_uuid(label, {"record_ref":
    record_ref})``, lower case. It is the graph node's uuid and the uuid of its STIX ``report--<uuid>``;
    both labels map to the STIX type ``report``, so it depends on *record_ref* only."""
    from node_identity import compute_node_uuid

    if label not in REPORT_LABELS.values():
        raise ValueError(f"{label!r} is not a report label")
    return compute_node_uuid(label, {"record_ref": record_ref}).lower()


def record_uuid(record: Mapping[str, Any]) -> str:
    """``report_uuid`` of a record."""
    return report_uuid(record["record_ref"], report_label(record["source"]))


def gating_tlp(record: Mapping[str, Any]) -> str:
    """The TLP the report is written and gated at: the record's level, or amber when it states none."""
    return tlp_level(record.get("tlp")) or UNKNOWN_TLP_GATES_AS


# The per-pulse copies an OTX item carries into its attribute's ``OTX_META`` block: the pulse's name, tags,
# references and targeted countries. They repeat the pulse's own text on every indicator of the pulse. The writer
# keeps them off the indicators of a pulse that is not public (``pulse_copies_allowed``); the sync drops them, with
# the indicator's own OTX text (``OTX_COPY_TEXT_KEYS``), from an item whose pulse or tags are not public.
PULSE_COPY_KEYS: Tuple[str, ...] = ("pulse_name", "pulse_tags", "pulse_references", "targeted_countries")
OTX_COPY_TEXT_KEYS: Tuple[str, ...] = PULSE_COPY_KEYS + ("description", "pulse_author")


def pulse_copies_allowed(pulse_tlp: Any) -> bool:
    """Whether an OTX pulse's text may be copied onto its items (``PULSE_COPY_KEYS``): only when the pulse states
    a known TLP level that is white, clear or green. Amber, amber+strict and red keep the text in the pulse's
    report record (MISP distribution 0); a pulse that states no known level counts as amber, as its report record
    does (``gating_tlp``)."""
    return tlp_level(pulse_tlp) in PUBLIC_TLP


def report_distribution(record: Mapping[str, Any]) -> int:
    """MISP distribution of the report: 0 ("Your organisation only") for amber and red, else 5 ("Inherit
    event"; EdgeGuard's events have distribution 1, "This community only")."""
    return DISTRIBUTION_OWN_ORGANISATION if gating_tlp(record) in RESTRICTED_TLP else DISTRIBUTION_INHERIT_EVENT


def report_tags(record: Mapping[str, Any], source_tag: str) -> List[Dict[str, str]]:
    """The tags of a new report: ``EdgeGuard``, the source tag and ``tlp:<gating level>``."""
    return [{"name": "EdgeGuard"}, {"name": source_tag}, {"name": f"tlp:{gating_tlp(record)}"}]


def report_name(record: Mapping[str, Any]) -> str:
    """The report's MISP name: the title (else the record reference), cut at a word end to at most 255
    characters (``EventReport.name`` is varchar(255)); the full title stays in the meta block."""
    title = _line_text(record.get("title")) or _line_text(record.get("record_ref"))
    return cut_at_word_end(title, REPORT_NAME_MAX_CHARS)


def report_event_info_pattern(source: str) -> "re.Pattern[str]":
    """The ``Event.info`` of an event a record of *source* may live in: ``EdgeGuard-<source>-<date>``, a
    part (``-part<N>``) or the companion event (``-reports``)."""
    return re.compile(rf"^EdgeGuard-{re.escape(source)}-\d{{4}}-\d{{2}}-\d{{2}}(-part\d+|{REPORT_EVENT_SUFFIX})?$")


# --------------------------------------------------------------------------- #
# OTX pulse → record
# --------------------------------------------------------------------------- #


OTX_PULSE_URL = "https://otx.alienvault.com/pulse/{}"


def _otx_family_name(entry: Any) -> str:
    """The name of one ``malware_families`` entry: a string, or an object named by ``name``,
    ``display_name`` or ``id`` (the rule of ``report_actor_names.family_entry_name``)."""
    if isinstance(entry, str):
        return entry.strip()
    if isinstance(entry, Mapping):
        for key in ("name", "display_name", "id"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _as_list(value: Any) -> List[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _otx_attack_id(entry: Any) -> str:
    """One ``attack_ids`` entry: a string, or an object's ``id``."""
    if isinstance(entry, Mapping):
        entry = entry.get("id")
    return entry.strip() if isinstance(entry, str) else ""


# The lists of an OTX pulse that its record keeps and the OTX collector copies onto the pulse's items.
OTX_COPIED_LISTS = ("industries", "targeted_countries", "tags", "references", "attack_ids")
_OTX_LIST_SPECS: Dict[str, Tuple[str, Dict[str, int]]] = {
    name: (kind, opts) for name, kind, opts in _SOURCE_FIELDS[SOURCE_OTX] if name in OTX_COPIED_LISTS
}


def otx_pulse_list(pulse: Mapping[str, Any], field: str) -> List[str]:
    """The items of the list *field* of an OTX pulse (``OTX_COPIED_LISTS``) as its record keeps them, in the
    pulse's order: an ``attack_ids`` object by its ``id``, each item as one line (``_line_text``), an item that is
    blank, whitespace only, not a string or over the field's length cap left out, a repeated item kept once. A
    value that is not a list gives ``[]``, and so does OTX's ``[""]`` (a pulse without tags or references may
    answer it). The record holds the same items sorted and cut at the field's item cap (``otx_pulse_record``); the
    OTX collector copies them onto the pulse's items, so the copies and the record agree."""
    if field not in _OTX_LIST_SPECS:
        raise ValueError(f"{field!r} is not a copied OTX pulse list (known: {', '.join(OTX_COPIED_LISTS)})")
    kind, opts = _OTX_LIST_SPECS[field]
    values = _as_list(pulse.get(field))
    if field == "attack_ids":
        values = [_otx_attack_id(entry) for entry in values]
    kept: List[str] = []
    seen: Set[str] = set()
    for value in values:
        item = _url(value, opts["max_chars"]) if kind == "urls" else _list_text(value, opts["max_chars"])
        if item and item not in seen:
            seen.add(item)
            kept.append(item)
    return kept


def otx_pulse_record(
    pulse: Mapping[str, Any],
    indicators: Iterable[Sequence[str]],
    *,
    indicator_count: Optional[int] = None,
    max_indicators: Optional[int] = None,
) -> Dict[str, Any]:
    """The record of an OTX pulse as ``/api/v1/pulses/subscribed`` or ``/api/v1/pulses/{id}`` answers it.

    *indicators*: the pulse's indicators as the MISP attributes the writer stores them, ``(misp type,
    value)`` pairs (a CVE is ``("vulnerability", "CVE-...")``); ``cve_ids`` are the values of the
    ``vulnerability`` pairs. *indicator_count*: the pulse's indicator total when the caller knows it is
    larger than the pairs given. The two answers differ in keys (``tlp`` / ``TLP``; ``author`` only by id;
    ``extract_source`` and ``more_indicators`` only in the list), not in the facts read here, so both give
    the same record and digest.
    """
    pairs = [list(p) for p in indicators]
    pulse_id = pulse.get("id")
    author = pulse.get("author_name")
    if not (isinstance(author, str) and author.strip()) and isinstance(pulse.get("author"), Mapping):
        author = pulse["author"].get("username")
    tlp: Optional[str] = None
    for key in ("tlp", "TLP"):
        stated = pulse.get(key)
        if isinstance(stated, str) and stated.strip():
            tlp = stated
            break
    fields = {
        "record_id": pulse_id if isinstance(pulse_id, str) else "",
        "url": OTX_PULSE_URL.format(pulse_id) if isinstance(pulse_id, str) and pulse_id.strip() else None,
        "title": pulse.get("name"),
        "description": pulse.get("description"),
        "published": pulse.get("created"),
        "last_modified": pulse.get("modified"),
        "revision": pulse.get("revision"),
        "tlp": tlp,
        "author": author,
        # The lists the collector copies onto the pulse's items, read as it reads them (``otx_pulse_list``).
        "industries": otx_pulse_list(pulse, "industries"),
        "targeted_countries": otx_pulse_list(pulse, "targeted_countries"),
        "tags": otx_pulse_list(pulse, "tags"),
        "references": otx_pulse_list(pulse, "references"),
        "adversary": pulse.get("adversary"),
        "malware_families": [_otx_family_name(e) for e in _as_list(pulse.get("malware_families"))],
        "attack_ids": otx_pulse_list(pulse, "attack_ids"),
        "cve_ids": [p[1] for p in pairs if len(p) == 2 and p[0] == "vulnerability"],
        "indicators": pairs,
        "indicator_count": indicator_count,
    }
    return build_record(SOURCE_OTX, fields, max_indicators=max_indicators)


# --------------------------------------------------------------------------- #
# Event Report content
# --------------------------------------------------------------------------- #


def _fence_for(text: str) -> str:
    """A backtick fence longer than any run of backticks in *text* (at least three)."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def meta_block(record: Mapping[str, Any]) -> Dict[str, Any]:
    """The meta block of a record: every key but the description, with ``self_digest``, the SHA-256 of the
    canonical JSON of the block without it."""
    meta = {k: v for k, v in record.items() if k != "description"}
    meta.pop("self_digest", None)
    meta["self_digest"] = _sha256(_canonical_json(meta))
    return meta


def render_content(record: Mapping[str, Any]) -> str:
    """The Event Report content of a normalised record (``build_record``): the description in a code fence
    longer than any backtick run it holds, the heading ``## EdgeGuard record``, the sentinel line and one
    fenced JSON block (the meta block on one line, keys sorted, ASCII) to the end. A sentinel line or a
    fenced block inside the description stays inside its fence, and ``parse_content`` takes the last
    sentinel, so neither can stand for the record."""
    if record.get("schema") != SCHEMA or not isinstance(record.get("digest"), str):
        raise ValueError("render_content takes a record build_record made")
    description = record.get("description") or ""
    if not isinstance(description, str):
        raise ValueError("record description must be a string")
    fence = _fence_for(description)
    meta = json.dumps(meta_block(record), sort_keys=True, ensure_ascii=True)
    return f"{fence}\n{description}\n{fence}\n\n{META_HEADING}\n\n{SENTINEL}\n```json\n{meta}\n```\n"


_TAIL_RE = re.compile(r"\A```json\n([^\n]*)\n```\n?\Z")


def parse_content(content: Any) -> Optional[Tuple[str, Dict[str, Any]]]:
    """``(description, meta)`` of an Event Report content written by ``render_content``, or None.

    The meta block is the JSON block after the **last** sentinel line, which must be followed by exactly
    one fenced ``json`` block and nothing else. Before the sentinel come the heading and the description's
    fence: its closing line, and the nearest line above it equal to it, enclose the description (text
    before the opening fence, such as a summary MISP prepended, is ignored). The block must be in the
    normal form ``build_record`` gives (types, caps, sorted lists, every field of its source and no other),
    name schema v1, and carry a self-digest that matches it. The description is returned as stored; it is
    not checked against the block's ``digest`` (MISP users may edit it).
    """
    if not isinstance(content, str):
        return None
    marker = f"\n{SENTINEL}\n"
    at = content.rfind(marker)
    if at < 0:
        return None
    tail = _TAIL_RE.match(content[at + len(marker) :])
    if tail is None:
        return None
    try:
        meta = json.loads(tail.group(1))
    except (ValueError, RecursionError):  # RecursionError: a block nested some 10,000 levels deep
        return None
    head = content[:at]
    heading = f"\n\n{META_HEADING}\n"
    if not head.endswith(heading):
        return None
    lines = head[: -len(heading)].split("\n")
    fence = lines[-1]
    if len(fence) < 3 or set(fence) != {"`"}:
        return None
    try:
        opening = max(i for i in range(len(lines) - 1) if lines[i] == fence)
    except ValueError:
        return None
    description = "\n".join(lines[opening + 1 : -1])
    if _fence_for(description) != fence or not valid_meta(meta, description):
        return None
    return description, meta


def valid_meta(meta: Any, description: str = "") -> bool:
    """Whether *meta* is a meta block of schema v1 in normal form with a matching self-digest."""
    if not isinstance(meta, dict) or meta.get("schema") != SCHEMA or meta.get("source") not in REPORT_SOURCES:
        return False
    self_digest = meta.get("self_digest")
    body = {k: v for k, v in meta.items() if k != "self_digest"}
    if not isinstance(self_digest, str) or self_digest != _sha256(_canonical_json(body)):
        return False
    digest = meta.get("digest")
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        return False
    facts = {k: v for k, v in body.items() if k != "digest"}
    expected = {name for name in record_fields(meta["source"]) if name != "description"} | set(_IDENTITY_KEYS)
    if set(facts) != expected:
        return False
    try:
        normal = _normalise(meta["source"], {**facts, "description": description}, max_indicators=INDICATORS_HARD_MAX)
    except (ValueError, TypeError):
        return False
    normal.pop("digest")
    normal.pop("description")
    return normal == facts


def record_from_content(content: Any) -> Optional[Dict[str, Any]]:
    """The record an Event Report content holds (description and meta block, without ``self_digest``), or
    None (``parse_content``). For a content written by ``render_content`` it equals the record rendered."""
    parsed = parse_content(content)
    if parsed is None:
        return None
    description, meta = parsed
    record = {k: v for k, v in meta.items() if k != "self_digest"}
    order = ["schema", "source", "record_id", "record_ref", *record_fields(meta["source"])[1:], "digest"]
    record["description"] = description
    return {key: record[key] for key in order}


def digest_matches(description: str, meta: Mapping[str, Any]) -> bool:
    """Whether the block's ``digest`` covers *description* as stored (False after an edit of the text in MISP)."""
    record = {k: v for k, v in meta.items() if k != "self_digest"}
    record["description"] = description
    return compute_digest(record) == meta.get("digest")


# --------------------------------------------------------------------------- #
# The sync's read: rows, binding, gating TLP
# --------------------------------------------------------------------------- #
#
# The MISP -> Neo4j sync reads every event's reports (the event view's ``EventReport`` list, or the named index
# ``/eventReports/index/event_id:<id>/context:all``), binds each row to the event it was listed in and gates it at
# the most restrictive TLP the record, the event's tags and the report's tags state. A row binds only when every
# step of ``classify_report`` agrees; it never reads the report's ``name`` and never binds by a tag.

# The start of a sentinel line of any schema version: a content holding it is meant as a record.
SENTINEL_PREFIX = "<!-- edgeguard:report-meta v"
_CANONICAL_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# ``classify_report`` kinds and reasons.
KIND_RECORD = "record"
KIND_DELETED = "deleted"
KIND_NOT_RECORD = "not_record"
KIND_INVALID = "invalid"
KIND_REJECTED = "rejected"
READ_KINDS: Tuple[str, ...] = (KIND_RECORD, KIND_DELETED, KIND_NOT_RECORD, KIND_INVALID, KIND_REJECTED)
# ``item``: an item of a report answer that is no report row (``report_rows`` skips and counts it); the sync counts it
# apart from the rows (``report_items_unreadable``) and under this reason in its rejected counter; ``classify_report``
# never returns it.
INVALID_REASONS: Tuple[str, ...] = ("uuid", "shape", "schema", "block", "item")
REJECTED_REASONS: Tuple[str, ...] = ("event_id", "event_name", "org", "org_untrusted", "uuid")


def is_canonical_uuid(value: Any) -> bool:
    """Whether *value* is a uuid in MISP's canonical form (lower-case 8-4-4-4-12 hex)."""
    return isinstance(value, str) and bool(_CANONICAL_UUID_RE.match(value))


def report_deleted_state(row: Any) -> Optional[bool]:
    """Whether MISP holds a report row as soft-deleted, read from the row's ``deleted``: True for ``True``, ``1``,
    ``"1"`` and ``"true"``; False for ``False``, ``0``, ``"0"`` and ``"false"`` (strings trimmed, case ignored);
    None for anything else, a missing key and a row that is not a mapping included. The sync reads None as a row
    it cannot judge: it deletes nothing for it and writes nothing from it. (The writer keeps its own reading,
    ``misp_writer._report_deleted``, which counts every value but false as deleted.)"""
    if not isinstance(row, Mapping) or "deleted" not in row:
        return None
    value = row["deleted"]
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return {1: True, 0: False}.get(value)
    if isinstance(value, str):
        return {"1": True, "true": True, "0": False, "false": False}.get(value.strip().lower())
    return None


def _org_value(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    text = str(value).strip()
    return text or None


def _org_uuid(value: Any) -> Optional[str]:
    """A canonical uuid, lower case, or None (a free-text value never compares equal to a uuid)."""
    text = _org_value(value)
    text = text.lower() if text else None
    return text if text and _CANONICAL_UUID_RE.match(text) else None


def org_of_user_answer(body: Any) -> Tuple[Optional[str], Optional[str]]:
    """``(org_id, org_uuid)`` of the organisation in an answer of ``GET /users/view/me``: the id is
    ``User.org_id``, else ``Organisation.id``; the uuid is ``Organisation.uuid`` (canonical, lower case). Either
    is None when the answer does not give it, both for an answer that is not a JSON object. The writer reads the
    id (``MISPWriter`` preflight and ``push_reports``); the sync binds a report to its event's creator
    organisation by the uuid, or by the id when a uuid is missing (``classify_report``)."""
    if not isinstance(body, dict):
        return None, None
    org_id: Optional[str] = None
    for holder, key in (("User", "org_id"), ("Organisation", "id")):
        part = body.get(holder)
        org_id = _org_value(part.get(key)) if isinstance(part, dict) else None
        if org_id is not None:
            break
    organisation = body.get("Organisation")
    org_uuid = _org_uuid(organisation.get("uuid")) if isinstance(organisation, dict) else None
    return org_id, org_uuid


class ReportRow(NamedTuple):
    """One Event Report row as MISP listed it (``report_rows``)."""

    uuid: str  # lower case; "" when the row has none
    id: Optional[str]
    event_id: str  # "" when the row has none
    timestamp: Optional[int]
    deleted: Optional[bool]  # ``report_deleted_state``
    content: Optional[str]
    tags: Optional[List[str]]  # the report's tag names; None when the row has no ``Tag`` key (the index)


class ReportRowList(List[ReportRow]):
    """The rows of one answer; ``skipped`` counts the items of the answer that were not report rows."""

    skipped: int = 0


def row_tags(value: Any) -> Optional[List[str]]:
    """The tag names of a row's ``Tag`` value; None when it is not a list (a value the sync cannot read counts as
    not read, never as no tags)."""
    if not isinstance(value, list):
        return None
    names: List[str] = []
    for entry in value:
        if (
            isinstance(entry, Mapping)
            and not isinstance(entry.get("name"), str)
            and isinstance(entry.get("Tag"), Mapping)
        ):
            entry = entry["Tag"]
        name = entry.get("name") if isinstance(entry, Mapping) else None
        if isinstance(name, str) and name.strip():
            names.append(name.strip())
    return names


def report_row_timestamp(value: Any) -> Optional[int]:
    """A MISP timestamp (epoch seconds, as a number or a string of digits) as an int; None for anything else."""
    return _row_timestamp(value)


def _row_timestamp(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def report_rows(payload: Any) -> Optional[ReportRowList]:
    """The report rows of an answer, or None when *payload* is not a list.

    *payload*: the event view's ``EventReport`` list (flat rows, each with its ``Tag`` list) or the answer of
    ``/eventReports/index/event_id:<id>/context:all`` (``[{"EventReport": {...}, "Event": {...}, ...}]``, rows
    without tags). Both give the same rows, except ``tags``, which is None for a row without a ``Tag`` key. An
    item that is not a row (not an object, or an index item whose ``EventReport`` is not an object) is skipped and
    counted in ``skipped``."""
    if not isinstance(payload, list):
        return None
    rows = ReportRowList()
    for item in payload:
        if isinstance(item, Mapping) and "EventReport" in item:
            item = item["EventReport"]
        if not isinstance(item, Mapping):
            rows.skipped += 1
            continue
        uuid = item.get("uuid")
        report_id = item.get("id")
        event_id = item.get("event_id")
        content = item.get("content")
        rows.append(
            ReportRow(
                uuid=uuid.strip().lower() if isinstance(uuid, str) else "",
                id=_org_value(report_id),
                event_id=_org_value(event_id) or "",
                timestamp=_row_timestamp(item.get("timestamp")),
                deleted=report_deleted_state(item),
                content=content if isinstance(content, str) else None,
                tags=row_tags(item["Tag"]) if "Tag" in item else None,
            )
        )
    return rows


class ReportRead(NamedTuple):
    """How the sync reads one report row (``classify_report``)."""

    kind: str  # READ_KINDS
    reason: Optional[str]  # INVALID_REASONS / REJECTED_REASONS for those kinds, else None
    uuid: Optional[str]  # the row's uuid; None when it is not canonical
    record: Optional[Dict[str, Any]]  # the record, only for kind ``record``
    description_edited: bool  # the description no longer matches the block's digest (kind ``record`` only)
    content_chars: int
    content_sha16: Optional[str]  # the first 16 hex characters of the content's SHA-256, for log lines


class WriterOrgUnknown(LookupError):
    """The writer's organisation could not be read (``classify_report`` fails closed: nothing binds)."""


WriterOrg = Tuple[Optional[str], Optional[str]]


def _resolve_writer_org(writer_org: Any) -> WriterOrg:
    resolved = writer_org() if callable(writer_org) else writer_org
    if not isinstance(resolved, tuple) or len(resolved) != 2:
        raise WriterOrgUnknown("no writer organisation")
    org_id, org_uuid = _org_value(resolved[0]), _org_uuid(resolved[1])
    if org_id is None and org_uuid is None:
        raise WriterOrgUnknown("no writer organisation")
    return org_id, org_uuid


def _org_matches(event_orgc: Any, writer: WriterOrg) -> bool:
    """§3.3 of the build spec: the event's creator organisation is the writer's, by uuid when both give one, else
    by id when both give one; otherwise it is not."""
    if not isinstance(event_orgc, Mapping):
        return False
    orgc_id, orgc_uuid = _org_value(event_orgc.get("id")), _org_uuid(event_orgc.get("uuid"))
    writer_id, writer_uuid = writer
    if orgc_uuid and writer_uuid:
        return orgc_uuid == writer_uuid
    if orgc_id and writer_id:
        return orgc_id == writer_id
    return False


def event_source(event_info: Any) -> Optional[str]:
    """The source whose records an event of this ``info`` may hold (``report_event_info_pattern``), or None."""
    if not isinstance(event_info, str):
        return None
    for source in REPORT_SOURCES:
        if report_event_info_pattern(source).match(event_info):
            return source
    return None


def _last_sentinel_line(content: str) -> Optional[str]:
    at = content.rfind(SENTINEL_PREFIX)
    if at < 0:
        return None
    end = content.find("\n", at)
    return content[at : end if end >= 0 else len(content)]


class ContentRead(NamedTuple):
    """What a report row's content holds, read once (``read_content``): the sync reads each content right after the
    event's fetch and keeps this instead of the text."""

    chars: int
    sha16: Optional[str]  # the first 16 hex characters of the content's SHA-256 (log lines)
    # "none": no content; "absent": no sentinel line; "other": the last sentinel line is not schema v1's; "v1": it is;
    # "unread": the content was not parsed (a row that is not live; ``read_content(..., parse=False)``).
    sentinel: str
    record: Optional[Dict[str, Any]]  # ``record_from_content`` for sentinel "v1"; None when the block is not valid


CONTENT_SENTINEL_STATES: Tuple[str, ...] = ("none", "absent", "other", "v1", "unread")


def read_content(content: Any, *, parse: bool = True) -> ContentRead:
    """Read a report content once: its length, ``content_sha256`` prefix, sentinel state and record
    (``record_from_content``). With *parse* False only the length and digest are read (``sentinel`` "unread"): the
    sync does so for a row that is soft-deleted or whose deletion state cannot be read, whose content binding never
    reads (``classify_report`` steps 1 and 3)."""
    if not isinstance(content, str):
        return ContentRead(0, None, "none", None)
    sha16 = content_sha256(content)[:16]
    if not parse:
        return ContentRead(len(content), sha16, "unread", None)
    line = _last_sentinel_line(content)
    if line is None:
        return ContentRead(len(content), sha16, "absent", None)
    if line != SENTINEL:
        return ContentRead(len(content), sha16, "other", None)
    return ContentRead(len(content), sha16, "v1", record_from_content(content))


def classify_report(
    row: ReportRow,
    *,
    event_id: Any,
    event_info: Any,
    event_orgc: Any,
    writer_org: Any,
    trusted: bool,
    content_read: Optional[ContentRead] = None,
) -> ReportRead:
    """How the sync reads *row*, listed in the event *event_id* named *event_info* (``Event.info``).

    *event_orgc*: the event's creator organisation (MISP's ``Orgc``: ``id`` and ``uuid``). *writer_org*: the
    writer's ``(org_id, org_uuid)`` (``org_of_user_answer``), or a function without arguments that returns it; it
    is called only for a row that reaches the organisation step, and an organisation that cannot be read raises
    ``WriterOrgUnknown``. *trusted*: whether the event's creator passes ``source_trust.is_attribute_creator_trusted``
    (True when no allowlist is set).

    The steps, in order; the first that fails decides:

    1. the row's uuid is not canonical: ``invalid/uuid``; its ``deleted`` cannot be read: ``invalid/shape``;
    2. the row's ``event_id`` is not *event_id*: ``rejected/event_id`` (``/eventReports/index?event_id=`` lists the
       reports of every event);
    3. the row is soft-deleted: ``deleted`` (its content is not read);
    4. the content holds no sentinel line: ``not_record``; its last sentinel line is not schema v1's:
       ``invalid/schema``;
    5. the content holds no valid v1 block (``record_from_content``): ``invalid/block``;
    6. *event_info* is not a name the record's source may live in (``report_event_info_pattern``):
       ``rejected/event_name``;
    7. the event's creator organisation is not the writer's: ``rejected/org``; it is not on the allowlist:
       ``rejected/org_untrusted``;
    8. the record's uuid (``record_uuid``) is not the row's: ``rejected/uuid``;
    9. otherwise ``record``, with ``description_edited`` when the description no longer matches the block's digest.

    The report's ``name`` and tags are never read. ``record`` is set for kind ``record`` only.

    *content_read*: the content as ``read_content`` read it, for a row whose text the caller no longer holds (the
    sync); steps 4 and 5 then use it instead of ``row.content``, with the same result. A content read with
    ``parse=False`` raises ValueError when the row reaches step 4."""
    content = row.content
    if content_read is not None:
        chars, sha16 = content_read.chars, content_read.sha16
    else:
        chars = len(content) if isinstance(content, str) else 0
        sha16 = content_sha256(content)[:16] if isinstance(content, str) else None

    def read(kind: str, reason: Optional[str] = None, *, uuid: Optional[str] = row.uuid) -> ReportRead:
        return ReportRead(kind, reason, uuid, None, False, chars, sha16)

    if not _CANONICAL_UUID_RE.match(row.uuid or ""):
        return read(KIND_INVALID, "uuid", uuid=None)
    if row.deleted is None:
        return read(KIND_INVALID, "shape")
    if str(row.event_id) != str(event_id):
        return read(KIND_REJECTED, "event_id")
    if row.deleted:
        return read(KIND_DELETED)
    if content_read is None:
        content_read = read_content(content)
    if content_read.sentinel == "unread":
        raise ValueError("the content of a live row was not parsed (read_content(..., parse=False))")
    if content_read.sentinel in ("none", "absent"):
        return read(KIND_NOT_RECORD)
    if content_read.sentinel != "v1":
        return read(KIND_INVALID, "schema")
    record = content_read.record
    if record is None:
        return read(KIND_INVALID, "block")
    if not isinstance(event_info, str) or not report_event_info_pattern(record["source"]).match(event_info):
        return read(KIND_REJECTED, "event_name")
    if not _org_matches(event_orgc, _resolve_writer_org(writer_org)):
        return read(KIND_REJECTED, "org")
    if not trusted:
        return read(KIND_REJECTED, "org_untrusted")
    if record_uuid(record) != row.uuid:
        return read(KIND_REJECTED, "uuid")
    edited = not digest_matches(record["description"], record)
    return ReportRead(KIND_RECORD, None, row.uuid, record, edited, chars, sha16)


def _tag_levels(names: Iterable[Any]) -> List[str]:
    """The TLP level of every ``tlp:`` tag among *names*, in order; a ``tlp:`` tag of no known level (``tlp:unclear``,
    ``tlp:ex:chr``) counts as amber."""
    levels: List[str] = []
    for name in names:
        if not isinstance(name, str) or not name.strip().lower().startswith("tlp:"):
            continue
        levels.append(tlp_level(name) or UNKNOWN_TLP_GATES_AS)
    return levels


def _most_restrictive(levels: Sequence[str]) -> Optional[str]:
    """The most restrictive of *levels*; of two of the same rank (white, clear), the first."""
    best: Optional[str] = None
    for level in levels:
        if best is None or TLP_RANK[level] > TLP_RANK[best]:
            best = level
    return best


def most_restrictive_tlp_tag(names: Optional[Iterable[Any]]) -> Optional[str]:
    """The most restrictive level of the ``tlp:`` tags among *names* (a ``tlp:`` tag of no known level counts as
    amber), or None when none is a ``tlp:`` tag. The sync's OTX copy gate reads an attribute's tags with it."""
    return _most_restrictive(_tag_levels(names or []))


def sync_gating_tlp(
    record_tlp: Any,
    event_tag_names: Optional[Iterable[Any]],
    report_tag_names: Optional[Iterable[Any]],
    carried_report_tag_tlp: Any,
) -> Tuple[str, Optional[str]]:
    """``(tlp, report_tag_tlp)``: the TLP the graph gates a record at, and the level the report's own tags state.

    *tlp* is the most restrictive of the record's level (*record_tlp*; none or unknown counts as amber), the
    ``tlp:`` tags of the event (*event_tag_names*, None when not read) and the report's level. The report's level is
    the most restrictive of its ``tlp:`` tags when the row carried its tags (*report_tag_names* a list, the event
    view); without them (None, the index) it is *carried_report_tag_tlp*, the level the node stored from the last
    read that carried them. A missing tag list never counts as amber; a ``tlp:`` tag of no known level does. White
    and clear rank alike; of the two, the record's spelling wins. *report_tag_tlp* is None when the report's tags
    state no level (and nothing is carried)."""
    block = tlp_level(record_tlp) or UNKNOWN_TLP_GATES_AS
    event_levels = _tag_levels(event_tag_names) if event_tag_names is not None else []
    if report_tag_names is not None:
        report_tag_tlp = _most_restrictive(_tag_levels(report_tag_names))
    else:
        report_tag_tlp = tlp_level(carried_report_tag_tlp)
    levels = [block, *event_levels, *([report_tag_tlp] if report_tag_tlp else [])]
    return _most_restrictive(levels) or block, report_tag_tlp


def report_tlp_tag_mismatch(record_tlp: Any, report_tag_tlp: Optional[str]) -> bool:
    """Whether the report's own tags state another level than the record (white and clear count as one); never
    a failure, only counted (``report_tlp_tag_mismatch``)."""
    if report_tag_tlp is None:
        return False
    block = tlp_level(record_tlp) or UNKNOWN_TLP_GATES_AS
    return TLP_RANK[block] != TLP_RANK.get(report_tag_tlp, TLP_RANK[UNKNOWN_TLP_GATES_AS])


# --------------------------------------------------------------------------- #
# report_pending: records whose push failed
# --------------------------------------------------------------------------- #
#
# Per source, the records whose Event Report MISP does not hold as the record says, in the incremental
# state of the source's collector (``checkpoints[<otx|cisa_ics>]["incremental"]["report_pending"]``).
# The list is independent of the item retry list (``otx_retry_pulses``): a record is pushed whatever
# happened to its items, on baselines and scheduled runs alike, and ``push_reports`` never writes the
# writer's item bookkeeping. A plain baseline keeps the incremental state (``clear_checkpoint``); the
# fresh baseline's wipe clears it with MISP, which frees every report uuid (live check L12).
# Each entry: ``record_ref``, ``first_failed_at`` (UTC ISO 8601), ``attempts`` (pushes that failed),
# ``last_tried_at`` (the last push that failed; absent when the record was never tried) and
# ``last_reason`` (printable ASCII, at most 300 characters). An entry whose source record a run could not
# fetch also holds ``first_fetch_failed_at`` and ``last_fetch_failed_at`` (the fetches that failed since the
# record was last read; no push try): they order the list and give up a record whose source keeps failing.
PENDING_STATE_KEY = "report_pending"
_PENDING_REASON_MAX = 300
_GAVE_UP_PER_LINE = 50
# Beside it (2026-11-28), per source, the records MISP will not hold as the record says and no push tries again:
# ``report_not_in_misp`` in the same incremental state, the newest ``NOT_IN_MISP_MAX`` entries
# ``{record_ref, reason, at}``. ``reason`` is ``given_up`` (the pending list gave the record up), ``foreign`` (its
# uuid is a report in an event that is not one of the source's EdgeGuard events), ``deleted_in_misp`` (deleted in
# MISP, which the writer respects) or ``permanent`` (any other failure that can never succeed: the record cannot be
# built, the OTX pulse answers HTTP 404, the CISA file names another advisory). An entry leaves the list when a later
# push settles its record in MISP. The graph's checks read the list (acceptance check 17h with ``--report-state``,
# the postcheck's INV-7): the items of such a record cite a record the graph does not hold, legitimately. The fresh
# baseline's wipe clears it with the rest of the incremental state.
NOT_IN_MISP_STATE_KEY = "report_not_in_misp"
NOT_IN_MISP_MAX = 1000
NOT_IN_MISP_REASONS: Tuple[str, ...] = ("given_up", "foreign", "deleted_in_misp", "permanent")


def pending_state_source(source: str) -> str:
    """The incremental-state key whose ``report_pending`` list holds *source*'s records."""
    report_label(source)
    return _STATE_SOURCES[source]


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _reason(text: Any) -> str:
    raw = str(text or "")[:_PENDING_REASON_MAX]
    return "".join(c if c.isascii() and c.isprintable() else "?" for c in raw)


def _pending_entries(raw: Any, source: str, now: datetime) -> List[Dict[str, Any]]:
    """The stored list, copied: entries whose ``record_ref`` belongs to *source*, the first of each; a
    ``first_failed_at`` that does not read is *now*, ``attempts`` that is not a whole number 0; the fetch-failure
    times are kept when both read."""
    if not isinstance(raw, list):
        return []
    entries: List[Dict[str, Any]] = []
    seen = set()
    prefix = f"{source}:"
    for entry in raw:
        ref = entry.get("record_ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not ref.startswith(prefix) or len(ref) <= len(prefix) or ref in seen:
            continue
        seen.add(ref)
        kept: Dict[str, Any] = {"record_ref": ref}
        first = iso_datetime(entry.get("first_failed_at"))
        kept["first_failed_at"] = _utc_iso(first or now)
        attempts = entry.get("attempts")
        kept["attempts"] = attempts if isinstance(attempts, int) and not isinstance(attempts, bool) else 0
        tried = iso_datetime(entry.get("last_tried_at"))
        if tried is not None:
            kept["last_tried_at"] = _utc_iso(tried)
        kept["last_reason"] = _reason(entry.get("last_reason"))
        first_fetch = iso_datetime(entry.get("first_fetch_failed_at"))
        last_fetch = iso_datetime(entry.get("last_fetch_failed_at"))
        if first_fetch is not None and last_fetch is not None:
            kept["first_fetch_failed_at"] = _utc_iso(first_fetch)
            kept["last_fetch_failed_at"] = _utc_iso(last_fetch)
        entries.append(kept)
    return entries


def load_report_pending(source: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """The ``report_pending`` list of *source* as stored (copied and checked, ``_pending_entries``)."""
    from baseline_checkpoint import get_source_incremental

    now = now or datetime.now(timezone.utc)
    return _pending_entries(get_source_incremental(pending_state_source(source)).get(PENDING_STATE_KEY), source, now)


def _last_touched(entry: Mapping[str, Any]) -> datetime:
    """The later of an entry's last push try and its last failed fetch (the earliest time when neither)."""
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    times = [iso_datetime(entry.get(key)) for key in ("last_tried_at", "last_fetch_failed_at")]
    return max((t for t in times if t is not None), default=epoch)


def pending_record_refs(source: str) -> List[str]:
    """The record references on *source*'s ``report_pending`` list, those tried or fetched in vain longest ago
    first (neither first of all): a record whose source record keeps failing to be fetched goes behind the
    others, so it cannot hold them back."""
    entries = load_report_pending(source)
    entries.sort(key=lambda e: (_last_touched(e), e["record_ref"]))
    return [e["record_ref"] for e in entries]


class PendingSettled(NamedTuple):
    """The ``report_pending`` list after a push (``settle_report_pending``)."""

    entries: List[Dict[str, Any]]  # the list kept, first failure first
    added: List[str]  # records put on the list now
    cleared: List[str]  # records taken off: settled in MISP, or a permanent failure
    still: List[str]  # records that failed again and stay
    given_up: List[Dict[str, Any]]  # entries given up (failing EDGEGUARD_REPORT_PENDING_MAX_DAYS and tried since,
    # or its source record failing to be fetched for that long)


def settle_report_pending(
    entries: List[Dict[str, Any]],
    *,
    settled: Iterable[str] = (),
    failed: Iterable[Tuple[str, str]] = (),
    skipped: Iterable[Tuple[str, str]] = (),
    permanent: Iterable[str] = (),
    fetch_failed: Iterable[Tuple[str, str]] = (),
    fetched: Iterable[str] = (),
    now: datetime,
    max_days: int,
) -> PendingSettled:
    """The list after a push. *settled*: records MISP now holds as the record says (added, updated,
    unchanged, or deleted in MISP and respected): taken off. *permanent*: records that can never be written
    (a uuid in a foreign event): taken off, not added. *failed*: ``(record_ref, reason)`` of records whose
    push failed: an entry's ``attempts`` + 1 and ``last_tried_at`` *now*, or a new entry. *skipped*:
    ``(record_ref, reason)`` of records not tried (the deadline came, MISP kept failing, no day event): a new
    entry without ``last_tried_at``; an entry on the list is left as it is. *fetch_failed*: ``(record_ref,
    reason)`` of records on the list whose source record could not be fetched: ``last_fetch_failed_at`` *now*
    (``first_fetch_failed_at`` too when absent) and ``last_reason``; no try, so ``attempts`` and
    ``last_tried_at`` stay. *fetched*: records whose source record was read; a try (*failed*) also reads it.
    Either ends the entry's fetch failures. An entry first failed more than *max_days* ago is then given up when
    it was tried after that deadline, so a record waiting while no run tried it gets one try first, or when its
    source record has failed to be fetched for more than *max_days* and the last of those fetches came after
    the deadline, so a record whose source never answers does not stay on the list for ever while a fetch
    failure shorter than *max_days* gives up nothing."""
    by_ref: Dict[str, Dict[str, Any]] = {e["record_ref"]: dict(e) for e in entries}
    now_iso = _utc_iso(now)
    for ref in fetched:
        entry = by_ref.get(ref)
        if entry is not None:
            entry.pop("first_fetch_failed_at", None)
            entry.pop("last_fetch_failed_at", None)
    cleared: List[str] = []
    for ref in [*settled, *permanent]:
        if by_ref.pop(ref, None) is not None:
            cleared.append(ref)
    permanent_refs = set(permanent)
    added: List[str] = []
    still: List[str] = []
    for ref, reason in failed:
        if ref in permanent_refs:
            continue
        entry = by_ref.get(ref)
        if entry is None:
            entry = by_ref[ref] = {"record_ref": ref, "first_failed_at": now_iso, "attempts": 0}
            added.append(ref)
        elif ref not in still:
            still.append(ref)
        entry["attempts"] = int(entry.get("attempts") or 0) + 1
        entry["last_tried_at"] = now_iso
        entry["last_reason"] = _reason(reason)
        entry.pop("first_fetch_failed_at", None)
        entry.pop("last_fetch_failed_at", None)
    for ref, reason in skipped:
        if ref in permanent_refs or ref in by_ref:
            continue
        by_ref[ref] = {"record_ref": ref, "first_failed_at": now_iso, "attempts": 0, "last_reason": _reason(reason)}
        added.append(ref)
    for ref, reason in fetch_failed:
        entry = by_ref.get(ref)
        if entry is None or ref in permanent_refs:
            continue
        entry.setdefault("first_fetch_failed_at", now_iso)
        entry["last_fetch_failed_at"] = now_iso
        entry["last_reason"] = _reason(reason)
    span = timedelta(days=max(1, max_days))
    kept: List[Dict[str, Any]] = []
    given_up: List[Dict[str, Any]] = []
    for entry in sorted(by_ref.values(), key=lambda e: (e["first_failed_at"], e["record_ref"])):
        first = iso_datetime(entry["first_failed_at"]) or now
        tried = iso_datetime(entry.get("last_tried_at"))
        expired = tried is not None and min(tried, now) - span > first
        first_fetch = iso_datetime(entry.get("first_fetch_failed_at"))
        last_fetch = iso_datetime(entry.get("last_fetch_failed_at"))
        if first_fetch is not None and last_fetch is not None:
            last_fetch = min(last_fetch, now)
            expired = expired or (last_fetch - span > first and last_fetch - first_fetch > span)
        (given_up if expired else kept).append(entry)
    return PendingSettled(kept, added, cleared, still, given_up)


def _log_given_up(source: str, given_up: List[Dict[str, Any]], max_days: int) -> None:
    for start in range(0, len(given_up), _GAVE_UP_PER_LINE):
        chunk = given_up[start : start + _GAVE_UP_PER_LINE]
        logger.error(
            "[REPORT-GAVE-UP] %s: %d report record(s) given up%s (EDGEGUARD_REPORT_PENDING_MAX_DAYS=%d): MISP does "
            "not hold them as their source says, and no run pushes them again until a run collects their record: %s",
            source,
            len(given_up),
            f" ({start + 1}-{start + len(chunk)})" if len(given_up) > _GAVE_UP_PER_LINE else "",
            max_days,
            "; ".join(
                f"{e['record_ref']} (attempts {e.get('attempts', 0)}, first failed {e.get('first_failed_at')}, "
                + (
                    f"its source record not fetched since {e['first_fetch_failed_at']}, "
                    if e.get("first_fetch_failed_at")
                    else ""
                )
                + f"last reason: {e.get('last_reason') or 'unknown'})"
                for e in chunk
            ),
        )


def _record_pending_metrics(source: str, entries: List[Dict[str, Any]], given_up: int) -> None:
    """``edgeguard_report_pending_records``, ``..._oldest_failure_timestamp_seconds`` and
    ``edgeguard_report_pending_given_up_total`` (``metrics_server.record_report_pending``); a metrics failure
    is logged at DEBUG and never fails the caller."""
    try:
        from metrics_server import record_report_pending

        firsts = [iso_datetime(e.get("first_failed_at")) for e in entries]
        oldest = min((f for f in firsts if f is not None), default=None)
        record_report_pending(source, len(entries), oldest.timestamp() if oldest is not None else 0.0, given_up)
    except Exception as exc:
        logger.debug("report_pending metrics not recorded: %s", exc)


def _not_in_misp_entries(raw: Any, source: str, now: datetime) -> List[Dict[str, Any]]:
    """The stored ``report_not_in_misp`` list, copied: entries whose ``record_ref`` belongs to *source*, the first of
    each; a reason outside ``NOT_IN_MISP_REASONS`` reads ``permanent``, an ``at`` that does not read *now*."""
    if not isinstance(raw, list):
        return []
    entries: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    prefix = f"{source}:"
    for entry in raw:
        ref = entry.get("record_ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not ref.startswith(prefix) or len(ref) <= len(prefix) or ref in seen:
            continue
        seen.add(ref)
        reason = entry.get("reason")
        at = iso_datetime(entry.get("at"))
        entries.append(
            {
                "record_ref": ref,
                "reason": reason if reason in NOT_IN_MISP_REASONS else "permanent",
                "at": _utc_iso(at or now),
            }
        )
    return entries


def load_report_not_in_misp(source: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """The ``report_not_in_misp`` list of *source* as stored (copied and checked, ``_not_in_misp_entries``)."""
    from baseline_checkpoint import get_source_incremental

    now = now or datetime.now(timezone.utc)
    return _not_in_misp_entries(
        get_source_incremental(pending_state_source(source)).get(NOT_IN_MISP_STATE_KEY), source, now
    )


class NotInMispSettled(NamedTuple):
    """The ``report_not_in_misp`` list after a push (``settle_not_in_misp``)."""

    entries: List[Dict[str, Any]]  # newest first, at most NOT_IN_MISP_MAX
    added: List[str]  # records put on the list now (or whose entry was renewed)
    removed: List[str]  # records a push settled in MISP
    dropped: List[str]  # the oldest entries beyond NOT_IN_MISP_MAX


def settle_not_in_misp(
    entries: List[Dict[str, Any]],
    *,
    added: Iterable[Tuple[str, str]] = (),
    settled: Iterable[str] = (),
    now: datetime,
    limit: Optional[int] = None,
) -> NotInMispSettled:
    """The list after a push. *settled*: records MISP now holds as the record says: taken off. *added*:
    ``(record_ref, reason)`` of records MISP will not hold: put on with ``at`` *now* (an entry on the list takes the
    new reason and time). Kept newest first, at most *limit* (default ``NOT_IN_MISP_MAX``) entries; the oldest beyond
    it are dropped and named."""
    by_ref: Dict[str, Dict[str, Any]] = {e["record_ref"]: dict(e) for e in entries}
    now_iso = _utc_iso(now)
    new: Dict[str, str] = {}
    for ref, reason in added:
        if isinstance(ref, str) and ref:
            new[ref] = reason if reason in NOT_IN_MISP_REASONS else "permanent"
    removed = [ref for ref in dict.fromkeys(settled) if ref not in new and by_ref.pop(ref, None) is not None]
    for ref, reason in new.items():
        by_ref[ref] = {"record_ref": ref, "reason": reason, "at": now_iso}
    ordered = sorted(
        by_ref.values(),
        key=lambda e: (iso_datetime(e["at"]) or datetime.min.replace(tzinfo=timezone.utc), e["record_ref"]),
        reverse=True,
    )
    keep = max(0, int(NOT_IN_MISP_MAX if limit is None else limit))
    return NotInMispSettled(ordered[:keep], list(new), removed, [e["record_ref"] for e in ordered[keep:]])


def update_report_pending(
    source: str,
    *,
    settled: Iterable[str] = (),
    failed: Iterable[Tuple[str, str]] = (),
    skipped: Iterable[Tuple[str, str]] = (),
    permanent: Iterable[str] = (),
    fetch_failed: Iterable[Tuple[str, str]] = (),
    fetched: Iterable[str] = (),
    not_in_misp: Iterable[Tuple[str, str]] = (),
    now: Optional[datetime] = None,
) -> PendingSettled:
    """Settle *source*'s ``report_pending`` list (``settle_report_pending``) and store it in the incremental
    state of the source's collector, with ``EDGEGUARD_REPORT_PENDING_MAX_DAYS``. Records given up are named
    in ERROR ``[REPORT-GAVE-UP]`` lines; the metrics follow the list.

    In the same save, the ``report_not_in_misp`` list (``settle_not_in_misp``) takes the records given up
    (``given_up``), the *permanent* ones (the reason *not_in_misp* gives them, else ``permanent``) and the other
    records of *not_in_misp* (``(record_ref, reason)``: a record deleted in MISP is ``settled`` and listed here), and
    loses the *settled* records not among them."""
    from baseline_checkpoint import update_source_incremental
    from config import report_pending_max_days

    now = now or datetime.now(timezone.utc)
    max_days = report_pending_max_days()
    entries = load_report_pending(source, now)
    permanent = list(permanent)
    settled = list(settled)
    result = settle_report_pending(
        entries,
        settled=settled,
        failed=list(failed),
        skipped=list(skipped),
        permanent=permanent,
        fetch_failed=list(fetch_failed),
        fetched=list(fetched),
        now=now,
        max_days=max_days,
    )
    reasons = {ref: reason for ref, reason in not_in_misp if isinstance(ref, str)}
    added = [(e["record_ref"], "given_up") for e in result.given_up]
    added += [(ref, reasons.get(ref, "permanent")) for ref in permanent]
    permanent_refs = set(permanent)
    added += [(ref, reason) for ref, reason in reasons.items() if ref not in permanent_refs]
    outside = settle_not_in_misp(load_report_not_in_misp(source, now), added=added, settled=settled, now=now)
    update_source_incremental(
        pending_state_source(source),
        **{PENDING_STATE_KEY: result.entries, NOT_IN_MISP_STATE_KEY: outside.entries},
    )
    if outside.added or outside.removed or outside.dropped:
        logger.log(
            logging.WARNING if outside.added else logging.INFO,
            "[REPORT-NOT-IN-MISP] %s: %d record(s) MISP will not hold (%d added, %d settled again, %d oldest dropped "
            "beyond %d)%s",
            source,
            len(outside.entries),
            len(outside.added),
            len(outside.removed),
            len(outside.dropped),
            NOT_IN_MISP_MAX,
            (": " + ", ".join(outside.added[:50]) + (" ..." if len(outside.added) > 50 else ""))
            if outside.added
            else "",
        )
    if outside.dropped:
        logger.warning(
            "[REPORT-NOT-IN-MISP] %s: %d oldest entries dropped from the list (at most %d kept): %s",
            source,
            len(outside.dropped),
            NOT_IN_MISP_MAX,
            ", ".join(outside.dropped[:50]) + (" ..." if len(outside.dropped) > 50 else ""),
        )
    if result.given_up:
        _log_given_up(source, result.given_up, max_days)
    if result.added or result.still or result.cleared:
        logger.info(
            "[REPORT-PENDING] %s: %d record(s) on the list (%d added, %d failing again, %d cleared, %d given up)",
            source,
            len(result.entries),
            len(result.added),
            len(result.still),
            len(result.cleared),
            len(result.given_up),
        )
    _record_pending_metrics(source, result.entries, len(result.given_up))
    return result


def note_report_push(source: str, stats: Mapping[str, Any], *, now: Optional[datetime] = None) -> PendingSettled:
    """``update_report_pending`` with the outcome of ``MISPWriter.push_reports`` (its stats dict): the records it
    reports deleted in MISP (``deleted_in_misp_refs``) and in a foreign event (a failure marked ``foreign``) go on
    ``report_not_in_misp`` with that reason."""
    failed = [f for f in stats.get("failed") or [] if isinstance(f, Mapping) and f.get("record_ref")]
    not_in_misp = [(ref, "deleted_in_misp") for ref in stats.get("deleted_in_misp_refs") or [] if isinstance(ref, str)]
    not_in_misp += [(f["record_ref"], "foreign") for f in failed if f.get("permanent") and f.get("foreign")]
    return update_report_pending(
        source,
        settled=[r for r in stats.get("settled") or [] if isinstance(r, str)],
        failed=[(f["record_ref"], f.get("reason") or "") for f in failed if not f.get("permanent")],
        skipped=[
            (s["record_ref"], s.get("reason") or "")
            for s in stats.get("skipped") or []
            if isinstance(s, Mapping) and s.get("record_ref")
        ],
        permanent=[f["record_ref"] for f in failed if f.get("permanent")],
        not_in_misp=not_in_misp,
        now=now,
    )
