"""Report nodes: the graph form of a report record (2026-11-28).

The MISP -> Neo4j sync writes one node per report record (``report_records``): an OTX pulse is a ``ThreatReport``,
a CISA ICS advisory a ``VulnerabilityAdvisory``. This module is the pure part of that write:

* the closed property schema of each label: ``ROW_KEYS`` (every key a node write sets; a None value removes the
  property), ``MARKERS`` (identity and bookkeeping the writer sets itself), ``LINK_PHASE_NODE_PROPS`` (the link
  counters and link state only the link writer sets; a node write keeps them), ``RELINK_HOLD_KEYS`` (the re-link
  hold the sync sets on a node whose row does not bind; a node write removes it), ``ALLOWED`` (the four together:
  no other key may stay on an EdgeGuard node) and ``RESTRICTED_KEEP`` (what an amber or red node keeps: ids, dates,
  counts, markers, the link state and the re-link hold, never a title, summary or other stated text: the stated name
  lists of the link phase, ``LINK_PHASE_STATED_LISTS``, are not kept either);
* ``node_row(record, ...)``: the row of one record, every key of ``ROW_KEYS[label]`` set, the texts and lists cut
  to the graph's caps (``TEXT_CAPS``, ``LIST_CAPS``) with a ``<field>_truncated`` flag for every capped list, and
  every key outside ``RESTRICTED_KEEP`` None for a restricted TLP. The description itself never enters the row:
  ``summary`` is ``text_caps.cap_text`` of it (500 characters);
* ``NODE_RULES_VERSION``: a digest of every rule a row depends on beyond the record (zone tables and keyword
  detection, the ICS sector and country tables, the text caps, the schema and caps here). An incremental sync writes
  a record of the events it lists again when its node's stored version differs; a full sync writes every record;
* ``API_FIELDS``, ``API_FIELDS_RESTRICTED`` and ``api_projection``: the properties an API answer may show of a
  report node.

Derived values: ``ThreatReport.stated_zones`` are the zones the pulse's ``industries`` state
(``config.otx_industry_zones``), ``zone`` is ``stated_zones`` or ``["global"]``, ``inferred_zones`` the zones
keyword detection finds in the title, description and tags (``config.detect_zones_from_text``, ``global`` left
out); ``targeted_country_codes`` and the advisory's ``deployment_country_codes`` / ``vendor_headquarters_codes``
come from ``country_codes``; the advisory's ``deployment_sectors`` are canonical CISA names (``ics_sectors``, an
unknown value kept as given) and ``deployment_zones`` their specific zones (never ``global``).

Standard library at import; ``config`` is imported when a row is built.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

import country_codes
import ics_sectors
import report_records
import text_caps

THREAT_REPORT = "ThreatReport"
VULNERABILITY_ADVISORY = "VulnerabilityAdvisory"
REPORT_NODE_LABELS: Tuple[str, ...] = (THREAT_REPORT, VULNERABILITY_ADVISORY)
assert set(REPORT_NODE_LABELS) == set(report_records.REPORT_LABELS.values())

# --------------------------------------------------------------------------- #
# Property schema (build spec §3.4)
# --------------------------------------------------------------------------- #

# No ``source_id``: the label, ``source`` and the ``record_ref`` prefix name the source, and ``source_id`` stays the
# key of ``Source`` nodes alone, so a query reads it on a ``Source`` only (build spec B60). The node writer reads
# ``NodeRow.source_id`` for its ``Source`` MATCH.
COMMON_ROW_KEYS: Tuple[str, ...] = (
    "record_ref",
    "record_id",
    "source",
    "url",
    "title",
    "title_truncated",
    "summary",
    "summary_truncated",
    "description_length",
    "description_edited",
    "published",
    "last_modified",
    "revision",
    "tlp",
    "report_tag_tlp",
    "misp_event_ids",
    "misp_report_timestamp",
    "record_digest",
    "node_rules_version",
)
_LABEL_ROW_KEYS: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: (
        "industries",
        "industries_truncated",
        "stated_zones",
        "inferred_zones",
        "zone",
        "targeted_countries",
        "targeted_countries_truncated",
        "targeted_country_codes",
        "report_tags",
        "report_tags_truncated",
        "reference_urls",
        "reference_urls_truncated",
        "adversary",
        "adversary_truncated",
        "indicator_count",
        "indicators_listed",
    ),
    VULNERABILITY_ADVISORY: (
        "kind",
        "csaf_url",
        "csaf_version",
        "vendors",
        "vendors_truncated",
        "products",
        "product_count",
        "products_truncated",
        "deployment_sectors",
        "deployment_zones",
        "deployment_countries",
        "deployment_country_codes",
        "vendor_headquarters",
        "vendor_headquarters_codes",
        "cve_count",
    ),
}
ROW_KEYS: Dict[str, FrozenSet[str]] = {
    label: frozenset(COMMON_ROW_KEYS + keys) for label, keys in _LABEL_ROW_KEYS.items()
}

# Set by the node writer itself (``Neo4jClient.merge_reports_batch``), never by a row.
MARKERS: FrozenSet[str] = frozenset(
    {"uuid", "edgeguard_managed", "edgeguard_enriched", "first_imported_at", "last_updated"}
)

# Written only by the link writer; a node write keeps them (``links_pending`` is also set to true by a node write
# whose content changed). ``link_tlp_settled`` (2026-11-29) is written by the sync's settler, not by the link writer:
# the level the settler last carried to the feed links that cite the record (``LINK_TLP_SETTLED``).
LINK_TLP_SETTLED = "link_tlp_settled"
_LINK_STATE_KEYS: Tuple[str, ...] = (
    "link_versions",
    "link_rules",
    "links_pending",
    "links_retry_count",
    "links_retry_after",
    "links_updated_at",
    LINK_TLP_SETTLED,
)
LINK_PHASE_NODE_PROPS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(
        (
            "indicator_keys",
            "indicators_linked",
            "indicators_unkeyable",
            "unresolved_indicators",
            "indicators_beyond_list",
            "indicators_beyond_cap_unlinked",
            "cves_linked",
            "unresolved_cves",
            "malware_names",
            "malware_linked",
            "unresolved_malware",
            "actor_names",
            "actor_names_dropped",
            "actors_linked",
            "unresolved_actors",
            "technique_ids",
            "techniques_linked",
            "unresolved_techniques",
            "revoked_ids_translated",
            "invalid_attack_ids",
            "cited_tactic_ids",
            "sectors_linked",
            "unresolved_sectors",
            "unresolved_total",
            "links_write_id_indicators",
            *_LINK_STATE_KEYS,
        )
    ),
    VULNERABILITY_ADVISORY: frozenset(
        (
            "cves_linked",
            "unresolved_cves",
            "cves_without_entry",
            "cves_with_several_entries",
            "sectors_linked",
            "unresolved_sectors",
            "unresolved_total",
            *_LINK_STATE_KEYS,
        )
    ),
}

# Set by the sync when a node's MISP row does not bind (invalid, rejected, not a record; or, read again by the re-link
# pass, soft-deleted in MISP), to the time it first found so (2026-11-28): the re-link pass leaves such a node out
# (``report_links.relink_due``), so its row is not read and counted again on every run while its event is not listed.
# No node write keeps it (closed schema): a write of the node, once its row binds again in a listed event or on a full
# sync, removes it. A restricted node keeps it.
RELINK_HELD_AT = "relink_held_at"
RELINK_HOLD_KEYS: FrozenSet[str] = frozenset({RELINK_HELD_AT})

ALLOWED: Dict[str, FrozenSet[str]] = {
    label: ROW_KEYS[label] | MARKERS | LINK_PHASE_NODE_PROPS[label] | RELINK_HOLD_KEYS for label in REPORT_NODE_LABELS
}
# The link-phase keys that hold what a record states in its own words (2026-11-28): the malware and actor names as
# the pulse spells them, and the ATT&CK values that are no valid id. A restricted node keeps the other link-phase
# keys (counters, ids, link state) and never these: a node write removes them when its row is restricted, and the
# link writer writes them as null for a restricted record (``actor_names_dropped`` is a count and stays).
LINK_PHASE_STATED_LISTS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(("malware_names", "actor_names", "invalid_attack_ids")),
    VULNERABILITY_ADVISORY: frozenset(),
}

# What a restricted (amber, amber+strict, red, unknown) node keeps of its row: ids, dates, counts and bookkeeping.
# Never the title, summary, summary_truncated or description_length (build spec B14).
_RESTRICTED_COMMON: Tuple[str, ...] = (
    "record_ref",
    "record_id",
    "source",
    "url",
    "published",
    "last_modified",
    "revision",
    "tlp",
    "report_tag_tlp",
    "misp_event_ids",
    "misp_report_timestamp",
    "record_digest",
    "node_rules_version",
    "description_edited",
)
RESTRICTED_ROW_KEYS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(_RESTRICTED_COMMON + ("indicator_count", "indicators_listed")),
    VULNERABILITY_ADVISORY: frozenset(_RESTRICTED_COMMON + ("kind", "cve_count", "product_count")),
}
RESTRICTED_KEEP: Dict[str, FrozenSet[str]] = {
    label: RESTRICTED_ROW_KEYS[label]
    | MARKERS
    | (LINK_PHASE_NODE_PROPS[label] - LINK_PHASE_STATED_LISTS[label])
    | RELINK_HOLD_KEYS
    for label in REPORT_NODE_LABELS
}

for _label in REPORT_NODE_LABELS:
    assert not ROW_KEYS[_label] & MARKERS, f"{_label}: a row key is a marker"
    assert not ROW_KEYS[_label] & LINK_PHASE_NODE_PROPS[_label], f"{_label}: a row key is a link-phase key"
    assert not RELINK_HOLD_KEYS & (ROW_KEYS[_label] | MARKERS | LINK_PHASE_NODE_PROPS[_label]), f"{_label}: hold key"
    assert RESTRICTED_ROW_KEYS[_label] <= ROW_KEYS[_label], f"{_label}: a restricted key is no row key"
    assert LINK_PHASE_STATED_LISTS[_label] <= LINK_PHASE_NODE_PROPS[_label], f"{_label}: a stated list is no link key"

# --------------------------------------------------------------------------- #
# Caps (build spec §3.6)
# --------------------------------------------------------------------------- #

# Texts: (cap in characters). ``title`` is cut at a word end (``report_records.cut_at_word_end``); ``summary`` is
# ``text_caps.cap_text`` of the description; a URL or a name over its cap is left out whole (a cut URL or name
# would be another value).
TEXT_CAPS: Dict[str, int] = {
    "title": 255,
    "summary": text_caps.SUMMARY_CAP,
    "url": 500,
    "csaf_url": 500,
    "adversary": 200,
    "vendor_headquarters": 200,
}
# Lists: node property -> (record field, item count, item length). An item longer than its cap is left out (never
# cut); a list longer than its count keeps its first items in record order; either sets ``<property>_truncated``.
LIST_CAPS: Dict[str, Tuple[str, int, int]] = {
    "industries": ("industries", 30, 64),
    "targeted_countries": ("targeted_countries", 60, 100),
    "report_tags": ("tags", 30, 64),
    "reference_urls": ("references", 20, 500),
    "vendors": ("vendors", 100, 200),
    "products": ("products", 30, 300),
}
_LIST_CAPS_OF: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: ("industries", "targeted_countries", "report_tags", "reference_urls"),
    VULNERABILITY_ADVISORY: ("vendors", "products"),
}
for _label, _capped_names in _LIST_CAPS_OF.items():
    for _name in _capped_names:
        assert {_name, f"{_name}_truncated"} <= ROW_KEYS[_label], f"{_label}.{_name}: a capped list without its flag"


# --------------------------------------------------------------------------- #
# Rule version
# --------------------------------------------------------------------------- #


def _sha12(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=sorted)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def node_rules_inputs() -> Dict[str, Any]:
    """Every rule a node row depends on beyond its record, as JSON-able values: the OTX industry table, the sector
    keywords and negative keywords, the zone detection threshold in effect (``EDGEGUARD_ZONE_DETECT_THRESHOLD``),
    the ICS sector and country table versions, the text caps' version, and this module's schema and caps."""
    import config

    return {
        "otx_industry_zone_aliases": dict(config.OTX_INDUSTRY_ZONE_ALIASES),
        "sector_keywords": {zone: list(words) for zone, words in config.SECTOR_KEYWORDS.items()},
        "sector_negative_keywords": {zone: list(words) for zone, words in config.SECTOR_NEGATIVE_KEYWORDS.items()},
        "zone_detect_threshold": float(config.ZONE_DETECT_THRESHOLD),
        "ics_sector_table_version": ics_sectors.ICS_SECTOR_TABLE_VERSION,
        "country_table_version": country_codes.table_version(),
        "text_caps_version": text_caps.TEXT_CAPS_VERSION,
        "row_keys": {label: sorted(keys) for label, keys in ROW_KEYS.items()},
        "restricted_keep": {label: sorted(keys) for label, keys in RESTRICTED_ROW_KEYS.items()},
        "text_caps": dict(TEXT_CAPS),
        "list_caps": {name: list(spec) for name, spec in LIST_CAPS.items()},
    }


def compute_node_rules_version(inputs: Mapping[str, Any]) -> str:
    """``"nodes-v1|" + sha12`` of the canonical JSON of *inputs* (``node_rules_inputs``)."""
    return "nodes-v1|" + _sha12(dict(inputs))


_version_cache: Dict[Tuple[Any, ...], str] = {}


def node_rules_version() -> str:
    """The rule version in effect (``NODE_RULES_VERSION``). Computed once per set of rule objects: a test that
    replaces a table or the threshold gets the version of its own rules."""
    import config

    key = (
        float(config.ZONE_DETECT_THRESHOLD),
        id(config.OTX_INDUSTRY_ZONE_ALIASES),
        id(config.SECTOR_KEYWORDS),
        id(config.SECTOR_NEGATIVE_KEYWORDS),
        country_codes.table_version(),
    )
    cached = _version_cache.get(key)
    if cached is None:
        cached = _version_cache[key] = compute_node_rules_version(node_rules_inputs())
    return cached


def __getattr__(name: str) -> Any:
    """``NODE_RULES_VERSION``, computed on first use (it reads ``config``, which this module does not import at
    load)."""
    if name == "NODE_RULES_VERSION":
        return node_rules_version()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# --------------------------------------------------------------------------- #
# Node rows
# --------------------------------------------------------------------------- #


class NodeRow(NamedTuple):
    """The row of one report node (``node_row``)."""

    label: str
    uuid: str
    record_ref: str
    source_id: str
    props: Dict[str, Any]  # exactly ``ROW_KEYS[label]``; None removes the property
    restricted: bool
    # Values the sync reports once per run (public records only): ``countries`` (names the country table does not
    # hold) and ``ics_sectors`` (sector values that are no CISA sector name).
    unmapped: Dict[str, Tuple[str, ...]]


def _capped_list(values: Any, max_items: int, max_chars: int) -> Tuple[Optional[List[str]], bool]:
    """``(items, truncated)``: the string items of *values* of at most *max_chars* characters, the first
    *max_items* in order; *truncated* when an item was left out or the list was cut. None for no item."""
    kept: List[str] = []
    dropped = False
    for value in values if isinstance(values, (list, tuple)) else []:
        if not isinstance(value, str) or not value:
            continue
        if len(value) > max_chars:
            dropped = True
            continue
        kept.append(value)
    truncated = dropped or len(kept) > max_items
    kept = kept[:max_items]
    return (kept or None), truncated


def _capped_name(value: Any, cap: int) -> Tuple[Optional[str], bool]:
    """``(value, truncated)``: a name whole when it has at most *cap* characters, else None and True."""
    if not isinstance(value, str) or not value:
        return None, False
    return (value, False) if len(value) <= cap else (None, True)


def _url(value: Any, cap: int) -> Optional[str]:
    return value if isinstance(value, str) and value and len(value) <= cap else None


def _sorted_or_none(values: Iterable[str]) -> Optional[List[str]]:
    out = sorted(set(values))
    return out or None


def _common(
    record: Mapping[str, Any],
    *,
    misp_event_id: Any,
    misp_report_timestamp: Optional[int],
    tlp: str,
    report_tag_tlp: Optional[str],
    description_edited: bool,
) -> Dict[str, Any]:
    raw_title = record.get("title")
    title = report_records.cut_at_word_end(raw_title, TEXT_CAPS["title"]) if isinstance(raw_title, str) else None
    summary, summary_truncated, description_length = text_caps.cap_text(
        record.get("description") or "", TEXT_CAPS["summary"], older_cut=False, emphasis=True
    )
    return {
        "record_ref": record["record_ref"],
        "record_id": record["record_id"],
        "source": [record["source"]],
        "url": _url(record.get("url"), TEXT_CAPS["url"]),
        "title": title or None,
        "title_truncated": bool(isinstance(raw_title, str) and title != raw_title),
        "summary": summary or None,
        "summary_truncated": summary_truncated,
        "description_length": description_length,
        "description_edited": bool(description_edited),
        "published": report_records.iso_datetime(record.get("published")),
        "last_modified": report_records.iso_datetime(record.get("last_modified")),
        "revision": record.get("revision"),
        "tlp": tlp,
        "report_tag_tlp": report_tag_tlp,
        "misp_event_ids": [str(misp_event_id)],
        "misp_report_timestamp": misp_report_timestamp,
        "record_digest": record["digest"],
        "node_rules_version": node_rules_version(),
    }


def _lists(record: Mapping[str, Any], names: Sequence[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name in names:
        field, max_items, max_chars = LIST_CAPS[name]
        out[name], out[f"{name}_truncated"] = _capped_list(record.get(field), max_items, max_chars)
    return out


def _threat_report(record: Mapping[str, Any], unmapped: Dict[str, Tuple[str, ...]]) -> Dict[str, Any]:
    import config

    industries = record.get("industries") or []
    stated = sorted(config.otx_industry_zones(industries))
    tags = [t for t in record.get("tags") or [] if isinstance(t, str)]
    text = " ".join([record.get("title") or "", record.get("description") or "", *tags])
    inferred = sorted({z for z in config.detect_zones_from_text(text, context="body") if z != "global"})
    codes: List[str] = []
    unknown: List[str] = []
    for name in record.get("targeted_countries") or []:
        _display, code, kind = country_codes.normalise_country(name)
        if code:
            codes.append(code)
        elif kind == country_codes.KIND_UNKNOWN:
            unknown.append(name)
    unmapped["countries"] = tuple(sorted(set(unknown)))
    adversary, adversary_truncated = _capped_name(record.get("adversary"), TEXT_CAPS["adversary"])
    row = {
        **_lists(record, _LIST_CAPS_OF[THREAT_REPORT]),
        "stated_zones": stated or None,
        "inferred_zones": inferred or None,
        "zone": stated or ["global"],
        "targeted_country_codes": _sorted_or_none(codes),
        "adversary": adversary,
        "adversary_truncated": adversary_truncated,
        "indicator_count": record.get("indicator_count"),
        "indicators_listed": len(record.get("indicators") or []),
    }
    return row


def _vulnerability_advisory(record: Mapping[str, Any], unmapped: Dict[str, Tuple[str, ...]]) -> Dict[str, Any]:
    canonical, unknown_sectors = ics_sectors.normalise_sectors(record.get("deployment_sectors") or [])
    unmapped["ics_sectors"] = tuple(unknown_sectors)
    countries: List[str] = []
    codes: List[str] = []
    unknown: List[str] = []
    for name in record.get("deployment_countries") or []:
        display, code, kind = country_codes.normalise_country(name)
        if display:
            countries.append(display)
        if code:
            codes.append(code)
        elif kind == country_codes.KIND_UNKNOWN:
            unknown.append(name)
    headquarters, _hq_cut = _capped_name(record.get("vendor_headquarters"), TEXT_CAPS["vendor_headquarters"])
    unmapped["countries"] = tuple(sorted(set(unknown)))
    hq_codes = country_codes.codes_in_text(headquarters) if headquarters else []
    products = record.get("products") or []
    return {
        **_lists(record, _LIST_CAPS_OF[VULNERABILITY_ADVISORY]),
        "kind": record.get("kind"),
        "csaf_url": _url(record.get("csaf_url"), TEXT_CAPS["csaf_url"]),
        "csaf_version": record.get("version"),
        "product_count": len(products),
        "deployment_sectors": _sorted_or_none([*canonical, *unknown_sectors]),
        "deployment_zones": ics_sectors.deployment_zones(canonical) or None,
        "deployment_countries": _sorted_or_none(countries),
        "deployment_country_codes": _sorted_or_none(codes),
        "vendor_headquarters": headquarters,
        "vendor_headquarters_codes": hq_codes or None,
        "cve_count": len(record.get("cve_ids") or []),
    }


# The stored values a node's links derive from beside its record: when one differs from the row, the node write
# marks the node ``links_pending`` (the link writer rebuilds its links and clears the mark).
CONTENT_STATE_KEYS: Tuple[str, ...] = ("record_digest", "tlp", "node_rules_version")


def content_changed(props: Mapping[str, Any], state: Optional[Mapping[str, Any]]) -> bool:
    """Whether writing a row with *props* changes the content of its node: True when the node is absent (*state*
    None, else the node's stored values, ``Neo4jClient.report_node_states``) or its ``record_digest``, ``tlp`` or
    ``node_rules_version`` differs from the row's (build spec PR4-7)."""
    if state is None:
        return True
    return any(state.get(key) != props.get(key) for key in CONTENT_STATE_KEYS)


def is_restricted(tlp: Any) -> bool:
    """Whether a TLP level withholds a report's text: anything but white, clear and green (unknown included)."""
    return report_records.tlp_level(tlp) not in report_records.PUBLIC_TLP


def node_row(
    record: Mapping[str, Any],
    *,
    misp_event_id: Any,
    misp_report_timestamp: Optional[int],
    tlp: str,
    report_tag_tlp: Optional[str],
    description_edited: bool,
) -> NodeRow:
    """The node row of *record* (a record ``report_records.record_from_content`` read), listed in the MISP event
    *misp_event_id* with the report timestamp *misp_report_timestamp*, gated at *tlp*
    (``report_records.sync_gating_tlp``; *report_tag_tlp* the level the report's tags state).

    Every key of ``ROW_KEYS[label]`` is set; a restricted *tlp* sets every key outside ``RESTRICTED_KEEP`` to None.
    Raises ``ValueError`` for a record of another source or a *tlp* that is no level. Logs nothing."""
    source = record.get("source")
    if source not in report_records.REPORT_LABELS:
        raise ValueError(f"no report node for source {source!r}")
    label = report_records.REPORT_LABELS[source]
    level = report_records.tlp_level(tlp)
    if level is None:
        raise ValueError("the gating TLP is no TLP level")
    restricted = is_restricted(level)
    unmapped: Dict[str, Tuple[str, ...]] = {}
    props = _common(
        record,
        misp_event_id=misp_event_id,
        misp_report_timestamp=misp_report_timestamp,
        tlp=level,
        report_tag_tlp=report_records.tlp_level(report_tag_tlp),
        description_edited=description_edited,
    )
    props.update(
        _threat_report(record, unmapped) if label == THREAT_REPORT else _vulnerability_advisory(record, unmapped)
    )
    if set(props) != ROW_KEYS[label]:  # pragma: no cover - the schema and the builders are fixed together
        raise AssertionError(f"{label} row keys differ from ROW_KEYS: {sorted(set(props) ^ ROW_KEYS[label])}")
    if restricted:
        keep = RESTRICTED_ROW_KEYS[label]
        props = {key: (value if key in keep else None) for key, value in props.items()}
        unmapped = {}
    return NodeRow(
        label=label,
        uuid=report_records.record_uuid(record),
        record_ref=record["record_ref"],
        source_id=source,
        props=props,
        restricted=restricted,
        unmapped={key: value for key, value in unmapped.items() if value},
    )


# --------------------------------------------------------------------------- #
# API projection (build spec §2.6 PR9-1)
# --------------------------------------------------------------------------- #

# What an API answer may show of an open (white, clear, green) report node: an allowlist, so a property added to
# the schema later is withheld until it is named here. Every key of ``ALLOWED[label]`` is in exactly one of
# ``API_FIELDS[label]`` and ``REPORT_INTERNAL_KEYS[label]`` (asserted below).
_API_COMMON: Tuple[str, ...] = (
    "record_ref",
    "record_id",
    "uuid",
    "source",
    "url",
    "title",
    "title_truncated",
    "summary",
    "summary_truncated",
    "description_length",
    "published",
    "last_modified",
    "revision",
    "tlp",
)
_API_TAIL: Tuple[str, ...] = ("misp_event_ids", "first_imported_at", "last_updated")
API_FIELDS: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: _API_COMMON
    + (
        "industries",
        "industries_truncated",
        "stated_zones",
        "inferred_zones",
        "zone",
        "targeted_countries",
        "targeted_countries_truncated",
        "targeted_country_codes",
        "report_tags",
        "report_tags_truncated",
        "reference_urls",
        "reference_urls_truncated",
        "adversary",
        "adversary_truncated",
        "indicator_count",
        "indicators_listed",
    )
    + _API_TAIL,
    VULNERABILITY_ADVISORY: _API_COMMON
    + (
        "kind",
        "csaf_url",
        "csaf_version",
        "vendors",
        "vendors_truncated",
        "products",
        "product_count",
        "products_truncated",
        "deployment_sectors",
        "deployment_zones",
        "deployment_countries",
        "deployment_country_codes",
        "vendor_headquarters",
        "vendor_headquarters_codes",
        "cve_count",
    )
    + _API_TAIL,
}
# What an API answer may show of a restricted node (any TLP but white, clear and green, a missing or unknown one
# included): ids, dates and counts, never a title, summary or other stated text.
_API_RESTRICTED_COMMON: Tuple[str, ...] = (
    "record_ref",
    "record_id",
    "uuid",
    "source",
    "url",
    "published",
    "last_modified",
    "revision",
    "tlp",
    "misp_event_ids",
    "first_imported_at",
    "last_updated",
)
API_FIELDS_RESTRICTED: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: _API_RESTRICTED_COMMON + ("indicator_count", "indicators_listed"),
    VULNERABILITY_ADVISORY: _API_RESTRICTED_COMMON + ("kind", "cve_count", "product_count"),
}
# Stored keys that never leave through an API: TLP bookkeeping, record state, rule versions, ownership markers and
# the link state.
REPORT_INTERNAL_KEYS: Dict[str, FrozenSet[str]] = {
    label: frozenset(
        {
            "report_tag_tlp",
            "misp_report_timestamp",
            "record_digest",
            "node_rules_version",
            "description_edited",
            "edgeguard_managed",
            "edgeguard_enriched",
        }
    )
    | LINK_PHASE_NODE_PROPS[label]
    | RELINK_HOLD_KEYS
    for label in REPORT_NODE_LABELS
}
# Keys an API answer adds, never stored: the report label, whether the text is withheld (restricted TLP) and, when
# ``EDGEGUARD_MISP_PUBLIC_URL`` is set, the report's MISP page.
API_ONLY_KEYS: FrozenSet[str] = frozenset({"node_label", "text_withheld", "misp_report_url"})
# The keys a report node of no known label shows (a ``record_ref`` of neither source prefix): the restricted keys
# both labels share.
_API_FAIL_CLOSED: Tuple[str, ...] = _API_RESTRICTED_COMMON

for _label in REPORT_NODE_LABELS:
    _fields = set(API_FIELDS[_label])
    assert len(_fields) == len(API_FIELDS[_label]), f"{_label}: an API field is named twice"
    assert not _fields & REPORT_INTERNAL_KEYS[_label], f"{_label}: an API field is internal"
    assert _fields | REPORT_INTERNAL_KEYS[_label] == ALLOWED[_label], f"{_label}: API fields and internal keys"
    assert set(API_FIELDS_RESTRICTED[_label]) <= RESTRICTED_KEEP[_label] & _fields, f"{_label}: restricted field"
    assert not (_fields | REPORT_INTERNAL_KEYS[_label]) & API_ONLY_KEYS, f"{_label}: an API-only key is stored"

_FROM_CONFIG = object()
_CANONICAL_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def report_label_of(labels: Iterable[Any]) -> Optional[str]:
    """The report label among a node's *labels* (``ThreatReport`` before ``VulnerabilityAdvisory``), or None."""
    present = {label for label in labels or [] if isinstance(label, str)}
    for label in REPORT_NODE_LABELS:
        if label in present:
            return label
    return None


def is_report_node(props: Mapping[str, Any], labels: Iterable[Any] = ()) -> bool:
    """Whether a node is a report node: one of its *labels* is a report label, or its properties hold a
    ``record_ref`` (no other label has one), so a dict row or a map projection without labels is recognised too."""
    return report_label_of(labels) is not None or (isinstance(props, Mapping) and "record_ref" in props)


def _label_from_record_ref(record_ref: Any) -> Optional[str]:
    if not isinstance(record_ref, str):
        return None
    source, sep, _ = record_ref.partition(":")
    return report_records.REPORT_LABELS.get(source) if sep else None


def _misp_report_url(uuid: Any, misp_public_url: Any) -> Optional[str]:
    if misp_public_url is _FROM_CONFIG:
        import config

        base = config.misp_public_url()
    else:
        base = (str(misp_public_url).strip().rstrip("/") or None) if misp_public_url else None
    if base and isinstance(uuid, str) and _CANONICAL_UUID.match(uuid):
        return f"{base}/eventReports/view/{uuid}"
    return None


def api_projection(
    props: Mapping[str, Any], labels: Iterable[Any] = (), *, misp_public_url: Any = _FROM_CONFIG
) -> Dict[str, Any]:
    """The properties of a report node an API answer may show.

    The label comes from *labels*, else from the ``record_ref`` prefix (``alienvault_otx:`` / ``cisa_ics:``). A
    white, clear or green node shows ``API_FIELDS[label]``; any other (a missing or unknown ``tlp`` included) shows
    ``API_FIELDS_RESTRICTED[label]``; a ``record_ref`` of neither prefix without a report label shows only the
    restricted keys both labels share. A field the node does not hold is left out. Every answer adds
    ``node_label`` (when known), ``text_withheld`` (true unless the node is open) and, only when
    ``EDGEGUARD_MISP_PUBLIC_URL`` is set (*misp_public_url* overrides it) and the uuid is a lower-case canonical
    uuid, ``misp_report_url`` (``<url>/eventReports/view/<uuid>``). Internal properties (``REPORT_INTERNAL_KEYS``:
    record digest, rule versions, ownership markers, link state) and unknown keys never leave. A node that is no
    report node is returned as it is."""
    if not is_report_node(props, labels):
        return dict(props)
    label = report_label_of(labels) or _label_from_record_ref(props.get("record_ref"))
    open_text = label is not None and not is_restricted(props.get("tlp"))
    if label is None:
        fields: Tuple[str, ...] = _API_FAIL_CLOSED
    elif open_text:
        fields = API_FIELDS[label]
    else:
        fields = API_FIELDS_RESTRICTED[label]
    out: Dict[str, Any] = {field: props[field] for field in fields if field in props}
    if label is not None:
        out["node_label"] = label
    out["text_withheld"] = not open_text
    url = _misp_report_url(props.get("uuid"), misp_public_url)
    if url:
        out["misp_report_url"] = url
    return out
