"""Acceptance checks of the report nodes (2026-11-28): what ``ThreatReport`` and ``VulnerabilityAdvisory`` must look like.

The MISP -> Neo4j sync writes one node per report record (``report_nodes``, ``Neo4jClient.merge_reports_batch``):
an OTX pulse is a ``ThreatReport``, a CISA ICS advisory a ``VulnerabilityAdvisory``, each with one ``SOURCED_FROM``
edge to its Source. This module holds the statements and verdicts that judge them, read by the acceptance script
(``scripts/verify_fresh_baseline.py``, checks 17a-17h and 17u) and by the baseline postcheck (invariant INV-7):

* 17a: the constraints and indexes of the two labels exist and are ONLINE (``REPORT_SCHEMA``);
* 17b: an inventory (nodes per label and TLP, report links per type and evidence label, link counter sums);
* 17c: every node holds the keys its writer always sets (``REQUIRED_NODE_KEYS``, per label and per open or
  restricted TLP), dates as DATE_TIME, ``record_ref = source[0]:record_id``, the label of its source and exactly
  one ``SOURCED_FROM`` to that source naming the record alone, and no aging property;
* 17d: the uuid of each node is the one its ``record_ref`` gives (the caller recomputes it);
* 17e: no string on a node or an edge incident to one exceeds ``STRING_CAP`` and no list item its cap; no raw text;
* 17f: a restricted node (anything but white, clear, green; a missing or unknown ``tlp`` included) holds only
  ``RESTRICTED_NODE_KEYS``, no sector label and no edge with stated text (``EDGE_TEXT_KEYS``);
* 17g: an OTX indicator's ``SOURCED_FROM`` copy of a pulse that is not public carries none of the pulse's text, and
  an OTX CVE or Vulnerability item's copy whose TLP is not public carries no description;
* 17h: every ``alienvault_otx:`` / ``cisa_ics:`` record reference an item's ``SOURCED_FROM`` cites resolves to a
  report node, those on the collectors' ``report_pending`` and ``report_not_in_misp`` lists excluded and listed;
* 17u: an EdgeGuard report node holds no key outside ``ALLOWED_NODE_KEYS`` (the closed schema).

Every check over a set is informational ("not exercised") on an empty set, fails on any defect, and a missing
count fails. The key lists here are literals, written apart from ``report_nodes`` on purpose: a test pins them
against the writer's, so a change to what the writer stores must change the checks too. ``REPORT_REL_SPEC``
declares the eight report link types (written by the link writer) with their endpoints and evidence labels.

The statements return ids, key names, types, lengths and counts only, never a text value (title, summary,
stated names), so a report's text cannot reach a check's output. Standard library only; never imports ``config``.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

THREAT_REPORT = "ThreatReport"
VULNERABILITY_ADVISORY = "VulnerabilityAdvisory"
# The label of each report source's records (``report_records.REPORT_LABELS``; pinned by a test).
REPORT_LABELS: Dict[str, str] = {"alienvault_otx": THREAT_REPORT, "cisa_ics": VULNERABILITY_ADVISORY}
REPORT_NODE_LABELS: Tuple[str, ...] = (THREAT_REPORT, VULNERABILITY_ADVISORY)
LABEL_SOURCES: Dict[str, str] = {label: source for source, label in REPORT_LABELS.items()}
# TLP levels whose report text the graph holds (``report_records.PUBLIC_TLP``).
PUBLIC_TLP: Tuple[str, ...] = ("white", "clear", "green")
# The sector labels a ThreatReport carries for its zones (``sector_labels.SECTOR_LABELS``).
SECTOR_LABELS: Tuple[str, ...] = ("Energy", "Finance", "Healthcare")


class RelSpec(NamedTuple):
    """A report link type: its start and end labels and the evidence labels it may carry, with the confidence of
    each (build spec §3.5)."""

    start: str
    end: str
    match_types: Mapping[str, float]


_SOURCE_REPORT = {"source_report": 1.0}
# The eight report link types (build spec §3.5, B1, B2). ``otx_pulse_attribute`` only on a REPORTS_INDICATOR from a
# capped report (the members beyond the record's list, joined through the items' ``source_refs``).
REPORT_REL_SPEC: Dict[str, RelSpec] = {
    "REPORTS_INDICATOR": RelSpec(THREAT_REPORT, "Indicator", {"source_report": 1.0, "otx_pulse_attribute": 0.9}),
    "REPORTS_MALWARE": RelSpec(THREAT_REPORT, "Malware", _SOURCE_REPORT),
    "REPORTS_ACTOR": RelSpec(THREAT_REPORT, "ThreatActor", _SOURCE_REPORT),
    "REPORTS_CVE": RelSpec(THREAT_REPORT, "CVE", _SOURCE_REPORT),
    "REPORTS_TECHNIQUE": RelSpec(THREAT_REPORT, "Technique", _SOURCE_REPORT),
    "STATES_TARGETED_SECTOR": RelSpec(THREAT_REPORT, "Sector", _SOURCE_REPORT),
    "ADVISES_ON_CVE": RelSpec(VULNERABILITY_ADVISORY, "CVE", _SOURCE_REPORT),
    "STATES_DEPLOYMENT_SECTOR": RelSpec(VULNERABILITY_ADVISORY, "Sector", _SOURCE_REPORT),
}
REPORT_REL_TYPES: Tuple[str, ...] = tuple(REPORT_REL_SPEC)
# What a report's edges state of its text (build spec §3.2): a restricted report's edges carry none of it.
EDGE_TEXT_KEYS: Tuple[str, ...] = (
    "cited_names",
    "cited_industries",
    "cited_sectors",
    "summary",
    "summary_truncated",
    "remediation_categories",
    "affected_product_names",
    "affected_products_truncated",
)

# --------------------------------------------------------------------------- #
# The node schema (build spec §3.4), written apart from ``report_nodes``
# --------------------------------------------------------------------------- #

MARKER_KEYS: FrozenSet[str] = frozenset(
    {"uuid", "edgeguard_managed", "edgeguard_enriched", "first_imported_at", "last_updated"}
)
_COMMON_ROW_KEYS = (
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
ROW_KEYS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(
        _COMMON_ROW_KEYS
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
    ),
    VULNERABILITY_ADVISORY: frozenset(
        _COMMON_ROW_KEYS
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
    ),
}
_LINK_STATE_KEYS = (
    "link_versions",
    "link_rules",
    "links_pending",
    "links_retry_count",
    "links_retry_after",
    "links_updated_at",
)
LINK_PHASE_KEYS: Dict[str, FrozenSet[str]] = {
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
        )
        + _LINK_STATE_KEYS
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
        )
        + _LINK_STATE_KEYS
    ),
}
# Every key an EdgeGuard report node may hold (17u).
ALLOWED_NODE_KEYS: Dict[str, FrozenSet[str]] = {
    label: ROW_KEYS[label] | MARKER_KEYS | LINK_PHASE_KEYS[label] for label in REPORT_NODE_LABELS
}
_RESTRICTED_COMMON = (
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
# The link-phase keys that hold a record's stated names (``report_nodes.LINK_PHASE_STATED_LISTS``): a restricted node
# holds none of them.
LINK_PHASE_STATED_KEYS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(("malware_names", "actor_names", "invalid_attack_ids")),
    VULNERABILITY_ADVISORY: frozenset(),
}
# Every key a restricted report node may hold (17f, build spec B14): ids, dates, counts, markers and link state;
# never a title, summary, summary_truncated, description_length or a stated name list.
RESTRICTED_NODE_KEYS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(_RESTRICTED_COMMON + ("indicator_count", "indicators_listed"))
    | MARKER_KEYS
    | (LINK_PHASE_KEYS[THREAT_REPORT] - LINK_PHASE_STATED_KEYS[THREAT_REPORT]),
    VULNERABILITY_ADVISORY: frozenset(_RESTRICTED_COMMON + ("kind", "cve_count", "product_count"))
    | MARKER_KEYS
    | (LINK_PHASE_KEYS[VULNERABILITY_ADVISORY] - LINK_PHASE_STATED_KEYS[VULNERABILITY_ADVISORY]),
}
# The keys a node write always sets to a value (17c), by label and by open (white, clear, green) or restricted TLP.
_REQUIRED_COMMON = (
    "uuid",
    "last_updated",
    "record_ref",
    "record_id",
    "source",
    "tlp",
    "misp_event_ids",
    "record_digest",
    "node_rules_version",
    "description_edited",
)
_REQUIRED_OPEN = ("title_truncated", "summary_truncated", "description_length")
REQUIRED_NODE_KEYS: Dict[Tuple[str, bool], Tuple[str, ...]] = {
    (THREAT_REPORT, True): _REQUIRED_COMMON
    + _REQUIRED_OPEN
    + (
        "zone",
        "indicator_count",
        "indicators_listed",
        "industries_truncated",
        "targeted_countries_truncated",
        "report_tags_truncated",
        "reference_urls_truncated",
        "adversary_truncated",
    ),
    (THREAT_REPORT, False): _REQUIRED_COMMON + ("indicator_count", "indicators_listed"),
    (VULNERABILITY_ADVISORY, True): _REQUIRED_COMMON
    + _REQUIRED_OPEN
    + ("product_count", "cve_count", "vendors_truncated", "products_truncated"),
    (VULNERABILITY_ADVISORY, False): _REQUIRED_COMMON + ("product_count", "cve_count"),
}
# The node's dates, stored as DATE_TIME (the Bolt driver writes a timezone-aware datetime so).
DATE_KEYS: Tuple[str, ...] = ("published", "last_modified")
# The aging properties of an Indicator (``indicator_aging.AGING_MAP_KEYS``): a report never ages.
AGING_KEYS: Tuple[str, ...] = (
    "aging_basis",
    "aging_tier",
    "aging_factor",
    "aging_since",
    "confidence_score",
    "active",
    "retired_at",
    "retired_by",
    "aging_evaluated_at",
)
# Keys that would hold a report's raw text: never on a report node or an edge incident to one (17e).
RAW_TEXT_KEYS: Tuple[str, ...] = ("description", "content", "raw_data")
# Text caps (build spec §3.6): no string over STRING_CAP characters, no list item over LIST_ITEM_CAP (product
# names PRODUCT_ITEM_CAP), on a report node or an edge incident to one.
STRING_CAP = 600
LIST_ITEM_CAP = 500
PRODUCT_ITEM_CAP = 300
PRODUCT_LIST_KEYS: Tuple[str, ...] = ("products", "affected_product_names")
# A node summary is the description cut at this many characters (``text_caps.SUMMARY_CAP``).
SUMMARY_CAP = 500
# The pulse text an OTX indicator copies (``report_records.OTX_COPY_TEXT_KEYS``).
OTX_COPY_TEXT_KEYS: Tuple[str, ...] = (
    "pulse_name",
    "pulse_tags",
    "pulse_references",
    "targeted_countries",
    "description",
    "pulse_author",
)
# The numeric link counters 17b sums (written by the link writer).
LINK_COUNTERS: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: (
        "indicators_linked",
        "unresolved_indicators",
        "cves_linked",
        "unresolved_cves",
        "malware_linked",
        "actors_linked",
        "techniques_linked",
        "revoked_ids_translated",
        "sectors_linked",
        "unresolved_sectors",
        "unresolved_total",
    ),
    VULNERABILITY_ADVISORY: (
        "cves_linked",
        "unresolved_cves",
        "cves_without_entry",
        "cves_with_several_entries",
        "sectors_linked",
        "unresolved_sectors",
        "unresolved_total",
    ),
}

# The collectors' record lists (``report_records``): per source, in its collector's incremental state
# (``<state source>.incremental``), the records whose push failed (``report_pending``) and those MISP will not hold
# (``report_not_in_misp``: given up, in a foreign event, deleted in MISP, or no longer at the source).
STATE_SOURCES: Dict[str, str] = {"alienvault_otx": "otx", "cisa_ics": "cisa_ics"}
PENDING_STATE_KEY = "report_pending"
NOT_IN_MISP_STATE_KEY = "report_not_in_misp"

# --------------------------------------------------------------------------- #
# 17a: schema
# --------------------------------------------------------------------------- #

# name -> (type, labels, properties). The constraints' own indexes carry the constraints' names. Neo4j 5 and later
# name the constraint type NODE_PROPERTY_UNIQUENESS (4.x: UNIQUENESS, also accepted).
REPORT_SCHEMA_CONSTRAINTS: Dict[str, Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = {
    "threatreport_key": ("NODE_PROPERTY_UNIQUENESS", (THREAT_REPORT,), ("record_ref",)),
    "vulnerabilityadvisory_key": ("NODE_PROPERTY_UNIQUENESS", (VULNERABILITY_ADVISORY,), ("record_ref",)),
}
_TYPE_ALIASES: Dict[str, Tuple[str, ...]] = {"NODE_PROPERTY_UNIQUENESS": ("NODE_PROPERTY_UNIQUENESS", "UNIQUENESS")}
REPORT_SCHEMA_INDEXES: Dict[str, Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = {
    "threatreport_key": ("RANGE", (THREAT_REPORT,), ("record_ref",)),
    "vulnerabilityadvisory_key": ("RANGE", (VULNERABILITY_ADVISORY,), ("record_ref",)),
    "threatreport_uuid": ("RANGE", (THREAT_REPORT,), ("uuid",)),
    "vulnerabilityadvisory_uuid": ("RANGE", (VULNERABILITY_ADVISORY,), ("uuid",)),
    "threatreport_published": ("RANGE", (THREAT_REPORT,), ("published",)),
    "vulnerabilityadvisory_published": ("RANGE", (VULNERABILITY_ADVISORY,), ("published",)),
    "report_text": ("FULLTEXT", (THREAT_REPORT, VULNERABILITY_ADVISORY), ("title", "summary")),
    "entity_text": ("FULLTEXT", ("Malware", "Tactic", "Technique", "ThreatActor", "Tool"), ("name", "description")),
}
SCHEMA_INDEXES_QUERY = (
    "SHOW INDEXES YIELD name, type, state, labelsOrTypes, properties WHERE name IN $names "
    "RETURN name, type, state, labelsOrTypes AS labels, properties ORDER BY name"
)
SCHEMA_CONSTRAINTS_QUERY = (
    "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties WHERE name IN $names "
    "RETURN name, type, labelsOrTypes AS labels, properties ORDER BY name"
)


def schema_params(kind: str) -> Dict[str, Any]:
    """The parameters of ``SCHEMA_INDEXES_QUERY`` (*kind* ``indexes``) or ``SCHEMA_CONSTRAINTS_QUERY``."""
    names = REPORT_SCHEMA_INDEXES if kind == "indexes" else REPORT_SCHEMA_CONSTRAINTS
    return {"names": sorted(names)}


def _definition_problems(
    rows: Sequence[Mapping[str, Any]],
    expected: Mapping[str, Tuple[str, Tuple[str, ...], Tuple[str, ...]]],
    *,
    online: bool,
) -> List[str]:
    by_name = {r.get("name"): r for r in rows if isinstance(r, Mapping)}
    problems: List[str] = []
    for name, (kind, labels, props) in sorted(expected.items()):
        row = by_name.get(name)
        if row is None:
            problems.append(f"{name}: missing")
            continue
        if str(row.get("type") or "").upper() not in _TYPE_ALIASES.get(kind, (kind,)):
            problems.append(f"{name}: type {row.get('type')}, expected {kind}")
        if sorted(row.get("labels") or []) != sorted(labels) or list(row.get("properties") or []) != list(props):
            problems.append(
                f"{name}: on {row.get('labels')} {row.get('properties')}, expected {list(labels)} {list(props)}"
            )
        if online and str(row.get("state") or "").upper() != "ONLINE":
            problems.append(f"{name}: {row.get('state')}")
    return problems


def schema_verdict(
    index_rows: Sequence[Mapping[str, Any]], constraint_rows: Sequence[Mapping[str, Any]]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17a: fails when a constraint or index of ``REPORT_SCHEMA_*`` is missing, defined otherwise or not ONLINE (the
    constraints' own indexes included); always judged."""
    problems = _definition_problems(constraint_rows, REPORT_SCHEMA_CONSTRAINTS, online=False)
    problems += _definition_problems(index_rows, REPORT_SCHEMA_INDEXES, online=True)
    detail: Dict[str, Any] = {
        "constraints": sorted(REPORT_SCHEMA_CONSTRAINTS),
        "indexes": sorted(REPORT_SCHEMA_INDEXES),
        "problems": problems,
    }
    if problems:
        detail["hint"] = "the sync creates them (Neo4jClient.create_indexes); a FULLTEXT index needs no APOC"
    return not problems, detail


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


def _as_list(expr: str) -> str:
    """``expr`` as a list in Cypher: ``[]`` for null, ``[x]`` for a scalar (no APOC)."""
    return f"CASE WHEN {expr} IS NULL THEN [] WHEN valueType({expr}) STARTS WITH 'LIST' THEN {expr} ELSE [{expr}] END"


def _defects(row: Optional[Mapping[str, Any]], columns: Iterable[str]) -> Optional[int]:
    """The sum of *columns* of *row*, or None when the row or a column is missing or not a whole number."""
    if not isinstance(row, Mapping):
        return None
    total = 0
    for column in columns:
        value = row.get(column)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
        total += value
    return total


def _count(row: Optional[Mapping[str, Any]], column: str) -> Optional[int]:
    value = row.get(column) if isinstance(row, Mapping) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def set_verdict(defects: Optional[int], judged: Optional[int]) -> Optional[bool]:
    """The verdict of a check over a set: fails on a defect or a missing count, informational on an empty set,
    else passes."""
    if defects is None or judged is None:
        return False
    if defects:
        return False
    return True if judged else None


def combined_verdict(verdicts: Iterable[Optional[bool]]) -> Optional[bool]:
    """Fails when one fails; passes when one passes and none fails; else informational."""
    verdicts = tuple(verdicts)
    if any(v is False for v in verdicts):
        return False
    return True if any(v is True for v in verdicts) else None


def node_params(label: str) -> Dict[str, Any]:
    """The parameters of the per-label node statements of this module."""
    return {
        "public": list(PUBLIC_TLP),
        "source": LABEL_SOURCES[label],
        "required_open": list(REQUIRED_NODE_KEYS[(label, True)]),
        "required_restricted": list(REQUIRED_NODE_KEYS[(label, False)]),
        "dates": list(DATE_KEYS),
        "aging": list(AGING_KEYS),
        "allowed": sorted(ALLOWED_NODE_KEYS[label]),
        "keep": sorted(RESTRICTED_NODE_KEYS[label]),
        "sector_labels": list(SECTOR_LABELS),
        "edge_text_keys": list(EDGE_TEXT_KEYS),
        "raw_keys": list(RAW_TEXT_KEYS),
        "string_cap": STRING_CAP,
        "item_cap": LIST_ITEM_CAP,
        "product_cap": PRODUCT_ITEM_CAP,
        "product_keys": list(PRODUCT_LIST_KEYS),
        "summary_cap": SUMMARY_CAP,
        "counters": list(LINK_COUNTERS[label]),
    }


# --------------------------------------------------------------------------- #
# 17b: inventory
# --------------------------------------------------------------------------- #

INVENTORY_NODES_QUERY = (
    "MATCH (n) WHERE n:ThreatReport OR n:VulnerabilityAdvisory "
    "RETURN CASE WHEN n:ThreatReport THEN 'ThreatReport' ELSE 'VulnerabilityAdvisory' END AS label, "
    "n.tlp AS tlp, count(*) AS nodes, sum(CASE WHEN n.edgeguard_managed = true THEN 1 ELSE 0 END) AS managed, "
    "sum(CASE WHEN n.links_pending = true THEN 1 ELSE 0 END) AS links_pending, "
    "sum(CASE WHEN n.description_edited = true THEN 1 ELSE 0 END) AS description_edited "
    "ORDER BY label, tlp"
)
INVENTORY_LINKS_QUERY = (
    "MATCH (n)-[r]->() WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND type(r) IN $types "
    "RETURN type(r) AS type, r.match_type AS match_type, count(*) AS links ORDER BY type, match_type"
)


def _counter_sums_query(label: str) -> str:
    sums = ", ".join(
        f"{c}: sum(CASE WHEN valueType(n.{c}) STARTS WITH 'INTEGER' THEN n.{c} ELSE 0 END)"
        for c in LINK_COUNTERS[label]
    )
    return f"MATCH (n:{label}) RETURN count(n) AS nodes, {{{sums}}} AS counters"


INVENTORY_COUNTERS_QUERIES: Dict[str, str] = {label: _counter_sums_query(label) for label in REPORT_NODE_LABELS}


def inventory_params() -> Dict[str, Any]:
    return {"types": list(REPORT_REL_TYPES)}


# --------------------------------------------------------------------------- #
# 17c: complete nodes
# --------------------------------------------------------------------------- #


def _nodes_complete_query(label: str) -> str:
    """17c over the nodes of *label*. A node holding both report labels fails the source check of one of them."""
    return (
        f"MATCH (n:{label}) "
        "WITH n, coalesce(n.tlp IN $public, false) AS open "
        "WITH n, open, "
        "[k IN CASE WHEN open THEN $required_open ELSE $required_restricted END WHERE n[k] IS NULL] AS missing, "
        "[k IN $dates WHERE n[k] IS NOT NULL AND NOT valueType(n[k]) STARTS WITH 'ZONED DATETIME'] AS not_datetime, "
        "[k IN $aging WHERE n[k] IS NOT NULL] AS aging, "
        "[(n)-[sf:SOURCED_FROM]->(s:Source) | {source: s.source_id, refs: sf.source_refs, raw: sf.raw_data IS NOT NULL}] "
        "AS edges, "
        f"{_as_list('n.source')} AS sources "
        "WITH n, open, missing, not_datetime, aging, "
        "n.record_ref IS NULL OR n.record_ref <> coalesce(sources[0], '') + ':' + coalesce(toString(n.record_id), '') "
        "AS ref_mismatch, "
        "sources <> [$source] AS wrong_source, "
        "size(edges) <> 1 OR coalesce(edges[0].source <> $source, true) OR coalesce(edges[0].refs <> [n.record_ref], true) "
        "OR edges[0].raw AS edge_wrong "
        "RETURN count(n) AS nodes, sum(CASE WHEN open THEN 1 ELSE 0 END) AS open_nodes, "
        "sum(CASE WHEN size(missing) > 0 THEN 1 ELSE 0 END) AS missing_required, "
        "sum(CASE WHEN size(not_datetime) > 0 THEN 1 ELSE 0 END) AS dates_not_datetime, "
        "sum(CASE WHEN ref_mismatch THEN 1 ELSE 0 END) AS record_ref_mismatch, "
        "sum(CASE WHEN wrong_source THEN 1 ELSE 0 END) AS wrong_source, "
        "sum(CASE WHEN edge_wrong THEN 1 ELSE 0 END) AS wrong_sourced_from, "
        "sum(CASE WHEN size(aging) > 0 THEN 1 ELSE 0 END) AS aging_keys, "
        "collect(CASE WHEN size(missing) + size(not_datetime) + size(aging) > 0 OR ref_mismatch OR wrong_source "
        "OR edge_wrong THEN {record_ref: n.record_ref, missing: missing, not_datetime: not_datetime, aging: aging, "
        "record_ref_mismatch: ref_mismatch, wrong_source: wrong_source, wrong_sourced_from: edge_wrong} END)[..10] "
        "AS examples"
    )


NODES_COMPLETE_QUERIES: Dict[str, str] = {label: _nodes_complete_query(label) for label in REPORT_NODE_LABELS}
NODES_COMPLETE_DEFECTS: Tuple[str, ...] = (
    "missing_required",
    "dates_not_datetime",
    "record_ref_mismatch",
    "wrong_source",
    "wrong_sourced_from",
    "aging_keys",
)


def nodes_complete_verdict(
    rows: Mapping[str, Mapping[str, Any]],
    item_edges: Mapping[str, Any],
    required_labels: Iterable[str] = (),
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17c: *rows* by label (``NODES_COMPLETE_QUERIES``), *item_edges* the item ``SOURCED_FROM`` count of each report
    source (``graph_shape_checks.SOURCE_SOURCED_FROM_QUERY``). Fails on a defect or a missing count, and when a
    source has item edges and its label no node (its records did not reach the graph), or a label of
    *required_labels* (``--require-otx-reports``, ``--require-cisa-ics``) has none; informational without a report
    node; else passes."""
    required = set(required_labels)
    defects: Dict[str, Optional[int]] = {}
    missing_labels: List[str] = []
    nodes_total = 0
    for label in REPORT_NODE_LABELS:
        row = rows.get(label)
        defects[label] = _defects(row, NODES_COMPLETE_DEFECTS)
        nodes = _count(row, "nodes")
        if nodes is None:
            defects[label] = None
            continue
        nodes_total += nodes
        items = item_edges.get(LABEL_SOURCES[label])
        if nodes == 0 and ((isinstance(items, int) and items > 0) or label in required):
            missing_labels.append(label)
    detail: Dict[str, Any] = {
        label: dict(rows.get(label) or {}, item_sourced_from=item_edges.get(LABEL_SOURCES[label]))
        for label in REPORT_NODE_LABELS
    }
    if missing_labels:
        detail["labels_without_nodes"] = missing_labels
        detail["hint"] = (
            "the source's items reached the graph and its report records did not: grep -F '[REPORT-SYNC' "
            "in the sync log (the summary line and the failed steps)"
        )
    if any(v is None for v in defects.values()):
        return False, detail
    if missing_labels or any(defects.values()):
        return False, detail
    return (True if nodes_total else None), detail


# --------------------------------------------------------------------------- #
# 17d: uuids
# --------------------------------------------------------------------------- #

NODE_UUIDS_QUERIES: Dict[str, str] = {
    label: f"MATCH (n:{label}) RETURN n.record_ref AS record_ref, n.uuid AS uuid" for label in REPORT_NODE_LABELS
}


def uuids_verdict(
    rows: Mapping[str, Sequence[Mapping[str, Any]]], uuid_of: Callable[[str, str], str]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17d: each node's uuid is ``uuid_of(record_ref, label)`` (``report_records.report_uuid``, recomputed by the
    caller) and the distinct uuids of a label are as many as its nodes. Informational without a node."""
    detail: Dict[str, Any] = {}
    defects = 0
    judged = 0
    for label in REPORT_NODE_LABELS:
        label_rows = [r for r in rows.get(label) or [] if isinstance(r, Mapping)]
        wrong: List[str] = []
        for r in label_rows:
            ref, uuid = r.get("record_ref"), r.get("uuid")
            try:
                expected = uuid_of(ref, label) if isinstance(ref, str) and ref else None
            except ValueError:
                expected = None
            if expected is None or not isinstance(uuid, str) or uuid.lower() != expected:
                wrong.append(str(ref))
        uuids = [r["uuid"].lower() for r in label_rows if isinstance(r.get("uuid"), str)]
        shared = len(uuids) - len(set(uuids))
        detail[label] = {
            "nodes": len(label_rows),
            "distinct_uuids": len(set(uuids)),
            "uuid_not_of_record_ref": len(wrong),
            "nodes_sharing_a_uuid": shared,
            "examples": sorted(wrong)[:10],
        }
        defects += len(wrong) + shared
        judged += len(label_rows)
    return set_verdict(defects, judged), detail


# --------------------------------------------------------------------------- #
# 17e: text within the caps
# --------------------------------------------------------------------------- #


def _over_cap_keys(var: str) -> str:
    """Cypher: the keys of *var* whose value is a string over ``$string_cap`` characters, or a list holding a string
    over its item cap (``$product_cap`` for ``$product_keys``, else ``$item_cap``)."""
    return (
        f"[k IN keys({var}) WHERE CASE WHEN valueType({var}[k]) STARTS WITH 'STRING' THEN size({var}[k]) > $string_cap "
        f"WHEN valueType({var}[k]) STARTS WITH 'LIST' THEN any(x IN {var}[k] WHERE CASE WHEN valueType(x) "
        "STARTS WITH 'STRING' THEN size(x) > CASE WHEN k IN $product_keys THEN $product_cap ELSE $item_cap END "
        "ELSE false END) ELSE false END]"
    )


def _text_nodes_query(label: str) -> str:
    return (
        f"MATCH (n:{label}) "
        f"WITH n, {_over_cap_keys('n')} AS over, [k IN keys(n) WHERE k IN $raw_keys] AS raw "
        "RETURN count(n) AS nodes, "
        "sum(CASE WHEN n.description_length > $summary_cap THEN 1 ELSE 0 END) AS cut_descriptions, "
        "sum(CASE WHEN size(over) > 0 THEN 1 ELSE 0 END) AS over_cap, "
        "sum(CASE WHEN size(raw) > 0 THEN 1 ELSE 0 END) AS raw_text, "
        "collect(CASE WHEN size(over) + size(raw) > 0 THEN {record_ref: n.record_ref, keys: over + raw} END)[..10] "
        "AS examples"
    )


def _text_edges_query(label: str) -> str:
    return (
        f"MATCH (n:{label})-[r]-() "
        f"WITH n, r, {_over_cap_keys('r')} AS over, [k IN keys(r) WHERE k IN $raw_keys] AS raw "
        "RETURN count(r) AS edges, "
        "sum(CASE WHEN type(r) = 'ADVISES_ON_CVE' AND r.summary_truncated = true THEN 1 ELSE 0 END) AS cut_summaries, "
        "sum(CASE WHEN size(over) > 0 THEN 1 ELSE 0 END) AS over_cap, "
        "sum(CASE WHEN size(raw) > 0 THEN 1 ELSE 0 END) AS raw_text, "
        "collect(CASE WHEN size(over) + size(raw) > 0 THEN {type: type(r), record_ref: n.record_ref, keys: over + raw} "
        "END)[..10] AS examples"
    )


TEXT_NODES_QUERIES: Dict[str, str] = {label: _text_nodes_query(label) for label in REPORT_NODE_LABELS}
TEXT_EDGES_QUERIES: Dict[str, str] = {label: _text_edges_query(label) for label in REPORT_NODE_LABELS}
TEXT_DEFECTS: Tuple[str, ...] = ("over_cap", "raw_text")


def text_defects(
    node_rows: Mapping[str, Mapping[str, Any]], edge_rows: Mapping[str, Mapping[str, Any]]
) -> Optional[int]:
    """The over-cap and raw-text values of 17e over both labels, or None when a count is missing."""
    total = 0
    for rows in (node_rows, edge_rows):
        for label in REPORT_NODE_LABELS:
            n = _defects(rows.get(label), TEXT_DEFECTS)
            if n is None:
                return None
            total += n
    return total


def text_within_cap_verdict(
    node_rows: Mapping[str, Mapping[str, Any]], edge_rows: Mapping[str, Mapping[str, Any]]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17e: fails on any value over its cap, any raw text or a missing count. The node part is exercised only when a
    node's description was cut (``description_length > SUMMARY_CAP``), the edge part only when an ADVISES_ON_CVE
    summary was cut; a part not exercised is informational. Passes when an exercised part passes."""
    node_defects = sum(_defects(node_rows.get(lb), TEXT_DEFECTS) or 0 for lb in REPORT_NODE_LABELS)
    edge_defects = sum(_defects(edge_rows.get(lb), TEXT_DEFECTS) or 0 for lb in REPORT_NODE_LABELS)
    cut_nodes = sum(_count(node_rows.get(lb), "cut_descriptions") or 0 for lb in REPORT_NODE_LABELS)
    cut_edges = sum(_count(edge_rows.get(lb), "cut_summaries") or 0 for lb in REPORT_NODE_LABELS)
    missing = text_defects(node_rows, edge_rows) is None or any(
        _count(rows.get(lb), col) is None
        for rows, col in ((node_rows, "cut_descriptions"), (edge_rows, "cut_summaries"))
        for lb in REPORT_NODE_LABELS
    )
    nodes_verdict = False if node_defects else (True if cut_nodes else None)
    edges_verdict = False if edge_defects else (True if cut_edges else None)
    detail = {
        "nodes": {lb: dict(node_rows.get(lb) or {}) for lb in REPORT_NODE_LABELS},
        "edges": {lb: dict(edge_rows.get(lb) or {}) for lb in REPORT_NODE_LABELS},
        "nodes_exercised": bool(cut_nodes),
        "edges_exercised": bool(cut_edges),
        "caps": {"string": STRING_CAP, "list_item": LIST_ITEM_CAP, "product_name": PRODUCT_ITEM_CAP},
    }
    if not cut_nodes:
        detail["nodes_note"] = f"not exercised: no report node's description is over {SUMMARY_CAP} characters"
    if not cut_edges:
        detail["edges_note"] = "not exercised: no ADVISES_ON_CVE summary was cut"
    if missing:
        return False, detail
    return combined_verdict((nodes_verdict, edges_verdict)), detail


# --------------------------------------------------------------------------- #
# 17f: restricted reports carry no text
# --------------------------------------------------------------------------- #


def _restricted_query(label: str) -> str:
    return (
        f"MATCH (n:{label}) WHERE NOT coalesce(n.tlp IN $public, false) "
        "WITH n, [k IN keys(n) WHERE NOT k IN $keep] AS extra, [l IN labels(n) WHERE l IN $sector_labels] AS sector, "
        "[(n)-[r]-() WHERE any(k IN keys(r) WHERE k IN $edge_text_keys) | type(r)] AS text_edges "
        "RETURN count(n) AS restricted_nodes, sum(CASE WHEN size(extra) > 0 THEN 1 ELSE 0 END) AS with_other_keys, "
        "sum(CASE WHEN size(sector) > 0 THEN 1 ELSE 0 END) AS with_sector_label, "
        "sum(size(text_edges)) AS edges_with_text, "
        "collect(CASE WHEN size(extra) + size(sector) + size(text_edges) > 0 THEN {record_ref: n.record_ref, "
        "tlp: n.tlp, keys: extra[..10], labels: sector, edge_types: text_edges[..5]} END)[..10] AS examples"
    )


RESTRICTED_QUERIES: Dict[str, str] = {label: _restricted_query(label) for label in REPORT_NODE_LABELS}
RESTRICTED_DEFECTS: Tuple[str, ...] = ("with_other_keys", "with_sector_label", "edges_with_text")


def restricted_defects(rows: Mapping[str, Mapping[str, Any]]) -> Optional[int]:
    total = 0
    for label in REPORT_NODE_LABELS:
        n = _defects(rows.get(label), RESTRICTED_DEFECTS)
        if n is None:
            return None
        total += n
    return total


def restricted_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17f: fails when a restricted report node (a missing or unknown ``tlp`` included) holds a key outside
    ``RESTRICTED_NODE_KEYS``, a sector label, or an edge with stated text, or a count is missing; informational
    without a restricted node (live data has none)."""
    judged = sum(_count(rows.get(lb), "restricted_nodes") or 0 for lb in REPORT_NODE_LABELS)
    detail: Dict[str, Any] = {lb: dict(rows.get(lb) or {}) for lb in REPORT_NODE_LABELS}
    if not judged:
        detail["note"] = "not exercised: no restricted report node"
    missing_count = any(_count(rows.get(lb), "restricted_nodes") is None for lb in REPORT_NODE_LABELS)
    return set_verdict(restricted_defects(rows), None if missing_count else judged), detail


# --------------------------------------------------------------------------- #
# 17g: OTX pulse copies of a pulse that is not public
# --------------------------------------------------------------------------- #

# The JSON spellings of a public ``pulse_tlp`` in a ``SOURCED_FROM.raw_data`` (``json.dumps`` separators). An edge
# whose copy holds one is skipped before APOC parses the JSON; a quote inside a JSON string value is escaped, so the
# spelling can only be a key of the item. Every other edge with a JSON copy is parsed and judged by its pulse level.
PUBLIC_PULSE_TLP_MARKERS: Tuple[str, ...] = tuple(f'"pulse_tlp": "{level}"' for level in PUBLIC_TLP)
# An OTX indicator of type CVE carries the IOC's OTX description (``OTX_META.description``; a pulse's
# ``cve_references`` CVE carries none) and its item no ``pulse_tlp``; the sync's copy gate keeps it only for a public pulse
# whose tags are public and raises the item's TLP to a stricter known pulse level, so a CVE or Vulnerability copy
# (``raw_data``, replaced on every CVE write) is judged by its item's ``tlp``: one that is not public (unknown or empty
# included) must hold no description.
PULSE_COPIES_QUERY = (
    "CALL { "
    "MATCH (:Indicator)-[r:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
    "WHERE r.raw_data STARTS WITH '{' AND NOT any(m IN $public_markers WHERE r.raw_data CONTAINS m) "
    "WITH r, apoc.convert.fromJsonMap(r.raw_data) AS item "
    "WITH r, item, toLower(trim(coalesce(toString(item.pulse_tlp), ''))) AS level "
    "WITH r, item, CASE WHEN level STARTS WITH 'tlp:' THEN trim(substring(level, 4)) ELSE level END AS level "
    "WHERE NOT level IN $public "
    "RETURN r, 'indicator' AS kind, level, "
    "[k IN $copy_keys WHERE item[k] IS NOT NULL AND NOT item[k] IN ['', []]] AS copies "
    "UNION ALL "
    "MATCH (v)-[r:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
    "WHERE (v:CVE OR v:Vulnerability) AND r.raw_data STARTS WITH '{' AND r.raw_data CONTAINS $description_marker "
    "WITH r, apoc.convert.fromJsonMap(r.raw_data) AS item "
    "WITH r, item, toLower(trim(coalesce(toString(item.tlp), ''))) AS level "
    "WITH r, item, CASE WHEN level STARTS WITH 'tlp:' THEN trim(substring(level, 4)) ELSE level END AS level "
    "WHERE NOT level IN $public "
    "RETURN r, 'cve' AS kind, level, "
    "[k IN ['description'] WHERE item[k] IS NOT NULL AND NOT item[k] IN ['', []]] AS copies "
    "} "
    "RETURN count(r) AS judged_edges, sum(CASE WHEN kind = 'cve' THEN 1 ELSE 0 END) AS judged_cve_edges, "
    "sum(CASE WHEN size(copies) > 0 THEN 1 ELSE 0 END) AS with_copies, "
    "collect(CASE WHEN size(copies) > 0 THEN {kind: kind, tlp: level, source_refs: r.source_refs[..3], keys: copies} END)"
    "[..10] AS examples"
)
# The JSON spelling of a description with a string value in a ``raw_data`` (``json.dumps`` separators).
DESCRIPTION_MARKER = '"description": "'


def pulse_copies_params() -> Dict[str, Any]:
    return {
        "public": list(PUBLIC_TLP),
        "public_markers": list(PUBLIC_PULSE_TLP_MARKERS),
        "copy_keys": list(OTX_COPY_TEXT_KEYS),
        "description_marker": DESCRIPTION_MARKER,
    }


def pulse_copies_verdict(row: Mapping[str, Any]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17g: fails when an OTX indicator's ``SOURCED_FROM`` copy (``raw_data``, written when the edge was created: the
    first pulse of each edge) of a pulse that is not public (unknown or empty included) holds pulse text, or when an
    OTX CVE or Vulnerability copy whose item TLP is not public holds a description; informational when no copy is
    judged (live data has none)."""
    detail = dict(row)
    judged = _count(row, "judged_edges")
    if not judged:
        detail["note"] = "not exercised: no OTX copy of a pulse or item that is not public"
    return set_verdict(_count(row, "with_copies"), judged), detail


# --------------------------------------------------------------------------- #
# 17h: record references resolve
# --------------------------------------------------------------------------- #

REFS_RESOLVE_QUERY = (
    "MATCH (s:Source) WHERE s.source_id IN $sources "
    "MATCH (s)<-[sf:SOURCED_FROM]-(n) WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory "
    f"UNWIND [x IN {_as_list('sf.source_refs')} WHERE x STARTS WITH s.source_id + ':'] AS ref "
    "WITH s.source_id AS source, ref, count(*) AS citing_edges "
    "WITH source, ref, citing_edges, CASE source "
    "WHEN 'alienvault_otx' THEN EXISTS { MATCH (:ThreatReport {record_ref: ref}) } "
    "ELSE EXISTS { MATCH (:VulnerabilityAdvisory {record_ref: ref}) } END AS resolved, ref IN $excluded AS excluded "
    "RETURN source, count(ref) AS refs, sum(citing_edges) AS citing_edges, "
    "sum(CASE WHEN resolved THEN 1 ELSE 0 END) AS resolved, "
    "sum(CASE WHEN NOT resolved AND excluded THEN 1 ELSE 0 END) AS excluded, "
    "sum(CASE WHEN NOT resolved AND NOT excluded THEN 1 ELSE 0 END) AS unresolved, "
    "collect(CASE WHEN NOT resolved AND NOT excluded THEN ref END)[..20] AS examples, "
    "collect(CASE WHEN NOT resolved AND excluded THEN ref END)[..50] AS excluded_refs "
    "ORDER BY source"
)


def refs_resolve_params(excluded: Iterable[str] = ()) -> Dict[str, Any]:
    return {"sources": sorted(REPORT_LABELS), "excluded": sorted({x for x in excluded if isinstance(x, str)})}


def unresolved_refs(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    """The record references of ``REFS_RESOLVE_QUERY`` that resolve to no node and are not excluded, or None when a
    count is missing."""
    total = 0
    for row in rows:
        n = _count(row, "unresolved")
        if n is None:
            return None
        total += n
    return total


def refs_resolve_verdict(
    rows: Sequence[Mapping[str, Any]], *, state_given: bool, state: Optional[Mapping[str, Any]] = None
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17h: fails when a record reference an item's ``SOURCED_FROM`` cites resolves to no report node and is on
    neither list of the collectors (``--report-state``; without it nothing is excluded), or a count is missing;
    informational without such a reference."""
    rows = [dict(r) for r in rows if isinstance(r, Mapping)]
    judged = sum(_count(r, "refs") or 0 for r in rows)
    detail: Dict[str, Any] = {"by_source": rows}
    if state_given:
        detail["excluded_lists"] = {
            source: {
                "pending": len((state or {}).get(source, {}).get("pending", ())),
                "not_in_misp": len((state or {}).get(source, {}).get("not_in_misp", ())),
            }
            for source in sorted(REPORT_LABELS)
        }
    else:
        detail["note"] = (
            "no record list excluded: pass --report-state <checkpoint JSON> to exclude the records on report_pending "
            "and report_not_in_misp"
        )
    if not judged:
        detail.setdefault("note_judged", "not exercised: no item cites a report record")
    return set_verdict(unresolved_refs(rows), judged), detail


def report_state_refs(checkpoints: Any) -> Dict[str, Dict[str, Any]]:
    """The records on the collectors' lists, per report source, from a checkpoint file's content (``load_checkpoint``,
    or the JSON of ``checkpoints/baseline_checkpoint.json``): ``pending`` (record refs on ``report_pending``),
    ``not_in_misp`` (``{record_ref, reason}`` of ``report_not_in_misp``) and ``given_up`` (the refs given up, a part
    of ``not_in_misp``). Entries of another source, or without a ref, are left out; anything unreadable is empty."""
    out: Dict[str, Dict[str, Any]] = {}
    data = checkpoints if isinstance(checkpoints, Mapping) else {}
    for source, state_source in STATE_SOURCES.items():
        entry = data.get(state_source)
        inc = entry.get("incremental") if isinstance(entry, Mapping) else None
        inc = inc if isinstance(inc, Mapping) else {}
        prefix = f"{source}:"
        pending = [
            e["record_ref"]
            for e in inc.get(PENDING_STATE_KEY) or []
            if isinstance(e, Mapping) and isinstance(e.get("record_ref"), str) and e["record_ref"].startswith(prefix)
        ]
        not_in_misp = [
            {"record_ref": e["record_ref"], "reason": str(e.get("reason") or "")}
            for e in inc.get(NOT_IN_MISP_STATE_KEY) or []
            if isinstance(e, Mapping) and isinstance(e.get("record_ref"), str) and e["record_ref"].startswith(prefix)
        ]
        out[source] = {
            "pending": pending,
            "not_in_misp": not_in_misp,
            "given_up": [e["record_ref"] for e in not_in_misp if e["reason"] == "given_up"],
        }
    return out


def excluded_refs(state: Mapping[str, Mapping[str, Any]]) -> List[str]:
    """Every record ref on a list of ``report_state_refs``."""
    refs: set = set()
    for lists in state.values():
        refs.update(lists.get("pending") or [])
        refs.update(e["record_ref"] for e in lists.get("not_in_misp") or [])
    return sorted(refs)


# --------------------------------------------------------------------------- #
# 17u: closed schema
# --------------------------------------------------------------------------- #


def _closed_schema_query(label: str) -> str:
    return (
        f"MATCH (n:{label}) "
        "WITH n, n.edgeguard_managed = true AS managed, [k IN keys(n) WHERE NOT k IN $allowed] AS extra "
        "WITH count(n) AS all_nodes, sum(CASE WHEN managed THEN 1 ELSE 0 END) AS nodes, "
        "sum(CASE WHEN managed AND size(extra) > 0 THEN 1 ELSE 0 END) AS open_schema, "
        "collect(CASE WHEN managed AND size(extra) > 0 THEN n.record_ref END)[..10] AS examples, "
        "reduce(acc = [], e IN collect(CASE WHEN managed THEN extra ELSE [] END) | "
        "acc + [k IN e WHERE NOT k IN acc]) AS extra_keys "
        "RETURN nodes, all_nodes - nodes AS partner_nodes, open_schema, examples, extra_keys[..50] AS extra_keys"
    )


CLOSED_SCHEMA_QUERIES: Dict[str, str] = {label: _closed_schema_query(label) for label in REPORT_NODE_LABELS}


def closed_schema_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17u: fails when an EdgeGuard report node (``edgeguard_managed``) holds a key outside ``ALLOWED_NODE_KEYS`` or a
    count is missing; a partner's node keeps its own keys and is counted, not judged; informational without an
    EdgeGuard report node."""
    defects = 0
    judged = 0
    for label in REPORT_NODE_LABELS:
        n = _count(rows.get(label), "open_schema")
        m = _count(rows.get(label), "nodes")
        if n is None or m is None:
            return False, {lb: dict(rows.get(lb) or {}) for lb in REPORT_NODE_LABELS}
        defects += n
        judged += m
    return set_verdict(defects, judged), {lb: dict(rows.get(lb) or {}) for lb in REPORT_NODE_LABELS}


# --------------------------------------------------------------------------- #
# INV-7: the node counts
# --------------------------------------------------------------------------- #

REPORT_NODE_COUNTS_QUERY = (
    "RETURN COUNT { MATCH (n:ThreatReport) } AS ThreatReport, COUNT { MATCH (n:VulnerabilityAdvisory) } "
    "AS VulnerabilityAdvisory"
)
