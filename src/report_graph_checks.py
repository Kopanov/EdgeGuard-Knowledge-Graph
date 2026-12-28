"""Acceptance checks of the report nodes (2026-11-28): what ``ThreatReport`` and ``VulnerabilityAdvisory`` must look like.

The MISP -> Neo4j sync writes one node per report record (``report_nodes``, ``Neo4jClient.merge_reports_batch``):
an OTX pulse is a ``ThreatReport``, a CISA ICS advisory a ``VulnerabilityAdvisory``, each with one ``SOURCED_FROM``
edge to its Source. This module holds the statements and verdicts that judge them, read by the acceptance script
(``scripts/verify_fresh_baseline.py``, checks 17a-17u) and by the baseline postcheck (invariant INV-7):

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

The report links (2026-11-28; ``report_links``, ``Neo4jClient.write_report_links``):

* 17i: no EdgeGuard report node's links are pending, and its links follow the counters its node keeps
  (``LINKS_FOLLOW_COUNTERS_QUERIES``; an advisory's ``cves_linked + unresolved_cves`` is its ``cve_count``);
* 17j: every EdgeGuard report link joins its labels, names its record alone, carries its report's TLP, a link version
  and its type's evidence label and confidence (``LINK_EVIDENCE_QUERIES``);
* 17k: a public report's stated sectors and its STATES_TARGETED_SECTOR links match both ways, and the sectors its OTX
  items record it as stating are among them (``STATED_SECTORS_QUERY``, ``OTX_STATED_REFS_QUERY``); a public
  advisory's deployment zones and its STATES_DEPLOYMENT_SECTOR links match both ways, and so do the zones its CVE
  items record it as stating (``DEPLOYMENT_SECTORS_QUERY``, ``ICS_STATED_REFS_QUERY``; a revised report or advisory
  is a warning);
* 17l: no advisory holds a ``zone`` or a sector label (``ADVISORY_SECTOR_LABELS_QUERY``);
* 17m, 17n: the members resolve (``MEMBERS_RESOLVE_QUERY``, ``NAMES_UNRESOLVED_QUERY``);
* 10a3: no report link states the ``global`` marker (``STATED_GLOBAL_SECTOR_QUERY``);
* 17q: an advisory links or counts unresolved each CVE of its record (``ADVISORY_CVE_LINKS_QUERY``); unresolved CVEs
  fail with ``--require-cisa-ics``;
* 17r: every advisory a CVE item's cisa_ics ``SOURCED_FROM`` cites exists and links that CVE, one direction only
  (``CVE_SIDE_ADVISORY_REFS_QUERY``; the other direction, the CVE-side lag, is counted:
  ``ADVISORY_LINKS_NOT_CITED_QUERY``);
* 17s: an advisory's deployment sectors are CISA's names or ``Multiple`` (``ICS_SECTORS_CANONICAL_QUERY``);
* 17t: a CVE EdgeGuard created or enriched holds CPE strings only in ``affected_products`` (``CVE_AFFECTED_PRODUCTS_QUERY``, O9);
* the graph side of 17o and 17p, which compare with the records MISP holds (``MISP_MATCH_NODES_QUERY``,
  ``misp_records_verdict``; ``RECORD_LINKS_QUERY``, ``TARGETS_EXIST_QUERIES``, ``PARTNER_EDGE_QUERIES``, the citation
  oracle ``ORACLE_*``;
  the comparison is ``report_link_audit``), and the case-duplicate diagnostic of ``verify_report_links.py``.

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
    # 2026-11-29: written by the sync's settler, not by the report link writer (``report_nodes.LINK_TLP_SETTLED``).
    "link_tlp_settled",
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
# The re-link hold the sync sets on a node whose row does not bind (``report_nodes.RELINK_HOLD_KEYS``).
RELINK_HOLD_KEYS: FrozenSet[str] = frozenset(("relink_held_at",))
# Every key an EdgeGuard report node may hold (17u).
ALLOWED_NODE_KEYS: Dict[str, FrozenSet[str]] = {
    label: ROW_KEYS[label] | MARKER_KEYS | LINK_PHASE_KEYS[label] | RELINK_HOLD_KEYS for label in REPORT_NODE_LABELS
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
# Every key a restricted report node may hold (17f, build spec B14): ids, dates, counts, markers, link state and the
# re-link hold; never a title, summary, summary_truncated, description_length or a stated name list.
RESTRICTED_NODE_KEYS: Dict[str, FrozenSet[str]] = {
    THREAT_REPORT: frozenset(_RESTRICTED_COMMON + ("indicator_count", "indicators_listed"))
    | MARKER_KEYS
    | (LINK_PHASE_KEYS[THREAT_REPORT] - LINK_PHASE_STATED_KEYS[THREAT_REPORT])
    | RELINK_HOLD_KEYS,
    VULNERABILITY_ADVISORY: frozenset(_RESTRICTED_COMMON + ("kind", "cve_count", "product_count"))
    | MARKER_KEYS
    | (LINK_PHASE_KEYS[VULNERABILITY_ADVISORY] - LINK_PHASE_STATED_KEYS[VULNERABILITY_ADVISORY])
    | RELINK_HOLD_KEYS,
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
# The OTX collector's item retry list (``otx_collector._RETRY_STATE_KEY``): the pulses whose items did not all reach
# MISP (``id``, the pulse id). 17m leaves their records out of the indicator share.
OTX_RETRY_STATE_KEY = "otx_retry_pulses"

# --------------------------------------------------------------------------- #
# 17a: schema
# --------------------------------------------------------------------------- #

# name -> (type, labels, properties). The constraints' own indexes carry the constraints' names. Cypher 25 names the
# constraint type NODE_PROPERTY_UNIQUENESS (Cypher 5 and Neo4j 4.x: UNIQUENESS, also accepted).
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
    ``not_in_misp`` (``{record_ref, reason}`` of ``report_not_in_misp``), ``given_up`` (the refs given up, a part
    of ``not_in_misp``) and ``retry`` (the record refs of the OTX pulses on the item retry list
    ``otx_retry_pulses``; empty for another source). Entries of another source, or without a ref, are left out;
    anything unreadable is empty."""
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
        retry: List[str] = []
        if source == "alienvault_otx":
            for e in inc.get(OTX_RETRY_STATE_KEY) or []:
                pulse = e.get("id") if isinstance(e, Mapping) else None
                if isinstance(pulse, str) and pulse.strip() and f"{prefix}{pulse.strip()}" not in retry:
                    retry.append(f"{prefix}{pulse.strip()}")
        out[source] = {
            "pending": pending,
            "not_in_misp": not_in_misp,
            "given_up": [e["record_ref"] for e in not_in_misp if e["reason"] == "given_up"],
            "retry": retry,
        }
    return out


def excluded_refs(state: Mapping[str, Mapping[str, Any]]) -> List[str]:
    """Every record ref on a list of ``report_state_refs`` (``pending`` and ``not_in_misp``; never ``retry``)."""
    refs: set = set()
    for lists in state.values():
        refs.update(lists.get("pending") or [])
        refs.update(e["record_ref"] for e in lists.get("not_in_misp") or [])
    return sorted(refs)


# --------------------------------------------------------------------------- #
# The report links (17i, 17j, 17k, 17m, 17n, 10a3; the graph side of 17o and 17p)
# --------------------------------------------------------------------------- #

# The key of the node each report link type ends at (``report_links.LINK_TARGETS``, pinned by a test): the target's
# properties, in the order a link's ``key`` lists them.
LINK_TARGET_KEYS: Dict[str, Tuple[str, ...]] = {
    "REPORTS_INDICATOR": ("indicator_type", "value"),
    "REPORTS_MALWARE": ("name",),
    "REPORTS_ACTOR": ("name",),
    "REPORTS_CVE": ("cve_id",),
    "REPORTS_TECHNIQUE": ("mitre_id",),
    "STATES_TARGETED_SECTOR": ("name",),
    "ADVISES_ON_CVE": ("cve_id",),
    "STATES_DEPLOYMENT_SECTOR": ("name",),
}
# The member kind of each ThreatReport link type: the node counters ``<kind>_linked`` and ``unresolved_<kind>``
# (``report_links.MEMBER_KINDS``, pinned by a test).
THREAT_REPORT_LINK_KINDS: Dict[str, str] = {
    "REPORTS_INDICATOR": "indicators",
    "REPORTS_CVE": "cves",
    "REPORTS_MALWARE": "malware",
    "REPORTS_ACTOR": "actors",
    "REPORTS_TECHNIQUE": "techniques",
    "STATES_TARGETED_SECTOR": "sectors",
}
THREAT_REPORT_LINK_TYPES: Tuple[str, ...] = tuple(THREAT_REPORT_LINK_KINDS)
SOURCE_REPORT = "source_report"
BEYOND_LIST = "otx_pulse_attribute"
# The counters a linked ThreatReport holds as whole numbers (the link writer sets every one of them; 17i).
THREAT_REPORT_LINK_COUNTERS: Tuple[str, ...] = (
    "indicator_keys",
    "indicators_linked",
    "indicators_unkeyable",
    "unresolved_indicators",
    "indicators_beyond_list",
    "indicators_beyond_cap_unlinked",
    "cves_linked",
    "unresolved_cves",
    "malware_linked",
    "unresolved_malware",
    "actors_linked",
    "unresolved_actors",
    "actor_names_dropped",
    "techniques_linked",
    "unresolved_techniques",
    "revoked_ids_translated",
    "sectors_linked",
    "unresolved_sectors",
    "unresolved_total",
)
# The counters a linked VulnerabilityAdvisory holds as whole numbers (17i), and its record's CVE count (the node
# writer's), which 17i and 17q compare with them.
ADVISORY_LINK_COUNTERS: Tuple[str, ...] = (
    "cves_linked",
    "unresolved_cves",
    "cves_without_entry",
    "cves_with_several_entries",
    "sectors_linked",
    "unresolved_sectors",
    "unresolved_total",
    "cve_count",
)
# The resolved share of a report's CVE members 17m requires (``graph_shape_checks.SOURCE_DELIVERY_MIN_SHARE``).
MEMBERS_MIN_SHARE = 0.9


def _managed_edge_count(rel_type: str, end: str, condition: str = "") -> str:
    return f"COUNT {{ MATCH (n)-[e:{rel_type}]->(:{end}) WHERE e.edgeguard_managed = true{condition} }}"


# 17i, per label. ThreatReport: the EdgeGuard links of each type against the node's counters (the source_report
# REPORTS_INDICATOR against ``indicators_linked``, the beyond-list ones against ``indicators_beyond_list``; REPORTS_CVE,
# REPORTS_TECHNIQUE and STATES_TARGETED_SECTOR exactly; REPORTS_MALWARE and REPORTS_ACTOR from 1 up to the counter, as
# the enrichment merges may collapse two links of one report into one, and none for a counter of 0), the cited ids
# that name another technique than their link's against ``revoked_ids_translated``, ``indicator_keys`` against the
# linked and unresolved indicators and ``unresolved_total`` against the sum of the unresolved counters. A node whose
# links are pending (or never written) and a counter that is not a whole number are defects.
_THREAT_REPORT_LINKS_FOLLOW_COUNTERS_QUERY = (
    "MATCH (n:ThreatReport) WHERE n.edgeguard_managed = true "
    "WITH n, coalesce(n.links_pending, true) = true AS pending, "
    "[k IN $counters WHERE NOT coalesce(valueType(n[k]) STARTS WITH 'INTEGER', false)] AS null_counters, "
    f"{_managed_edge_count('REPORTS_INDICATOR', 'Indicator', ' AND e.match_type = $source_report')} AS listed, "
    f"{_managed_edge_count('REPORTS_INDICATOR', 'Indicator', ' AND e.match_type = $beyond_list')} AS beyond, "
    f"{_managed_edge_count('REPORTS_CVE', 'CVE')} AS cves, "
    f"{_managed_edge_count('REPORTS_MALWARE', 'Malware')} AS malware, "
    f"{_managed_edge_count('REPORTS_ACTOR', 'ThreatActor')} AS actors, "
    f"{_managed_edge_count('REPORTS_TECHNIQUE', 'Technique')} AS techniques, "
    f"{_managed_edge_count('STATES_TARGETED_SECTOR', 'Sector')} AS sectors, "
    "reduce(s = 0, x IN [(n)-[e:REPORTS_TECHNIQUE]->(t:Technique) WHERE e.edgeguard_managed = true | "
    f"size([c IN {_as_list('e.cited_ids')} WHERE c <> t.mitre_id])] | s + x) AS translated "
    "WITH n, pending, null_counters, listed, beyond, cves, malware, actors, techniques, sectors, translated, "
    "CASE WHEN pending OR size(null_counters) > 0 THEN [] ELSE [x IN ["
    "CASE WHEN listed <> n.indicators_linked THEN 'indicators' END, "
    "CASE WHEN beyond <> n.indicators_beyond_list THEN 'indicators_beyond_list' END, "
    "CASE WHEN cves <> n.cves_linked THEN 'cves' END, "
    "CASE WHEN techniques <> n.techniques_linked THEN 'techniques' END, "
    "CASE WHEN sectors <> n.sectors_linked THEN 'sectors' END, "
    "CASE WHEN (n.malware_linked = 0 AND malware > 0) OR (n.malware_linked > 0 AND (malware < 1 "
    "OR malware > n.malware_linked)) THEN 'malware' END, "
    "CASE WHEN (n.actors_linked = 0 AND actors > 0) OR (n.actors_linked > 0 AND (actors < 1 "
    "OR actors > n.actors_linked)) THEN 'actors' END, "
    "CASE WHEN translated <> n.revoked_ids_translated THEN 'revoked_ids_translated' END, "
    "CASE WHEN n.indicator_keys <> n.indicators_linked + n.unresolved_indicators THEN 'indicator_keys' END, "
    "CASE WHEN n.unresolved_total <> n.unresolved_indicators + n.unresolved_cves + n.unresolved_malware "
    "+ n.unresolved_actors + n.unresolved_techniques + n.unresolved_sectors THEN 'unresolved_total' END"
    "] WHERE x IS NOT NULL] END AS mismatched "
    "RETURN count(n) AS nodes, sum(CASE WHEN pending THEN 1 ELSE 0 END) AS links_pending, "
    "sum(CASE WHEN NOT pending AND size(null_counters) > 0 THEN 1 ELSE 0 END) AS null_counters, "
    "sum(CASE WHEN size(mismatched) > 0 THEN 1 ELSE 0 END) AS counter_mismatch, "
    "{indicators: sum(listed), indicators_beyond_list: sum(beyond), cves: sum(cves), malware: sum(malware), "
    "actors: sum(actors), techniques: sum(techniques), sectors: sum(sectors), cited_translated_ids: sum(translated)} "
    "AS links, "
    "collect(CASE WHEN pending OR size(null_counters) + size(mismatched) > 0 THEN {record_ref: n.record_ref, "
    "pending: pending, null_counters: null_counters[..5], mismatched: mismatched} END)[..10] AS examples"
)
# VulnerabilityAdvisory (2026-11-28): ADVISES_ON_CVE against ``cves_linked``, STATES_DEPLOYMENT_SECTOR against
# ``sectors_linked``, ``cves_linked + unresolved_cves`` against ``cve_count`` (the node writer's count of the record's
# CVEs: a CVE the plan left out shows) and ``unresolved_total`` against the sum of the unresolved counters.
_ADVISORY_LINKS_FOLLOW_COUNTERS_QUERY = (
    "MATCH (n:VulnerabilityAdvisory) WHERE n.edgeguard_managed = true "
    "WITH n, coalesce(n.links_pending, true) = true AS pending, "
    "[k IN $advisory_counters WHERE NOT coalesce(valueType(n[k]) STARTS WITH 'INTEGER', false)] AS null_counters, "
    f"{_managed_edge_count('ADVISES_ON_CVE', 'CVE')} AS cves, "
    f"{_managed_edge_count('STATES_DEPLOYMENT_SECTOR', 'Sector')} AS sectors "
    "WITH n, pending, null_counters, cves, sectors, "
    "CASE WHEN pending OR size(null_counters) > 0 THEN [] ELSE [x IN ["
    "CASE WHEN cves <> n.cves_linked THEN 'cves' END, "
    "CASE WHEN sectors <> n.sectors_linked THEN 'sectors' END, "
    "CASE WHEN n.cves_linked + n.unresolved_cves <> n.cve_count THEN 'cve_count' END, "
    "CASE WHEN n.unresolved_total <> n.unresolved_cves + n.unresolved_sectors THEN 'unresolved_total' END"
    "] WHERE x IS NOT NULL] END AS mismatched "
    "RETURN count(n) AS nodes, sum(CASE WHEN pending THEN 1 ELSE 0 END) AS links_pending, "
    "sum(CASE WHEN NOT pending AND size(null_counters) > 0 THEN 1 ELSE 0 END) AS null_counters, "
    "sum(CASE WHEN size(mismatched) > 0 THEN 1 ELSE 0 END) AS counter_mismatch, "
    "{cves: sum(cves), sectors: sum(sectors)} AS links, "
    "collect(CASE WHEN pending OR size(null_counters) + size(mismatched) > 0 THEN {record_ref: n.record_ref, "
    "pending: pending, null_counters: null_counters[..5], mismatched: mismatched} END)[..10] AS examples"
)
LINKS_FOLLOW_COUNTERS_QUERIES: Dict[str, str] = {
    THREAT_REPORT: _THREAT_REPORT_LINKS_FOLLOW_COUNTERS_QUERY,
    VULNERABILITY_ADVISORY: _ADVISORY_LINKS_FOLLOW_COUNTERS_QUERY,
}
LINKS_FOLLOW_COUNTERS_DEFECTS: Tuple[str, ...] = ("links_pending", "null_counters", "counter_mismatch")


def links_follow_counters_params() -> Dict[str, Any]:
    return {
        "counters": list(THREAT_REPORT_LINK_COUNTERS),
        "advisory_counters": list(ADVISORY_LINK_COUNTERS),
        "source_report": SOURCE_REPORT,
        "beyond_list": BEYOND_LIST,
    }


def links_follow_counters_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17i: fails when an EdgeGuard report node's links are pending, a counter is not a whole number or its links do
    not follow its counters (an advisory's ``cves_linked + unresolved_cves`` not its ``cve_count``), or a count is
    missing; informational without an EdgeGuard report node."""
    detail: Dict[str, Any] = {lb: dict(rows.get(lb) or {}) for lb in REPORT_NODE_LABELS}
    defects = 0
    judged = 0
    for label in REPORT_NODE_LABELS:
        n = _defects(rows.get(label), LINKS_FOLLOW_COUNTERS_DEFECTS)
        m = _count(rows.get(label), "nodes")
        if n is None or m is None:
            return False, detail
        defects += n
        judged += m
    if not judged:
        detail["note"] = "not exercised: no EdgeGuard report node"
    elif any(_count(rows.get(lb), "links_pending") for lb in REPORT_NODE_LABELS):
        detail["hint"] = (
            "a report whose links are pending was not linked by the last sync (a failed link write, a record that no "
            "longer binds, or a run that stopped): grep -F '[REPORT-LINK' in the sync log"
        )
    return set_verdict(defects, judged), detail


def _link_evidence_query(rel_type: str) -> str:
    spec = REPORT_REL_SPEC[rel_type]
    return (
        f"MATCH (a)-[e:{rel_type}]->(b) "
        "WITH a, e, b, e.edgeguard_managed = true AS managed "
        "WITH a, e, managed, "
        f"managed AND NOT (a:{spec.start} AND b:{spec.end}) AS wrong_ends, "
        f"managed AND coalesce({_as_list('e.source_refs')} <> [a.record_ref], true) AS wrong_source_refs, "
        "managed AND coalesce(e.tlp <> a.tlp, true) AS wrong_tlp, "
        "managed AND e.link_version IS NULL AS no_link_version, "
        "managed AND NOT coalesce(e.match_type IN $match_types, false) AS wrong_match_type, "
        "managed AND coalesce(e.match_type IN $match_types, false) "
        "AND coalesce(e.confidence_score <> $confidence[e.match_type], true) AS wrong_confidence, "
        "managed AND e.match_type = $beyond_list "
        "AND NOT coalesce(a.indicator_count > a.indicators_listed, false) AS beyond_list_from_uncapped, "
        "managed AND (e.source_id IS NOT NULL OR e.source_ids IS NOT NULL OR e.report_ids IS NOT NULL) AS dropped_keys "
        "WITH a, managed, [x IN [CASE WHEN wrong_ends THEN 'ends' END, CASE WHEN wrong_source_refs THEN 'source_refs' "
        "END, CASE WHEN wrong_tlp THEN 'tlp' END, CASE WHEN no_link_version THEN 'link_version' END, "
        "CASE WHEN wrong_match_type THEN 'match_type' END, CASE WHEN wrong_confidence THEN 'confidence_score' END, "
        "CASE WHEN beyond_list_from_uncapped THEN 'beyond_list_from_uncapped' END, "
        "CASE WHEN dropped_keys THEN 'dropped_keys' END] WHERE x IS NOT NULL] AS defects "
        "RETURN count(*) AS edges, sum(CASE WHEN managed THEN 1 ELSE 0 END) AS managed, "
        + ", ".join(
            f"sum(CASE WHEN '{name}' IN defects THEN 1 ELSE 0 END) AS {column}"
            for name, column in _LINK_EVIDENCE_COLUMNS
        )
        + ", collect(CASE WHEN size(defects) > 0 THEN {record_ref: a.record_ref, defects: defects} END)[..10] "
        "AS examples"
    )


_LINK_EVIDENCE_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("ends", "wrong_ends"),
    ("source_refs", "wrong_source_refs"),
    ("tlp", "wrong_tlp"),
    ("link_version", "no_link_version"),
    ("match_type", "wrong_match_type"),
    ("confidence_score", "wrong_confidence"),
    ("beyond_list_from_uncapped", "beyond_list_from_uncapped"),
    ("dropped_keys", "dropped_keys"),
)
LINK_EVIDENCE_DEFECTS: Tuple[str, ...] = tuple(column for _name, column in _LINK_EVIDENCE_COLUMNS)
# 17j, per report link type: every EdgeGuard link starts at its report label and ends at its target label, names its
# report alone (``source_refs = [record_ref]``), carries its report's TLP and a ``link_version``, an evidence label of
# its type at that label's confidence (``otx_pulse_attribute`` only from a capped report) and no dropped key. A
# partner's edge of the type is counted, not judged.
LINK_EVIDENCE_QUERIES: Dict[str, str] = {rel_type: _link_evidence_query(rel_type) for rel_type in REPORT_REL_TYPES}


def link_evidence_params(rel_type: str) -> Dict[str, Any]:
    spec = REPORT_REL_SPEC[rel_type]
    return {
        "match_types": sorted(spec.match_types),
        "confidence": dict(spec.match_types),
        "beyond_list": BEYOND_LIST,
    }


def link_evidence_verdict(rows: Mapping[str, Mapping[str, Any]]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17j: *rows* by link type (``LINK_EVIDENCE_QUERIES``). Fails on a defect or a missing count; informational
    without an EdgeGuard report link."""
    defects = 0
    judged = 0
    detail: Dict[str, Any] = {}
    for rel_type in REPORT_REL_TYPES:
        row = rows.get(rel_type)
        n = _defects(row, LINK_EVIDENCE_DEFECTS)
        m = _count(row, "managed")
        detail[rel_type] = dict(row or {})
        if n is None or m is None:
            return False, detail
        defects += n
        judged += m
    if not judged:
        detail["note"] = "not exercised: no EdgeGuard report link"
    return set_verdict(defects, judged), detail


# 17k, ThreatReport: the sectors a public report states (``zone``, ``global`` left out) and its EdgeGuard
# STATES_TARGETED_SECTOR links, both ways. A zone whose Sector node does not exist is counted (the link is
# MATCH-only: the member is unresolved), not judged. A restricted report holds no zone and is not judged.
STATED_SECTORS_QUERY = (
    "OPTIONAL MATCH (s:Sector) WITH collect(s.name) AS sector_nodes "
    "MATCH (n:ThreatReport) WHERE n.edgeguard_managed = true "
    "WITH sector_nodes, n, coalesce(n.tlp IN $public, false) AS open "
    f"WITH sector_nodes, n, open, [z IN {_as_list('n.zone')} WHERE z <> 'global'] AS zones, "
    "[(n)-[e:STATES_TARGETED_SECTOR]->(s:Sector) WHERE e.edgeguard_managed = true | s.name] AS linked "
    "WITH n, open, zones, linked, "
    "CASE WHEN open THEN [z IN zones WHERE NOT z IN linked AND z IN sector_nodes] ELSE [] END AS unlinked, "
    "CASE WHEN open THEN [z IN zones WHERE NOT z IN sector_nodes] ELSE [] END AS no_sector_node, "
    "CASE WHEN open THEN [x IN linked WHERE NOT x IN zones] ELSE [] END AS unstated "
    "RETURN count(n) AS nodes, sum(CASE WHEN open THEN 1 ELSE 0 END) AS judged_nodes, "
    "sum(CASE WHEN open THEN size(zones) ELSE 0 END) AS stated_zones, "
    "sum(CASE WHEN open THEN size(linked) ELSE 0 END) AS links, "
    "sum(size(unlinked)) AS zones_without_link, sum(size(unstated)) AS links_without_zone, "
    "sum(size(no_sector_node)) AS zones_without_sector_node, "
    "collect(CASE WHEN size(unlinked) + size(unstated) > 0 THEN {record_ref: n.record_ref, "
    "zones_without_link: unlinked, links_without_zone: unstated} END)[..10] AS examples"
)
STATED_SECTORS_DEFECTS: Tuple[str, ...] = ("zones_without_link", "links_without_zone")
# 17k's cross-check from another path: the sector an OTX item's SOURCED_FROM records a pulse as stating
# (``stated_refs``, ``"<zone>|alienvault_otx:<pulse id>"``, written by the item's sync) is one the pulse's report node
# states (``stated_zones``). Judged per (zone, report) of a public EdgeGuard report; a revised report (``revision``
# above 1) is counted apart (its items keep the statement of the pulse version that listed them).
OTX_STATED_REFS_QUERY = (
    "MATCH (:Source {source_id: 'alienvault_otx'})<-[sf:SOURCED_FROM]-(i) "
    "WHERE sf.stated_refs IS NOT NULL AND NOT i:ThreatReport AND NOT i:VulnerabilityAdvisory "
    f"UNWIND {_as_list('sf.stated_refs')} AS entry "
    "WITH entry WHERE valueType(entry) STARTS WITH 'STRING' AND entry CONTAINS $separator "
    "WITH split(entry, $separator)[0] AS zone, entry "
    "WITH zone, substring(entry, size(zone) + size($separator)) AS ref "
    "WHERE ref STARTS WITH 'alienvault_otx:' "
    "WITH zone, ref, count(*) AS citing_edges "
    "MATCH (r:ThreatReport {record_ref: ref}) WHERE r.edgeguard_managed = true AND coalesce(r.tlp IN $public, false) "
    f"WITH zone, ref, citing_edges, zone IN {_as_list('r.stated_zones')} AS stated, "
    "coalesce(r.revision, 0) > 1 AS revised "
    "RETURN count(*) AS judged_pairs, sum(citing_edges) AS citing_edges, "
    "sum(CASE WHEN NOT stated AND NOT revised THEN 1 ELSE 0 END) AS not_stated, "
    "sum(CASE WHEN NOT stated AND revised THEN 1 ELSE 0 END) AS not_stated_revised, "
    "collect(CASE WHEN NOT stated THEN {record_ref: ref, zone: zone, revised: revised} END)[..10] AS examples"
)


def stated_sectors_params() -> Dict[str, Any]:
    return {"public": list(PUBLIC_TLP), "separator": "|"}


def stated_sectors_verdict(
    row: Mapping[str, Any], refs_row: Mapping[str, Any]
) -> Tuple[Optional[bool], Dict[str, Any], Optional[bool]]:
    """17k, ThreatReport: ``(verdict, detail, revised_verdict)``. Fails when a public report states a sector it has
    no STATES_TARGETED_SECTOR link to (the Sector existing), links a sector it does not state, an unrevised report's
    OTX items record it as stating a sector it does not state, or a count is missing; informational when no public
    report and no item statement is judged. *revised_verdict* judges the revised reports' item statements apart (a
    warning: False when one disagrees, None when none is judged)."""
    detail: Dict[str, Any] = {"nodes": dict(row), "item_statements": dict(refs_row)}
    node_defects = _defects(row, STATED_SECTORS_DEFECTS)
    ref_defects = _count(refs_row, "not_stated")
    judged_nodes = _count(row, "judged_nodes")
    judged_pairs = _count(refs_row, "judged_pairs")
    revised = _count(refs_row, "not_stated_revised")
    if node_defects is None or ref_defects is None or judged_nodes is None or judged_pairs is None or revised is None:
        return False, detail, None
    if not judged_nodes and not judged_pairs:
        detail["note"] = "not exercised: no public report states a sector and no OTX item records one"
    revised_verdict: Optional[bool] = False if revised else None
    return set_verdict(node_defects + ref_defects, judged_nodes + judged_pairs), detail, revised_verdict


# 17m, ThreatReport: the members resolved, from the counters of every EdgeGuard report whose links are written.
# ``$retry``: the record refs of the OTX pulses on the item retry list (their indicators did not all reach MISP), left
# out of the indicator share.
MEMBERS_RESOLVE_QUERY = (
    "MATCH (n:ThreatReport) WHERE n.edgeguard_managed = true AND n.links_pending = false "
    "WITH n, n.record_ref IN $retry AS retried, coalesce(n.unresolved_cves, 0) AS uc, "
    "coalesce(n.unresolved_indicators, 0) AS ui "
    "RETURN count(n) AS nodes, sum(coalesce(n.cves_linked, 0)) AS cves_linked, sum(uc) AS unresolved_cves, "
    "sum(CASE WHEN retried THEN 0 ELSE coalesce(n.indicators_linked, 0) END) AS indicators_linked, "
    "sum(CASE WHEN retried THEN 0 ELSE ui END) AS unresolved_indicators, "
    "sum(CASE WHEN retried THEN 1 ELSE 0 END) AS retried_records, "
    "collect(CASE WHEN uc > 0 THEN {record_ref: n.record_ref, unresolved: uc} END)[..10] AS cve_examples, "
    "collect(CASE WHEN ui > 0 AND NOT retried THEN {record_ref: n.record_ref, unresolved: ui} END)[..10] "
    "AS indicator_examples"
)


def members_resolve_params(retry: Iterable[str] = ()) -> Dict[str, Any]:
    return {"retry": sorted({x for x in retry if isinstance(x, str)})}


def _share_verdict(linked: Optional[int], unresolved: Optional[int]) -> Tuple[Optional[bool], Optional[float]]:
    if linked is None or unresolved is None:
        return False, None
    total = linked + unresolved
    if not total:
        return None, None
    share = linked / total
    return share >= MEMBERS_MIN_SHARE, round(share, 4)


def members_resolve_verdict(
    row: Mapping[str, Any], *, state_given: bool
) -> Tuple[Tuple[Optional[bool], Dict[str, Any]], Tuple[Optional[bool], Dict[str, Any]]]:
    """17m: ``((cve verdict, detail), (indicator verdict, detail))``. The CVE pairs of the reports (mandatory) and their
    indicator pairs (a warning, the records of pulses on the OTX item retry list left out with ``--report-state``) each
    resolve at a share of at least ``MEMBERS_MIN_SHARE``; informational without such a pair; a missing count fails."""
    cve_ok, cve_share = _share_verdict(_count(row, "cves_linked"), _count(row, "unresolved_cves"))
    ind_ok, ind_share = _share_verdict(_count(row, "indicators_linked"), _count(row, "unresolved_indicators"))
    cve_detail: Dict[str, Any] = {
        "reports": row.get("nodes"),
        "cves_linked": row.get("cves_linked"),
        "unresolved_cves": row.get("unresolved_cves"),
        "resolved_share": cve_share,
        "min_share": MEMBERS_MIN_SHARE,
        "examples": row.get("cve_examples"),
    }
    ind_detail: Dict[str, Any] = {
        "reports": row.get("nodes"),
        "indicators_linked": row.get("indicators_linked"),
        "unresolved_indicators": row.get("unresolved_indicators"),
        "resolved_share": ind_share,
        "min_share": MEMBERS_MIN_SHARE,
        "records_on_the_retry_list_left_out": row.get("retried_records"),
        "examples": row.get("indicator_examples"),
    }
    if not state_given:
        ind_detail["note"] = "no record left out: pass --report-state to leave out the pulses on otx_retry_pulses"
    if cve_ok is None:
        cve_detail["note"] = "not exercised: no report names a CVE"
    if ind_ok is None:
        ind_detail.setdefault("note_judged", "not exercised: no report lists an indicator")
    return (cve_ok, cve_detail), (ind_ok, ind_detail)


# 17n, ThreatReport: the malware, actors and techniques the reports name that no node stands for (counts and record
# refs, never the names).
NAMES_UNRESOLVED_QUERY = (
    "MATCH (n:ThreatReport) WHERE n.edgeguard_managed = true AND n.links_pending = false "
    "WITH n, coalesce(n.unresolved_malware, 0) AS um, coalesce(n.unresolved_actors, 0) AS ua, "
    "coalesce(n.unresolved_techniques, 0) AS ut "
    "WITH n, um, ua, ut, coalesce(n.malware_linked, 0) + um + coalesce(n.actors_linked, 0) + ua "
    "+ coalesce(n.techniques_linked, 0) + ut AS named "
    "RETURN count(n) AS nodes, sum(CASE WHEN named > 0 THEN 1 ELSE 0 END) AS judged_nodes, "
    "sum(um) AS unresolved_malware, sum(ua) AS unresolved_actors, sum(ut) AS unresolved_techniques, "
    "sum(CASE WHEN um > 0 THEN 1 ELSE 0 END) AS records_with_unresolved_malware, "
    "sum(CASE WHEN ua > 0 THEN 1 ELSE 0 END) AS records_with_unresolved_actors, "
    "sum(CASE WHEN ut > 0 THEN 1 ELSE 0 END) AS records_with_unresolved_techniques, "
    "collect(CASE WHEN um > 0 THEN {record_ref: n.record_ref, unresolved: um} END)[..10] AS malware_examples, "
    "collect(CASE WHEN ua > 0 THEN {record_ref: n.record_ref, unresolved: ua} END)[..10] AS actor_examples, "
    "collect(CASE WHEN ut > 0 THEN {record_ref: n.record_ref, unresolved: ut} END)[..10] AS technique_examples"
)
NAMES_UNRESOLVED_COUNTS: Tuple[str, ...] = ("unresolved_malware", "unresolved_actors", "unresolved_techniques")


def names_unresolved_verdict(row: Mapping[str, Any]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17n (a warning): fails when a report names malware, an actor or a technique no node stands for (or a count is
    missing), passes when every one resolves; informational when no report names one. Per source; ids and counts
    only (``verify_report_links.py`` lists the members of a record)."""
    detail: Dict[str, Any] = {LABEL_SOURCES[THREAT_REPORT]: dict(row)}
    unresolved = _defects(row, NAMES_UNRESOLVED_COUNTS)
    judged = _count(row, "judged_nodes")
    if not judged:
        detail["note"] = "not exercised: no report names malware, an actor or a technique"
    elif unresolved:
        detail["hint"] = (
            "names no node stands for (a family or actor the graph does not hold, an ATT&CK Mobile id): run "
            "scripts/verify_report_links.py for the members of a record"
        )
    return set_verdict(unresolved, judged), detail


# 10a3: the report links never point at the "no sector" marker either (counted apart from the TARGETS / AFFECTS links
# the check already judges).
STATED_GLOBAL_SECTOR_QUERY = (
    "MATCH ()-[r:STATES_TARGETED_SECTOR|STATES_DEPLOYMENT_SECTOR]->(:Sector {name: 'global'}) "
    "RETURN count(r) AS stated_links_to_global"
)


# --------------------------------------------------------------------------- #
# The advisory links (2026-11-28): 17k's advisory half, 17l, 17q, 17r, 17s, 17t
# --------------------------------------------------------------------------- #

# The 16 CISA critical infrastructure sector names and the "Multiple" a record may state (``ics_sectors.CISA_SECTORS``
# and ``NOT_A_SECTOR``, pinned by a test): an advisory's ``deployment_sectors`` hold these only (17s).
CISA_SECTOR_NAMES: Tuple[str, ...] = (
    "Chemical",
    "Commercial Facilities",
    "Communications",
    "Critical Manufacturing",
    "Dams",
    "Defense Industrial Base",
    "Emergency Services",
    "Energy",
    "Financial Services",
    "Food and Agriculture",
    "Government Services and Facilities",
    "Healthcare and Public Health",
    "Information Technology",
    "Nuclear Reactors, Materials, and Waste",
    "Transportation Systems",
    "Water and Wastewater Systems",
)
NOT_A_SECTOR = "Multiple"
# A value outside the names that holds one of these words would have given a sector link (the zones EdgeGuard tracks):
# 17s fails on it; any other value outside the names is a warning.
MAPPED_SECTOR_WORDS: Tuple[str, ...] = ("energy", "health", "financ")
# What a check names when a graph kept from an earlier release fails it (17t, and 17y(f) in
# ``scripts/verify_fresh_baseline.py``): such a graph is not supported, and no clean-up repairs it (S2c, 2026-12-19).
KEPT_GRAPH_REMEDY = (
    "a graph kept from an earlier release is not supported: wipe Neo4j and run a fresh baseline "
    "(docs/BASELINE_LAUNCH_CHECKLIST.md, step 0)"
)

# 17k, VulnerabilityAdvisory: the zones a public advisory's deployment sectors map to (``deployment_zones``, never
# ``global``) and its EdgeGuard STATES_DEPLOYMENT_SECTOR links, both ways. A zone whose Sector node does not exist is
# counted, not judged (the link is MATCH-only); ``global`` among the zones is a defect. A restricted advisory holds no
# zones and is not judged.
DEPLOYMENT_SECTORS_QUERY = (
    "OPTIONAL MATCH (s:Sector) WITH collect(s.name) AS sector_nodes "
    "MATCH (n:VulnerabilityAdvisory) WHERE n.edgeguard_managed = true "
    "WITH sector_nodes, n, coalesce(n.tlp IN $public, false) AS open "
    f"WITH sector_nodes, n, open, {_as_list('n.deployment_zones')} AS zones, "
    "[(n)-[e:STATES_DEPLOYMENT_SECTOR]->(s:Sector) WHERE e.edgeguard_managed = true | s.name] AS linked "
    "WITH n, open, zones, linked, "
    "CASE WHEN open THEN [z IN zones WHERE z <> 'global' AND NOT z IN linked AND z IN sector_nodes] ELSE [] END "
    "AS unlinked, "
    "CASE WHEN open THEN [z IN zones WHERE z <> 'global' AND NOT z IN sector_nodes] ELSE [] END AS no_sector_node, "
    "CASE WHEN open THEN [x IN linked WHERE NOT x IN zones] ELSE [] END AS unstated, "
    "CASE WHEN open THEN size([z IN zones WHERE z = 'global']) ELSE 0 END AS global_zones "
    "RETURN count(n) AS nodes, sum(CASE WHEN open THEN 1 ELSE 0 END) AS judged_nodes, "
    "sum(CASE WHEN open THEN size(zones) ELSE 0 END) AS deployment_zones, "
    "sum(CASE WHEN open THEN size(linked) ELSE 0 END) AS links, "
    "sum(size(unlinked)) AS zones_without_link, sum(size(unstated)) AS links_without_zone, "
    "sum(global_zones) AS global_zones, sum(size(no_sector_node)) AS zones_without_sector_node, "
    "collect(CASE WHEN size(unlinked) + size(unstated) + global_zones > 0 THEN {record_ref: n.record_ref, "
    "zones_without_link: unlinked, links_without_zone: unstated, global_zones: global_zones} END)[..10] AS examples"
)
DEPLOYMENT_SECTORS_DEFECTS: Tuple[str, ...] = ("zones_without_link", "links_without_zone", "global_zones")
# 17k's cross-check from another path: the zones the CVE items' cisa_ics SOURCED_FROM edges record an advisory as
# stating (``stated_refs``, ``"<zone>|cisa_ics:<advisory id>"``, written by the item's sync from the attribute's
# ``NVD_META.advisory_zones``) are its ``deployment_zones``, both ways. Judged per public EdgeGuard advisory with
# ``cve_count > 0`` that an item cites (``source_refs``); a revised advisory (``revision`` above 1) is counted apart
# (CISA ICS has no edit path for a CVE MISP already holds: its item keeps the statement of the version that named it).
# "Revised" is CSAF's own revision count, a superset of "revised after its item was written" (the graph does not keep
# which version an item came from; 458 of the 1,030 records of 2026-11-27): a revised advisory's difference is a
# warning, and 17p (with ``--misp``) and ``scripts/verify_report_links.py`` compare its links with its record.
# ``advisories_with_cves`` counts every public advisory with a CVE: those no item cites are the CVE-side lag (B26).
ICS_STATED_REFS_QUERY = (
    "MATCH (:Source {source_id: 'cisa_ics'})<-[sf:SOURCED_FROM]-(:CVE) "
    f"WITH [x IN {_as_list('sf.source_refs')} WHERE valueType(x) STARTS WITH 'STRING' "
    "AND x STARTS WITH 'cisa_ics:'] AS refs, "
    f"[e IN {_as_list('sf.stated_refs')} WHERE valueType(e) STARTS WITH 'STRING' AND e CONTAINS $separator "
    "| [split(e, $separator)[0], substring(e, size(split(e, $separator)[0]) + size($separator))]] AS pairs "
    "UNWIND refs AS ref "
    "WITH ref, [p IN pairs WHERE p[1] = ref | p[0]] AS zones "
    "WITH ref, count(*) AS citing_edges, collect(zones) AS zone_lists "
    "WITH ref, citing_edges, reduce(acc = [], z IN zone_lists | acc + [x IN z WHERE NOT x IN acc]) AS cited "
    "MATCH (a:VulnerabilityAdvisory {record_ref: ref}) WHERE a.edgeguard_managed = true "
    "AND coalesce(a.tlp IN $public, false) AND coalesce(a.cve_count, 0) > 0 "
    f"WITH ref, citing_edges, cited, {_as_list('a.deployment_zones')} AS zones, "
    "coalesce(a.revision, 0) > 1 AS revised "
    "WITH ref, citing_edges, revised, [z IN zones WHERE NOT z IN cited] AS not_cited, "
    "[z IN cited WHERE NOT z IN zones] AS not_deployed "
    "WITH collect({ref: ref, citing_edges: citing_edges, revised: revised, differ: size(not_cited) + "
    "size(not_deployed) > 0, not_cited: not_cited, not_deployed: not_deployed}) AS judged "
    "RETURN size(judged) AS judged_advisories, reduce(s = 0, j IN judged | s + j.citing_edges) AS citing_edges, "
    "size([j IN judged WHERE j.differ AND NOT j.revised]) AS zones_differ, "
    "size([j IN judged WHERE j.differ AND j.revised]) AS zones_differ_revised, "
    "[j IN judged WHERE j.differ | {record_ref: j.ref, revised: j.revised, zones_not_cited: j.not_cited, "
    "cited_zones_not_deployed: j.not_deployed}][..10] AS examples, "
    "COUNT { MATCH (v:VulnerabilityAdvisory) WHERE v.edgeguard_managed = true AND coalesce(v.tlp IN $public, false) "
    "AND coalesce(v.cve_count, 0) > 0 } AS advisories_with_cves"
)


def deployment_sectors_params() -> Dict[str, Any]:
    return {"public": list(PUBLIC_TLP), "separator": "|"}


def deployment_sectors_verdict(
    row: Mapping[str, Any], refs_row: Mapping[str, Any]
) -> Tuple[Optional[bool], Dict[str, Any], Optional[bool]]:
    """17k, VulnerabilityAdvisory: ``(verdict, detail, revised_verdict)``. Fails when a public advisory's deployment
    zones and its STATES_DEPLOYMENT_SECTOR links differ (a zone whose Sector exists without a link, a link to a zone it
    does not hold), it holds ``global``, the zones its CVE items record it as stating differ from them for an
    unrevised advisory, or a count is missing; informational when no advisory is judged. *revised_verdict* judges the
    revised advisories' item statements apart (a warning: False when one differs, None when none does). An advisory
    with CVEs that no item cites (the CVE-side lag, B26) is counted, not judged."""
    detail: Dict[str, Any] = {"advisories": dict(row), "item_statements": dict(refs_row)}
    node_defects = _defects(row, DEPLOYMENT_SECTORS_DEFECTS)
    ref_defects = _count(refs_row, "zones_differ")
    judged_nodes = _count(row, "judged_nodes")
    judged_refs = _count(refs_row, "judged_advisories")
    revised = _count(refs_row, "zones_differ_revised")
    with_cves = _count(refs_row, "advisories_with_cves")
    if (
        node_defects is None
        or ref_defects is None
        or judged_nodes is None
        or judged_refs is None
        or revised is None
        or with_cves is None
    ):
        return False, detail, None
    detail["item_statements"]["advisories_no_item_cites"] = max(with_cves - judged_refs, 0)
    if revised:
        detail["item_statements"]["note_revised"] = (
            "a revised advisory's zones that differ from its CVE items' statements are a warning (the items keep the "
            "version that named them); compare its links with its record (17p with --misp, or "
            "scripts/verify_report_links.py --record <ref>)"
        )
    if not judged_nodes and not judged_refs:
        detail["note"] = "not exercised: no public advisory and no CVE item statement"
    revised_verdict: Optional[bool] = False if revised else None
    return set_verdict(node_defects + ref_defects, judged_nodes + judged_refs), detail, revised_verdict


# 17l: an advisory is no targeting claim: no VulnerabilityAdvisory holds a ``zone`` or a sector label (a partner's
# node is counted, not judged).
ADVISORY_SECTOR_LABELS_QUERY = (
    "MATCH (n:VulnerabilityAdvisory) "
    "WITH n, coalesce(n.edgeguard_managed = true, false) AS managed, n.zone IS NOT NULL AS zoned, "
    "any(l IN labels(n) WHERE l IN $sector_labels) AS labelled "
    "RETURN sum(CASE WHEN managed THEN 1 ELSE 0 END) AS nodes, "
    "sum(CASE WHEN NOT managed THEN 1 ELSE 0 END) AS partner_nodes, "
    "sum(CASE WHEN managed AND zoned THEN 1 ELSE 0 END) AS with_zone, "
    "sum(CASE WHEN managed AND labelled THEN 1 ELSE 0 END) AS with_sector_label, "
    "collect(CASE WHEN managed AND (zoned OR labelled) THEN n.record_ref END)[..10] AS examples"
)
ADVISORY_SECTOR_LABELS_DEFECTS: Tuple[str, ...] = ("with_zone", "with_sector_label")


def advisory_sector_labels_params() -> Dict[str, Any]:
    return {"sector_labels": list(SECTOR_LABELS)}


def advisory_sector_labels_verdict(row: Mapping[str, Any]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17l: fails when an EdgeGuard advisory holds ``zone`` or a sector label (``Energy``, ``Finance``,
    ``Healthcare``), or a count is missing; informational without an EdgeGuard advisory."""
    detail = dict(row)
    judged = _count(row, "nodes")
    if judged == 0:
        detail["note"] = "not exercised: no EdgeGuard advisory"
    return set_verdict(_defects(row, ADVISORY_SECTOR_LABELS_DEFECTS), judged), detail


# 17q: every advisory whose links are written links or counts unresolved each CVE of its record
# (``cves_linked + unresolved_cves = cve_count``); an advisory whose links are pending is left out and listed (17i
# fails it). The unresolved CVEs are summed: none is expected when CISA ICS ran (every CVE an advisory names is an
# item of the same collector).
ADVISORY_CVE_LINKS_QUERY = (
    "MATCH (n:VulnerabilityAdvisory) WHERE n.edgeguard_managed = true "
    "WITH n, coalesce(n.links_pending, true) = true AS pending "
    "WITH n, pending, [k IN ['cves_linked', 'unresolved_cves', 'cve_count'] "
    "WHERE NOT coalesce(valueType(n[k]) STARTS WITH 'INTEGER', false)] AS null_counters "
    "WITH n, pending, null_counters, NOT pending AND size(null_counters) = 0 AS judged "
    "WITH n, pending, null_counters, judged, "
    "judged AND n.cves_linked + n.unresolved_cves <> n.cve_count AS mismatch, "
    "CASE WHEN judged THEN n.unresolved_cves ELSE 0 END AS unresolved "
    "RETURN count(n) AS nodes, sum(CASE WHEN judged THEN 1 ELSE 0 END) AS judged_nodes, "
    "sum(CASE WHEN pending THEN 1 ELSE 0 END) AS pending_nodes, "
    "sum(CASE WHEN NOT pending AND size(null_counters) > 0 THEN 1 ELSE 0 END) AS null_counters, "
    "sum(CASE WHEN mismatch THEN 1 ELSE 0 END) AS cve_count_mismatch, "
    "sum(CASE WHEN judged THEN n.cve_count ELSE 0 END) AS cve_count, "
    "sum(CASE WHEN judged THEN n.cves_linked ELSE 0 END) AS cves_linked, sum(unresolved) AS unresolved_cves, "
    "sum(CASE WHEN unresolved > 0 THEN 1 ELSE 0 END) AS advisories_with_unresolved, "
    "collect(CASE WHEN mismatch OR unresolved > 0 OR (NOT pending AND size(null_counters) > 0) THEN "
    "{record_ref: n.record_ref, cve_count: n.cve_count, cves_linked: n.cves_linked, unresolved_cves: "
    "n.unresolved_cves, null_counters: null_counters} END)[..10] AS examples, "
    "collect(CASE WHEN pending THEN n.record_ref END)[..20] AS pending_refs"
)
ADVISORY_CVE_LINKS_DEFECTS: Tuple[str, ...] = ("null_counters", "cve_count_mismatch")


def advisory_cve_links_verdict(
    row: Mapping[str, Any], *, require_cisa_ics: bool
) -> Tuple[Optional[bool], Dict[str, Any], Optional[bool]]:
    """17q: ``(verdict, detail, unresolved_verdict)``. Fails when an advisory whose links are written does not link or
    count unresolved each CVE of its record, a counter is not a whole number or a count is missing; with
    *require_cisa_ics* also when a CVE is unresolved (none expected once CISA ICS ran). Without it the unresolved CVEs
    are *unresolved_verdict* (a warning: False when one is, True when none is, None when nothing is judged); with it
    *unresolved_verdict* is None. Informational without a judged advisory."""
    detail = dict(row)
    defects = _defects(row, ADVISORY_CVE_LINKS_DEFECTS)
    judged = _count(row, "judged_nodes")
    unresolved = _count(row, "unresolved_cves")
    if defects is None or judged is None or unresolved is None:
        return False, detail, None
    if _count(row, "pending_nodes"):
        detail["hint"] = "advisories whose links are pending are left out here and fail report_links_follow_counters"
    if unresolved:
        detail["hint_unresolved"] = (
            "CVEs an advisory names that have no CVE node: their CISA ICS items did not reach the graph (grep -F "
            "'[REPORT-LINK' in the sync log); the re-link pass links them once they do"
        )
    if not judged:
        if defects:
            # every advisory whose links are written has a counter that is not a whole number: a defect, not "nothing
            # to judge" (2026-11-28)
            return False, detail, None
        detail["note"] = "not exercised: no advisory whose links are written"
        return None, detail, None
    if require_cisa_ics:
        return set_verdict(defects + unresolved, judged), detail, None
    return set_verdict(defects, judged), detail, (unresolved == 0)


# 17r: every CISA ICS advisory a CVE's cisa_ics SOURCED_FROM cites (``source_refs``) exists and links to that CVE. One
# direction only: an advisory may link a CVE whose item does not cite it (the CVE-side lag, B26). Per (CVE, advisory):
# a missing advisory node fails unless the ref is on the collector's lists ($excluded); a missing link fails while the
# advisory is not revised (the item and the record come from one version) and is a warning once it is, read as: the
# revised record may no longer list the CVE, while the item keeps the version that named it. The graph cannot tell this
# from a missing link of a CVE the record still lists (the node does not hold its CVE list, and ``revision`` is CSAF's
# own count, above 1 for 458 of the 1,030 records of 2026-11-27); 17p (with ``--misp``) and
# ``scripts/verify_report_links.py`` compare such an advisory's links with its record member by member. A missing link
# of an advisory whose links are pending is counted (17i fails it).
CVE_SIDE_ADVISORY_REFS_QUERY = (
    "MATCH (:Source {source_id: 'cisa_ics'})<-[sf:SOURCED_FROM]-(c:CVE) "
    f"UNWIND [x IN {_as_list('sf.source_refs')} WHERE valueType(x) STARTS WITH 'STRING' "
    "AND x STARTS WITH 'cisa_ics:'] AS ref "
    "WITH DISTINCT c, ref "
    "OPTIONAL MATCH (a:VulnerabilityAdvisory {record_ref: ref}) "
    "WITH c, ref, a, ref IN $excluded AS excluded, a IS NULL AS node_missing "
    "WITH c, ref, excluded, node_missing, "
    "CASE WHEN node_missing THEN false ELSE coalesce(a.links_pending, true) = true END AS pending, "
    "CASE WHEN node_missing THEN false ELSE coalesce(a.revision, 0) > 1 END AS revised, "
    "CASE WHEN node_missing THEN false ELSE EXISTS { MATCH (a)-[e:ADVISES_ON_CVE]->(c) "
    "WHERE e.edgeguard_managed = true } END AS linked "
    "WITH c, ref, excluded, node_missing, pending, revised, linked, "
    "CASE WHEN node_missing THEN CASE WHEN excluded THEN 'node_missing_excluded' ELSE 'node_missing' END "
    "WHEN linked THEN 'linked' WHEN pending THEN 'link_missing_pending' "
    "WHEN revised THEN 'link_missing_revised' ELSE 'link_missing' END AS outcome "
    "RETURN count(*) AS pairs, count(DISTINCT ref) AS refs, "
    "sum(CASE WHEN outcome = 'linked' THEN 1 ELSE 0 END) AS linked, "
    "count(DISTINCT CASE WHEN outcome = 'node_missing' THEN ref END) AS node_missing, "
    "count(DISTINCT CASE WHEN outcome = 'node_missing_excluded' THEN ref END) AS node_missing_excluded, "
    "sum(CASE WHEN outcome = 'link_missing' THEN 1 ELSE 0 END) AS link_missing, "
    "sum(CASE WHEN outcome = 'link_missing_revised' THEN 1 ELSE 0 END) AS link_missing_revised, "
    "sum(CASE WHEN outcome = 'link_missing_pending' THEN 1 ELSE 0 END) AS link_missing_pending, "
    "collect(CASE WHEN outcome <> 'linked' THEN {record_ref: ref, cve_id: c.cve_id, outcome: outcome} END)[..10] "
    "AS examples, "
    "collect(DISTINCT CASE WHEN outcome = 'node_missing_excluded' THEN ref END)[..50] AS excluded_refs"
)
CVE_SIDE_ADVISORY_REFS_DEFECTS: Tuple[str, ...] = ("node_missing", "link_missing")
# 17r's other direction, counted only (B26): the EdgeGuard ADVISES_ON_CVE links whose CVE no cisa_ics item edge cites
# the advisory for (a later or revised advisory naming a CVE MISP already held; 13 on the records of 2026-11-27).
ADVISORY_LINKS_NOT_CITED_QUERY = (
    "MATCH (a:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->(c:CVE) WHERE e.edgeguard_managed = true "
    "WITH a, c, EXISTS { MATCH (c)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) "
    f"WHERE a.record_ref IN {_as_list('sf.source_refs')} }} AS cited "
    "RETURN count(*) AS links, sum(CASE WHEN cited THEN 0 ELSE 1 END) AS links_not_cited, "
    "collect(CASE WHEN NOT cited THEN {record_ref: a.record_ref, cve_id: c.cve_id} END)[..10] AS examples"
)


def cve_side_refs_params(excluded: Iterable[str] = ()) -> Dict[str, Any]:
    return {"excluded": sorted({x for x in excluded if isinstance(x, str) and x.startswith("cisa_ics:")})}


def cve_side_refs_verdict(
    row: Mapping[str, Any], lag_row: Mapping[str, Any], *, state_given: bool
) -> Tuple[Optional[bool], Dict[str, Any], Optional[bool]]:
    """17r: ``(verdict, detail, revised_verdict)``. Fails when an advisory a CVE item cites has no node (and is on
    neither list of the collector: ``--report-state``; without it nothing is excluded), an unrevised advisory a CVE item
    cites does not link that CVE, or a count is missing; informational when no CVE item cites an advisory.
    *revised_verdict* (a warning): False when a revised advisory no longer links a CVE its item cites, None otherwise.
    The links the CVE side does not cite (the CVE-side lag, B26) are counted in the detail, not judged."""
    detail: Dict[str, Any] = {"cve_side": dict(row), "advisory_side": dict(lag_row)}
    defects = _defects(row, CVE_SIDE_ADVISORY_REFS_DEFECTS)
    judged = _count(row, "pairs")
    revised = _count(row, "link_missing_revised")
    if defects is None or judged is None or revised is None or _count(lag_row, "links_not_cited") is None:
        return False, detail, None
    if not state_given:
        detail["note"] = (
            "no record list excluded: pass --report-state <checkpoint JSON> to exclude the advisories on "
            "report_pending and report_not_in_misp"
        )
    if not judged:
        detail["note_judged"] = "not exercised: no CVE item cites a CISA ICS advisory"
    if revised:
        detail["note_revised"] = (
            "a revised advisory's missing link is read as a CVE its revised record no longer lists, which the graph "
            "cannot tell from a missing link: compare its links with its record (17p with --misp, or "
            "scripts/verify_report_links.py --record <ref>)"
        )
    if _count(lag_row, "links_not_cited"):
        detail["note_lag"] = (
            "links whose CVE item does not cite the advisory are the CVE-side lag (CISA ICS has no edit path for a CVE "
            "MISP already holds), not a defect"
        )
    return set_verdict(defects, judged), detail, (False if revised else None)


# 17s: an advisory's ``deployment_sectors`` hold the canonical CISA names and ``Multiple`` only. A value outside them
# holding a word of a tracked zone (energy, health, financ) fails (a sector link may be missing); any other value
# outside them is a warning; a value that is not a string fails. Counts and record refs, never the value.
ICS_SECTORS_CANONICAL_QUERY = (
    "MATCH (n:VulnerabilityAdvisory) WHERE n.edgeguard_managed = true "
    f"WITH n, {_as_list('n.deployment_sectors')} AS values "
    "WITH n, values, [x IN values WHERE NOT valueType(x) STARTS WITH 'STRING'] AS not_strings, "
    "[x IN values WHERE valueType(x) STARTS WITH 'STRING' AND NOT x IN $canonical] AS outside "
    "WITH n, values, not_strings, outside, "
    "[x IN outside WHERE any(w IN $mapped_words WHERE toLower(x) CONTAINS w)] AS mapped "
    "RETURN count(n) AS nodes, sum(CASE WHEN size(values) > 0 THEN 1 ELSE 0 END) AS judged_nodes, "
    "sum(size(values)) AS values, sum(size(not_strings)) AS not_strings, "
    "sum(size(mapped)) AS outside_with_mapped_word, sum(size(outside) - size(mapped)) AS outside_other, "
    "collect(CASE WHEN size(outside) + size(not_strings) > 0 THEN {record_ref: n.record_ref, "
    "outside: size(outside), with_mapped_word: size(mapped), not_strings: size(not_strings)} END)[..10] AS examples"
)
ICS_SECTORS_CANONICAL_DEFECTS: Tuple[str, ...] = ("outside_with_mapped_word", "not_strings")


def ics_sectors_canonical_params() -> Dict[str, Any]:
    return {"canonical": [*CISA_SECTOR_NAMES, NOT_A_SECTOR], "mapped_words": list(MAPPED_SECTOR_WORDS)}


def ics_sectors_canonical_verdict(row: Mapping[str, Any]) -> Tuple[Optional[bool], Dict[str, Any], Optional[bool]]:
    """17s: ``(verdict, detail, other_verdict)``. Fails when an advisory states a sector outside the CISA names and
    ``Multiple`` that holds a tracked zone's word, a value that is not a string, or a count is missing; informational
    when no advisory states a sector. *other_verdict* (a warning): False when another value is outside the names, True
    when none is, None when nothing is judged."""
    detail = dict(row)
    defects = _defects(row, ICS_SECTORS_CANONICAL_DEFECTS)
    judged = _count(row, "judged_nodes")
    other = _count(row, "outside_other")
    if defects is None or judged is None or other is None:
        return False, detail, None
    if defects or other:
        detail["hint"] = (
            "a sector name ics_sectors does not know: add it to SECTOR_VARIANTS (and bump ICS_SECTOR_TABLE_VERSION) "
            "when it names a CISA sector; grep -F '[ICS-SECTOR-UNKNOWN]' in the sync log for the records"
        )
    if not judged:
        detail["note"] = "not exercised: no advisory states a sector"
        return None, detail, None
    return set_verdict(defects, judged), detail, (other == 0)


# 17t (O9): every CVE EdgeGuard wrote, created (``edgeguard_managed``) or enriched (``edgeguard_enriched``: a partner's
# CVE an EdgeGuard item wrote onto, which a CISA ICS record could fill with product names before O9), holds NVD's CPE
# strings only in ``affected_products`` (each entry a string starting ``cpe:``). A CVE EdgeGuard never wrote is counted
# (``untouched_cves``), not judged.
CVE_AFFECTED_PRODUCTS_QUERY = (
    "MATCH (c:CVE) WHERE c.affected_products IS NOT NULL "
    "WITH c, coalesce(c.edgeguard_managed = true OR c.edgeguard_enriched IS NOT NULL, false) AS written, "
    f"[x IN {_as_list('c.affected_products')} WHERE NOT (valueType(x) STARTS WITH 'STRING' "
    "AND x STARTS WITH 'cpe:')] AS odd "
    "RETURN sum(CASE WHEN written THEN 1 ELSE 0 END) AS judged_cves, "
    "sum(CASE WHEN written AND size(odd) > 0 THEN 1 ELSE 0 END) AS cves_with_non_cpe, "
    "sum(CASE WHEN written THEN size(odd) ELSE 0 END) AS non_cpe_entries, "
    "sum(CASE WHEN NOT written THEN 1 ELSE 0 END) AS untouched_cves, "
    "sum(CASE WHEN NOT written AND size(odd) > 0 THEN 1 ELSE 0 END) AS untouched_cves_with_non_cpe, "
    "collect(CASE WHEN written AND size(odd) > 0 THEN c.cve_id END)[..10] AS examples"
)


def cve_affected_products_verdict(row: Mapping[str, Any]) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17t: fails when the ``affected_products`` of a CVE EdgeGuard created or enriched holds an entry that is not a
    CPE string, or a count is missing; informational when no such CVE holds the property. The detail of a failure
    names the wipe and fresh baseline (``KEPT_GRAPH_REMEDY``)."""
    detail = dict(row)
    defects = _count(row, "cves_with_non_cpe")
    judged = _count(row, "judged_cves")
    if _count(row, "non_cpe_entries") is None:
        defects = None
    if defects:
        detail["hint"] = (
            "CVE.affected_products holds NVD's CPE strings only (a CISA ICS record no longer writes product names "
            f"there); {KEPT_GRAPH_REMEDY}"
        )
    if judged == 0:
        detail["note"] = "not exercised: no CVE EdgeGuard created or enriched holds affected_products"
    return set_verdict(defects, judged), detail


# 17o, the graph side: every report node's record ref, uuid and the state the sync compares (no text).
MISP_MATCH_NODES_QUERY = (
    "MATCH (n) WHERE n:ThreatReport OR n:VulnerabilityAdvisory "
    "RETURN CASE WHEN n:ThreatReport THEN 'ThreatReport' ELSE 'VulnerabilityAdvisory' END AS label, "
    "n.record_ref AS record_ref, n.uuid AS uuid, n.edgeguard_managed = true AS managed, "
    "n.record_digest AS record_digest, n.misp_report_timestamp AS misp_report_timestamp, n.tlp AS tlp, "
    "n.links_pending AS links_pending, n.misp_event_ids AS misp_event_ids, n.indicator_count AS indicator_count, "
    "n.indicators_listed AS indicators_listed, n.link_versions AS link_versions"
)
_TLP_RANK: Dict[str, int] = {"white": 1, "clear": 1, "green": 2, "amber": 3, "amber+strict": 4, "red": 5}


def tlp_rank(value: Any) -> int:
    """The rank of a TLP level (``report_records.TLP_RANK``); 0 for none or an unknown level."""
    return _TLP_RANK.get(str(value).strip().lower(), 0) if isinstance(value, str) else 0


MISP_MATCH_DEFECTS: Tuple[str, ...] = (
    "missing",
    "extra",
    "digest_mismatch",
    "timestamp_mismatch",
    "tlp_looser",
    "unbound_present",
)


def report_event_timestamps_verdict(
    timed: Mapping[str, int], newer: Mapping[str, Sequence[Mapping[str, Any]]], untimed: Mapping[str, int]
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17o's clause ``report_event_timestamps`` (2026-11-30, build spec L2-12): an Event Report newer than its event's
    index timestamp fails, because an incremental sync lists the events changed since its last run and would miss
    that edit (a record's TLP change and a pulse revision are edits). *timed*: per source, the rows compared; *newer*:
    per source, the rows newer than their event (``event_id``, ``uuid``); *untimed*: per source, the rows of an event
    or with a row timestamp MISP did not give (counted, not judged). Informational when no row was compared."""
    sources = sorted(set(timed) | set(newer) | set(untimed))
    detail: Dict[str, Any] = {
        source: {
            "rows_compared": int(timed.get(source, 0) or 0),
            "rows_newer_than_event": len(newer.get(source) or ()),
            "rows_not_compared": int(untimed.get(source, 0) or 0),
            "examples": [dict(x) for x in (newer.get(source) or ())][:5],
        }
        for source in sources
    }
    judged = sum(int(timed.get(source, 0) or 0) for source in sources)
    defects = sum(len(newer.get(source) or ()) for source in sources)
    if not judged:
        detail["note"] = "not exercised: no report row with its event's timestamp"
    return set_verdict(defects, judged), detail


def misp_records_verdict(
    misp: Mapping[str, Mapping[str, Mapping[str, Any]]],
    unbound: Mapping[str, Sequence[Mapping[str, Any]]],
    nodes: Sequence[Mapping[str, Any]],
    *,
    cutoff: Optional[int],
) -> Tuple[Optional[bool], Dict[str, Any]]:
    """17o: the report records MISP holds against the report nodes, per source.

    *misp*: source -> record_ref -> ``{uuid, timestamp, digest, tlp}`` of each record that binds (§3.3; ``tlp`` the
    most restrictive of its block and its event's tags); *unbound*: source -> ``{uuid, kind, reason}`` of the rows
    that do not (soft-deleted, rejected, invalid); *nodes*: ``MISP_MATCH_NODES_QUERY``'s rows; *cutoff*: the report
    timestamp (epoch seconds) up to which MISP's records are synced (``--sync-state``), None to judge every record.

    Defects: a record judged (timestamp at or before *cutoff*) without its node (``missing``), an EdgeGuard node whose
    record MISP does not hold (``extra``), a judged record whose node holds another digest or report timestamp, a node
    whose TLP is looser than its record's, and a node of a row that does not bind (``unbound_present``). A record newer
    than the cutoff is listed, not judged; a partner's node is counted, not judged. Ids and counts only."""
    detail: Dict[str, Any] = {"cutoff": cutoff}
    defects = 0
    judged = 0
    by_label: Dict[str, List[Mapping[str, Any]]] = {label: [] for label in REPORT_NODE_LABELS}
    for row in nodes:
        if isinstance(row, Mapping) and row.get("label") in by_label:
            by_label[str(row["label"])].append(row)
    for source, label in sorted(REPORT_LABELS.items()):
        records = misp.get(source) or {}
        rows = by_label[label]
        node_by_ref = {r.get("record_ref"): r for r in rows if isinstance(r.get("record_ref"), str)}
        managed = [r for r in rows if r.get("managed") is True]
        unbound_uuids = {
            str(u.get("uuid")).lower() for u in unbound.get(source) or () if isinstance(u.get("uuid"), str)
        }
        newer = sorted(ref for ref, rec in records.items() if cutoff is not None and _ts(rec) > cutoff)
        judged_refs = sorted(ref for ref in records if ref not in set(newer))
        missing = [ref for ref in judged_refs if ref not in node_by_ref]
        digest = [
            ref
            for ref in judged_refs
            if ref in node_by_ref and node_by_ref[ref].get("record_digest") != records[ref].get("digest")
        ]
        stamp = [
            ref
            for ref in judged_refs
            if ref in node_by_ref and _ts(node_by_ref[ref].get("misp_report_timestamp")) != _ts(records[ref])
        ]
        looser = [
            ref
            for ref in records
            if ref in node_by_ref and tlp_rank(node_by_ref[ref].get("tlp")) < tlp_rank(records[ref].get("tlp"))
        ]
        unbound_present = sorted(
            str(r.get("record_ref"))
            for r in managed
            if r.get("record_ref") not in records and str(r.get("uuid") or "").lower() in unbound_uuids
        )
        extra = sorted(
            str(r.get("record_ref"))
            for r in managed
            if r.get("record_ref") not in records and str(r.get("record_ref")) not in set(unbound_present)
        )
        found = {
            "missing": missing,
            "extra": extra,
            "digest_mismatch": digest,
            "timestamp_mismatch": stamp,
            "tlp_looser": sorted(looser),
            "unbound_present": unbound_present,
        }
        detail[source] = {
            "records": len(records),
            "judged_records": len(judged_refs),
            "newer_than_cutoff": len(newer),
            "newer_examples": newer[:20],
            "nodes": len(rows),
            "partner_nodes": len(rows) - len(managed),
            "rows_not_bound": len(unbound_uuids),
            **{k: len(v) for k, v in found.items()},
            "examples": {k: v[:10] for k, v in found.items() if v},
        }
        defects += sum(len(v) for v in found.values())
        judged += len(judged_refs) + len(managed)
    if not judged:
        detail["note"] = "not exercised: MISP holds no report record and the graph no EdgeGuard report node"
    if cutoff is None:
        detail["note_cutoff"] = (
            "no cutoff: every record is judged (pass --sync-state, or pause the scheduled DAGs, so that records "
            "written after the last sync are not counted missing)"
        )
    return set_verdict(defects, judged), detail


def _ts(value: Any) -> int:
    """A report timestamp (epoch seconds) of a record mapping (``timestamp``) or a value; -1 when not a number."""
    if isinstance(value, Mapping):
        value = value.get("timestamp")
    if isinstance(value, bool):
        return -1
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return -1


def _item_events(var: str) -> str:
    """Cypher list: the MISP events of the node *var*'s records, at any level, from its item edges (2026-12-24: the
    node's own ``misp_event_ids`` names the events of its open records only)."""
    listed = _as_list("_ie.misp_event_ids")
    return f"apoc.coll.toSet(apoc.coll.flatten([({var})-[_ie:SOURCED_FROM]->(:Source) | {listed}]))"


# 17p, the graph side. The EdgeGuard source_report links of the records in ``$refs`` (one row per link: the type,
# its target's key and its link version; a record without one gives a row with nulls), a ``ThreatReport``'s and a
# ``VulnerabilityAdvisory``'s alike (every report link type; the key in the order of ``LINK_TARGET_KEYS``). A
# REPORTS_INDICATOR row also carries its Indicator's MISP events (``target_event_ids``, ids only): the events that
# hold the pulse's attributes, which ``verify_report_links.py``'s case-duplicate diagnostic looks in (an OTX record's
# own event, a companion "-reports" event, holds no attribute). Each label is matched through its own index. A
# REPORTS_MALWARE / REPORTS_ACTOR row carries the link's ``cited_names`` (2026-11-28), which the comparison reads in
# Python and never returns (``report_link_audit.compare_plan``: counts only); an advisory's link types carry none.
_TARGET_KEY_CASE = (
    "CASE type(e) "
    + " ".join(
        f"WHEN '{rel_type}' THEN [{', '.join(f't.{prop}' for prop in props)}]"
        for rel_type, props in LINK_TARGET_KEYS.items()
    )
    + " END"
)


RECORD_LINKS_QUERY = (
    "UNWIND $refs AS ref "
    "OPTIONAL MATCH (tr:ThreatReport {record_ref: ref}) OPTIONAL MATCH (va:VulnerabilityAdvisory {record_ref: ref}) "
    "WITH ref, coalesce(tr, va) AS r WHERE r IS NOT NULL "
    f"OPTIONAL MATCH (r)-[e:{'|'.join(REPORT_REL_TYPES)}]->(t) "
    "WHERE e.edgeguard_managed = true AND e.match_type = $source_report "
    "RETURN ref AS record_ref, type(e) AS type, e.link_version AS link_version, "
    f"{_TARGET_KEY_CASE} AS key, "
    "CASE WHEN type(e) IN ['REPORTS_MALWARE', 'REPORTS_ACTOR'] THEN e.cited_names END AS cited_names, "
    f"CASE type(e) WHEN 'REPORTS_INDICATOR' THEN {_item_events('t')} END AS target_event_ids"
)
_TARGET_LABELS: Dict[str, str] = {rel_type: spec.end for rel_type, spec in REPORT_REL_SPEC.items()}


def _targets_exist_query(rel_type: str) -> str:
    props = LINK_TARGET_KEYS[rel_type]
    key = ", ".join(f"{p}: k[{i}]" for i, p in enumerate(props))
    return f"UNWIND $keys AS k MATCH (t:{_TARGET_LABELS[rel_type]} {{{key}}}) RETURN DISTINCT k AS key"


# Which of the keys in ``$keys`` (lists, as ``LINK_TARGET_KEYS`` orders them) are a node of the type's target label.
TARGETS_EXIST_QUERIES: Dict[str, str] = {rel_type: _targets_exist_query(rel_type) for rel_type in REPORT_REL_TYPES}


def _partner_edges_query(rel_type: str) -> str:
    spec = REPORT_REL_SPEC[rel_type]
    key = ", ".join(f"{p}: pair.key[{i}]" for i, p in enumerate(LINK_TARGET_KEYS[rel_type]))
    return (
        "UNWIND $pairs AS pair "
        f"MATCH (r:{spec.start} {{record_ref: pair.ref}})-[e:{rel_type}]->(t:{_TARGET_LABELS[rel_type]} {{{key}}}) "
        "WHERE coalesce(e.edgeguard_managed, false) <> true "
        "RETURN DISTINCT pair.ref AS record_ref, pair.key AS key"
    )


# 17p, the graph side (2026-11-28): which of the pairs in ``$pairs`` (``{ref, key}``: a report and a planned target that
# is a node without an EdgeGuard link, ``report_link_audit.unlinked_node_pairs``) a partner's edge of the type joins:
# an edge without ``edgeguard_managed``, as the link writer's guard reads it. The writer leaves such a pair to the
# partner and the sync counts its member unresolved, so the comparison counts the target apart from ``missing``
# (``TypeDiff.partner_edge``). Refs and keys only.
PARTNER_EDGE_QUERIES: Dict[str, str] = {rel_type: _partner_edges_query(rel_type) for rel_type in REPORT_REL_TYPES}


def record_links_params(refs: Iterable[str]) -> Dict[str, Any]:
    return {"refs": sorted({r for r in refs if isinstance(r, str)}), "source_report": SOURCE_REPORT}


# 17p's oracle: per uncapped EdgeGuard OTX report whose links are written, the members of its REPORTS_INDICATOR /
# REPORTS_CVE links (source_report) whose ``alienvault_otx`` SOURCED_FROM does not cite the report, and the
# Indicator / CVE nodes whose SOURCED_FROM cites it without such a link: the citations come from the items' own sync
# (OTX_META pulse references), a different path from the record's lists. Keys and counts only.
_UNCAPPED_LINKED = (
    "r.edgeguard_managed = true AND r.links_pending = false "
    "AND coalesce(r.indicator_count, 0) <= coalesce(r.indicators_listed, 0)"
)
ORACLE_LINKED_QUERY = (
    "MATCH (r:ThreatReport)-[e:REPORTS_INDICATOR|REPORTS_CVE]->(t) "
    f"WHERE {_UNCAPPED_LINKED} AND e.edgeguard_managed = true AND e.match_type = $source_report "
    "WITH r, t, [(t)-[sf:SOURCED_FROM]->(:Source {source_id: $source}) | sf.source_refs] AS cited_lists "
    f"WITH r, t, size(cited_lists) > 0 AS has_edge, reduce(acc = [], l IN cited_lists | acc + {_as_list('l')}) AS refs "
    "WITH r, t, has_edge, refs, r.record_ref IN refs AS cited "
    "RETURN r.record_ref AS record_ref, count(t) AS linked, "
    "collect(CASE WHEN NOT cited THEN {node: CASE WHEN t:CVE THEN 'CVE' ELSE 'Indicator' END, "
    "key: CASE WHEN t:CVE THEN [t.cve_id] ELSE [t.indicator_type, t.value] END, has_edge: has_edge, "
    "refs: size(refs)} END) AS not_cited"
)
ORACLE_CITED_QUERY = (
    "MATCH (:Source {source_id: $source})<-[sf:SOURCED_FROM]-(t) WHERE t:Indicator OR t:CVE "
    f"UNWIND [x IN {_as_list('sf.source_refs')} WHERE x STARTS WITH $prefix] AS ref "
    "WITH DISTINCT ref, t "
    f"MATCH (r:ThreatReport {{record_ref: ref}}) WHERE {_UNCAPPED_LINKED} "
    "WITH r, t, EXISTS { MATCH (r)-[e:REPORTS_INDICATOR|REPORTS_CVE]->(t) WHERE e.edgeguard_managed = true "
    "AND e.match_type = $source_report } AS linked, "
    "EXISTS { MATCH (r)-[p:REPORTS_INDICATOR|REPORTS_CVE]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true } "
    "AS partner "
    "RETURN r.record_ref AS record_ref, count(t) AS cited, "
    "collect(CASE WHEN NOT linked THEN {node: CASE WHEN t:CVE THEN 'CVE' ELSE 'Indicator' END, "
    "key: CASE WHEN t:CVE THEN [t.cve_id] ELSE [t.indicator_type, t.value] END, partner_edge: partner} END) "
    "AS not_linked"
)
# The uncapped reports the oracle judges (the set; a report with neither a link nor a citation matches trivially).
ORACLE_REPORTS_QUERY = f"MATCH (r:ThreatReport) WHERE {_UNCAPPED_LINKED} RETURN collect(r.record_ref) AS refs"


def oracle_params() -> Dict[str, Any]:
    source = LABEL_SOURCES[THREAT_REPORT]
    return {"source": source, "prefix": f"{source}:", "source_report": SOURCE_REPORT}


# verify_report_links.py's diagnostic (build spec PR5-9): the Indicator nodes of the given types whose value equals a
# value of ``$lowered`` when both are lower case (``$lowered``: ``"<indicator_type>|<lower-case value>"`` -> true), with
# their MISP events. MISP drops a value from an event when the event already holds it in another case, so a member
# the record states in the dropped spelling has no node of its own.
CASE_FOLD_MATCH_QUERY = (
    "MATCH (i:Indicator) WHERE i.indicator_type IN $types "
    "AND $lowered[i.indicator_type + '|' + toLower(i.value)] IS NOT NULL "
    f"RETURN i.indicator_type AS indicator_type, i.value AS value, {_item_events('i')} AS misp_event_ids"
)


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
