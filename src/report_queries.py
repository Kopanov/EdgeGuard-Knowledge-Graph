"""Report queries: the reader statements of the report nodes, one source for REST and GraphQL (2026-11-28).

The MISP -> Neo4j sync writes a node per report record (``report_nodes``: an OTX pulse is a ``ThreatReport``, a CISA
ICS advisory a ``VulnerabilityAdvisory``) and links it to the graph's nodes of its members (``report_links``). The
read routes list and show those nodes with the statements and filters here:

* ``report_filter(...)``: the ``WHERE`` clause and bound values of a report listing (source or label, zone,
  deployment zone, country, vendor, CVE, actor, malware, publication window, linked or not). Every value a caller
  gives is bound as a parameter; a value the filters refuse raises ``ReportQueryError``, whose message is fixed text
  (it never repeats the value). A filter over the report's links (CVE, actor, malware) or over its stated values
  (zone, deployment zone, country, vendor) matches only an open (white, clear, green) report, so a listing never
  says what a restricted report links to or states (build spec B61);
* ``list_statement`` / ``count_statement``: a page of the listing, newest ``published`` first (a report without one
  last, then ``record_ref``), with each row's link totals (``COUNT {}``) and, for an open row, its first link names
  in natural-key order (``COLLECT {}``) and, when asked (GraphQL), an advisory's CVE links with the pair facts of
  each; the second statement counts the listing;
* ``detail_statement`` and ``report_identifier``: one report by ``record_ref``, uuid or ``report--<uuid>``, with one
  entry per link type of its label (the total and, for an open report, the first items in natural-key order);
  ``report_lookup`` gives the same identifier as a listing of at most one report (GraphQL);
* ``cve_advisories_statement``: the open advisories that ``ADVISES_ON_CVE`` a CVE, newest first, with the pair facts
  of each link; a restricted advisory is neither listed nor counted (a count per CVE would say what it advises on).

Every statement reads EdgeGuard's nodes only (created or enriched, the report and every target alike), so a
partner's node is never listed. A target is listed and counted once, however many edges join it to the report, and
an edge fact (the pair facts, ``cited_ids``, ``match_type``) comes from EdgeGuard's own edge only: a partner's edge
of a report link type is never read for its facts, so a target only a partner's edge joins is listed without them,
as the STIX export does. Whether a report's text and link items may leave is decided twice: in Cypher (``r.tlp IN
$open``: the name lists and items of a restricted report are not read) and by the caller, which shows a report node
only through ``report_nodes.api_projection`` and drops the lists of a report the projection withholds.

Standard library and the pure report modules only; nothing here runs a statement or logs.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

import report_links
import report_nodes
import report_records

THREAT_REPORT = report_nodes.THREAT_REPORT
VULNERABILITY_ADVISORY = report_nodes.VULNERABILITY_ADVISORY
REPORT_NODE_LABELS = report_nodes.REPORT_NODE_LABELS

# The TLP levels whose text and links may leave an API, bound as ``$open`` (sorted for a stable parameter).
OPEN_TLP_LEVELS: Tuple[str, ...] = tuple(sorted(report_records.PUBLIC_TLP))

# Paging and caps (constants, never env-driven).
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_OFFSET = 100_000
LIST_NAMES_MAX = 10  # names per link list of a listed report (REST)
LINK_ITEMS_MAX = 50  # items per link type of one report
CVE_ADVISORIES_MAX = 50  # advisories listed per CVE (live maximum: 6)
ACTOR_REPORTS_MAX = 5  # newest open ThreatReports in an actor summary
GRAPHQL_NAMES_MAX = 50  # names per link list of a GraphQL report (build spec PR9-3)
GRAPHQL_CVES_MAX = 100  # CVE ids, or an advisory's CVE links, of a GraphQL report
IDENTIFIER_MAX_CHARS = 300  # a report identifier (record_ref, uuid, report--<uuid>)
# The longest value a text filter takes (REST declares the same bounds on its parameters); a longer one is refused.
FILTER_MAX_CHARS: Dict[str, int] = {
    "source": 100,
    "zone": 64,
    "deployment_zone": 64,
    "country": 64,
    "vendor": 200,
    "cve": 64,
    "actor": 200,
    "malware": 200,
    "since": 64,
    "until": 64,
}

# The listing's link columns. A total per member kind (``report_links.MEMBER_KINDS``) and a name list per kind that
# has names; a kind gathers both labels' types of that kind (a report holds the types of its own label only).
_KIND_TYPES: Dict[str, Tuple[str, ...]] = {
    kind: tuple(t for t in report_links.REPORT_LINK_TYPES if report_links.MEMBER_KINDS[t] == kind)
    for kind in dict.fromkeys(report_links.MEMBER_KINDS[t] for t in report_links.REPORT_LINK_TYPES)
}
TOTAL_COLUMNS: Dict[str, Tuple[str, ...]] = {
    label: tuple(dict.fromkeys(f"{report_links.MEMBER_KINDS[t]}_total" for t in types))
    for label, types in report_links.LINK_TYPES.items()
}
# Name lists of a listed open report, by its label (build spec PR9-2 item 1: malware and actors by name, CVEs by
# cve_id; a ThreatReport also techniques by mitre_id and sectors by name).
NAME_COLUMNS: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: ("malware", "actors", "cves", "techniques", "sectors"),
    VULNERABILITY_ADVISORY: ("cves",),
}
# The key property each name list reads, by kind.
_NAME_KEYS: Dict[str, str] = {
    "malware": "name",
    "actors": "name",
    "cves": "cve_id",
    "techniques": "mitre_id",
    "sectors": "name",
}

# What one link item shows, by type: target properties (``t``) and edge properties (``e``), in that order.
LINK_ITEM_FIELDS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    report_links.REPORTS_INDICATOR: (("t", "indicator_type"), ("t", "value"), ("t", "active"), ("e", "match_type")),
    report_links.REPORTS_CVE: (("t", "cve_id"), ("t", "cvss_score"), ("t", "severity")),
    report_links.REPORTS_MALWARE: (("t", "name"),),
    report_links.REPORTS_ACTOR: (("t", "name"),),
    report_links.REPORTS_TECHNIQUE: (("t", "mitre_id"), ("t", "name"), ("e", "cited_ids")),
    report_links.STATES_TARGETED_SECTOR: (("t", "name"), ("e", "cited_industries")),
    report_links.ADVISES_ON_CVE: (("t", "cve_id"), ("t", "cvss_score"), ("t", "severity"))
    + tuple(("e", prop) for prop in report_links.ADVISORY_PAIR_PROPS),
    report_links.STATES_DEPLOYMENT_SECTOR: (("t", "name"), ("e", "cited_sectors")),
}
assert set(LINK_ITEM_FIELDS) == set(report_links.REPORT_LINK_TYPES)

ADVISORY_PAIR_FIELDS: Tuple[str, ...] = report_links.ADVISORY_PAIR_PROPS
# What one CVE link of an advisory shows in GraphQL (``AdvisoryCveLink``): the CVE id and the pair facts of the link.
ADVISORY_CVE_LINK_FIELDS: Tuple[str, ...] = ("cve_id",) + ADVISORY_PAIR_FIELDS
CVE_LINKS_COLUMN = "cve_links"


class ReportQueryError(ValueError):
    """A filter or identifier the report queries refuse. The message is fixed text: it never repeats the value."""


class ReportQuery(NamedTuple):
    """A listing: its ``WHERE`` clause (``r`` is the report), the values it binds and the label it is limited to."""

    where: str
    params: Dict[str, Any]
    label: Optional[str]


# --------------------------------------------------------------------------- filters

_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")
_ALL_LINK_TYPES = "|".join(report_links.REPORT_LINK_TYPES)

# The report itself: one of the two labels, created or enriched by EdgeGuard.
_REPORT_SCOPE = (
    "(r:ThreatReport OR r:VulnerabilityAdvisory) AND (r.edgeguard_managed = true OR r.edgeguard_enriched = true)"
)
_FILTER_CYPHER: Dict[str, str] = {
    "zone": "$zone IN coalesce(r.zone, [])",
    "deployment_zone": "$deployment_zone IN coalesce(r.deployment_zones, [])",
    "country": "($country IN coalesce(r.targeted_country_codes, []) "
    "OR $country IN coalesce(r.deployment_country_codes, []))",
    "country_worldwide": "($country IN coalesce(r.targeted_country_codes, []) "
    "OR $country IN coalesce(r.deployment_country_codes, []) "
    "OR any(_c IN coalesce(r.deployment_countries, []) WHERE toLower(_c) = 'worldwide'))",
    "vendor": "any(_v IN coalesce(r.vendors, []) WHERE toLower(trim(_v)) = $vendor)",
    "cve": "EXISTS { MATCH (r)-[:REPORTS_CVE|ADVISES_ON_CVE]->(t:CVE {cve_id: $cve}) "
    "WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) }",
    "actor": "EXISTS { MATCH (r)-[:REPORTS_ACTOR]->(t:ThreatActor) "
    "WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) "
    "AND (t.name = $actor OR any(_a IN coalesce(t.aliases, []) WHERE toLower(trim(_a)) = $actor)) }",
    "malware": "EXISTS { MATCH (r)-[:REPORTS_MALWARE]->(t:Malware {name: $malware}) "
    "WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) }",
    "since": "r.published >= $since",
    "until": "r.published < $until",
    "linked": "EXISTS { MATCH (r)-[:" + _ALL_LINK_TYPES + "]->(t) "
    "WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) }",
    "unlinked": "NOT EXISTS { MATCH (r)-[:" + _ALL_LINK_TYPES + "]->(t) "
    "WHERE (t.edgeguard_managed = true OR t.edgeguard_enriched = true) }",
    # Filters over links or stated values match an open report only (B61): a listing never tells what a restricted
    # report links to or states.
    "open": "r.tlp IN $open",
}
_LABEL_CYPHER = {THREAT_REPORT: "r:ThreatReport", VULNERABILITY_ADVISORY: "r:VulnerabilityAdvisory"}


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _filter_text(value: Any, name: str) -> Optional[str]:
    """``_text`` of a filter value, refused when longer than ``FILTER_MAX_CHARS[name]``."""
    text = _text(value)
    if text is not None and len(text) > FILTER_MAX_CHARS[name]:
        raise ReportQueryError(f"{name} must be at most {FILTER_MAX_CHARS[name]} characters")
    return text


def _datetime(value: Any, name: str) -> Optional[datetime]:
    """An ISO 8601 date-time (a value without a zone is UTC) as an aware UTC datetime; None when not given."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, str) and len(value.strip()) > FILTER_MAX_CHARS[name]:
        raise ReportQueryError(f"{name} must be at most {FILTER_MAX_CHARS[name]} characters")
    parsed = report_records.iso_datetime(value)
    if parsed is None:
        raise ReportQueryError(f"{name} must be an ISO 8601 date or date-time")
    return parsed


def _implied_label(current: Optional[str], implied: str, what: str) -> str:
    if current is not None and current != implied:
        raise ReportQueryError(f"{what} lists only {implied} records and cannot be combined with another source")
    return implied


def report_filter(
    *,
    source: Optional[str] = None,
    label: Optional[str] = None,
    zone: Optional[str] = None,
    deployment_zone: Optional[str] = None,
    country: Optional[str] = None,
    include_worldwide: bool = False,
    vendor: Optional[str] = None,
    cve: Optional[str] = None,
    actor: Optional[str] = None,
    malware: Optional[str] = None,
    since: Any = None,
    until: Any = None,
    linked: Optional[bool] = None,
) -> ReportQuery:
    """The ``WHERE`` clause and bound values of a report listing (build spec PR9-2 item 1).

    *source* is a source id or a variant of one (``source_registry.canonical_source_id``): ``alienvault_otx`` lists
    ``ThreatReport`` nodes, ``cisa_ics`` ``VulnerabilityAdvisory`` nodes; *label* names the label directly (GraphQL).
    *zone* implies ``ThreatReport`` and *deployment_zone* ``VulnerabilityAdvisory``; either with the other label is
    refused. *country* (two letters, any case) matches the targeted or deployment country codes, and with
    *include_worldwide* also an advisory deployed worldwide. *vendor* matches an advisory vendor in any case. *cve*
    (any form ``ioc_normalize.normalize_cve_id`` reads), *actor* (a ThreatActor name or alias, any case) and
    *malware* (a Malware name, any case) match a report linked to that node. A filter over links or stated values
    (all of these but *source* / *label*) matches only an open report (B61: the restricted keep-list holds none of
    the stated values, and the condition keeps it so if a stored node still held one). *since*
    and *until* bound ``published`` (``>=`` and ``<``; ISO 8601, a value without a zone is UTC). *linked* true keeps
    reports with at least one link to an EdgeGuard node, false those without, None both. A text value longer than
    ``FILTER_MAX_CHARS`` allows is refused.

    Raises ``ReportQueryError`` (fixed text) for a value it refuses."""
    from ioc_normalize import normalize_cve_id
    from source_registry import canonical_source_id

    conditions: List[str] = [_REPORT_SCOPE]
    params: Dict[str, Any] = {"open": list(OPEN_TLP_LEVELS)}
    if label is not None and label not in REPORT_NODE_LABELS:
        raise ReportQueryError("label must be ThreatReport or VulnerabilityAdvisory")
    source_text = _filter_text(source, "source")
    if source_text is not None:
        canonical = canonical_source_id(source_text)
        source_label = report_records.REPORT_LABELS.get(canonical or "")
        if source_label is None:
            raise ReportQueryError("source must be alienvault_otx or cisa_ics (or a variant of one)")
        label = _implied_label(label, source_label, "source")
    # A filter over a stated value or a link matches an open report only (B61).
    open_only = False
    zone_text = _filter_text(zone, "zone")
    if zone_text is not None:
        label = _implied_label(label, THREAT_REPORT, "zone")
        conditions.append(_FILTER_CYPHER["zone"])
        params["zone"] = zone_text.lower()
        open_only = True
    deployment_zone_text = _filter_text(deployment_zone, "deployment_zone")
    if deployment_zone_text is not None:
        label = _implied_label(label, VULNERABILITY_ADVISORY, "deployment_zone")
        conditions.append(_FILTER_CYPHER["deployment_zone"])
        params["deployment_zone"] = deployment_zone_text.lower()
        open_only = True
    country_text = _filter_text(country, "country")
    if country_text is not None:
        if not _COUNTRY_RE.match(country_text):
            raise ReportQueryError("country must be a two-letter country code")
        conditions.append(_FILTER_CYPHER["country_worldwide" if include_worldwide else "country"])
        params["country"] = country_text.upper()
        open_only = True
    vendor_text = _filter_text(vendor, "vendor")
    if vendor_text is not None:
        conditions.append(_FILTER_CYPHER["vendor"])
        params["vendor"] = vendor_text.lower()
        open_only = True
    cve_text = _filter_text(cve, "cve")
    if cve_text is not None:
        cve_id = normalize_cve_id(cve_text)
        if not cve_id:
            raise ReportQueryError("cve must be a CVE id (CVE-YYYY-NNNN)")
        conditions.append(_FILTER_CYPHER["cve"])
        params["cve"] = cve_id
        open_only = True
    actor_text = _filter_text(actor, "actor")
    if actor_text is not None:
        conditions.append(_FILTER_CYPHER["actor"])
        params["actor"] = actor_text.lower()
        open_only = True
    malware_text = _filter_text(malware, "malware")
    if malware_text is not None:
        conditions.append(_FILTER_CYPHER["malware"])
        params["malware"] = malware_text.lower()
        open_only = True
    if open_only:
        conditions.append(_FILTER_CYPHER["open"])
    since_dt = _datetime(since, "since")
    until_dt = _datetime(until, "until")
    if since_dt is not None and until_dt is not None and since_dt >= until_dt:
        raise ReportQueryError("since must be earlier than until")
    if since_dt is not None:
        conditions.append(_FILTER_CYPHER["since"])
        params["since"] = since_dt
    if until_dt is not None:
        conditions.append(_FILTER_CYPHER["until"])
        params["until"] = until_dt
    if linked is True:
        conditions.append(_FILTER_CYPHER["linked"])
    elif linked is False:
        conditions.append(_FILTER_CYPHER["unlinked"])
    if label is not None:
        conditions.insert(1, _LABEL_CYPHER[label])
    return ReportQuery(" AND ".join(conditions), params, label)


def page_params(
    limit: int, offset: int, *, names_max: int = LIST_NAMES_MAX, cves_max: Optional[int] = None
) -> Dict[str, int]:
    """The paging values of ``list_statement``: *limit* clamped to 1..``MAX_LIMIT``, *offset* to 0..``MAX_OFFSET``,
    the name lists to *names_max* (CVEs to *cves_max*, default *names_max*)."""
    return {
        "limit": max(1, min(int(limit), MAX_LIMIT)),
        "offset": max(0, min(int(offset), MAX_OFFSET)),
        "names_max": max(0, int(names_max)),
        "cves_max": max(0, int(names_max if cves_max is None else cves_max)),
    }


# --------------------------------------------------------------------------- statements

# A target of a report link: created or enriched by EdgeGuard (a partner's node is never shown).
_TARGET_SCOPE = "(t.edgeguard_managed = true OR t.edgeguard_enriched = true)"
_ORDER_NEWEST = "(r.published IS NULL), r.published DESC, r.record_ref"
# One row per target of a link pattern (variables ``t``, ``e``), carrying EdgeGuard's own edge to it as ``e``: the link
# writer stamps ``edgeguard_managed`` on every edge it writes and leaves a pair a partner's edge joins to the partner,
# so ``e`` is null for a target only a partner's edge joins (listed once, without edge facts), and a partner's second
# edge beside EdgeGuard's neither repeats the target nor lends it its facts (as STIX Query A reads them).
EDGE_OWNED = "(e.edgeguard_managed = true OR e.edgeguard_enriched = true)"
PER_TARGET = f"WITH t, head(collect(CASE WHEN {EDGE_OWNED} THEN e END)) AS e"


def _pattern(types: Tuple[str, ...], target_label: str, edge: str = "") -> str:
    return f"(r)-[{edge}:{'|'.join(types)}]->(t:{target_label})"


def _kind_target_label(kind: str) -> str:
    labels = {report_links.LINK_TARGETS[t].label for t in _KIND_TYPES[kind]}
    assert len(labels) == 1, kind
    return labels.pop()


def _count_targets(pattern: str) -> str:
    """The number of distinct EdgeGuard targets *pattern* reaches (a target two edges join counts once)."""
    return f"COUNT {{ MATCH {pattern} WHERE {_TARGET_SCOPE} RETURN DISTINCT t }}"


def _total_expr(kind: str) -> str:
    return f"{_count_targets(_pattern(_KIND_TYPES[kind], _kind_target_label(kind)))} AS {kind}_total"


def _names_expr(kind: str) -> str:
    key = _NAME_KEYS[kind]
    pattern = _pattern(_KIND_TYPES[kind], _kind_target_label(kind))
    cap = "$cves_max" if kind == "cves" else "$names_max"
    return (
        f"CASE WHEN r.tlp IN $open THEN COLLECT {{ MATCH {pattern} WHERE {_TARGET_SCOPE} AND t.{key} IS NOT NULL "
        f"RETURN DISTINCT t.{key} AS name ORDER BY name LIMIT {cap} }} END AS {kind}"
    )


_TOTALS = ",\n       ".join(_total_expr(kind) for kind in _KIND_TYPES)


# An advisory's CVE links with the pair facts of each (GraphQL ``AdvisoryCveLink``), for an open report only, one per
# CVE in ``cve_id`` order, at most ``$cves_max``; the pair facts from EdgeGuard's own edge only (``PER_TARGET``).
_CVE_LINKS = (
    f"CASE WHEN r.tlp IN $open THEN COLLECT {{ MATCH {_pattern((report_links.ADVISES_ON_CVE,), 'CVE', 'e')} "
    f"WHERE {_TARGET_SCOPE} AND t.cve_id IS NOT NULL {PER_TARGET} ORDER BY t.cve_id, t.uuid LIMIT $cves_max "
    "RETURN {cve_id: t.cve_id, "
    + ", ".join(f"{prop}: e.{prop}" for prop in ADVISORY_PAIR_FIELDS)
    + f"}} AS item }} END AS {CVE_LINKS_COLUMN}"
)


def list_statement(where: str, *, names: Optional[Sequence[str]] = None, cve_links: bool = False) -> str:
    """A page of the listing *where* (``ReportQuery.where``): per row ``report`` (the node), ``labels``, the totals
    of ``TOTAL_COLUMNS`` and, for an open row, the name lists of ``NAME_COLUMNS`` (null for a restricted row).
    *names* limits the name lists read (default: every kind of ``NAME_COLUMNS``); *cve_links* adds the column
    ``CVE_LINKS_COLUMN``: an open advisory's ``ADVISES_ON_CVE`` links, each ``ADVISORY_CVE_LINK_FIELDS`` (null for a
    restricted row). Binds ``$open``, ``$offset``, ``$limit``, ``$names_max``, ``$cves_max`` and the filter values."""
    kinds = tuple(_NAME_KEYS) if names is None else tuple(names)
    unknown = [kind for kind in kinds if kind not in _NAME_KEYS]
    if unknown:
        raise ValueError(f"no name list {unknown[0]!r}")
    columns = [_names_expr(kind) for kind in kinds] + ([_CVE_LINKS] if cve_links else []) + [_TOTALS]
    return (
        f"MATCH (r) WHERE {where}\n"
        f"WITH r ORDER BY {_ORDER_NEWEST} SKIP $offset LIMIT $limit\n"
        f"RETURN r AS report, labels(r) AS labels,\n"
        "       " + ",\n       ".join(columns) + "\n"
        f"ORDER BY {_ORDER_NEWEST}"
    )


def count_statement(where: str) -> str:
    """The number of reports of the listing *where*: one row, ``total``."""
    return f"MATCH (r) WHERE {where}\nRETURN count(r) AS total"


def _item_map(rel_type: str) -> str:
    return "{" + ", ".join(f"{prop}: {var}.{prop}" for var, prop in LINK_ITEM_FIELDS[rel_type]) + "}"


def _item_order(rel_type: str) -> str:
    keys = [f"t.{node_prop}" for node_prop, _row_field in report_links.LINK_TARGETS[rel_type].keys]
    return ", ".join(keys + ["t.uuid"])


def _detail_columns(rel_type: str) -> str:
    target = report_links.LINK_TARGETS[rel_type].label
    return (
        f"{_count_targets(_pattern((rel_type,), target))} AS {rel_type}_total,\n"
        f"       CASE WHEN r.tlp IN $open THEN COLLECT {{ MATCH {_pattern((rel_type,), target, 'e')} "
        f"WHERE {_TARGET_SCOPE} {PER_TARGET} ORDER BY {_item_order(rel_type)} LIMIT $items_max "
        f"RETURN {_item_map(rel_type)} AS item }} END AS {rel_type}_items"
    )


# One report by its identifier (``report_identifier``): its ``record_ref`` or its uuid.
IDENTIFIER_CONDITION = "(r.record_ref = $record_ref OR r.uuid = $uuid)"
# The report an identifier names, EdgeGuard's only, read one label at a time so each branch seeks the label's
# ``record_ref`` (unique) and ``uuid`` indexes: one condition over both labels and both keys is planned as a scan of
# every report node. Binds ``$record_ref`` and ``$uuid`` (one of them null).
IDENTIFIED_REPORT = (
    "CALL () {\n"
    + "\n  UNION\n".join(
        f"  MATCH (r:{label}) WHERE {IDENTIFIER_CONDITION}\n"
        "    AND (r.edgeguard_managed = true OR r.edgeguard_enriched = true) RETURN r"
        for label in REPORT_NODE_LABELS
    )
    + "\n}\n"
)

DETAIL_STATEMENT = (
    IDENTIFIED_REPORT + "WITH r ORDER BY r.record_ref LIMIT 1\n"
    "RETURN r AS report, labels(r) AS labels,\n"
    "       " + ",\n       ".join(_detail_columns(t) for t in report_links.REPORT_LINK_TYPES)
)


def detail_statement() -> str:
    """One report by ``$record_ref`` or ``$uuid`` (``report_identifier``): ``report``, ``labels`` and per link type
    ``<TYPE>_total`` and, for an open report, ``<TYPE>_items`` (at most ``$items_max``, natural-key order; null for a
    restricted report). Binds ``$record_ref``, ``$uuid``, ``$open`` and ``$items_max``."""
    return DETAIL_STATEMENT


_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_STIX_PREFIX = "report--"


def report_identifier(identifier: Any) -> Tuple[Optional[str], Optional[str]]:
    """``(record_ref, uuid)`` of a report identifier: a uuid or ``report--<uuid>`` (any case) gives the lower-case
    uuid; anything else is a ``record_ref``, matched exactly. Raises ``ReportQueryError`` for an empty one or one
    longer than ``IDENTIFIER_MAX_CHARS``."""
    text = _text(identifier)
    if text is None or len(text) > IDENTIFIER_MAX_CHARS:
        raise ReportQueryError("identifier must be a record reference, a uuid or report--<uuid>")
    candidate = text[len(_STIX_PREFIX) :] if text.lower().startswith(_STIX_PREFIX) else text
    if _UUID_RE.match(candidate):
        return None, candidate.lower()
    return text, None


def report_lookup(identifier: Any, *, label: Optional[str] = None) -> ReportQuery:
    """The listing of the one report *identifier* names (``report_identifier``), limited to *label* when given: the
    ``WHERE`` clause for ``list_statement`` (GraphQL reads one report as a listing of at most one row). Raises
    ``ReportQueryError`` (fixed text) for an identifier or label it refuses."""
    record_ref, uuid = report_identifier(identifier)
    query = report_filter(label=label)
    return ReportQuery(
        f"{query.where} AND {IDENTIFIER_CONDITION}",
        {**query.params, "record_ref": record_ref, "uuid": uuid},
        query.label,
    )


CVE_ADVISORIES_STATEMENT = (
    "MATCH (r:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->(t:CVE {cve_id: $cve})\n"
    "WHERE (r.edgeguard_managed = true OR r.edgeguard_enriched = true) AND r.tlp IN $open\n"
    "  AND (t.edgeguard_managed = true OR t.edgeguard_enriched = true)\n"
    f"WITH r, head(collect(CASE WHEN {EDGE_OWNED} THEN e END)) AS e\n"
    f"ORDER BY {_ORDER_NEWEST}\n"
    "WITH collect({report: r, labels: labels(r), pair: e {"
    + ", ".join(f".{prop}" for prop in ADVISORY_PAIR_FIELDS)
    + "}}) AS listed\n"
    "RETURN listed[..$limit] AS advisories, size(listed) AS total"
)


def cve_advisories_statement() -> str:
    """The open advisories that ``ADVISES_ON_CVE`` the CVE ``$cve``, newest first, one per advisory: ``advisories``
    (the first ``$limit``, each ``{report, labels, pair}``; ``pair`` holds the facts of EdgeGuard's own edge, null
    when only a partner's edge joins them) and ``total``. A restricted advisory is neither listed nor counted (B61: a
    count per CVE would tell what it advises on). Binds ``$cve``, ``$open`` and ``$limit``."""
    return CVE_ADVISORIES_STATEMENT


# The newest open ThreatReports that ``REPORTS_ACTOR`` the actor ``a`` (an actor summary), and how many open ones do
# (build spec PR9-11, B66; a restricted report is neither listed nor counted, B61: a count per actor would tell whom
# it names). Each report once, however many edges join it to the actor. Binds ``$open`` and ``$reports_max``.
ACTOR_REPORTS_RETURN = (
    "COLLECT { MATCH (rep:ThreatReport)-[:REPORTS_ACTOR]->(a)\n"
    "                WHERE (rep.edgeguard_managed = true OR rep.edgeguard_enriched = true) AND rep.tlp IN $open\n"
    "                WITH DISTINCT rep ORDER BY (rep.published IS NULL), rep.published DESC, rep.record_ref\n"
    "                LIMIT $reports_max RETURN rep } AS reports,\n"
    "           COUNT { MATCH (rep:ThreatReport)-[:REPORTS_ACTOR]->(a)\n"
    "                WHERE (rep.edgeguard_managed = true OR rep.edgeguard_enriched = true) AND rep.tlp IN $open\n"
    "                RETURN DISTINCT rep } AS reports_total"
)
