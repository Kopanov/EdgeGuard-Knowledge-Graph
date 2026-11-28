"""GraphQL report types and the PR7 / PR13 node properties (2026-11-28; build spec PR9-3, the GraphQL parts of PR9-6
and PR9-9, B58, B61, B67, B68; tests T9-9 and the GraphQL parts of T9-21 and T9-24).

``threatReports`` / ``vulnerabilityAdvisories`` (lists) and ``threatReport`` / ``vulnerabilityAdvisory`` (one by its
record reference, uuid or ``report--<uuid>``) read report nodes with the statements REST uses (``report_queries``). A
report node leaves only through ``report_nodes.api_projection``: below green its text fields and link lists are null
and ``textWithheld`` is true, its ids, dates and totals stay (B61).

The resolvers run against a fake driver. The real-data nodes are ``report_nodes.node_row`` of records read from the
test MISP (``tests/fixtures/report_records_live_2026_11_27``: the T4-28 OTX record with a description over 500
characters and the T6-4 advisory ICSA-25-205-02, both white), turned into driver ``Node`` objects; the amber and red
nodes are those same nodes at that level still holding their text (a missed REMOVE). The same queries on a real Neo4j
are in ``tests/test_export_paths_neo4j.py``. ``tests/test_graphql_api.py`` stubs pymisp and ``neo4j_client`` while its
own tests run; this module imports the real modules (guard below) and passes before and after it.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("EDGEGUARD_ENV", "dev")

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# As in tests/test_export_paths.py: when another module left the driver stubbed, import the real modules afresh.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j" or k.startswith("neo4j.")) or (
    isinstance(getattr(sys.modules.get("graphql_api"), "Neo4jClient", None), MagicMock)
):
    clear_graphql_api_magicmock_stubs()
    sys.modules.pop("graphql_api", None)

from neo4j.exceptions import Neo4jError  # noqa: E402
from neo4j.graph import Graph, Node  # noqa: E402
from neo4j.time import DateTime  # noqa: E402

import graphql_api  # noqa: E402
import graphql_schema  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_queries as rq  # noqa: E402
import report_records as rr  # noqa: E402

LIVE = ROOT / "tests" / "fixtures" / "report_records_live_2026_11_27"
TR, VA = "ThreatReport", "VulnerabilityAdvisory"
MARKER = "MARKER-9c1e"


# --------------------------------------------------------------------------- real-data nodes


def _otx_record():
    fixture = json.loads((LIVE / "records" / "alienvault_otx_otx_actor_malware_energy.json").read_text("utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _ics_record():
    rows = json.loads((LIVE / "node_row_rows.json").read_text("utf-8"))["cisa_ics"]
    for item in rows:
        record = rr.record_from_content(item["EventReport"]["content"])
        if record["record_id"] == "ICSA-25-205-02":
            return record, item["EventReport"]
    raise AssertionError("ICSA-25-205-02 is not in node_row_rows.json")


def _stored(label: str, tlp: Any, **extra) -> Dict[str, Any]:
    """The stored properties of a white record's node (``node_row`` plus the markers and link state), at *tlp*,
    still holding its text (*tlp* None leaves the property out)."""
    record, row = _otx_record() if label == TR else _ics_record()
    props = rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp="white",
        report_tag_tlp="white",
        description_edited=False,
    ).props
    props = {k: (DateTime.from_native(v) if isinstance(v, datetime) else v) for k, v in props.items() if v is not None}
    props.update(
        uuid=row["uuid"],
        edgeguard_managed=True,
        first_imported_at=DateTime(2026, 11, 28, 0, 0, 0, 0, tzinfo=timezone.utc),
        link_versions=["REPORTS_INDICATOR:x"],
        links_updated_at=DateTime(2026, 11, 28, 1, 0, 0, 0, tzinfo=timezone.utc),
        record_digest="d" * 64,
    )
    if tlp is None:
        props.pop("tlp", None)
    else:
        props["tlp"] = tlp
    props.update(extra)
    return props


_GRAPH = Graph()
_IDS = iter(range(1, 100_000))


def _node(label: str, props: Dict[str, Any]) -> Node:
    n = next(_IDS)
    return Node(_GRAPH, f"4:fake:{n}", n, [label], props)


def _cve_link(cve_id: str, **pair) -> Dict[str, Any]:
    item = {"cve_id": cve_id, **dict.fromkeys(rq.ADVISORY_PAIR_FIELDS)}
    item.update(pair)
    return item


def _row(props: Dict[str, Any], label: str, **columns) -> Dict[str, Any]:
    """A row of ``report_queries.list_statement``: the node, its labels, the name lists (or CVE links) the statement
    would read for an open row (here also for a restricted one: a statement that failed to withhold them) and the
    totals."""
    row: Dict[str, Any] = {"report": _node(label, props), "labels": [label]}
    if label == TR:
        row.update(malware=["emotet"], actors=["apt28"], cves=["CVE-2021-44228"], techniques=["T1059"])
        row.update(malware_total=1, actors_total=1, cves_total=1, techniques_total=1)
    else:
        row[rq.CVE_LINKS_COLUMN] = [_cve_link("CVE-2021-44228", summary=f"pair {MARKER}", affected_product_count=2)]
        row["cves_total"] = 1
    for total in ("indicators_total", "sectors_total"):
        row.setdefault(total, 1)
    row.update(columns)
    return row


# --------------------------------------------------------------------------- fake driver


class _Result:
    def __init__(self, rows):
        self._rows = list(rows)

    def __iter__(self):
        return iter(self._rows)

    def single(self):
        return self._rows[0] if self._rows else None


class _Session:
    """Answers each statement with ``answer(statement, params)``: a list of rows, or an exception to raise."""

    def __init__(self, answer: Callable[[str, Dict[str, Any]], Any]):
        self.answer = answer
        self.calls: List[tuple] = []

    def run(self, query, **params):
        self.calls.append((query, params))
        rows = self.answer(query, params)
        if isinstance(rows, BaseException):
            raise rows
        return _Result(rows)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Client:
    def __init__(self, session):
        self._session = session
        self.driver = self
        self.session_kwargs: List[dict] = []

    def session(self, **kwargs):
        self.session_kwargs.append(kwargs)
        return self._session


@pytest.fixture
def gql(monkeypatch):
    """``run(query, rows_or_answer) -> (result, session)``: the GraphQL query against a fake driver answering the
    report listing with *rows* (or ``answer(statement, params)``); no public MISP base unless a test sets one."""
    monkeypatch.setattr(graphql_api, "MISP_PUBLIC_URL", "")
    monkeypatch.setattr(graphql_api, "MISP_URL", "http://misp:80")

    def run(query: str, rows: Any = ()):
        answer = rows if callable(rows) else (lambda _q, _p: list(rows))
        session = _Session(answer)
        monkeypatch.setattr(graphql_api, "_client", _Client(session))
        return graphql_api.schema.execute_sync(query), session

    return run


def _camel(name: str) -> str:
    """A field name as the GraphQL schema spells it (Strawberry's camelCase)."""
    head, *rest = name.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in rest)


# The report scope every listing starts with; the label condition that limits it follows it.
_SCOPE = "(r.edgeguard_managed = true OR r.edgeguard_enriched = true)"

_TR_TEXT = "title summary industries targetedCountries reportTags referenceUrls adversary"
_VA_TEXT = "title summary vendors products deploymentSectors deploymentCountries vendorHeadquarters csafUrl"


# --------------------------------------------------------------------------- T9-9: the types are the projection


def _fields(cls) -> set:
    return {f.name for f in dataclasses.fields(cls)}


def test_the_report_types_declare_exactly_the_api_fields_and_their_link_lists():
    api_only = {"text_withheld", "misp_report_url"}
    links_tr = {"malware", "actors", "cves", "techniques"}
    assert _fields(graphql_schema.ThreatReport) == set(rn.API_FIELDS[TR]) | api_only | links_tr | {
        f"{k}_total" for k in links_tr
    }
    assert _fields(graphql_schema.VulnerabilityAdvisory) == set(rn.API_FIELDS[VA]) | api_only | {"cves", "cves_total"}
    for cls, label in ((graphql_schema.ThreatReport, TR), (graphql_schema.VulnerabilityAdvisory, VA)):
        assert not _fields(cls) & rn.REPORT_INTERNAL_KEYS[label], label
        assert "node_label" not in _fields(cls)  # the type names the label
    assert _fields(graphql_schema.AdvisoryCveLink) == set(rq.ADVISORY_CVE_LINK_FIELDS)
    assert rq.ADVISORY_CVE_LINK_FIELDS == ("cve_id",) + rl.ADVISORY_PAIR_PROPS


def test_the_schema_names_the_report_types_and_their_tlp_rule():
    doc = graphql_schema.__doc__
    for name in ("ThreatReport", "VulnerabilityAdvisory", "AdvisoryCveLink"):
        assert name in doc
    assert "current gating level" in doc and "textWithheld" in doc and 'not "the most restrictive level' in doc
    sdl = graphql_api.schema.as_str()
    for query in (
        "threatReports(filter: ThreatReportFilter",
        "vulnerabilityAdvisories(filter: VulnerabilityAdvisoryFilter",
        "threatReport(recordRef: String!)",
        "vulnerabilityAdvisory(recordRef: String!)",
    ):
        assert query in sdl, query


# --------------------------------------------------------------------------- T9-9: order and clamps


def test_report_lists_are_newest_first_with_nulls_last_and_keep_the_statement_order(gql):
    older = _stored(TR, "white", published=DateTime(2020, 1, 1, tzinfo=timezone.utc), record_ref="alienvault_otx:b")
    newer = _stored(TR, "white", record_ref="alienvault_otx:a")
    undated = {k: v for k, v in _stored(TR, "white", record_ref="alienvault_otx:c").items() if k != "published"}
    result, session = gql(
        "{ threatReports { recordRef published } }", [_row(newer, TR), _row(older, TR), _row(undated, TR)]
    )
    assert result.errors is None, result.errors
    assert [r["recordRef"] for r in result.data["threatReports"]] == [
        "alienvault_otx:a",
        "alienvault_otx:b",
        "alienvault_otx:c",
    ]
    assert result.data["threatReports"][2]["published"] is None
    assert result.data["threatReports"][1]["published"].startswith("2020-01-01T00:00:00")
    ((statement, _params),) = session.calls
    order = "ORDER BY (r.published IS NULL), r.published DESC, r.record_ref"
    assert f"WITH r {order} SKIP $offset LIMIT $limit" in statement and statement.rstrip().endswith(order)
    assert "confidence_score" not in statement  # not _resolve_list's order


@pytest.mark.parametrize(
    "arguments, limit, offset",
    [
        ("", 20, 0),
        ("(filter: {limit: 500})", 100, 0),
        ("(filter: {limit: 100, offset: 7})", 100, 7),
        ("(filter: {limit: 0, offset: -5})", 1, 0),
        ("(filter: {limit: -3, offset: 1000000000})", 1, 100_000),
    ],
)
@pytest.mark.parametrize("field", ["threatReports", "vulnerabilityAdvisories"])
def test_a_report_list_limit_of_500_runs_as_100(gql, field, arguments, limit, offset):
    result, session = gql(f"{{ {field}{arguments} {{ recordRef }} }}")
    assert result.errors is None, result.errors
    ((_statement, params),) = session.calls
    assert (params["limit"], params["offset"]) == (limit, offset)
    assert (params["names_max"], params["cves_max"]) == (50, 100)
    assert params["timeout"] == graphql_api.NEO4J_READ_TIMEOUT
    assert graphql_api._MAX_GRAPHQL_LIMIT == 500 and rq.MAX_LIMIT == 100


def test_the_reads_are_read_sessions_with_a_timeout(gql):
    _result, session = gql("{ vulnerabilityAdvisories { recordRef } }")
    assert graphql_api._client.session_kwargs == [{"default_access_mode": "READ"}]
    assert session.calls[0][1]["timeout"] == graphql_api.NEO4J_READ_TIMEOUT


def test_each_list_reads_its_own_label_and_link_columns(gql):
    _r, tr = gql("{ threatReports { recordRef } }")
    _r, va = gql("{ vulnerabilityAdvisories { recordRef } }")
    tr_statement, va_statement = tr.calls[0][0], va.calls[0][0]
    assert f"{_SCOPE} AND r:ThreatReport\n" in tr_statement
    assert f"{_SCOPE} AND r:VulnerabilityAdvisory\n" in va_statement
    for column in ("malware", "actors", "cves", "techniques"):
        assert f"END AS {column}," in tr_statement, column
    assert "END AS cve_links" in va_statement and "END AS cve_links" not in tr_statement
    assert "END AS sectors" not in tr_statement and "END AS malware" not in va_statement


# --------------------------------------------------------------------------- T9-9: restricted mapping (B61)


@pytest.mark.parametrize("tlp", ["amber", "amber+strict", "red", None, "purple"])
def test_a_restricted_threat_report_shows_no_text_and_no_link_lists(gql, tlp):
    """A node below green that still holds its text (a missed REMOVE), in a row whose name lists a faulty statement
    still returned: text fields and lists null, textWithheld true, ids, dates and totals kept."""
    props = _stored(TR, tlp, title=f"title {MARKER}", summary=f"summary {MARKER}", report_tags=[MARKER])
    query = f"{{ threatReports {{ recordRef recordId tlp published indicatorCount textWithheld {_TR_TEXT} "
    query += "malware actors cves techniques malwareTotal actorsTotal cvesTotal techniquesTotal } }"
    result, _session = gql(query, [_row(props, TR, malware=[MARKER], malware_total=4)])
    assert result.errors is None, result.errors
    (report,) = result.data["threatReports"]
    assert MARKER not in json.dumps(result.data)
    assert report["textWithheld"] is True
    for field in _TR_TEXT.split() + ["malware", "actors", "cves", "techniques"]:
        assert report[field] is None, field
    assert (report["malwareTotal"], report["actorsTotal"], report["cvesTotal"], report["techniquesTotal"]) == (
        4,
        1,
        1,
        1,
    )
    assert report["recordRef"] == props["record_ref"] and report["recordId"] == props["record_id"]
    assert report["published"] is not None and report["indicatorCount"] == props["indicator_count"]
    assert report["tlp"] == tlp


def test_the_same_threat_report_at_white_shows_its_text_and_link_lists(gql):
    props = _stored(TR, "white", title=f"title {MARKER}", summary=f"summary {MARKER}", report_tags=[MARKER])
    query = f"{{ threatReports {{ textWithheld {_TR_TEXT} malware actors cves techniques malwareTotal }} }}"
    result, _session = gql(query, [_row(props, TR, malware=[MARKER], malware_total=4)])
    assert result.errors is None, result.errors
    (report,) = result.data["threatReports"]
    assert report["textWithheld"] is False
    assert (report["title"], report["summary"], report["reportTags"]) == (
        f"title {MARKER}",
        f"summary {MARKER}",
        [MARKER],
    )
    assert report["industries"] == props["industries"] and report["adversary"] == props.get("adversary")
    assert (report["malware"], report["actors"], report["cves"], report["techniques"]) == (
        [MARKER],
        ["apt28"],
        ["CVE-2021-44228"],
        ["T1059"],
    )
    assert report["malwareTotal"] == 4


@pytest.mark.parametrize("tlp", ["amber", "red", None])
def test_a_restricted_advisory_shows_no_text_and_no_cve_links(gql, tlp):
    props = _stored(VA, tlp, title=f"title {MARKER}", vendors=[MARKER])
    query = f"{{ vulnerabilityAdvisories {{ recordRef kind cveCount productCount textWithheld {_VA_TEXT} "
    query += "cves { cveId summary } cvesTotal } }"
    result, _session = gql(query, [_row(props, VA, cves_total=6)])
    assert result.errors is None, result.errors
    (advisory,) = result.data["vulnerabilityAdvisories"]
    assert MARKER not in json.dumps(result.data)
    assert advisory["textWithheld"] is True and advisory["cves"] is None and advisory["cvesTotal"] == 6
    for field in _VA_TEXT.split():
        assert advisory[field] is None, field
    assert (advisory["kind"], advisory["cveCount"], advisory["productCount"]) == (
        props["kind"],
        props["cve_count"],
        props["product_count"],
    )


def test_the_same_advisory_at_white_shows_its_text_and_cve_links(gql):
    props = _stored(VA, "white", title=f"title {MARKER}", vendors=[MARKER])
    result, _session = gql(
        f"{{ vulnerabilityAdvisories {{ textWithheld {_VA_TEXT} cves {{ cveId summary }} cvesTotal }} }}",
        [_row(props, VA)],
    )
    assert result.errors is None, result.errors
    (advisory,) = result.data["vulnerabilityAdvisories"]
    assert (
        advisory["textWithheld"] is False and advisory["title"] == f"title {MARKER}" and advisory["vendors"] == [MARKER]
    )
    assert advisory["cves"] == [{"cveId": "CVE-2021-44228", "summary": f"pair {MARKER}"}]
    assert advisory["products"] == props["products"] and advisory["csafUrl"] == props["csaf_url"]


def test_every_api_field_is_served_and_no_internal_property_leaves(gql):
    props = _stored(TR, "white", node_rules_version="v-rules", links_pending=True, report_tag_tlp="white")
    fields = " ".join(_camel(name) for name in rn.API_FIELDS[TR])
    result, _session = gql(f"{{ threatReports {{ {fields} }} }}", [_row(props, TR)])
    assert result.errors is None, result.errors
    (report,) = result.data["threatReports"]
    for name in rn.API_FIELDS[TR]:
        if name in props and name not in ("published", "last_modified", "first_imported_at", "last_updated"):
            assert report[_camel(name)] == props[name], name
    assert report["firstImportedAt"].startswith("2026-11-28T00:00:00")
    text = json.dumps(result.data)
    for value in ("d" * 64, "REPORTS_INDICATOR:x", "v-rules"):
        assert value not in text


def test_the_name_lists_are_capped(gql):
    props = _stored(TR, "white")
    names = [f"m{i:03d}" for i in range(70)]
    cves = [f"CVE-2024-{i:04d}" for i in range(130)]
    result, _session = gql(
        "{ threatReports { malware cves malwareTotal cvesTotal } }",
        [_row(props, TR, malware=names, cves=cves, malware_total=70, cves_total=130)],
    )
    assert result.errors is None, result.errors
    (report,) = result.data["threatReports"]
    assert report["malware"] == names[:50] and report["cves"] == cves[:100]
    assert (report["malwareTotal"], report["cvesTotal"]) == (70, 130)


# --------------------------------------------------------------------------- T9-9: AdvisoryCveLink


def test_an_advisory_cve_link_carries_every_pair_fact(gql):
    link = _cve_link(
        "CVE-2025-1001",
        summary="The product exposes a debug port",
        summary_truncated=True,
        remediation_categories=["vendor_fix", "mitigation"],
        affected_product_names=["openPDC", "SIMATIC"],
        affected_product_count=2,
        affected_products_truncated=False,
    )
    row = _row(_stored(VA, "green"), VA, cve_links=[link, _cve_link("CVE-2025-1002")], cves_total=2)
    query = (
        "{ vulnerabilityAdvisories { cves { cveId summary summaryTruncated remediationCategories "
        "affectedProductNames affectedProductCount affectedProductsTruncated } } }"
    )
    result, _session = gql(query, [row])
    assert result.errors is None, result.errors
    (advisory,) = result.data["vulnerabilityAdvisories"]
    assert advisory["cves"] == [
        {
            "cveId": "CVE-2025-1001",
            "summary": "The product exposes a debug port",
            "summaryTruncated": True,
            "remediationCategories": ["vendor_fix", "mitigation"],
            "affectedProductNames": ["openPDC", "SIMATIC"],
            "affectedProductCount": 2,
            "affectedProductsTruncated": False,
        },
        {
            "cveId": "CVE-2025-1002",
            "summary": None,
            "summaryTruncated": None,
            "remediationCategories": None,
            "affectedProductNames": None,
            "affectedProductCount": None,
            "affectedProductsTruncated": None,
        },
    ]


def test_cve_links_are_capped_and_an_item_without_a_cve_id_is_counted(gql, caplog):
    links = [_cve_link(f"CVE-2024-{i:04d}") for i in range(120)] + [_cve_link(None, summary=MARKER), "x"]
    with caplog.at_level(logging.DEBUG, logger="graphql_api"):
        result, _session = gql(
            "{ vulnerabilityAdvisories { cves { cveId } cvesTotal } }",
            [_row(_stored(VA, "white"), VA, cve_links=links, cves_total=122)],
        )
    assert result.errors is None, result.errors
    (advisory,) = result.data["vulnerabilityAdvisories"]
    assert [c["cveId"] for c in advisory["cves"]] == [f"CVE-2024-{i:04d}" for i in range(100)]
    assert advisory["cvesTotal"] == 122
    assert "2 CVE link(s) without a CVE id left out" in caplog.text
    assert MARKER not in caplog.text


def test_the_advisory_cve_links_are_read_in_cve_order_for_open_advisories_only():
    statement = rq.list_statement("TRUE", names=(), cve_links=True)
    (line,) = [line for line in statement.splitlines() if "END AS cve_links" in line]
    assert line.strip().startswith("CASE WHEN r.tlp IN $open THEN COLLECT { MATCH (r)-[e:ADVISES_ON_CVE]->(t:CVE)")
    assert "(t.edgeguard_managed = true OR t.edgeguard_enriched = true)" in line
    assert "ORDER BY t.cve_id, t.uuid LIMIT $cves_max" in line
    # One link per CVE, the pair facts from EdgeGuard's own edge only (a partner's edge neither repeats the CVE nor
    # lends it facts), and the total counts distinct CVEs, as STIX Query A does.
    assert f"AND t.cve_id IS NOT NULL {rq.PER_TARGET} ORDER BY" in line
    assert "RETURN DISTINCT t } AS cves_total" in statement
    for prop in rq.ADVISORY_PAIR_FIELDS:
        assert f"{prop}: e.{prop}" in line
    # The REST listing keeps its statement (no CVE links, every name list).
    assert "cve_links" not in rq.list_statement("TRUE")
    with pytest.raises(ValueError):
        rq.list_statement("TRUE", names=("unknown",))


# --------------------------------------------------------------------------- filters, values bound


def test_the_threat_report_filter_binds_every_value(gql):
    query = (
        '{ threatReports(filter: {zone: "Energy", countryCode: "us", publishedSince: "2024-01-01", '
        'publishedUntil: "2025-01-01T00:00:00+02:00", malware: "EMOTET", actor: " APT28 ", '
        'cveId: "cve 2021 44228", linked: true}) { recordRef } }'
    )
    result, session = gql(query)
    assert result.errors is None, result.errors
    ((statement, params),) = session.calls
    assert params["zone"] == "energy" and params["country"] == "US"
    assert params["since"] == datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert params["until"] == datetime(2024, 12, 31, 22, 0, tzinfo=timezone.utc)
    assert (params["malware"], params["actor"], params["cve"]) == ("emotet", "apt28", "CVE-2021-44228")
    where = statement.split("WITH r ORDER BY")[0]
    assert "r.tlp IN $open" in where  # a filter over links matches open reports only (B61)
    assert f"{_SCOPE} AND r:ThreatReport AND" in where and "EXISTS { MATCH (r)-[:REPORTS_INDICATOR|" in where
    for value in ("Energy", "EMOTET", "APT28", "44228", "2024-01-01", '"us"'):
        assert value not in statement, value


def test_the_advisory_filter_binds_every_value(gql):
    query = (
        '{ vulnerabilityAdvisories(filter: {deploymentZone: "energy", countryCode: "DE", includeWorldwide: true, '
        'vendor: " Siemens ", cveId: "CVE-2021-44228", linked: false}) { recordRef } }'
    )
    result, session = gql(query)
    assert result.errors is None, result.errors
    ((statement, params),) = session.calls
    where = statement.split("WITH r ORDER BY")[0]
    assert (params["deployment_zone"], params["country"], params["vendor"], params["cve"]) == (
        "energy",
        "DE",
        "siemens",
        "CVE-2021-44228",
    )
    assert "toLower(_c) = 'worldwide'" in where and "NOT EXISTS" in where and "r.tlp IN $open" in where
    assert "Siemens" not in statement


@pytest.mark.parametrize(
    "arguments, message",
    [
        ('publishedSince: "last tuesday"', "since must be an ISO 8601 date or date-time"),
        ('publishedSince: "2025-01-01", publishedUntil: "2025-01-01"', "since must be earlier than until"),
        ('countryCode: "USA"', "country must be a two-letter country code"),
        ('cveId: "not a cve"', "cve must be a CVE id (CVE-YYYY-NNNN)"),
        ('actor: "' + "a" * 201 + '"', "actor must be at most 200 characters"),
        ('publishedSince: "' + "2" * 65 + '"', "since must be at most 64 characters"),
    ],
)
def test_a_refused_filter_value_is_an_error_with_fixed_text_and_runs_nothing(gql, arguments, message):
    result, session = gql(f"{{ threatReports(filter: {{{arguments}}}) {{ recordRef }} }}")
    assert result.data is None and [e.message for e in result.errors] == [message]
    assert session.calls == []


def test_a_database_error_is_reported_with_fixed_text(gql, caplog):
    def answer(_q, _p):
        return Neo4jError(f"secret server text {MARKER}")

    with caplog.at_level(logging.INFO, logger="graphql_api"):
        result, _session = gql("{ threatReports { recordRef } }", answer)
    assert [e.message for e in result.errors] == ["Report query failed"]
    assert MARKER not in caplog.text and "Neo4jError" in caplog.text


def test_the_logs_name_counts_and_filters_never_values(gql, caplog):
    props = _stored(TR, "white", title=f"title {MARKER}")
    with caplog.at_level(logging.DEBUG, logger="graphql_api"):
        result, _session = gql(
            '{ threatReports(filter: {actor: "apt-marker-actor", zone: "energy"}) { title } }', [_row(props, TR)]
        )
    assert result.errors is None, result.errors
    assert "GraphQL threat report listing: 1 ThreatReport (filters=actor,zone limit=20 offset=0)" in caplog.text
    assert MARKER not in caplog.text and "apt-marker-actor" not in caplog.text


# --------------------------------------------------------------------------- one report


@pytest.mark.parametrize(
    "identifier, record_ref, uuid",
    [
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "alienvault_otx:6759e5dfca3e1d4cf399f586", None),
        ("0AAB7B01-D3A1-5408-AA0F-7ED1365DA8D5", None, "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"),
        ("report--0aab7b01-d3a1-5408-aa0f-7ed1365da8d5", None, "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"),
    ],
)
def test_one_threat_report_by_record_ref_uuid_or_stix_id(gql, identifier, record_ref, uuid):
    props = _stored(TR, "white")
    result, session = gql(f'{{ threatReport(recordRef: "{identifier}") {{ recordRef malware }} }}', [_row(props, TR)])
    assert result.errors is None, result.errors
    assert result.data["threatReport"] == {"recordRef": props["record_ref"], "malware": ["emotet"]}
    ((statement, params),) = session.calls
    assert (params["record_ref"], params["uuid"], params["limit"], params["offset"]) == (record_ref, uuid, 1, 0)
    where = statement.split("WITH r ORDER BY")[0]
    assert where.rstrip().endswith(f"{_SCOPE} AND r:ThreatReport AND (r.record_ref = $record_ref OR r.uuid = $uuid)")
    assert identifier not in statement


def test_one_advisory_and_an_unknown_or_mislabelled_report(gql, caplog):
    props = _stored(VA, "white")
    result, session = gql(
        '{ vulnerabilityAdvisory(recordRef: "cisa_ics:ICSA-25-205-02") { recordRef cvesTotal } }', [_row(props, VA)]
    )
    assert result.data == {"vulnerabilityAdvisory": {"recordRef": "cisa_ics:ICSA-25-205-02", "cvesTotal": 1}}
    assert f"{_SCOPE} AND r:VulnerabilityAdvisory AND (r.record_ref" in session.calls[0][0]
    result, _session = gql('{ threatReport(recordRef: "alienvault_otx:none") { recordRef } }', [])
    assert result.errors is None and result.data == {"threatReport": None}
    with caplog.at_level(logging.WARNING, logger="graphql_api"):
        result, _session = gql(
            '{ threatReport(recordRef: "cisa_ics:ICSA-25-205-02") { recordRef } }', [_row(props, VA)]
        )
    assert result.data == {"threatReport": None}
    assert "1 row(s) not of label ThreatReport left out" in caplog.text


@pytest.mark.parametrize("identifier", ["", "   ", "x" * 301])
def test_an_identifier_it_refuses_is_an_error(gql, identifier):
    result, session = gql(f'{{ threatReport(recordRef: "{identifier}") {{ recordRef }} }}')
    assert [e.message for e in result.errors] == ["identifier must be a record reference, a uuid or report--<uuid>"]
    assert session.calls == []


def test_a_node_that_is_no_report_node_fails_closed(gql):
    """A row whose node has neither a report label nor a record_ref (no statement returns one): no label, so it is
    not listed; were it listed, only the restricted keys both labels share could leave."""
    row = {"report": Node(_GRAPH, "4:fake:x", 999_999, ["Energy"], {"title": MARKER}), "labels": ["Energy"]}
    result, _session = gql("{ threatReports { recordRef title } }", [row])
    assert result.errors is None and result.data == {"threatReports": []}
    view = graphql_api._report_view(row["report"], row["labels"])
    assert view["text_withheld"] is True and "title" not in view and "node_label" not in view


# --------------------------------------------------------------------------- T9-24 (GraphQL): MISP links


@pytest.mark.parametrize(
    "public, internal, expected_base",
    [
        ("https://misp.example.org/", "http://misp:80", "https://misp.example.org"),
        ("", "http://misp:80", None),  # MISP_URL alone never gives a report link
        ("", "", None),
    ],
)
def test_a_report_links_its_misp_page_only_with_the_public_base(gql, monkeypatch, public, internal, expected_base):
    """B68 / PR9-6: the base is the module's ``MISP_PUBLIC_URL`` (EDGEGUARD_MISP_PUBLIC_URL at import), resolved per
    request like the indicator links; ``MISP_URL`` (the containers' address) never gives a report link."""
    props = _stored(TR, "amber")
    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", "https://from-the-environment.example")  # the module value counts
    monkeypatch.setattr(graphql_api, "MISP_PUBLIC_URL", public)
    monkeypatch.setattr(graphql_api, "MISP_URL", internal)
    result, _session = gql("{ threatReports { mispReportUrl textWithheld } }", [_row(props, TR)])
    assert result.errors is None, result.errors
    (report,) = result.data["threatReports"]
    expected = f"{expected_base}/eventReports/view/{props['uuid']}" if expected_base else None
    assert report == {"mispReportUrl": expected, "textWithheld": True}


# --------------------------------------------------------------------------- PR9-9 (GraphQL): node properties


class _NodeSession:
    """Answers the node lists (``MATCH (n:<Label>)``) and the CVE lookup with the given nodes."""

    def __init__(self, nodes: Dict[str, Dict[str, Any]], cve_row: Dict[str, Any] = None):
        self.nodes = nodes
        self.cve_row = cve_row

    def run(self, query, **params):
        if "MATCH (c:CVE {cve_id: $cve_id})" in query:
            return _Result([self.cve_row] if self.cve_row else [])
        for label, node in self.nodes.items():
            if f"MATCH (n:{label})" in query:
                return _Result([{"n": node}])
        return _Result([])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _execute(monkeypatch, query, nodes=None, cve_row=None):
    monkeypatch.setattr(graphql_api, "_client", _Client(_NodeSession(nodes or {}, cve_row)))
    result = graphql_api.schema.execute_sync(query)
    assert result.errors is None, result.errors
    return result.data


_CVE_FACTS = {
    "cve_id": "CVE-2024-3400",
    "description": "text",
    "description_truncated": True,
    "description_length": 1450,
    "nvd_vuln_status": "Analyzed",
    "reference_urls": ["https://security.paloaltonetworks.com/CVE-2024-3400"],
    "reference_urls_truncated": False,
    "exploit_urls": ["https://example.org/exploit"],
    "exploit_urls_truncated": True,
    "patch_urls": ["https://example.org/patch"],
    "patch_urls_truncated": False,
    "advisory_urls": ["https://example.org/advisory"],
    "advisory_urls_truncated": False,
    "cna_vendors": ["Palo Alto Networks"],
    "cna_products": ["PAN-OS"],
    "cwe_names": ["CWE-77: Improper Neutralization of Special Elements used in a Command"],
    "cisa_exploit_add": "2024-04-12",
    "cisa_action_due": "2024-04-19",
    "cisa_required_action": "Apply mitigations per vendor instructions.",
    "cisa_vulnerability_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
    "known_ransomware_use": "Unknown",
    "cisa_short_description": "PAN-OS contains a command injection vulnerability.",
    "cisa_short_description_truncated": False,
    "cisa_notes_truncated": False,
    "cisa_forensic_triage": "Yes",
    "cisa_vendor_project": "Palo Alto Networks",
    "cisa_product": "PAN-OS",
    "cvss_scored_by": "psirt@paloaltonetworks.com",
    "epss_score": 0.94,
    "epss_percentile": 0.999,
    "epss_score_date": "2026-11-27",
    "epss_model_version": "v2025.03.14",
    "ssvc_exploitation": "active",
    "ssvc_automatable": "yes",
    "ssvc_technical_impact": "total",
    "ssvc_version": "2.0.3",
    "ssvc_timestamp": "2024-04-12T13:00:00Z",
}


def test_the_cve_serves_the_pr13_facts_kev_epss_and_ssvc(monkeypatch):
    cvss = {"vector_string": "CVSS:3.1/AV:N", "base_score": 10.0, "scored_by": "psirt@paloaltonetworks.com"}
    row = {"c": _CVE_FACTS, "cv40": None, "cv31": dict(cvss, score_type="Secondary"), "cv30": None, "cv2": None}
    fields = [k for k in _CVE_FACTS if k not in ("cve_id", "description")]
    query = f'{{ cve(cveId: "CVE-2024-3400") {{ {" ".join(_camel(f) for f in fields)} cvssV31 {{ scoredBy scoreType }} }} }}'
    data = _execute(monkeypatch, query, cve_row=row)["cve"]
    assert {f: data[_camel(f)] for f in fields} == {f: _CVE_FACTS[f] for f in fields}
    assert data["cvssV31"] == {"scoredBy": "psirt@paloaltonetworks.com", "scoreType": "Secondary"}
    empty = {"c": {"cve_id": "CVE-2024-0001"}, "cv40": None, "cv31": None, "cv30": None, "cv2": None}
    data = _execute(monkeypatch, query, cve_row=empty)["cve"]
    assert all(data[_camel(f)] is None for f in fields)


def test_every_cvss_type_serves_who_scored_it(monkeypatch):
    """PR9-9: ``scoredBy`` and ``scoreType`` on each of the four CVSS types (each read from its own sub-node), null
    on a sub-node without them."""
    sub_nodes = {
        "cv40": ("cvssV40", "CVSS:4.0/AV:N", "cna@vendor.example", "Primary"),
        "cv31": ("cvssV31", "CVSS:3.1/AV:N", "nvd@nist.gov", "Secondary"),
        "cv30": ("cvssV30", "CVSS:3.0/AV:N", "psirt@vendor.example", "Primary"),
        "cv2": ("cvssV2", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "nvd@nist.gov", "Primary"),
    }
    row = {"c": {"cve_id": "CVE-2024-3400"}}
    row.update(
        {
            key: {"vector_string": vector, "scored_by": by, "score_type": kind}
            for key, (_f, vector, by, kind) in sub_nodes.items()
        }
    )
    selection = " ".join(f"{field} {{ vectorString scoredBy scoreType }}" for field, *_rest in sub_nodes.values())
    data = _execute(monkeypatch, f'{{ cve(cveId: "CVE-2024-3400") {{ {selection} }} }}', cve_row=row)["cve"]
    for field, vector, by, kind in sub_nodes.values():
        assert data[field] == {"vectorString": vector, "scoredBy": by, "scoreType": kind}, field
    bare = {"c": {"cve_id": "CVE-2024-3400"}, **{key: {"vector_string": v[1]} for key, v in sub_nodes.items()}}
    data = _execute(monkeypatch, f'{{ cve(cveId: "CVE-2024-3400") {{ {selection} }} }}', cve_row=bare)["cve"]
    for field, vector, _by, _kind in sub_nodes.values():
        assert data[field] == {"vectorString": vector, "scoredBy": None, "scoreType": None}, field


def test_a_fact_of_another_type_gives_null_not_a_failed_answer(monkeypatch):
    odd = dict(_CVE_FACTS, epss_score="high", description_length="many", exploit_urls_truncated="yes")
    row = {"c": odd, "cv40": None, "cv31": None, "cv30": None, "cv2": None}
    data = _execute(
        monkeypatch, '{ cve(cveId: "CVE-2024-3400") { epssScore descriptionLength exploitUrlsTruncated } }', cve_row=row
    )
    assert data["cve"] == {"epssScore": None, "descriptionLength": None, "exploitUrlsTruncated": None}


_ATTACK = {
    "attack_url": "https://attack.mitre.org/x",
    "platforms": ["Windows", "Linux"],
    "attack_domains": ["enterprise", "ics"],
    "revoked_ids": ["T1086"],
    "description_truncated": True,
    "description_length": 812,
}


@pytest.mark.parametrize(
    "field, label, key, expected",
    [
        ("threatActors", "ThreatActor", {"name": "apt28"}, ("attack_domains", "url", "revoked_ids")),
        ("malware", "Malware", {"name": "emotet"}, ("platforms", "attack_domains", "url", "revoked_ids")),
        ("techniques", "Technique", {"mitre_id": "T1059", "name": "CLI"}, ("platforms", "url", "revoked_ids")),
        ("tactics", "Tactic", {"mitre_id": "TA0002", "name": "Execution"}, ("url",)),
        (
            "tools",
            "Tool",
            {"mitre_id": "S0002", "name": "mimikatz"},
            ("platforms", "attack_domains", "url", "revoked_ids"),
        ),
    ],
)
def test_the_attack_labels_serve_their_attack_facts_and_description_flags(monkeypatch, field, label, key, expected):
    node = {**key, **_ATTACK}
    selection = " ".join(_camel(f) for f in expected + ("description_truncated", "description_length"))
    (item,) = _execute(monkeypatch, f"{{ {field} {{ {selection} }} }}", {label: node})[field]
    wanted = {"url": "https://attack.mitre.org/x", **{k: _ATTACK[k] for k in expected if k != "url"}}
    assert {f: item[_camel(f)] for f in expected} == wanted
    assert (item["descriptionTruncated"], item["descriptionLength"]) == (True, 812)
    fields = _fields(getattr(graphql_schema, label))
    for absent in {"platforms", "attack_domains", "revoked_ids"} - set(expected):
        assert absent not in fields, (label, absent)


def test_tool_aliases_indicator_file_facts_and_vulnerability_flags(monkeypatch):
    nodes = {
        "Tool": {"mitre_id": "S0154", "name": "cobalt strike", "aliases": ["Cobalt Strike", "BEACON"]},
        "Indicator": {
            "value": "38cbdf411e85b4136c8d4b725f7b46530919d45799a8065965d408db5ebcc15d",
            "indicator_type": "hash",
            "file_md5": "2cbdeeb34862d4f0a40aabcc3236b891",
            "file_sha1": "d382bede96d914347228a5392812851da046858f",
            "file_size": 124416,
        },
        "CVE": {"cve_id": "CVE-2021-44228", "description_truncated": False, "description_length": 640},
    }
    data = _execute(
        monkeypatch,
        "{ tools { aliases } indicators(filter: {activeOnly: false}) { fileMd5 fileSha1 fileSize } "
        "vulnerabilities { descriptionTruncated descriptionLength } }",
        nodes,
    )
    assert data["tools"] == [{"aliases": ["Cobalt Strike", "BEACON"]}]
    assert data["indicators"] == [
        {
            "fileMd5": "2cbdeeb34862d4f0a40aabcc3236b891",
            "fileSha1": "d382bede96d914347228a5392812851da046858f",
            "fileSize": 124416,
        }
    ]
    assert data["vulnerabilities"] == [{"descriptionTruncated": False, "descriptionLength": 640}]


def test_malpedia_urls_are_not_served():
    """``Malware.malpedia_urls`` was deferred to Phase C (B41): no writer, so no field (it would be a ghost field)."""
    assert "malpedia_urls" not in _fields(graphql_schema.Malware)
    assert "malpediaUrls" not in graphql_api.schema.as_str()


# --------------------------------------------------------------------------- B58: deprecated, always null


_B58 = {
    "threatActors": ("ThreatActor", {"name": "apt29", "sophistication": "advanced", "primary_motivation": "x",
                                     "resource_level": "government"}, ("sophistication", "primaryMotivation",
                                                                        "resourceLevel")),
    "techniques": ("Technique", {"mitre_id": "T1059", "name": "CLI", "detection": "text"}, ("detection",)),
    "campaigns": ("Campaign", {"name": "apt29 campaign", "description": "text"}, ("description",)),
}  # fmt: skip


@pytest.mark.parametrize("field", sorted(_B58))
def test_the_fields_no_source_gives_are_deprecated_and_null(monkeypatch, field):
    label, node, deprecated = _B58[field]
    data = _execute(monkeypatch, f"{{ {field} {{ {' '.join(deprecated)} }} }}", {label: node})
    assert data[field] == [dict.fromkeys(deprecated)]
    sdl = graphql_api.schema.as_str()
    body = sdl.split(f"type {label} {{")[1].split("\n}")[0]
    for name in deprecated:
        line = next(line for line in body.splitlines() if line.strip().startswith(f"{name}:"))
        assert "@deprecated" in line and "always null" in line, line


def test_no_resolver_reads_a_deprecated_property():
    src = (ROOT / "src" / "graphql_api.py").read_text()
    for prop in ("sophistication", "primary_motivation", "resource_level", "detection"):
        assert f'n.get("{prop}")' not in src, prop
    campaign = src.split("lambda n: Campaign(")[1].split("uuid=n.get")[0]
    assert "description" not in campaign.replace("# 2026-11-28: description is deprecated", "")


# --------------------------------------------------------------------------- T9-21 (GraphQL)


def test_no_resolver_reads_a_ghost_field():
    src = (ROOT / "src" / "graphql_api.py").read_text()
    for ghost in ("version_constraints", "sandbox_verdicts", "abuse_categories"):
        assert ghost not in src, ghost


def test_the_architecture_examples_are_valid_queries():
    """docs/ARCHITECTURE.md § GraphQL API: every example (2026-11-28: with the two report lists) validates against
    the schema, so the documented fields and filters exist."""
    from graphql import parse, validate

    text = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8").split("## GraphQL API", 1)[1]
    block = text.split("```graphql\n", 1)[1].split("```", 1)[0]
    queries = ["query {" + q for q in block.split("query {")[1:]]
    assert any("threatReports(" in q for q in queries) and any("vulnerabilityAdvisories(" in q for q in queries)
    schema = graphql_api.schema._schema
    for query in queries:
        assert validate(schema, parse(query)) == [], query


def test_the_access_log_filter_is_installed_by_the_graphql_api():
    """2026-11-28 (review): uvicorn's access line of the GraphQL API keeps the path, never the query string."""
    import ast

    import access_log

    tree = ast.parse(Path(graphql_api.__file__).read_text(encoding="utf-8"))
    module_calls = [n for n in tree.body if isinstance(n, ast.Expr) and ast.unparse(n) == "access_log.install()"]
    assert len(module_calls) == 1, "graphql_api installs the filter at import"
    assert access_log.installed() == 1
