"""The REST report routes (2026-11-28; build spec PR9-2, PR9-11, the REST part of PR9-9, B61, B66, B67; tests T9-1,
T9-2, T9-4 to T9-8, T9-25).

``GET /reports``, ``GET /reports/{identifier}``, ``GET /vulnerabilities/{cve_id}/advisories`` and ``GET /search``
read report nodes (``ThreatReport``, ``VulnerabilityAdvisory``) with the shared statements of ``report_queries`` and
``text_search``; the actor summary lists its newest open reports. A report node leaves every route only through
``report_nodes.api_projection``; a restricted report's name lists and link items never leave (B61).

The routes run against a fake driver. The real-data nodes are ``report_nodes.node_row`` of records read from the test
MISP (``tests/fixtures/report_records_live_2026_11_27``: the T4-28 OTX record with a description over 500 characters,
the T6-4 advisory ICSA-25-205-02; both white), turned into driver ``Node`` objects; the amber nodes are those same
nodes at amber that still hold their text (a missed REMOVE). The same routes on a real Neo4j are in
``tests/test_export_paths_neo4j.py``.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from neo4j.exceptions import Neo4jError, ServiceUnavailable
from neo4j.graph import Graph, Node
from neo4j.time import DateTime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import link_tlp  # noqa: E402
import query_api  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_queries as rq  # noqa: E402
import report_records as rr  # noqa: E402
import text_search  # noqa: E402

LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"
TR, VA = "ThreatReport", "VulnerabilityAdvisory"
MARKER = "MARKER-7f3a"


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


def _driver_value(value: Any) -> Any:
    """A Python value as the driver returns it: a datetime as ``neo4j.time.DateTime``."""
    if isinstance(value, datetime):
        return DateTime.from_native(value)
    return value


def _stored(label: str, tlp: str, **extra) -> Dict[str, Any]:
    """The stored properties of a white record's node (``node_row`` plus the markers and link state), at *tlp*,
    still holding its text."""
    record, row = _otx_record() if label == TR else _ics_record()
    props = rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp="white",
        report_tag_tlp="white",
        description_edited=False,
    ).props
    props = {k: _driver_value(v) for k, v in props.items() if v is not None}
    props.update(
        uuid=row["uuid"],
        edgeguard_managed=True,
        first_imported_at=DateTime(2026, 11, 28, 0, 0, 0, 0, tzinfo=timezone.utc),
        link_versions=["REPORTS_INDICATOR:x"],
        links_updated_at=DateTime(2026, 11, 28, 1, 0, 0, 0, tzinfo=timezone.utc),
    )
    props["tlp"] = tlp
    props.update(extra)
    return props


_GRAPH = Graph()
_IDS = iter(range(1, 10_000))


def _node(label: str, props: Dict[str, Any], labels=None) -> Node:
    n = next(_IDS)
    return Node(_GRAPH, f"4:fake:{n}", n, labels or [label], props)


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

    def session(self, **kwargs):
        return self._session

    def is_connected(self):
        return True


def _rest(monkeypatch, answer) -> tuple:
    session = _Session(answer)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "neo4j_client", _Client(session))
    monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
    return TestClient(query_api.app, raise_server_exceptions=False), session


def _where(statement: str) -> str:
    """The WHERE part of a listing statement (before the page)."""
    return statement.split("WITH r ORDER BY")[0]


# --------------------------------------------------------------------------- T9-1 route enumeration


class _Row:
    """A result row whose every column is the report node, except the columns ``VALUE_COLUMNS`` names (values the
    statements return as properties, counts or ids, never as a node) and the ``*_total`` counts."""

    def __init__(self, node: Any, labels: List[str]):
        self.node = node
        self.labels = labels

    def __getitem__(self, key: str) -> Any:
        if key in _VALUE_COLUMNS:
            value = _VALUE_COLUMNS[key]
            return value(self) if callable(value) else copy.deepcopy(value)
        if key.endswith("_total"):
            return 1
        return self.node

    def get(self, key: str, default: Any = None) -> Any:
        return self[key]


_EXPLORE_COLUMNS = {
    # /graph/explore reads named property values (``m.name AS malware_name``), never a node.
    **dict.fromkeys(
        [
            "malware_name",
            "malware_family",
            "ind_value",
            "ind_type",
            "ind_role",
            "ind_threat_label",
            "actor_name",
            "technique_id",
            "technique_name",
            "value",
            "domain",
            "indicator_role",
            "url_status",
            "threat_label",
            "cve_id",
            "severity",
            "attack_vector",
            "cisa_exploit_add",
            "cisa_action_due",
            "cisa_notes",
            "description",
            "description_source",
        ],
        "x-value",
    ),  # fmt: skip
    **dict.fromkeys(["ind_zones", "actor_zones", "zones", "tactics", "sources", "cisa_cwes"], ["energy"]),
    **dict.fromkeys(["ind_confidence", "confidence", "cvss_score"], 0.5),
}
_VALUE_COLUMNS: Dict[str, Any] = {
    **_EXPLORE_COLUMNS,
    # ids, types and directions
    "element_id": "4:fake:1",
    "relationship_type": "REPORTS_INDICATOR",
    "direction": "incoming",
    "labels": lambda row: row.labels,
    # counts (``count(n) AS total``, the zone summary) and flags
    **dict.fromkeys(["total", "critical", "high", "medium", "low"], 1),
    "resolved_by_name": True,
    "score": 1.0,
    # entity search columns (``node.name AS name``)
    "name": "x-name",
    "mitre_id": "T1059",
    "tlp": "white",
    # name lists (target names, not report text) and the actor summary's technique maps
    **dict.fromkeys(["malware", "malware_used", "campaigns", "actors", "cves", "sectors"], ["x-name"]),
    "techniques": [{"mitre_id": "T1059", "name": "x-name"}],
    # lists of nodes: every node in them is the report node
    "reports": lambda row: [row.node],
    "advisories": lambda row: [{"report": row.node, "labels": row.labels, "pair": {"summary": "x-pair"}}],
}

# One request per route (and per view of the explorer). A new route must be added here.
_ROUTE_REQUESTS: Dict[tuple, List[tuple]] = {
    ("POST", "/query"): [("post", "/query", {"json": {"query": "show indicators", "limit": 5}})],
    ("POST", "/search/indicator"): [("post", "/search/indicator", {"json": {"value": "203.0.113.5"}})],
    ("GET", "/zone/{zone}"): [("get", "/zone/energy", {})],
    ("GET", "/indicators"): [("get", "/indicators", {})],
    ("GET", "/vulnerabilities"): [("get", "/vulnerabilities", {})],
    ("GET", "/reports"): [("get", "/reports", {})],
    ("GET", "/reports/{identifier}"): [("get", "/reports/alienvault_otx:6759e5dfca3e1d4cf399f586", {})],
    ("GET", "/vulnerabilities/{cve_id}/advisories"): [("get", "/vulnerabilities/CVE-2021-44228/advisories", {})],
    ("GET", "/search"): [("get", "/search", {"params": {"q": "energy"}})],
    ("GET", "/export/wazuh/cdb"): [
        ("get", "/export/wazuh/cdb", {}),
        ("get", "/export/wazuh/cdb", {"params": {"list": "cves"}}),
    ],
    ("GET", "/graph/explore"): [
        ("get", "/graph/explore", {"params": {"view": view}})
        for view in ("attacks", "actors", "indicators", "vulnerabilities")
    ],
    ("GET", "/stix/export/{object_type}/{identifier:path}"): [
        ("get", f"/stix/export/{path}", {})
        for path in (
            "indicator/203.0.113.5",
            "actor/APT28",
            "technique/T1059",
            "cve/CVE-2021-44228",
            "report/alienvault_otx:6759e5dfca3e1d4cf399f586",
        )
    ],
    ("GET", "/actors/{name}/summary"): [("get", "/actors/APT28/summary", {})],
}
_NOT_ENUMERATED = {
    "/admin/query",
    "/health",
    "/openapi.json",
    "/stix/types",
    "/docs",
    "/docs/oauth2-redirect",
    "/redoc",
}
# The callers of T9-2 (every route that can meet a report node) must answer 2xx to these rows.
_MUST_ANSWER = {
    ("POST", "/query"),
    ("POST", "/search/indicator"),
    ("GET", "/zone/{zone}"),
    ("GET", "/indicators"),
    ("GET", "/vulnerabilities"),
    ("GET", "/reports"),
    ("GET", "/reports/{identifier}"),
    ("GET", "/vulnerabilities/{cve_id}/advisories"),
    ("GET", "/search"),
    ("GET", "/actors/{name}/summary"),
}
# Routes that may answer otherwise to rows of nothing but report nodes:
_MAY_FAIL = {
    # The STIX exporter reads typed columns of its own statements; a report node in every column makes it fail
    # (500, a fixed text). Here only "no marker in the body" counts, for every object type including report; the
    # report path is rendered (200) on an answer that follows the exporter's statements in
    # test_the_stix_report_route_renders_a_restricted_report_without_its_text, and in tests/test_stix_report_export.py.
    ("GET", "/stix/export/{object_type}/{identifier:path}"),
}


def _amber_marked_node_props() -> Dict[str, Any]:
    props = _stored(TR, "amber")
    props.update(
        title=f"{MARKER} title",
        summary=f"{MARKER} summary",
        report_tags=[f"{MARKER}-tag", "iot"],
        adversary=f"{MARKER} adversary",
    )
    return props


def _enumerated_routes():
    routes = {}
    for route in query_api.app.routes:
        if not isinstance(route, APIRoute) or route.path in _NOT_ENUMERATED:
            continue
        for method in route.methods:
            routes[(method, route.path)] = route
    return routes


def test_every_data_route_requires_the_api_key():
    routes = _enumerated_routes()
    assert routes, "no route enumerated"
    for path in ("/stix/types", "/admin/query"):
        routes[("GET" if path == "/stix/types" else "POST", path)] = next(
            r for r in query_api.app.routes if isinstance(r, APIRoute) and r.path == path
        )
    for key, route in routes.items():
        calls = [dep.dependency for dep in route.dependencies]
        assert query_api._verify_api_key in calls, f"{key} lacks the API-key dependency"
    health = next(r for r in query_api.app.routes if isinstance(r, APIRoute) and r.path == "/health")
    assert query_api._verify_api_key not in [d.dependency for d in health.dependencies]


@pytest.mark.parametrize("shape", ["node", "dict"])
def test_no_route_answers_a_restricted_reports_text(monkeypatch, shape):
    """T9-1: every route (except the excluded ones) runs on a session whose rows carry an amber ``ThreatReport:Energy``
    node with a marker in its title, summary, tags and adversary, once as a driver node and once as a plain dict
    without labels; no answer holds the marker. The callers of T9-2 answer 2xx; the others answer 2xx or are on the
    commented list ``_MAY_FAIL``."""
    props = _amber_marked_node_props()
    if shape == "node":
        node: Any = _node(TR, props, [TR, "Energy"])
        labels = [TR, "Energy"]
    else:
        node, labels = dict(props), []
    client, session = _rest(monkeypatch, lambda q, p: [_Row(node, labels)])
    routes = _enumerated_routes()
    assert set(routes) == set(_ROUTE_REQUESTS), "a route is not enumerated by this test (or no longer exists)"
    statuses = {}
    for key, requests in _ROUTE_REQUESTS.items():
        for method, url, kwargs in requests:
            resp = getattr(client, method)(url, **kwargs)
            assert MARKER not in resp.text, (url, resp.text[:500])
            statuses.setdefault(key, []).append(resp.status_code)
    for key, codes in statuses.items():
        if key in _MUST_ANSWER:
            assert all(200 <= code < 300 for code in codes), (key, codes)
        elif key not in _MAY_FAIL:
            assert all(200 <= code < 300 for code in codes), (key, codes)
    assert _MUST_ANSWER <= set(statuses)
    assert session.calls, "no statement ran"


# --------------------------------------------------------------------------- T9-2 per caller


def _caller_answer(node: Any, labels: List[str]):
    """Rows that put *node* in each caller's node slot."""

    def answer(query, params):
        return [_Row(node, labels)]

    return answer


def _report_parts(caller: str, body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The parts of a caller's answer that show the report node."""
    if caller == "/query":
        return body["results"]
    if caller == "/search/indicator":
        return [body["indicator"]] + body["related"]
    if caller == "/zone":
        return body["threats"]
    if caller == "/indicators":
        return body["indicators"]
    if caller == "/vulnerabilities":
        return body["vulnerabilities"]
    if caller == "/actors/{name}/summary":
        return body["reports"]
    if caller == "/reports":
        return body["reports"]
    if caller == "/reports/{id}":
        return [body["report"]]
    if caller == "/vulnerabilities/{cve}/advisories":
        return [item["advisory"] for item in body["advisories"]]
    if caller == "/search":
        return body["reports"]
    raise AssertionError(caller)


_CALLERS = {
    "/query": ("post", "/query", {"json": {"query": "show indicators", "limit": 5}}, TR),
    "/search/indicator": ("post", "/search/indicator", {"json": {"value": "203.0.113.5"}}, TR),
    "/zone": ("get", "/zone/energy", {}, TR),
    "/indicators": ("get", "/indicators", {}, TR),
    "/vulnerabilities": ("get", "/vulnerabilities", {}, VA),
    "/actors/{name}/summary": ("get", "/actors/APT28/summary", {}, TR),
    "/reports": ("get", "/reports", {}, TR),
    "/reports/{id}": ("get", "/reports/alienvault_otx:6759e5dfca3e1d4cf399f586", {}, TR),
    "/vulnerabilities/{cve}/advisories": ("get", "/vulnerabilities/CVE-2021-44228/advisories", {}, VA),
    "/search": ("get", "/search", {"params": {"q": "iocontrol"}}, TR),
}
# Callers that list only open reports: an amber node there is not listed at all (B61, B66).
_OPEN_ONLY = {"/actors/{name}/summary", "/vulnerabilities/{cve}/advisories", "/search"}


@pytest.mark.parametrize("caller", sorted(_CALLERS))
def test_each_caller_withholds_a_restricted_reports_text_and_shows_an_open_one(monkeypatch, caller):
    """T9-2: an amber node that still holds its title (a missed REMOVE) gives no title, summary or tags and
    ``text_withheld`` true (or, where only open reports are listed, is not listed); the same node at white gives
    them back."""
    method, url, kwargs, label = _CALLERS[caller]
    texts = ("title", "summary", "report_tags") if label == TR else ("title", "summary", "vendors", "products")
    for tlp in ("amber", "white"):
        props = _stored(label, tlp)
        assert all(props.get(k) for k in texts), "the stored node holds its text"
        client, _session = _rest(monkeypatch, _caller_answer(_node(label, props), [label]))
        resp = getattr(client, method)(url, **kwargs)
        assert resp.status_code == 200, (caller, tlp, resp.text[:300])
        parts = _report_parts(caller, resp.json())
        if tlp == "amber":
            if caller in _OPEN_ONLY:
                assert parts == [], (caller, parts)
            else:
                assert parts, caller
            for part in parts:
                assert part["text_withheld"] is True and not set(texts) & set(part), (caller, part)
            assert props["title"] not in resp.text
        else:
            assert parts, caller
            for part in parts:
                assert part["title"] == props["title"], caller
                if caller != "/actors/{name}/summary":
                    assert part["text_withheld"] is False
                    assert all(part[k] == _jsonish(props[k]) for k in texts if k in rn.API_FIELDS[label])


def _jsonish(value: Any) -> Any:
    return value.iso_format() if isinstance(value, DateTime) else value


# --------------------------------------------------------------------------- T9-4 GET /reports


def _list_answer(rows: List[Any], total: int = 0):
    def answer(query, params):
        if query.startswith("MATCH (r) WHERE") and "RETURN count(r) AS total" in query:
            return [{"total": total}]
        if "SKIP $offset LIMIT $limit" in query:
            return rows
        return []

    return answer


def test_the_listing_is_newest_first_and_paged():
    statement = rq.list_statement("TRUE")
    assert (
        "WITH r ORDER BY (r.published IS NULL), r.published DESC, r.record_ref SKIP $offset LIMIT $limit" in statement
    )
    assert statement.rstrip().endswith("ORDER BY (r.published IS NULL), r.published DESC, r.record_ref")


def test_the_route_binds_the_page_and_reads_the_total(monkeypatch):
    client, session = _rest(monkeypatch, _list_answer([], total=7))
    body = client.get("/reports?limit=5&offset=10").json()
    assert body == {"reports": [], "total": 7, "limit": 5, "offset": 10}
    (listing, list_params), (count, count_params) = session.calls
    assert "SKIP $offset LIMIT $limit" in listing and (list_params["limit"], list_params["offset"]) == (5, 10)
    assert (list_params["names_max"], list_params["cves_max"]) == (10, 10)
    assert count == _where(listing) + "RETURN count(r) AS total"
    assert "limit" not in count_params and count_params["open"] == ["clear", "green", "white"]
    assert list_params["timeout"] == count_params["timeout"] == query_api._NEO4J_QUERY_TIMEOUT


@pytest.mark.parametrize(
    "query", ["limit=0", "limit=101", "offset=-1", "offset=100001", "limit=x", "country=usa", "country=u1"]
)
def test_out_of_bounds_values_are_refused(monkeypatch, query):
    client, session = _rest(monkeypatch, _list_answer([]))
    assert client.get(f"/reports?{query}").status_code == 422
    assert session.calls == []


def test_the_bounds_themselves_are_accepted(monkeypatch):
    client, _session = _rest(monkeypatch, _list_answer([]))
    assert client.get("/reports?limit=100&offset=100000").status_code == 200
    assert client.get("/reports?limit=1&offset=0").status_code == 200


@pytest.mark.parametrize(
    "query, label, condition, params",
    [
        ("zone=energy", TR, "$zone IN coalesce(r.zone, [])", {"zone": "energy"}),
        ("deployment_zone=healthcare", VA, "$deployment_zone IN coalesce(r.deployment_zones, [])",
         {"deployment_zone": "healthcare"}),
        ("source=otx", TR, None, {}),
        ("source=CISA-ICS", VA, None, {}),
        ("zone=energy&source=alienvault_otx", TR, "$zone IN", {}),
    ],
)  # fmt: skip
def test_zone_and_source_select_the_label(monkeypatch, query, label, condition, params):
    client, session = _rest(monkeypatch, _list_answer([]))
    assert client.get(f"/reports?{query}").status_code == 200
    where = _where(session.calls[0][0])
    assert f"r:{label}" in where.replace("r:ThreatReport OR r:VulnerabilityAdvisory", "")
    other = VA if label == TR else TR
    assert f"r:{other}" not in where.replace("r:ThreatReport OR r:VulnerabilityAdvisory", "")
    if condition:
        assert condition in where
    for key, value in params.items():
        assert session.calls[0][1][key] == value


@pytest.mark.parametrize(
    "query",
    [
        "zone=energy&source=cisa_ics",
        "deployment_zone=energy&source=otx",
        "zone=energy&deployment_zone=energy",
        "source=nvd",
        "source=feodo_tracker",
        "since=yesterday",
        "until=2026-13-01",
        "since=2026-11-02&until=2026-11-01",
        "since=2026-11-01T00:00:00Z&until=2026-11-01T00:00:00Z",
        "cve=log4shell",
    ],
)
def test_refused_filter_values_give_422_with_a_fixed_text(monkeypatch, query):
    client, session = _rest(monkeypatch, _list_answer([]))
    resp = client.get(f"/reports?{query}")
    assert resp.status_code == 422 and session.calls == []
    detail = resp.json()["detail"]
    assert isinstance(detail, str)
    for value in ("yesterday", "2026-13-01", "nvd", "feodo", "log4shell"):
        assert value not in detail


def test_country_is_upper_cased_and_worldwide_only_on_request(monkeypatch):
    client, session = _rest(monkeypatch, _list_answer([]))
    client.get("/reports?country=de")
    where, params = _where(session.calls[0][0]), session.calls[0][1]
    assert params["country"] == "DE"
    assert "$country IN coalesce(r.targeted_country_codes, [])" in where
    assert "$country IN coalesce(r.deployment_country_codes, [])" in where
    assert "worldwide" not in where.lower()
    client.get("/reports?country=DE&include_worldwide=true")
    assert "toLower(_c) = 'worldwide'" in _where(session.calls[2][0])


def test_since_and_until_are_parsed_in_python_as_utc(monkeypatch):
    client, session = _rest(monkeypatch, _list_answer([]))
    client.get("/reports?since=2026-11-01&until=2026-11-02T03:00:00%2B02:00")
    where, params = _where(session.calls[0][0]), session.calls[0][1]
    assert "r.published >= $since" in where and "r.published < $until" in where
    assert params["since"] == datetime(2026, 11, 1, tzinfo=timezone.utc)
    assert params["until"] == datetime(2026, 11, 2, 1, 0, tzinfo=timezone.utc)
    assert params["since"].tzinfo is not None


@pytest.mark.parametrize(
    "query, key, value",
    [
        ("cve=cve%202021%2044228", "cve", "CVE-2021-44228"),
        ("actor=%20Fancy%20Bear%20", "actor", "fancy bear"),
        ("malware=QakBot", "malware", "qakbot"),
    ],
)
def test_link_filters_match_open_reports_only(monkeypatch, query, key, value):
    client, session = _rest(monkeypatch, _list_answer([]))
    assert client.get(f"/reports?{query}").status_code == 200
    where, params = _where(session.calls[0][0]), session.calls[0][1]
    assert "r.tlp IN $open" in where and params["open"] == ["clear", "green", "white"]
    assert params[key] == value
    assert "(t.edgeguard_managed = true OR t.edgeguard_enriched = true)" in where


@pytest.mark.parametrize(
    "query, condition",
    [
        ("zone=energy", "$zone IN coalesce(r.zone, [])"),
        ("deployment_zone=energy", "$deployment_zone IN coalesce(r.deployment_zones, [])"),
        ("country=US", "$country IN coalesce(r.targeted_country_codes, [])"),
        ("country=US&include_worldwide=true", "toLower(_c) = 'worldwide'"),
        ("vendor=Siemens", "toLower(trim(_v)) = $vendor"),
    ],
)
def test_filters_over_stated_values_match_open_reports_only(monkeypatch, query, condition):
    """B61: a filter over a value the report states (zone, deployment zone, country, vendor) matches an open report
    only, like the link filters: the restricted keep-list drops those values, and the condition keeps a stored node
    that still held one (a missed REMOVE) out of the listing."""
    client, session = _rest(monkeypatch, _list_answer([]))
    assert client.get(f"/reports?{query}").status_code == 200
    where, params = _where(session.calls[0][0]), session.calls[0][1]
    assert condition in where and where.count("r.tlp IN $open") == 1
    assert params["open"] == ["clear", "green", "white"]


def test_the_actor_and_malware_filters_read_names_and_aliases_lower_cased(monkeypatch):
    """PR9-2 item 1: ``actor`` (lower-cased, trimmed) matches a linked ThreatActor's name or any of its aliases in
    any case; ``malware`` (lower-cased, trimmed) a linked Malware's stored (lower-case) name."""
    client, session = _rest(monkeypatch, _list_answer([]))
    assert client.get("/reports?actor=%20Fancy%20Bear%20&malware=%20QakBot%20").status_code == 200
    where, params = _where(session.calls[0][0]), session.calls[0][1]
    assert "MATCH (r)-[:REPORTS_ACTOR]->(t:ThreatActor)" in where
    assert "(t.name = $actor OR any(_a IN coalesce(t.aliases, []) WHERE toLower(trim(_a)) = $actor))" in where
    assert "MATCH (r)-[:REPORTS_MALWARE]->(t:Malware {name: $malware})" in where
    assert (params["actor"], params["malware"]) == ("fancy bear", "qakbot")


def test_filters_over_neither_links_nor_stated_values_add_no_tlp_condition(monkeypatch):
    client, session = _rest(monkeypatch, _list_answer([]))
    client.get("/reports?source=otx&since=2026-01-01&until=2026-02-01&linked=true")
    where = _where(session.calls[0][0])
    assert "r.tlp IN $open" not in where
    assert "r.published >= $since" in where and "r:ThreatReport" in where


def test_linked_selects_reports_with_and_without_links(monkeypatch):
    client, session = _rest(monkeypatch, _list_answer([]))
    client.get("/reports?linked=true")
    client.get("/reports?linked=false")
    client.get("/reports")
    with_links, without, either = (_where(session.calls[i][0]) for i in (0, 2, 4))
    types = "|".join(rl.REPORT_LINK_TYPES)
    assert f"EXISTS {{ MATCH (r)-[:{types}]->(t)" in with_links and "NOT EXISTS" not in with_links
    assert f"NOT EXISTS {{ MATCH (r)-[:{types}]->(t)" in without
    assert "EXISTS" not in either


def test_every_user_value_is_bound_never_interpolated(monkeypatch):
    hostile = "x') RETURN 1 //"
    client, session = _rest(monkeypatch, _list_answer([]))
    resp = client.get(
        "/reports",
        params={"vendor": hostile, "actor": hostile, "malware": hostile, "source": "otx", "zone": "energy"},
    )
    assert resp.status_code == 200
    for statement, _params in session.calls:
        assert hostile.strip() not in statement and "RETURN 1" not in statement
    assert session.calls[0][1]["vendor"] == hostile.strip().lower()


def _list_row(props, label, *, names=None, totals=None, labels=None):
    row = {"report": _node(label, props), "labels": labels if labels is not None else [label]}
    row.update(
        names
        if names is not None
        else {c: [f"{c}-name"] for c in ("malware", "actors", "cves", "techniques", "sectors")}
    )
    row.update(
        totals
        if totals is not None
        else {f"{k}_total": 3 for k in ("indicators", "cves", "malware", "actors", "techniques", "sectors")}
    )
    return row


def test_restricted_rows_keep_their_totals_and_lose_their_name_lists(monkeypatch):
    """B61: a restricted row (here one whose names a buggy statement still returned) shows null name lists and its
    totals; an open row shows both; an advisory shows its own kinds only."""
    rows = [
        _list_row(_stored(TR, "amber"), TR),
        _list_row(_stored(TR, "white"), TR),
        _list_row(_stored(VA, "white"), VA),
        _list_row(_stored(VA, "red"), VA),
    ]
    client, _session = _rest(monkeypatch, _list_answer(rows, total=4))
    amber, white, advisory, red = client.get("/reports").json()["reports"]
    assert amber["text_withheld"] is True and "title" not in amber
    assert [amber[k] for k in ("malware", "actors", "cves", "techniques", "sectors")] == [None] * 5
    assert amber["indicators_total"] == 3 and amber["techniques_total"] == 3
    assert white["malware"] == ["malware-name"] and white["sectors"] == ["sectors-name"] and white["title"]
    assert set(advisory) - set(rn.API_FIELDS[VA]) == {
        "node_label",
        "text_withheld",
        "cves",
        "cves_total",
        "sectors_total",
    }
    assert advisory["cves"] == ["cves-name"]
    assert red["cves"] is None and red["cves_total"] == 3 and "vendors" not in red
    for item in (amber, white, advisory, red):
        assert not {"record_digest", "link_versions", "links_updated_at", "edgeguard_managed"} & set(item)


def test_a_name_list_over_its_cap_is_cut_to_ten(monkeypatch):
    row = _list_row(_stored(TR, "white"), TR, names={"malware": [f"m{i:02d}" for i in range(15)]})
    client, _session = _rest(monkeypatch, _list_answer([row], total=1))
    (item,) = client.get("/reports").json()["reports"]
    assert item["malware"] == [f"m{i:02d}" for i in range(10)]
    assert item["actors"] is None  # the column was not read


def test_the_name_lists_are_read_for_open_rows_in_natural_key_order():
    statement = rq.list_statement("TRUE")
    columns = {
        line.rsplit(" END AS ", 1)[1].rstrip(","): line
        for line in statement.splitlines()
        if line.strip().startswith("CASE WHEN r.tlp IN $open THEN COLLECT")
    }
    expected = {
        "malware": ("REPORTS_MALWARE]->(t:Malware)", "name", "$names_max"),
        "actors": ("REPORTS_ACTOR]->(t:ThreatActor)", "name", "$names_max"),
        "cves": ("REPORTS_CVE|ADVISES_ON_CVE]->(t:CVE)", "cve_id", "$cves_max"),
        "techniques": ("REPORTS_TECHNIQUE]->(t:Technique)", "mitre_id", "$names_max"),
        "sectors": ("STATES_TARGETED_SECTOR|STATES_DEPLOYMENT_SECTOR]->(t:Sector)", "name", "$names_max"),
    }
    assert set(columns) == set(expected)
    for kind, (pattern, key, cap) in expected.items():
        line = columns[kind]
        assert pattern in line and f"RETURN DISTINCT t.{key} AS name ORDER BY name LIMIT {cap} }}" in line, kind
        assert "(t.edgeguard_managed = true OR t.edgeguard_enriched = true)" in line
    assert statement.count("(t.edgeguard_managed = true OR t.edgeguard_enriched = true)") == 5 + 6


# --------------------------------------------------------------------------- T9-5 GET /reports/{identifier}


def _detail_row(props, label, *, items_per_type=3, labels=None):
    row: Dict[str, Any] = {"report": _node(label, props), "labels": labels if labels is not None else [label]}
    for rel_type in rl.REPORT_LINK_TYPES:
        row[f"{rel_type}_total"] = 60
        fields = [prop for _v, prop in rq.LINK_ITEM_FIELDS[rel_type]]
        row[f"{rel_type}_items"] = [
            {f: (f"{f}-{i:02d}" if f not in ("active", "summary_truncated", "affected_products_truncated",
                                              "cvss_score", "affected_product_count", "cited_ids",
                                              "cited_industries", "cited_sectors", "remediation_categories",
                                              "affected_product_names") else None) for f in fields}
            for i in range(items_per_type)
        ]  # fmt: skip
    return row


@pytest.mark.parametrize(
    "identifier, record_ref, uuid",
    [
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "alienvault_otx:6759e5dfca3e1d4cf399f586", None),
        ("cisa_ics:ICSA-25-205-02", "cisa_ics:ICSA-25-205-02", None),
        ("0AAB7B01-D3A1-5408-AA0F-7ED1365DA8D5", None, "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"),
        ("report--0aab7b01-d3a1-5408-aa0f-7ed1365da8d5", None, "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"),
        ("REPORT--0AAB7B01-D3A1-5408-AA0F-7ED1365DA8D5", None, "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"),
        ("report--not-a-uuid", "report--not-a-uuid", None),
    ],
)
def test_the_identifier_forms(monkeypatch, identifier, record_ref, uuid):
    client, session = _rest(monkeypatch, lambda q, p: [_detail_row(_stored(TR, "white"), TR)])
    assert client.get(f"/reports/{identifier}").status_code == 200
    statement, params = session.calls[0]
    assert (params["record_ref"], params["uuid"]) == (record_ref, uuid)
    assert identifier not in statement and params["items_max"] == 50
    assert params["timeout"] == query_api._NEO4J_QUERY_TIMEOUT


def test_an_unknown_report_is_a_404_with_a_fixed_text(monkeypatch):
    client, _session = _rest(monkeypatch, lambda q, p: [])
    resp = client.get("/reports/alienvault_otx:nothing-here")
    assert resp.status_code == 404 and resp.json() == {"detail": "Report not found"}


def test_one_entry_per_link_type_with_at_most_50_items(monkeypatch):
    client, _session = _rest(monkeypatch, lambda q, p: [_detail_row(_stored(TR, "white"), TR, items_per_type=60)])
    body = client.get("/reports/alienvault_otx:6759e5dfca3e1d4cf399f586").json()
    assert body["report"]["text_withheld"] is False and body["report"]["title"]
    assert [e["relationship_type"] for e in body["links"]] == list(rl.THREAT_REPORT_LINK_TYPES)
    for entry in body["links"]:
        assert entry["target_label"] == rl.LINK_TARGETS[entry["relationship_type"]].label
        assert entry["total"] == 60 and len(entry["items"]) == 50
        fields = {prop for _v, prop in rq.LINK_ITEM_FIELDS[entry["relationship_type"]]}
        assert set(entry["items"][0]) == fields, entry["relationship_type"]
    indicator = body["links"][0]["items"][0]
    assert set(indicator) == {"indicator_type", "value", "active", "match_type"}


def test_the_advisory_entries_carry_the_pair_facts(monkeypatch):
    row = _detail_row(_stored(VA, "white"), VA)
    row["ADVISES_ON_CVE_items"] = [
        {"cve_id": "CVE-2025-1", "cvss_score": 7.5, "severity": "HIGH", "summary": "entry text",
         "summary_truncated": False, "remediation_categories": ["vendor_fix"], "affected_product_names": ["A", "B"],
         "affected_product_count": 2, "affected_products_truncated": False, "sources": ["cisa_ics"]},
    ]  # fmt: skip
    client, _session = _rest(monkeypatch, lambda q, p: [row])
    body = client.get("/reports/cisa_ics:ICSA-25-205-02").json()
    assert [e["relationship_type"] for e in body["links"]] == ["ADVISES_ON_CVE", "STATES_DEPLOYMENT_SECTOR"]
    (item,) = body["links"][0]["items"]
    assert item == {
        "cve_id": "CVE-2025-1",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "summary": "entry text",
        "summary_truncated": False,
        "remediation_categories": ["vendor_fix"],
        "affected_product_names": ["A", "B"],
        "affected_product_count": 2,
        "affected_products_truncated": False,
    }


@pytest.mark.parametrize("tlp", ["amber", "red", "amber+strict", None])
def test_a_restricted_report_shows_totals_only(monkeypatch, tlp):
    props = _stored(TR, "white")
    props["tlp"] = tlp
    if tlp is None:
        del props["tlp"]
    client, _session = _rest(monkeypatch, lambda q, p: [_detail_row(props, TR)])
    body = client.get("/reports/alienvault_otx:6759e5dfca3e1d4cf399f586").json()
    assert body["report"]["text_withheld"] is True and "title" not in body["report"]
    assert all(e["items"] is None and e["total"] == 60 for e in body["links"])
    assert "relationship_type" in body["links"][0]


def test_the_items_are_read_in_natural_key_order_for_open_reports_only():
    """One item per target in natural-key order, its edge facts from EdgeGuard's own edge only (a partner's edge
    neither repeats the target nor lends it facts); each total counts distinct targets, as STIX Query A does."""
    statement = rq.detail_statement()
    per_target = (
        "WITH t, head(collect(CASE WHEN (e.edgeguard_managed = true OR e.edgeguard_enriched = true) THEN e END)) AS e"
    )
    assert rq.PER_TARGET == per_target
    scope = link_tlp.node_served("t")  # 2026-12-24 (S5): EdgeGuard's node, and an open one
    assert "(t.edgeguard_managed = true OR t.edgeguard_enriched = true)" in scope
    for rel_type in rl.REPORT_LINK_TYPES:
        keys = ", ".join(f"t.{prop}" for prop, _f in rl.LINK_TARGETS[rel_type].keys)
        target = rl.LINK_TARGETS[rel_type].label
        assert f"WHERE {scope} {per_target} ORDER BY {keys}, t.uuid LIMIT $items_max" in statement, rel_type
        assert (
            f"COUNT {{ MATCH (r)-[:{rel_type}]->(t:{target}) WHERE {scope} RETURN DISTINCT t }} AS {rel_type}_total"
            in statement
        )
    assert statement.count(per_target) == len(rl.REPORT_LINK_TYPES)
    assert "WITH t, e ORDER BY" not in statement
    assert statement.count("CASE WHEN r.tlp IN $open THEN COLLECT") == len(rl.REPORT_LINK_TYPES)
    assert "t.sector" not in statement  # a Sector's key property is ``name`` (``sector`` is the row field)


def test_the_listing_totals_count_distinct_targets_and_the_cve_links_one_per_cve():
    statement = rq.list_statement("TRUE", cve_links=True)
    for kind in rq._KIND_TYPES:
        assert f"RETURN DISTINCT t }} AS {kind}_total" in statement, kind
    assert statement.count("RETURN DISTINCT t }") == len(rq._KIND_TYPES)
    (line,) = [line for line in statement.splitlines() if "END AS cve_links" in line]
    assert f"AND t.cve_id IS NOT NULL {rq.PER_TARGET} ORDER BY t.cve_id, t.uuid LIMIT $cves_max" in line


def test_one_report_is_read_through_each_labels_indexes():
    """REST ``/reports/{identifier}`` (and STIX Query A) read the report one label at a time, so each branch seeks the
    label's ``record_ref`` and ``uuid`` indexes; a condition over both labels and both keys scans every report."""
    head = rq.IDENTIFIED_REPORT
    assert head.startswith("CALL () {\n") and head.count("\n  UNION\n") == 1
    for label in rq.REPORT_NODE_LABELS:
        assert (
            f"MATCH (r:{label}) WHERE (r.record_ref = $record_ref OR r.uuid = $uuid)\n"
            "    AND (r.edgeguard_managed = true OR r.edgeguard_enriched = true) RETURN r"
        ) in head
    assert rq.DETAIL_STATEMENT.startswith(head + "WITH r ORDER BY r.record_ref LIMIT 1\n")
    assert "MATCH (r) WHERE" not in rq.DETAIL_STATEMENT and "r:ThreatReport OR" not in rq.DETAIL_STATEMENT


# --------------------------------------------------------------------------- T9-6 GET /vulnerabilities/{cve}/advisories


def _advisories_row(entries, total):
    return [{"advisories": entries, "total": total}]


def _entry(props, pair=None):
    return {"report": _node(VA, props), "labels": [VA], "pair": pair or {"summary": "about this CVE"}}


def test_the_cve_is_normalised_and_bound(monkeypatch):
    client, session = _rest(monkeypatch, lambda q, p: _advisories_row([], 0))
    body = client.get("/vulnerabilities/cve%202021%2044228/advisories").json()
    assert body == {"cve_id": "CVE-2021-44228", "advisories": [], "total": 0}
    statement, params = session.calls[0]
    assert (params["cve"], params["limit"], params["open"]) == ("CVE-2021-44228", 50, ["clear", "green", "white"])
    assert "t:CVE {cve_id: $cve}" in statement and "CVE-2021-44228" not in statement
    assert client.get("/vulnerabilities/not-a-cve/advisories").status_code == 422


def test_the_advisories_are_open_newest_first_one_per_advisory_and_restricted_ones_are_not_counted():
    """B61: only an open advisory is read, listed or counted (a count of restricted advisories per CVE would tell
    what a restricted advisory advises on); one row per advisory, its pair facts from EdgeGuard's own edge."""
    statement = rq.cve_advisories_statement()
    assert "WHERE (r.edgeguard_managed = true OR r.edgeguard_enriched = true) AND r.tlp IN $open\n" in statement
    assert f"WITH r, head(collect(CASE WHEN {rq.EDGE_OWNED} THEN e END)) AS e\n" in statement
    assert "ORDER BY (r.published IS NULL), r.published DESC, r.record_ref" in statement
    assert "RETURN listed[..$limit] AS advisories, size(listed) AS total" in statement
    assert "restricted" not in statement and "DISTINCT r, e" not in statement
    assert "restricted_total" not in query_api.CveAdvisoriesResponse.model_fields


def test_an_advisory_the_projection_withholds_is_neither_listed_nor_counted(monkeypatch, caplog):
    white, amber = _stored(VA, "white"), _stored(VA, "amber")
    entries = [_entry(white, {"summary": "first", "affected_product_count": 3}), _entry(amber)]
    client, _session = _rest(monkeypatch, lambda q, p: _advisories_row(entries, 2))
    with caplog.at_level(logging.WARNING, logger="query_api"):
        body = client.get("/vulnerabilities/CVE-2025-1234/advisories").json()
    assert body["total"] == 1 and set(body) == {"cve_id", "advisories", "total"}
    (item,) = body["advisories"]
    assert item["advisory"]["title"] == white["title"] and item["summary"] == "first"
    assert item["affected_product_count"] == 3 and item["remediation_categories"] is None
    assert body["advisories"][0]["advisory"]["tlp"] == "white"
    assert "1 listed advisory(ies) withheld by the projection" in caplog.text and amber["title"] not in caplog.text


def test_an_advisory_without_edgeguard_pair_facts_is_listed_without_them(monkeypatch):
    """A CVE only another writer's edge joins to the advisory: the statement gives ``pair`` null (no EdgeGuard edge),
    the advisory is listed with null facts."""
    entry = {"report": _node(VA, _stored(VA, "white")), "labels": [VA], "pair": None}
    client, _session = _rest(monkeypatch, lambda q, p: _advisories_row([entry], 1))
    (item,) = client.get("/vulnerabilities/CVE-2025-1234/advisories").json()["advisories"]
    assert all(item[prop] is None for prop in rq.ADVISORY_PAIR_FIELDS)


def test_at_most_50_advisories_are_listed(monkeypatch):
    entries = [_entry(_stored(VA, "white")) for _ in range(55)]
    client, _session = _rest(monkeypatch, lambda q, p: _advisories_row(entries, 55))
    body = client.get("/vulnerabilities/CVE-2025-1234/advisories").json()
    assert len(body["advisories"]) == 50 and body["total"] == 55


# --------------------------------------------------------------------------- T9-7 GET /search


def _neo4j_error(code: str, message: str) -> Neo4jError:
    """An error as the driver raises it from a server failure (the class follows the code)."""
    return Neo4jError._hydrate_neo4j(code=code, message=message)


def _missing(index):
    """Neo4j's answer to ``db.index.fulltext.queryNodes`` on an index that does not exist (2026.10.1, the text the
    live test of ``tests/test_export_paths_neo4j.py`` meets)."""
    return _neo4j_error(
        "Neo.ClientError.Procedure.ProcedureCallFailed",
        "Failed to invoke procedure `db.index.fulltext.queryNodes`: Caused by: java.lang.IllegalArgumentException: "
        f"There is no such fulltext schema index: {index}",
    )


def _search_answer(reports=(), entities=(), missing=(), error=None):
    def answer(query, params):
        index = params["index"]
        if error is not None:
            return error
        if index in missing:
            return _missing(index)
        if index == text_search.REPORT_TEXT_INDEX:
            return [{"node": node, "labels": labels, "score": score} for node, labels, score in reports]
        return list(entities)

    return answer


def test_the_index_name_and_the_query_are_bound():
    import ast

    for statement in text_search.SEARCH_STATEMENTS.values():
        assert "CALL db.index.fulltext.queryNodes($index, $lucene) YIELD node, score" in statement
        assert "LIMIT $limit" in statement
    for path in (Path(query_api.__file__), Path(text_search.__file__)):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                assert "queryNodes" not in ast.unparse(node), path
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
                assert "queryNodes" not in ast.unparse(node), path


def test_report_hits_exclude_a_missing_level_and_entities_default_it():
    report = text_search.REPORT_SEARCH_STATEMENT
    entity = text_search.ENTITY_SEARCH_STATEMENT
    assert "AND node.tlp IN $open" in report and "coalesce(node.tlp" not in report
    assert "(node:ThreatReport OR node:VulnerabilityAdvisory)" in report
    level = "toLower(trim(toString(coalesce(node.tlp, $default_tlp))))"  # as ``link_tlp.node_open`` reads one
    assert f"AND {level} IN $open" in entity and f"{level} AS tlp" in entity
    for statement in (report, entity):
        assert "(node.edgeguard_managed = true OR node.edgeguard_enriched = true)" in statement
        assert "ORDER BY score DESC, node.uuid" in statement


def test_both_indexes_are_searched_with_bound_values(monkeypatch):
    entity = {"labels": ["Malware"], "name": "emotet", "mitre_id": None, "tlp": "white", "score": 2.5}
    white = _node(TR, _stored(TR, "white"))
    client, session = _rest(monkeypatch, _search_answer(reports=[(white, [TR], 3.0)], entities=[entity]))
    body = client.get("/search", params={"q": "IOCONTROL title:x", "limit": 7}).json()
    assert body["terms"] == ["IOCONTROL", "title:x"] and body["unavailable"] == []
    (hit,) = body["reports"]
    assert hit["score"] == 3.0 and hit["title"] and hit["text_withheld"] is False and hit["node_label"] == TR
    assert body["entities"] == [
        {"node_label": "Malware", "name": "emotet", "mitre_id": None, "tlp": "white", "score": 2.5}
    ]
    (rq_stmt, rq_params), (en_stmt, en_params) = session.calls
    assert rq_stmt == text_search.REPORT_SEARCH_STATEMENT and en_stmt == text_search.ENTITY_SEARCH_STATEMENT
    assert (rq_params["index"], en_params["index"]) == ("report_text", "entity_text")
    for params in (rq_params, en_params):
        assert params["lucene"] == '"IOCONTROL" AND "title:x"'
        assert params["limit"] == 7 and params["open"] == ["clear", "green", "white"]
        assert params["default_tlp"] == "white" and params["timeout"] == query_api._NEO4J_QUERY_TIMEOUT
    assert "IOCONTROL" not in rq_stmt


def test_an_id_the_analyzer_splits_is_searched_as_one_phrase(monkeypatch):
    """2026-11-29: the index analyzer splits ``CVE-2021-41617`` into ``cve``, ``2021`` and ``41617``, and Lucene ORs
    the tokens of an unquoted term; the route sends each term as a quoted phrase, so every token is required in order.
    The real analyzer's answer is in ``tests/test_export_paths_neo4j.py``."""
    client, session = _rest(monkeypatch, _search_answer())
    body = client.get("/search", params={"q": 'CVE-2021-41617 ICSA-26-295-11 a/b x\\ "q'}).json()
    assert body["terms"] == ["CVE-2021-41617", "ICSA-26-295-11", "a/b", "x\\", '"q']
    expected = '"CVE-2021-41617" AND "ICSA-26-295-11" AND "a/b" AND "x\\\\" AND "\\"q"'
    assert [p["lucene"] for _s, p in session.calls] == [expected, expected]


def test_the_default_level_follows_the_deployment_setting(monkeypatch):
    import config

    monkeypatch.setattr(config, "EDGEGUARD_DEFAULT_TLP", "AMBER")
    client, session = _rest(monkeypatch, _search_answer())
    client.get("/search", params={"q": "emotet", "kind": "entities"})
    ((statement, params),) = session.calls
    assert params["default_tlp"] == "amber" and params["index"] == "entity_text"


@pytest.mark.parametrize("kind, indexes", [("reports", ["report_text"]), ("entities", ["entity_text"])])
def test_kind_selects_the_index(monkeypatch, kind, indexes):
    client, session = _rest(monkeypatch, _search_answer())
    client.get("/search", params={"q": "x", "kind": kind})
    assert [p["index"] for _s, p in session.calls] == indexes


def test_one_missing_index_empties_its_list_and_is_named(monkeypatch, caplog):
    entity = {"labels": ["Technique"], "name": "Phishing", "mitre_id": "T1566", "tlp": None, "score": 1.0}
    client, _session = _rest(monkeypatch, _search_answer(entities=[entity], missing={"report_text"}))
    with caplog.at_level(logging.WARNING, logger="query_api"):
        resp = client.get("/search", params={"q": "phishing"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["unavailable"] == ["report_text"] and body["reports"] == []
    assert body["entities"][0]["mitre_id"] == "T1566"
    assert "There is no such" not in caplog.text and "report_text" in caplog.text


def test_every_requested_index_missing_is_503(monkeypatch):
    client, _session = _rest(monkeypatch, _search_answer(missing={"report_text", "entity_text"}))
    assert client.get("/search", params={"q": "x"}).status_code == 503
    assert client.get("/search", params={"q": "x", "kind": "reports"}).status_code == 503


@pytest.mark.parametrize(
    "error, status",
    [
        (lambda: _neo4j_error("Neo.ClientError.Statement.SyntaxError", "Invalid input"), 500),
        (lambda: _neo4j_error("Neo.ClientError.Procedure.ProcedureCallFailed", "Caused by: a timeout"), 500),
        (lambda: ServiceUnavailable("down"), 503),
    ],
)
def test_other_errors_are_not_an_unavailable_index(monkeypatch, error, status):
    client, _session = _rest(monkeypatch, _search_answer(error=error()))
    resp = client.get("/search", params={"q": "x"})
    assert resp.status_code == status and set(resp.json()) == {"detail"}


def test_a_procedure_failure_about_another_index_is_not_unavailable(monkeypatch):
    client, _session = _rest(monkeypatch, lambda q, p: _missing("some_other_index"))
    assert client.get("/search", params={"q": "x"}).status_code == 500


@pytest.mark.parametrize("q", ["​", "​‍﻿", " ".join(["w"] * 17), "a" * 201, ""])
def test_a_text_the_search_refuses_is_422(monkeypatch, q):
    client, session = _rest(monkeypatch, _search_answer())
    assert client.get("/search", params={"q": q}).status_code == 422
    assert session.calls == []


def test_the_search_limit_is_1_to_50_default_20_and_kind_is_one_of_three(monkeypatch):
    """PR9-2 item 4: ``limit`` 1-50 (default 20) hits per list, ``kind`` reports, entities or all; anything else is
    a 422 before any statement."""
    client, session = _rest(monkeypatch, _search_answer())
    for params in ({"limit": 0}, {"limit": 51}, {"kind": "everything"}):
        assert client.get("/search", params={"q": "x", **params}).status_code == 422, params
    assert session.calls == []
    assert client.get("/search", params={"q": "x"}).status_code == 200
    assert {p["limit"] for _q, p in session.calls} == {20} and len(session.calls) == 2
    assert client.get("/search", params={"q": "x", "limit": 50, "kind": "entities"}).status_code == 200
    assert session.calls[-1][1]["limit"] == 50 and session.calls[-1][1]["index"] == text_search.ENTITY_TEXT_INDEX


def test_the_log_holds_the_length_and_term_count_never_the_text(monkeypatch, caplog):
    client, _session = _rest(monkeypatch, _search_answer())
    with caplog.at_level(logging.DEBUG, logger="query_api"):
        client.get("/search", params={"q": "secretword another"})
    assert "secretword" not in caplog.text
    assert "length=18 terms=2" in caplog.text


def test_a_report_hit_the_projection_withholds_is_left_out(monkeypatch):
    """The statement reads open reports only; a hit on a restricted node (a missed filter) is not listed, so no hit
    confirms that restricted text matched."""
    amber = _node(TR, _stored(TR, "amber"))
    client, _session = _rest(monkeypatch, _search_answer(reports=[(amber, [TR], 3.0)]))
    body = client.get("/search", params={"q": "IOCONTROL", "kind": "reports"}).json()
    assert body["reports"] == []


# --------------------------------------------------------------------------- T9-8 report nodes and n.type


def test_no_report_row_key_is_type():
    """The ``/vulnerabilities`` and Wazuh CDB conditions match ``n.type = 'vulnerability'``; no report node holds a
    ``type`` property (17u keeps the stored keys to ``ALLOWED``), so neither condition matches a report node."""
    conditions, _params = query_api._vulnerability_filter_conditions(None, None)
    assert "(n:Vulnerability OR n:CVE OR n.type = 'vulnerability')" in conditions
    for label in rn.REPORT_NODE_LABELS:
        assert "type" not in rn.ROW_KEYS[label]
        assert "type" not in rn.ALLOWED[label]


# --------------------------------------------------------------------------- T9-25 actor summary


def _actor_row(reports, reports_total):
    return {
        "actor": {"name": "apt28", "aliases": ["APT28"]},
        "resolved_by_name": True,
        "malware": [],
        "malware_total": 0,
        "malware_used": [],
        "malware_used_total": 0,
        "techniques": [],
        "technique_total": 0,
        "campaigns": [],
        "campaign_total": 0,
        "reports": reports,
        "reports_total": reports_total,
    }


def test_the_actor_summary_reads_and_counts_the_open_reports_each_once():
    """B61 / B66: the newest open reports, and the number of open ones (a count of restricted reports per actor would
    tell whom a restricted report names); a report two edges join to the actor once."""
    cypher = query_api._ACTOR_SUMMARY_CYPHER
    listing = cypher[cypher.index("COLLECT { MATCH (rep:ThreatReport)-[:REPORTS_ACTOR]->(a)") :]
    head, count = listing.split("COUNT {", 1)
    assert "rep.tlp IN $open" in head and "rep.tlp IN $open" in count
    assert "WITH DISTINCT rep ORDER BY (rep.published IS NULL), rep.published DESC, rep.record_ref" in head
    assert "LIMIT $reports_max RETURN rep } AS reports" in head
    assert "RETURN DISTINCT rep } AS reports_total" in count


def test_the_actor_summary_lists_five_open_reports_through_the_projection(monkeypatch):
    nodes = []
    for k in range(6):
        props = _stored(TR, "white", record_ref=f"alienvault_otx:{k:024d}", title=f"pulse {k}")
        nodes.append(_node(TR, props))
    amber = _node(TR, _stored(TR, "amber", record_ref="alienvault_otx:" + "a" * 24))
    client, session = _rest(monkeypatch, lambda q, p: [_actor_row([amber] + nodes, 9)])
    data = client.get("/actors/APT28/summary").json()
    assert [r["title"] for r in data["reports"]] == [f"pulse {k}" for k in range(5)]
    # The statement counts open reports only; the one the projection withholds (a faulty statement) is not counted.
    assert data["reports_total"] == 8
    assert set(data["reports"][0]) == {"record_ref", "title", "published", "url"}
    assert data["reports"][0]["published"].startswith("2024-12-11T19:19:59.738")
    ((statement, params),) = session.calls
    assert (params["reports_max"], params["open"]) == (5, ["clear", "green", "white"])


def test_an_actor_without_reports_has_an_empty_list(monkeypatch):
    client, _session = _rest(monkeypatch, lambda q, p: [_actor_row([], 0)])
    data = client.get("/actors/APT28/summary").json()
    assert (data["reports"], data["reports_total"]) == ([], 0)


def test_technical_spec_lists_the_report_routes():
    spec = (Path(__file__).resolve().parent.parent / "docs" / "TECHNICAL_SPEC.md").read_text(encoding="utf-8")
    rows = {line.split("|")[2].strip(): line for line in spec.splitlines() if line.startswith("| GET |")}
    for path in ("`/reports`", "`/reports/{identifier}`", "`/vulnerabilities/{cve_id}/advisories`", "`/search`"):
        assert path in rows, path
    summary = rows["`/actors/{name}/summary`"]
    assert "campaigns" in summary and "indicators" not in summary and "reports" in summary


# --------------------------------------------------------------------------- the response models are allowlists


def test_the_report_view_declares_exactly_the_api_fields():
    declared = set(query_api.ReportView.model_fields)
    assert declared == set(rn.API_FIELDS[TR]) | set(rn.API_FIELDS[VA]) | rn.API_ONLY_KEYS
    assert not declared & (rn.REPORT_INTERNAL_KEYS[TR] | rn.REPORT_INTERNAL_KEYS[VA])
    item_extra = set(query_api.ReportItem.model_fields) - declared
    assert item_extra == {c for cols in rq.NAME_COLUMNS.values() for c in cols} | {
        c for cols in rq.TOTAL_COLUMNS.values() for c in cols
    }
    link_fields = {prop for fields in rq.LINK_ITEM_FIELDS.values() for _v, prop in fields}
    assert set(query_api.ReportLinkItem.model_fields) == link_fields
    assert set(query_api.CveAdvisoryItem.model_fields) == {"advisory"} | set(rq.ADVISORY_PAIR_FIELDS)


def test_a_key_outside_the_view_never_leaves(monkeypatch):
    """Even a projection that let an internal key through: the response model drops it."""
    monkeypatch.setattr(query_api, "api_projection", lambda props, labels=(), **kw: {**props, "text_withheld": False})
    props = _stored(TR, "white")
    client, _session = _rest(monkeypatch, lambda q, p: [_detail_row(props, TR)])
    body = client.get("/reports/alienvault_otx:6759e5dfca3e1d4cf399f586").json()
    assert "record_digest" not in body["report"] and "link_versions" not in body["report"]
    assert body["report"]["title"] == props["title"]


# --------------------------------------------------------------------------- PR9-9: REST serves node properties as stored

_PR7_PR13_PROPERTIES = {
    "CVE": {
        "cve_id": "CVE-2023-44487",
        "nvd_vuln_status": "Modified",
        "cwe_names": ["Uncontrolled Resource Consumption"],
        "cvss_scored_by": "nvd@nist.gov",
        "cna_vendors": ["IETF"],
        "description_truncated": False,
        "description_length": 312,
    },
    "Indicator": {
        "indicator_type": "hash",
        "value": "d41d8cd98f00b204e9800998ecf8427e",
        "file_md5": "d41d8cd98f00b204e9800998ecf8427e",
        "file_sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "file_size": 0,
        "threat_category": "malware",
    },
    "Malware": {
        "name": "emotet",
        "platforms": ["Windows"],
        "attack_domains": ["enterprise-attack"],
        "attack_url": "https://attack.mitre.org/software/S0367",
        "malpedia_urls": ["https://malpedia.caad.fkie.fraunhofer.de/details/win.emotet"],
        "description_truncated": True,
        "description_length": 4200,
    },
}


@pytest.mark.parametrize(
    "label, url", [("CVE", "/vulnerabilities"), ("Indicator", "/indicators"), ("Malware", "/zone/energy")]
)
def test_rest_returns_the_list_source_cve_and_attack_properties_as_stored(monkeypatch, label, url):
    """PR9-9, REST part (B67): the node properties PR7 and PR13 add leave REST as stored, with no change here."""
    props = {**_PR7_PR13_PROPERTIES[label], "uuid": "u-1", "edgeguard_managed": True, "zone": ["energy"]}
    client, _session = _rest(monkeypatch, lambda q, p: [{"n": _node(label, props), "total": 1, "critical": 0,
                                                          "high": 0, "medium": 0, "low": 0}])  # fmt: skip
    body = client.get(url).json()
    (node,) = body.get("vulnerabilities") or body.get("indicators") or body.get("threats")
    for key, value in _PR7_PR13_PROPERTIES[label].items():
        assert node[key] == value, key


def test_a_node_in_a_report_slot_that_is_no_report_node_fails_closed(monkeypatch):
    """A row whose report column holds a node without a report label or ``record_ref`` (no statement gives one)
    shows only the restricted keys both labels share, ``text_withheld`` true."""
    stray = {"title": "stray title", "summary": "stray", "uuid": "u-stray", "tlp": "white", "record_digest": "d"}
    client, _session = _rest(monkeypatch, lambda q, p: [{"report": stray, "labels": []}])
    body = client.get("/reports/alienvault_otx:6759e5dfca3e1d4cf399f586").json()
    assert body == {
        "report": {"uuid": "u-stray", "tlp": "white", "text_withheld": True},
        "links": [],
    }


# --------------------------------------------------------------------------- review fixes (2026-11-28)

_REPORT_ROUTE_URLS = [
    "/reports",
    "/reports/cisa_ics:ICSA-25-205-02",
    "/reports/report--0aab7b01-d3a1-5408-aa0f-7ed1365da8d5",
    "/vulnerabilities/CVE-2024-1234/advisories",
]


@pytest.mark.parametrize("url", _REPORT_ROUTE_URLS)
def test_a_report_route_answers_503_while_neo4j_is_down_and_500_without_the_message(monkeypatch, url):
    """PR9-2: every report route sends a driver failure through ``_raise_api_error``: 503 while Neo4j is unavailable,
    otherwise 500 with a fixed text that never carries the exception's message."""

    def down(query, params):
        return ServiceUnavailable("connection refused by 10.0.0.9")

    client, session = _rest(monkeypatch, down)
    resp = client.get(url)
    assert resp.status_code == 503 and resp.json() == {"detail": "Graph database unavailable — retry later"}
    assert session.calls, "a statement ran"

    def broken(query, params):
        return RuntimeError("secret-internal-detail")

    client, _session = _rest(monkeypatch, broken)
    resp = client.get(url)
    assert resp.status_code == 500 and resp.json() == {"detail": "Internal error — see server logs"}
    assert "secret-internal-detail" not in resp.text


def test_an_identifier_over_300_characters_is_the_fixed_404_and_runs_nothing(monkeypatch):
    """An identifier no report can have answers like an unknown one (404, fixed text, the input never echoed), the
    bound applied by ``report_queries.report_identifier`` before any statement; 300 characters are read."""
    client, session = _rest(monkeypatch, lambda q, p: [])
    long_identifier = "a" * 301
    resp = client.get(f"/reports/{long_identifier}")
    assert resp.status_code == 404 and resp.json() == {"detail": "Report not found"}
    assert long_identifier not in resp.text and session.calls == []
    assert client.get(f"/reports/{'a' * 300}").status_code == 404
    assert len(session.calls) == 1 and session.calls[0][1]["record_ref"] == "a" * 300


def test_a_browser_client_may_read_the_report_and_build_headers(monkeypatch):
    """CORS exposes X-EdgeGuard-Report-Unlinked (an unlinked report's empty bundle) and X-EdgeGuard-Git-Sha to a
    client on an allowed origin; without it a browser hides them."""
    client, _session = _rest(monkeypatch, _list_answer([]))
    resp = client.get("/reports", headers={"Origin": "http://localhost:3000"})
    assert resp.status_code == 200 and resp.headers["access-control-allow-origin"] == "http://localhost:3000"
    exposed = {h.strip().lower() for h in resp.headers.get("access-control-expose-headers", "").split(",")}
    assert {"x-edgeguard-report-unlinked", "x-edgeguard-git-sha"} <= exposed
    assert set(query_api.CORS_EXPOSE_HEADERS) == {"X-EdgeGuard-Report-Unlinked", "X-EdgeGuard-Git-Sha"}


def _openapi_type(schema: Dict[str, Any]) -> Any:
    options = [o for o in schema.get("anyOf", [schema]) if o.get("type") != "null"]
    (option,) = options
    if option.get("type") == "array":
        return ("array", option["items"].get("type"))
    return option.get("type")


def test_the_openapi_document_types_every_report_field():
    """Each report view field has its JSON type in the OpenAPI document (a generated client gets str, int, bool or a
    list of str, never Any); the deprecated actor fields are flagged deprecated."""
    schemas = query_api.app.openapi()["components"]["schemas"]
    properties = schemas["ReportView"]["properties"]
    assert set(properties) == set(query_api._REPORT_VIEW_FIELDS)
    expected = {
        "indicator_count": "integer",
        "revision": "integer",
        "title_truncated": "boolean",
        "text_withheld": "boolean",
        "source": ("array", "string"),
        "misp_event_ids": ("array", "string"),
        "published": "string",
        "tlp": "string",
        "node_label": "string",
    }
    for name, kind in expected.items():
        assert _openapi_type(properties[name]) == kind, name
    assert all(_openapi_type(p) is not None for p in properties.values()), "an untyped report field"
    actor = schemas["ActorSummaryResponse"]["properties"]
    assert actor["sophistication"].get("deprecated") is True and actor["motivation"].get("deprecated") is True


def test_the_report_view_types_are_the_graphql_report_types():
    """REST and GraphQL type each report field alike (``graphql_schema.ThreatReport`` / ``VulnerabilityAdvisory``)."""
    import dataclasses
    import typing

    import graphql_schema

    def inner(hint):
        args = [a for a in typing.get_args(hint) if a is not type(None)]
        return args[0] if typing.get_origin(hint) is typing.Union and len(args) == 1 else hint

    for cls in (graphql_schema.ThreatReport, graphql_schema.VulnerabilityAdvisory):
        hints = typing.get_type_hints(cls)
        for field in dataclasses.fields(cls):
            if field.name not in query_api._REPORT_VIEW_TYPES:
                continue  # a link list or total
            assert inner(hints[field.name]) == query_api._REPORT_VIEW_TYPES[field.name], (cls.__name__, field.name)


@pytest.mark.parametrize("label", [TR, VA])
def test_a_real_report_keeps_every_field_through_the_typed_view(monkeypatch, label):
    """The real-data node at white: every API field the node holds leaves with its stored value (no field is left
    out by the typed view)."""
    props = _stored(label, "white")
    client, _session = _rest(monkeypatch, lambda q, p: [_detail_row(props, label)])
    url = "/reports/alienvault_otx:6759e5dfca3e1d4cf399f586" if label == TR else "/reports/cisa_ics:ICSA-25-205-02"
    report = client.get(url).json()["report"]
    held = {k for k in rn.API_FIELDS[label] if props.get(k) is not None}
    assert held <= set(report), held - set(report)
    for key in held:
        assert report[key] == _jsonish(props[key]), key


def test_a_stored_value_of_another_type_is_left_out_not_a_failed_answer(monkeypatch, caplog):
    props = _stored(TR, "white", revision="3", title_truncated="no", source="alienvault_otx")
    client, _session = _rest(monkeypatch, lambda q, p: [_detail_row(props, TR)])
    with caplog.at_level(logging.WARNING, logger="query_api"):
        resp = client.get("/reports/alienvault_otx:6759e5dfca3e1d4cf399f586")
    assert resp.status_code == 200
    report = resp.json()["report"]
    assert not {"revision", "title_truncated", "source"} & set(report) and report["title"] == props["title"]
    assert "3 field(s) of another type left out: revision,source,title_truncated" in caplog.text


def test_the_access_log_filter_is_installed_by_the_rest_api():
    """uvicorn's access line keeps the path, never the query string (``GET /search?q=``, ``/reports?actor=``): the
    module installs the filter at import, so every worker that loads the app has it (tests/test_access_log.py)."""
    import ast

    import access_log

    tree = ast.parse(Path(query_api.__file__).read_text(encoding="utf-8"))
    module_calls = [n for n in tree.body if isinstance(n, ast.Expr) and ast.unparse(n) == "access_log.install()"]
    assert len(module_calls) == 1, "query_api installs the filter at import"
    assert access_log.installed() == 1


def test_the_stix_report_route_renders_a_restricted_report_without_its_text(monkeypatch):
    """T9-1's STIX part: on an answer that follows the exporter's statement contract, ``/stix/export/report`` renders
    an amber, red or level-less copy of a live pulse whose title, summary and tags hold the marker: 200, the report
    under its AMBER/RED marking, its object_refs kept, no marker anywhere in the body."""
    import stix2
    import test_stix_report_export as tsre

    for tlp, marking in (("amber", stix2.TLP_AMBER.id), ("red", stix2.TLP_RED.id), (None, stix2.TLP_AMBER.id)):
        graph = tsre._graph(
            tsre.OTX_FIXTURE,
            tlp=tlp,
            title=f"{MARKER} title",
            summary=f"{MARKER} summary",
            report_tags=[f"{MARKER}-tag"],
        )
        client, _session = _rest(monkeypatch, tsre._report_answer(graph))
        resp = client.get(f"/stix/export/report/{graph.props['record_ref']}")
        assert resp.status_code == 200, (tlp, resp.text[:300])
        assert MARKER not in resp.text, tlp
        report = tsre._report_of(resp.json())
        assert report["object_marking_refs"] == [marking] and report["object_refs"], tlp
        assert "description" not in report and "labels" not in report


# --------------------------------------------------------------------------- PR9-2: every route's guards


def test_every_data_route_is_rate_limited_at_the_read_limit():
    """PR9-2: every route of the T9-1 enumeration (the four report routes among them) carries the read rate limit
    (``_RATE_LIMIT_READ``), as it carries the API-key dependency."""
    from limits import parse as parse_limit

    read_limit = parse_limit(query_api._RATE_LIMIT_READ)
    routes = _enumerated_routes()
    assert {("GET", "/reports"), ("GET", "/reports/{identifier}"), ("GET", "/vulnerabilities/{cve_id}/advisories"),
            ("GET", "/search")} <= set(routes)  # fmt: skip
    for key, route in routes.items():
        name = f"{route.endpoint.__module__}.{route.endpoint.__name__}"
        assert [limit.limit for limit in query_api.limiter._route_limits.get(name, [])] == [read_limit], key


class _NotConnected(_Client):
    def is_connected(self):
        return False


@pytest.mark.parametrize("url", _REPORT_ROUTE_URLS + ["/search?q=energy"])
def test_a_report_route_answers_503_and_runs_nothing_while_neo4j_is_not_connected(monkeypatch, url):
    """PR9-2: every report route calls ``_require_neo4j()``: 503 with its fixed text, no statement run."""
    session = _Session(lambda q, p: [])
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "neo4j_client", _NotConnected(session))
    resp = TestClient(query_api.app, raise_server_exceptions=False).get(url)
    assert resp.status_code == 503 and resp.json() == {"detail": "Neo4j not connected"}, resp.text[:200]
    assert session.calls == []
