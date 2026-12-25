"""Every link the API answers follow is read only when it is open (2026-11-29).

A link's ``r.tlp`` is the least level of its assertions, so a link that only records or curated claims at amber,
amber+strict or red assert carries a restricted level, and so do the campaign links built on one; a campaign carries
its own ``tlp``. Four places answer from such links: the REST actor summary, the ``/graph/explore`` views,
``/search/indicator`` and the alert enrichment, whose answers go to partners. Each reads a link only through
``campaign_evidence.open_tlp`` (no ``tlp``, or white, clear or green), and a campaign only when its own level is open,
so a restricted item is neither listed nor counted. ``/search/indicator`` does not gate a report's own link: the
report projection shows a restricted report with ids, dates and counts only.

These tests read the statements as they run: a relationship pattern without a variable, or a variable that no
``open_tlp`` reads, fails, so a traversal added later must take the gate. That holds for every form of a link: with
properties, a bare arrow, any spacing; a form the test cannot read (a variable length, say) fails too. What the gate does on a graph is in
``tests/test_api_restricted_links_gate_neo4j.py``. GraphQL follows none of these links: a test pins the
relationship types its resolvers read. The node lists that read ``Campaign`` nodes (``/zone/{zone}``, the
natural-language ``/query`` and the GraphQL ``campaigns`` list) list and count a campaign only when its own level is
open.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

_ROOT = Path(__file__).resolve().parent.parent
for _p in (_ROOT / "src", _ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

os.environ.setdefault("EDGEGUARD_ENV", "dev")

from fastapi.testclient import TestClient  # noqa: E402
from graphql_requests import graphql_requests  # noqa: E402

import graphql_api  # noqa: E402
import query_api  # noqa: E402
import report_links  # noqa: E402
import report_records  # noqa: E402
from alert_processor import AlertProcessor  # noqa: E402
from campaign_evidence import open_tlp  # noqa: E402
from link_tlp import node_open, node_served  # noqa: E402

_GRAPHQL_REQUESTS = graphql_requests(graphql_api.schema)

# Where a relationship pattern starts: ``-[`` (either direction), or a bare ``-->``, ``<--`` or ``--`` between nodes.
_LINK_START = re.compile(r"-\s*\[|\)\s*<?\s*--\s*>?\s*(?=\()")
# What the brackets may hold: ``var``, ``:TYPE|TYPE`` and a property map, each or none.
_LINK_BODY = re.compile(r"\s*(\w*)\s*(?::\s*(\w+(?:\s*\|\s*\w+)*))?\s*(?:\{.*\})?\s*", re.DOTALL)


def _patterns(statement: str) -> List[Tuple[str, Tuple[str, ...]]]:
    """``(variable, types)`` of every relationship pattern of *statement*, both empty for a bare arrow. A form this
    cannot read fails the test: a link nobody looked at must not pass as a gated one."""
    found: List[Tuple[str, Tuple[str, ...]]] = []
    for start in _LINK_START.finditer(statement):
        if not start.group().endswith("["):
            found.append(("", ()))
            continue
        end, depth = start.end(), 1
        while depth:
            depth += {"[": 1, "]": -1}.get(statement[end], 0)
            end += 1
        body = _LINK_BODY.fullmatch(statement, start.end(), end - 1)
        assert body, f"this form of a link is not read, so not checked: -[{statement[start.end() : end - 1]}]-"
        found.append((body[1], tuple(t.strip() for t in body[2].split("|")) if body[2] else ()))
    return found


def _assert_every_link_is_gated(statement: str, exempt_types: Tuple[str, ...] = ()) -> List[str]:
    """Every relationship pattern of *statement* names a variable that ``open_tlp`` reads, but a pattern whose types
    are all in *exempt_types*. Returns the gated variables."""
    gated = []
    patterns = _patterns(statement)
    assert patterns, "the statement follows no link: the premise of the test is wrong"
    for var, types in patterns:
        if types and all(t in exempt_types for t in types):
            continue
        assert var, f"a link pattern without a variable cannot be gated: {types}"
        assert open_tlp(var) in statement, f"the link {var}:{'|'.join(types) or '*'} is read without open_tlp"
        gated.append(var)
    return gated


@pytest.mark.parametrize(
    "ungated",
    [
        "(a)-[:EXPLOITS]->(v:CVE)",
        "(a)-[:EXPLOITS {edgeguard_managed: true}]->(v:CVE)",
        "(a)<-[_x:EXPLOITS {sources: ['a', 'b']}]-(v:CVE)",
        "(a) - [ _x : EXPLOITS | INDICATES ] -> (v:CVE)",
        "(a)-[_x]-(v:CVE)",
        "(a)-[_x:EXPLOITS*1..3]->(v:CVE)",
        "(a)-[*]->(v:CVE)",
        "(a)-->(v:CVE)",
        "(a)<--(v:CVE)",
        "(a) -- (v:CVE)",
    ],
)
def test_a_link_without_the_gate_is_seen_in_every_form(ungated):
    """The checks below rest on this one: an ungated link beside the gated ones of a real statement fails."""
    statement = f"{query_api._ACTOR_SUMMARY_CYPHER} OPTIONAL MATCH {ungated}"
    with pytest.raises(AssertionError, match="cannot be gated|read without open_tlp|not read, so not checked"):
        _assert_every_link_is_gated(statement, exempt_types=("REPORTS_ACTOR",))


def test_open_tlp_is_the_one_open_tlp_rule():
    """The gate holds the levels of ``report_records.PUBLIC_TLP`` and nothing else, compared without case; a link
    without ``tlp`` is open."""
    predicate = open_tlp("r")
    assert predicate.startswith("(r.tlp IS NULL OR toLower(toString(r.tlp)) IN [")
    listed = set(re.findall(r"'([a-z+]+)'", predicate))
    assert listed == set(report_records.PUBLIC_TLP) == {"white", "clear", "green"}


# ---------------------------------------------------------------------------
# 1. The REST actor summary
# ---------------------------------------------------------------------------


def test_the_actor_summary_gates_every_link_and_every_campaign():
    statement = query_api._ACTOR_SUMMARY_CYPHER
    # The report list reads REPORTS_ACTOR from open reports only (``rep.tlp IN $open``, 2026-11-28).
    gated = _assert_every_link_is_gated(statement, exempt_types=("REPORTS_ACTOR",))
    assert gated == ["_ma", "_mu", "_mt", "_mr"]
    for var, rel in (("_ma", "ATTRIBUTED_TO"), ("_mu", "USES_MALWARE"), ("_mt", "EMPLOYS_TECHNIQUE"), ("_mr", "RUNS")):
        assert f"[{var}:{rel}]" in statement
    runs = statement[statement.index("[_mr:RUNS]") : statement.index("AS campaign_names")]
    assert open_tlp("c") in runs, "a campaign whose own TLP is restricted must be left out"
    # Each total is the size of the gated list (nothing else counts the targets).
    for total in ("malware_total", "malware_used_total", "technique_total", "campaign_total"):
        assert statement.count(f"AS {total}") == 1


# ---------------------------------------------------------------------------
# 2. /graph/explore
# ---------------------------------------------------------------------------


class _Result:
    def __init__(self, rows: Optional[List[Dict[str, Any]]] = None):
        self._rows = rows or []

    def single(self):
        return self._rows[0] if self._rows else None

    def __iter__(self):
        return iter(self._rows)


class _Session:
    def __init__(self):
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    def run(self, query, **params):
        self.calls.append((query, params))
        return _Result()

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


def _rest(monkeypatch, session) -> TestClient:
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "neo4j_client", _Client(session))
    return TestClient(query_api.app)


@pytest.mark.parametrize("view, gated", [("actors", ["_l", "_tl"]), ("attacks", ["_l"])])
def test_the_explorer_views_that_follow_links_gate_every_link(monkeypatch, view, gated):
    session = _Session()
    assert _rest(monkeypatch, session).get(f"/graph/explore?view={view}").status_code == 200
    (statement, _params), *_ = session.calls
    assert _assert_every_link_is_gated(statement) == gated


@pytest.mark.parametrize("view", ["indicators", "vulnerabilities"])
def test_the_explorer_views_without_links_follow_none(monkeypatch, view):
    session = _Session()
    assert _rest(monkeypatch, session).get(f"/graph/explore?view={view}").status_code == 200
    assert not _patterns(session.calls[0][0])


# ---------------------------------------------------------------------------
# 3. /search/indicator
# ---------------------------------------------------------------------------


def test_the_indicator_search_gates_its_links_but_a_reports_own_and_its_campaigns():
    statement = query_api._SEARCH_RELATED_CYPHER
    assert _assert_every_link_is_gated(statement) == ["r"]
    # 2026-12-24 (S5): and the nodes themselves, the indicator and each neighbour but a report's own.
    # A source is one only when an open record of it gives the indicator: the edge keeps the records of every level.
    assert (
        "AND (type(r) IN $report_links "
        "OR (type(r) = 'SOURCED_FROM' AND related.source_id IN coalesce([] + n.source, [])) "
        f"OR (type(r) <> 'SOURCED_FROM' AND {open_tlp('r')} AND {node_open('related')}))"
    ) in " ".join(statement.split())
    assert f"AND {node_served('n')} " in " ".join(statement.split())
    assert f"AND (NOT related:Campaign OR {open_tlp('related')})" in statement


def test_the_indicator_search_binds_the_report_link_types(monkeypatch):
    class _Seeded(_Session):
        def run(self, query, **params):
            self.calls.append((query, params))
            if "RETURN n, elementId(n) AS element_id" in query:
                return _Result([{"n": {"value": "203.0.113.5", "indicator_type": "ipv4"}, "element_id": "4:x:1"}])
            return _Result()

    session = _Seeded()
    assert _rest(monkeypatch, session).post("/search/indicator", json={"value": "203.0.113.5"}).status_code == 200
    _query, params = session.calls[1]
    assert params["report_links"] == list(report_links.REPORT_LINK_TYPES)
    assert set(params["report_links"]) == {
        "REPORTS_INDICATOR",
        "REPORTS_CVE",
        "REPORTS_MALWARE",
        "REPORTS_ACTOR",
        "REPORTS_TECHNIQUE",
        "STATES_TARGETED_SECTOR",
        "ADVISES_ON_CVE",
        "STATES_DEPLOYMENT_SECTOR",
    }


# ---------------------------------------------------------------------------
# 4. The alert enrichment
# ---------------------------------------------------------------------------


class _AlertSession(_Session):
    def run(self, query, parameters=None, **params):
        self.calls.append((query, {**(parameters or {}), **params}))
        if "RETURN i {" in query:
            return _Result([{"indicator": {"value": "198.51.100.7"}, "first_seen": None, "last_seen": None}])
        if "as malware_list" in query:
            return _Result([{"malware_list": []}])
        if "as actors" in query:
            return _Result([{"actors": [], "techniques": []}])
        if "as cves" in query:
            return _Result([{"cves": []}])
        if "as assets" in query:
            return _Result([{"assets": [], "users": []}])
        return _Result()


class _AlertClient:
    def __init__(self, session):
        self.driver = _Client(session)


def test_the_alert_enrichment_gates_every_link_it_follows_to_a_fact():
    session = _AlertSession()
    AlertProcessor(neo4j_client=_AlertClient(session)).enrich_alert_read_only(
        {"alert_id": "a-1", "zone": "energy", "threat": {"indicator": "198.51.100.7", "type": "ip"}}
    )
    followed: Dict[str, Set[str]] = {}
    for statement, _params in session.calls:
        patterns = _patterns(statement)
        if not patterns:
            continue
        types = {t for _var, ts in patterns for t in ts}
        # The seen dates (SOURCED_FROM, the node's own source edges: no level of their own) and the alert's context
        # (Alert edges) list no fact. A link without a type is neither.
        if all(ts for _var, ts in patterns) and (types <= {"SOURCED_FROM"} or types <= {"TARGETS", "INVOLVES_USER"}):
            continue
        gated = _assert_every_link_is_gated(statement)
        for var, ts in patterns:
            if var in gated:
                followed.setdefault(var, set()).update(ts)
    flat = {var: sorted(ts) for var, ts in followed.items()}
    assert flat == {
        "_im": ["INDICATES"],
        "_ma": ["ATTRIBUTED_TO"],
        "_at": ["EMPLOYS_TECHNIQUE"],
        "r": ["EXPLOITS", "INDICATES"],
    }


# ---------------------------------------------------------------------------
# 5. GraphQL follows none of these links
# ---------------------------------------------------------------------------


_REPORT_FIELDS = {"threatReports", "vulnerabilityAdvisories", "threatReport", "vulnerabilityAdvisory"}


@pytest.mark.parametrize("field", sorted(set(_GRAPHQL_REQUESTS) - _REPORT_FIELDS))
def test_graphql_follows_no_link_that_carries_a_tlp(monkeypatch, field):
    """GraphQL serves nodes with their own ``tlp`` and lists open campaigns only (section 6). Its own statements
    follow only a CVE's CVSS sub-nodes, which carry no level; a traversal added later needs the gate of the REST
    routes and a line here. The statements of the report fields come from ``report_queries``, and a restricted
    report's link lists are null."""
    session = _Session()
    monkeypatch.setattr(graphql_api, "_client", _Client(session))
    for request in _GRAPHQL_REQUESTS[field]:
        result = graphql_api.schema.execute_sync(request)
        assert result.errors is None, result.errors
    assert len(session.calls) >= len(_GRAPHQL_REQUESTS[field])
    followed = {types for statement, _params in session.calls for _var, types in _patterns(statement)}
    allowed = {("HAS_CVSS_v40",), ("HAS_CVSS_v31",), ("HAS_CVSS_v30",), ("HAS_CVSS_v2",)}
    assert followed == (allowed if field == "cve" else set())


# ---------------------------------------------------------------------------
# 6. The node lists that read campaigns: /zone/{zone}, the natural-language /query, GraphQL campaigns
# ---------------------------------------------------------------------------

_OPEN_CAMPAIGN = f"(NOT n:Campaign OR {open_tlp('n')})"


def _reads_campaigns(statement: str) -> bool:
    """The statement reads ``Campaign`` nodes other than in the gate itself."""
    return "n:Campaign" in statement.replace(_OPEN_CAMPAIGN, "")


class _ZoneSession(_Session):
    def run(self, query, **params):
        self.calls.append((query, params))
        if "count(n) as total" in query:
            return _Result([{"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}])
        return _Result()


@pytest.mark.parametrize(
    "path",
    [
        "/zone/energy",
        "/indicators",
        "/vulnerabilities",
        "/export/wazuh/cdb?list=indicators",
        "/export/wazuh/cdb?list=cves",
    ],
)
def test_the_node_lists_follow_no_link(monkeypatch, path):
    session = _ZoneSession()
    assert _rest(monkeypatch, session).get(path).status_code == 200
    assert session.calls
    assert not [link for statement, _params in session.calls for link in _patterns(statement)]


@pytest.mark.parametrize("severity", ["", "?severity=high"])
def test_the_zone_route_lists_and_counts_a_campaign_only_when_its_own_tlp_is_open(monkeypatch, severity):
    """The list and the summary both read campaigns; each reads one only when its own level is open, so a restricted
    campaign is neither listed nor counted in ``summary``."""
    session = _ZoneSession()
    assert _rest(monkeypatch, session).get(f"/zone/energy{severity}").status_code == 200
    statements = [query for query, _params in session.calls]
    assert len(statements) == 2
    for statement in statements:
        assert _reads_campaigns(statement), "the premise of the test is wrong: the statement reads no campaign"
        assert _OPEN_CAMPAIGN in statement


@pytest.mark.parametrize(
    "text, zone", [("show campaigns", None), ("show campaigns", "energy"), ("finance threats", "finance")]
)
def test_the_natural_language_query_returns_a_campaign_only_when_its_own_tlp_is_open(text, zone):
    cypher = query_api._parse_natural_language(text, zone)
    assert _reads_campaigns(cypher)
    assert _OPEN_CAMPAIGN in cypher


@pytest.mark.parametrize(
    "text", ["critical cves", "apt actors", "malicious ip", "domain list", "hash list", "indicators"]
)
def test_the_other_natural_language_branches_read_no_campaign(text):
    # The node gate names the label too: a campaign without a level is open.
    assert "Campaign" not in query_api._parse_natural_language(text, "energy").replace(node_open("n"), "")


_KINDS = {
    "cves": "(n:Vulnerability OR n:CVE)",
    "actors": "MATCH (n:ThreatActor)",
    "indicators": "MATCH (n:Indicator)",
    "any": "n:Campaign",
}


@pytest.mark.parametrize(
    "text, kind, narrowed",
    [
        ("show vulnerabilities in energy", "cves", None),
        ("one vulnerability", "cves", None),
        ("CVEs with high severity", "cves", "['HIGH', 'CRITICAL']"),
        ("medium cves", "cves", "'MEDIUM'"),
        ("low cvss", "cves", "'LOW'"),
        ("cves of the last few slow weeks", "cves", None),  # "slow" is not "low"
        ("threat actors", "actors", None),
        ("what does APT29 do", "actors", None),
        ("apt-41 and apt 28", "actors", None),
        ("malicious IPs", "indicators", "['ipv4', 'ipv6']"),
        ("ipv6 addresses", "indicators", "['ipv4', 'ipv6']"),
        ("domains", "indicators", "'domain'"),
        ("file hashes", "indicators", "'hash'"),
        ("indicators", "indicators", None),
        # the forms and field names people write
        ("CVSSv3 above 9", "cves", None),
        ("cvss_score above 9", "cves", None),
        ("CVE2021-44228", "cves", None),
        ("cve_id with high_severity", "cves", "['HIGH', 'CRITICAL']"),
        ("Show the highest severity CVEs", "cves", "['HIGH', 'CRITICAL']"),
        ("CVEs with the lowest score", "cves", "'LOW'"),
        ("ThreatActors in energy", "actors", None),
        ("show threat_actors", "actors", None),
        ("APT_29 and apt29s", "actors", None),
        ("threat groups", "actors", None),
        ("aptgroups", "actors", None),
        ("actorname", "actors", None),
        ("ipaddresses", "indicators", "['ipv4', 'ipv6']"),
        ("ip_addresses", "indicators", "['ipv4', 'ipv6']"),
        ("all ipv4s", "indicators", "['ipv4', 'ipv6']"),
        ("malicious_ip", "indicators", "['ipv4', 'ipv6']"),
        ("subdomains", "indicators", "'domain'"),
        ("domain_names", "indicators", "'domain'"),
        ("file_hashes", "indicators", "'hash'"),
        ("sha256hashes", "indicators", "'hash'"),
        ("indicator_type url", "indicators", None),
        ("indicators_of_compromise", "indicators", None),
        # words that hold one of the words, and ask for none of the kinds
        ("a description of shipping and equipment", "any", None),
        ("captured adapters", "any", None),
        ("how operators adapt group policies", "any", None),
        ("risk factors and chapters", "any", None),
        ("thigh injuries of vulnerabilities", "cves", None),
        ("highlight the cves that follow", "cves", None),
        ("campaigns", "any", None),
    ],
)
def test_the_natural_language_query_reads_words_not_parts_of_others(text, kind, narrowed):
    """2026-12-25: the words were looked up inside other words ("description" asked for IP addresses), and
    "vulnerabilities" was none of them."""
    cypher = query_api._parse_natural_language(text)
    without_gate = cypher.replace(node_open("n"), "")
    assert [k for k, part in _KINDS.items() if part in without_gate] == [kind]
    assert ("indicator_type" in cypher or "severity" in cypher) is (narrowed is not None)
    assert narrowed is None or narrowed in cypher


@pytest.mark.parametrize(
    "query", ["{ campaigns { name } }", '{ campaigns(filter: {zone: "energy", limit: 500}) { name tlp } }']
)
def test_graphql_lists_a_campaign_only_when_its_own_tlp_is_open(monkeypatch, query):
    session = _Session()
    monkeypatch.setattr(graphql_api, "_client", _Client(session))
    result = graphql_api.schema.execute_sync(query)
    assert result.errors is None, result.errors
    ((statement, _params),) = session.calls
    assert "MATCH (n:Campaign)" in statement
    assert open_tlp("n") in statement
