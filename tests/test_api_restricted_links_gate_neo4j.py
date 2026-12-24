"""Restricted links and campaigns stay out of the API answers, on a real Neo4j (2026-11-29).

A link the sync writes from feed records or curated claims carries the least level of its assertions in ``r.tlp``
(none when one is white or clear), the campaign links built on links the most restrictive level of those links, and a
report's own links the report's TLP; the links the relationship build derives set no level of their own yet. A link
counts in an answer only when it is open (``campaign_evidence.open_tlp``: no ``tlp``, or white, clear or green,
compared without case), and a campaign only when its own ``tlp`` is open. A restricted link (amber, amber+strict,
red) or campaign is neither listed nor counted in four places: the REST actor summary, the
``/graph/explore`` views, ``/search/indicator`` and the alert enrichment. A report's own link stays in
``/search/indicator``: the report projection shows a restricted report with ids, dates and counts only. The node lists
that read campaigns (``/zone/{zone}``, the natural-language ``/query``, the GraphQL ``campaigns`` list) list and count
a campaign only when its own ``tlp`` is open.

The fixture puts an open link next to each restricted one: open, white and green techniques beside amber,
amber+strict and RED ones (a technique an open partner edge also joins stays listed), a green and an amber
``USES_MALWARE``, an open and an amber ``ATTRIBUTED_TO``, an open and a white campaign beside an amber campaign
(amber ``RUNS`` and ``PART_OF_CAMPAIGN``), an amber campaign behind open links and an open campaign behind red links,
an open and an amber ``INDICATES`` (the amber one leads on to an actor through an open ``ATTRIBUTED_TO``), an open and
a red ``EXPLOITS``, an amber report that lists the indicator, and an amber ``IN_TACTIC`` beside the open one (as the
link compiler writes one from an amber ATT&CK record; the actors view must neither draw nor count it). Every campaign is in the zone ``energy``.

The acceptance checks 17z1, 17z2, 18a and 18b run on their own fixtures in ``tests/test_link_tlp_settler_neo4j.py``.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only
nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")


def _api_modules():
    """``query_api`` and ``graphql_api`` refuse to import as production without an API key; the CI job sets no
    ``EDGEGUARD_ENV``."""
    previous = os.environ.get("EDGEGUARD_ENV")
    os.environ["EDGEGUARD_ENV"] = "dev"
    try:
        import graphql_api
        import query_api
    finally:
        if previous is None:
            os.environ.pop("EDGEGUARD_ENV", None)
        else:
            os.environ["EDGEGUARD_ENV"] = previous
    return query_api, graphql_api


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


# The writers' shapes: (Malware)-[:ATTRIBUTED_TO]->(ThreatActor), (ThreatActor)-[:USES_MALWARE]->(Malware),
# (ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)-[:IN_TACTIC]->(Tactic), (ThreatActor)-[:RUNS]->(Campaign),
# (Indicator)-[:INDICATES]->(Malware), (Indicator)-[:EXPLOITS]->(CVE), (Indicator)-[:PART_OF_CAMPAIGN]->(Campaign),
# (ThreatReport)-[:REPORTS_INDICATOR]->(Indicator). A curated claim's level is on the link (``r.tlp``), a campaign's
# on the node and on its campaign links.
API_FIXTURE = f"""
CREATE (a:ThreatActor:{LABEL} {{name: 'gate actor', uuid: 'g-a', edgeguard_managed: true, aliases: ['Gate Actor'],
        zone: ['energy']}})
CREATE (h:ThreatActor:{LABEL} {{name: 'hidden actor', uuid: 'g-h', edgeguard_managed: true}})
CREATE (mo:Malware:{LABEL} {{name: 'open malware', uuid: 'g-mo', edgeguard_managed: true}})
CREATE (ma:Malware:{LABEL} {{name: 'amber attributed', uuid: 'g-ma', edgeguard_managed: true}})
CREATE (ug:Malware:{LABEL} {{name: 'used green', uuid: 'g-ug', edgeguard_managed: true}})
CREATE (ua:Malware:{LABEL} {{name: 'used amber', uuid: 'g-ua', edgeguard_managed: true}})
CREATE (mx:Malware:{LABEL} {{name: 'amber indicated', uuid: 'g-mx', edgeguard_managed: true}})
CREATE (ta:Tactic:{LABEL} {{mitre_id: 'TA0001', name: 'Initial Access', uuid: 'g-ta', edgeguard_managed: true}})
CREATE (ta2:Tactic:{LABEL} {{mitre_id: 'TA0002', name: 'Execution', uuid: 'g-ta2', edgeguard_managed: true}})
CREATE (i:Indicator:{LABEL} {{indicator_type: 'domain', value: 'gate.example', uuid: 'g-i', edgeguard_managed: true,
        zone: ['energy'], active: true, source: ['alienvault_otx']}})
CREATE (cvo:CVE:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'g-cvo', edgeguard_managed: true, cvss_score: 7.5,
        severity: 'HIGH'}})
CREATE (cva:CVE:{LABEL} {{cve_id: 'CVE-2024-0002', uuid: 'g-cva', edgeguard_managed: true, cvss_score: 9.8,
        severity: 'CRITICAL'}})
CREATE (co:Campaign:{LABEL} {{name: 'gate actor campaign', uuid: 'g-co', edgeguard_managed: true, zone: ['energy']}})
CREATE (cw:Campaign:{LABEL} {{name: 'gate actor white campaign', uuid: 'g-cw', edgeguard_managed: true, tlp: 'white',
        zone: ['energy']}})
CREATE (cam:Campaign:{LABEL} {{name: 'gate actor amber campaign', uuid: 'g-cam', edgeguard_managed: true,
        tlp: 'amber', zone: ['energy'], actor_name: 'gate actor', malware_count: 7, indicator_count: 42}})
CREATE (cn:Campaign:{LABEL} {{name: 'gate actor amber node campaign', uuid: 'g-cn', edgeguard_managed: true,
        tlp: 'AMBER', zone: ['energy']}})
CREATE (cr:Campaign:{LABEL} {{name: 'gate actor red link campaign', uuid: 'g-cr', edgeguard_managed: true,
        zone: ['energy']}})
CREATE (ia:ThreatActor:{LABEL} {{name: 'indicated actor', uuid: 'g-ia', edgeguard_managed: true}})
CREATE (rep:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:aaaaaaaaaaaaaaaaaaaaaaaa',
        record_id: 'aaaaaaaaaaaaaaaaaaaaaaaa', uuid: '11111111-1111-4111-8111-111111111111', edgeguard_managed: true,
        source: ['alienvault_otx'], tlp: 'amber', title: 'restricted pulse title', indicator_count: 1,
        published: datetime('2026-11-20T00:00:00Z'), first_imported_at: datetime(), last_updated: datetime()}})
// OTX gives the indicator by a white and an amber record, ThreatFox by a white one that cites an amber report, and
// Feodo Tracker by an amber one.
CREATE (so:Source:{LABEL} {{source_id: 'alienvault_otx', name: 'OTX', uuid: 'g-so', edgeguard_managed: true}})
CREATE (st:Source:{LABEL} {{source_id: 'threatfox', name: 'ThreatFox', uuid: 'g-st', edgeguard_managed: true}})
CREATE (sf:Source:{LABEL} {{source_id: 'feodo_tracker', name: 'Feodo', uuid: 'g-sf', edgeguard_managed: true}})
CREATE (i)-[:SOURCED_FROM {{tlp: 'amber'}}]->(so)
CREATE (i)-[:SOURCED_FROM {{tlp: 'white', source_refs: ['alienvault_otx:aaaaaaaaaaaaaaaaaaaaaaaa']}}]->(st)
CREATE (i)-[:SOURCED_FROM {{tlp: 'amber'}}]->(sf)
CREATE (mo)-[:ATTRIBUTED_TO {{sources: ['alienvault_otx'], match_type: 'otx_pulse'}}]->(a)
CREATE (ma)-[:ATTRIBUTED_TO {{sources: ['coreideas'], match_type: 'coreideas_curated', tlp: 'amber'}}]->(a)
CREATE (ma)-[:ATTRIBUTED_TO {{sources: ['coreideas'], match_type: 'coreideas_curated', tlp: 'amber'}}]->(h)
CREATE (a)-[:USES_MALWARE {{sources: ['coreideas'], match_type: 'coreideas_curated', tlp: 'green'}}]->(ug)
CREATE (a)-[:USES_MALWARE {{sources: ['coreideas'], match_type: 'coreideas_curated', tlp: 'amber'}}]->(ua)
CREATE (mx)-[:ATTRIBUTED_TO {{sources: ['alienvault_otx'], match_type: 'otx_pulse'}}]->(ia)
WITH a, h, mo, ma, mx, ta, ta2, i, cvo, cva, co, cw, cam, cn, cr, rep
UNWIND [['T1001', null], ['T1002', 'amber'], ['T1003', 'amber'], ['T1004', 'white'], ['T1005', 'amber+strict'],
        ['T1006', 'RED'], ['T1007', 'green']] AS row
CREATE (t:Technique:{LABEL} {{mitre_id: row[0], name: 'technique ' + row[0], uuid: 'g-' + row[0],
        edgeguard_managed: true}})
CREATE (a)-[e:EMPLOYS_TECHNIQUE {{sources: ['coreideas'], match_type: 'coreideas_curated'}}]->(t)
SET e.tlp = row[1]
CREATE (t)-[:IN_TACTIC {{match_type: 'kill_chain_phase'}}]->(ta)
WITH a, mo, ma, mx, ta2, i, cvo, cva, co, cw, cam, cn, cr, rep, collect(t) AS techniques
// T1003: a partner's open edge beside EdgeGuard's amber one keeps the technique listed.
WITH a, mo, ma, mx, i, cvo, cva, co, cw, cam, cn, cr, rep, [t IN techniques WHERE t.mitre_id = 'T1003'][0] AS t3,
     ta2, [t IN techniques WHERE t.mitre_id = 'T1001'][0] AS t1
CREATE (a)-[:EMPLOYS_TECHNIQUE]->(t3)
// T1001 also IN_TACTIC TA0002, by an amber link: the actors view neither draws nor counts that tactic.
CREATE (t1)-[:IN_TACTIC {{match_type: 'kill_chain_phase', tlp: 'amber'}}]->(ta2)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping'}}]->(co)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping', tlp: 'white'}}]->(cw)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping', tlp: 'amber'}}]->(cam)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping'}}]->(cn)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping', tlp: 'red'}}]->(cr)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping'}}]->(co)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping', tlp: 'white'}}]->(cw)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping', tlp: 'amber'}}]->(cam)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping'}}]->(cn)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping', tlp: 'red'}}]->(cr)
CREATE (i)-[:INDICATES {{sources: ['alienvault_otx'], match_type: 'otx_pulse'}}]->(mo)
CREATE (i)-[:INDICATES {{sources: ['alienvault_otx'], match_type: 'otx_pulse'}}]->(ma)
CREATE (i)-[:INDICATES {{sources: ['alienvault_otx'], match_type: 'otx_pulse', tlp: 'amber'}}]->(mx)
CREATE (i)-[:EXPLOITS {{sources: ['alienvault_otx'], match_type: 'cve_tag'}}]->(cvo)
CREATE (i)-[:EXPLOITS {{sources: ['alienvault_otx'], match_type: 'cve_tag', tlp: 'red'}}]->(cva)
CREATE (rep)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: 'source_report', tlp: 'amber',
        source_refs: ['alienvault_otx:aaaaaaaaaaaaaaaaaaaaaaaa']}}]->(i)
"""

OPEN_TECHNIQUES = ["T1001", "T1003", "T1004", "T1007"]
RESTRICTED_TECHNIQUES = ["T1002", "T1005", "T1006"]
OPEN_CAMPAIGNS = ["gate actor campaign", "gate actor white campaign"]
RESTRICTED_CAMPAIGNS = ["gate actor amber campaign", "gate actor amber node campaign", "gate actor red link campaign"]
# The node lists judge a campaign by its own ``tlp`` alone: the campaign behind red links carries none, so it is listed.
OPEN_CAMPAIGN_NODES = ["gate actor campaign", "gate actor red link campaign", "gate actor white campaign"]
RESTRICTED_CAMPAIGN_NODES = ["gate actor amber campaign", "gate actor amber node campaign"]


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(API_FIXTURE).consume()
        # The fixture is not vacuous: without the gate every restricted item is one hop away.
        counts = session.run(
            f"MATCH (a:ThreatActor:{LABEL} {{name: 'gate actor'}}) "
            "RETURN COUNT { (a)-[:EMPLOYS_TECHNIQUE]->() } AS techniques, COUNT { (a)-[:RUNS]->() } AS runs, "
            "COUNT { (a)-[:USES_MALWARE]->() } AS used, COUNT { (a)<-[:ATTRIBUTED_TO]-() } AS attributed"
        ).single()
        assert dict(counts) == {"techniques": 8, "runs": 5, "used": 2, "attributed": 2}
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


@pytest.fixture
def rest(client, monkeypatch):
    from fastapi.testclient import TestClient

    query_api, _graphql_api = _api_modules()
    monkeypatch.setattr(query_api, "neo4j_client", client)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    return TestClient(query_api.app)


# ---------------------------------------------------------------------------
# 1. The REST actor summary
# ---------------------------------------------------------------------------


def test_the_actor_summary_neither_lists_nor_counts_a_restricted_link_or_campaign(rest):
    body = rest.get("/actors/gate%20actor/summary").json()
    assert (body["malware"], body["malware_total"]) == (["open malware"], 1)
    assert (body["malware_used"], body["malware_used_total"]) == (["used green"], 1)
    assert sorted(t["mitre_id"] for t in body["techniques"]) == OPEN_TECHNIQUES
    assert body["technique_total"] == len(OPEN_TECHNIQUES)
    assert sorted(body["campaigns"]) == OPEN_CAMPAIGNS
    assert body["campaign_total"] == len(OPEN_CAMPAIGNS)


def test_an_actor_that_only_a_restricted_link_reaches_shows_none_of_it(rest):
    """``hidden actor`` is attributed one malware, by an amber claim: the summary lists and counts nothing."""
    body = rest.get("/actors/hidden%20actor/summary").json()
    assert (body["malware"], body["malware_total"]) == ([], 0)


# ---------------------------------------------------------------------------
# 2. /graph/explore
# ---------------------------------------------------------------------------


def _edges(data):
    return {(e["data"]["source"], e["data"]["target"], e["data"]["type"]) for e in data["edges"]}


def test_the_actors_view_draws_open_technique_links_only(rest):
    data = rest.get("/graph/explore?view=actors&limit=500").json()
    drawn = sorted(t.split(":", 1)[1] for (s, t, kind) in _edges(data) if kind == "EMPLOYS_TECHNIQUE")
    assert drawn == OPEN_TECHNIQUES
    nodes = {n["data"]["id"] for n in data["nodes"]}
    assert not {f"technique:{t}" for t in RESTRICTED_TECHNIQUES} & nodes
    # The amber IN_TACTIC from T1001 to Execution is neither drawn nor named on the technique.
    assert "tactic:Execution" not in nodes and "tactic:Initial Access" in nodes
    t1001 = next(n["data"] for n in data["nodes"] if n["data"]["id"] == "technique:T1001")
    assert t1001["tactics"] == ["Initial Access"]
    assert data["stats"] == {"nodes": len(data["nodes"]), "edges": len(data["edges"])}
    # One actor, four techniques, one tactic: 6 nodes; 4 technique edges and 4 tactic edges.
    assert data["stats"] == {"nodes": 6, "edges": 8}


def test_the_attacks_view_draws_open_indicates_links_only(rest):
    data = rest.get("/graph/explore?view=attacks&limit=500").json()
    malware = sorted(t for (s, t, kind) in _edges(data) if kind == "INDICATES")
    assert malware == ["malware:amber attributed", "malware:open malware"]


# ---------------------------------------------------------------------------
# 3. /search/indicator
# ---------------------------------------------------------------------------


def test_the_indicator_search_leaves_out_restricted_links_and_campaigns(rest):
    body = rest.post("/search/indicator", json={"value": "gate.example"}).json()
    assert body["found"] is True
    rows = list(zip(body["related"], body["relationships"], strict=True))
    campaigns = sorted(n["name"] for n, r in rows if "Campaign" in r["labels"])
    assert campaigns == OPEN_CAMPAIGNS
    malware = sorted(n["name"] for n, r in rows if "Malware" in r["labels"])
    assert malware == ["amber attributed", "open malware"]
    cves = [n["cve_id"] for n, r in rows if "CVE" in r["labels"]]
    assert cves == ["CVE-2024-0001"]
    names = {n.get("name") for n, _r in rows}
    assert not set(RESTRICTED_CAMPAIGNS) & names and "amber indicated" not in names


def test_the_indicator_search_names_a_source_only_by_an_open_record(rest):
    body = rest.post("/search/indicator", json={"value": "gate.example"}).json()
    rows = zip(body["related"], body["relationships"], strict=True)
    assert [n["source_id"] for n, r in rows if "Source" in r["labels"]] == ["alienvault_otx"]


def test_the_indicator_search_keeps_a_restricted_reports_own_link_through_the_projection(rest, monkeypatch):
    """A report's own link is not gated by its TLP: the restricted report stays a neighbour of the indicator the
    caller holds, with ids, dates and counts only (the report projection)."""
    monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
    body = rest.post("/search/indicator", json={"value": "gate.example"}).json()
    reports = [
        (n, r) for n, r in zip(body["related"], body["relationships"], strict=True) if "ThreatReport" in r["labels"]
    ]
    assert len(reports) == 1
    node, rel = reports[0]
    assert rel["relationship_type"] == "REPORTS_INDICATOR" and rel["direction"] == "incoming"
    assert node["text_withheld"] is True and "title" not in node and node["tlp"] == "amber"


# ---------------------------------------------------------------------------
# 4. The alert enrichment
# ---------------------------------------------------------------------------


def test_the_alert_enrichment_neither_lists_nor_counts_a_restricted_link(client):
    from alert_processor import AlertProcessor

    answer = AlertProcessor(neo4j_client=client).enrich_alert_read_only(
        {"alert_id": "it-gate", "zone": "energy", "threat": {"indicator": "gate.example", "type": "domain"}}
    )
    enrichment, meta = answer.enrichment, answer.query_metadata
    assert meta["indicator_found"] is True
    assert sorted(m["name"] for m in enrichment["known_malware"]) == ["amber attributed", "open malware"]
    assert [a["name"] for a in enrichment["threat_actors"]] == ["gate actor"]
    assert sorted(t["mitre_id"] for t in enrichment["techniques"]) == OPEN_TECHNIQUES
    assert meta["techniques_found"] == len(OPEN_TECHNIQUES)
    assert [c["cve_id"] for c in enrichment["cves"]] == ["CVE-2024-0001"]
    assert meta["cves_found"] == 1


# ---------------------------------------------------------------------------
# 5. The node lists that read campaigns: /zone/{zone}, the natural-language /query, GraphQL campaigns
# ---------------------------------------------------------------------------


def _campaign_names(nodes):
    return sorted(n["name"] for n in nodes if "campaign" in (n.get("name") or ""))


def test_the_zone_route_neither_lists_nor_counts_a_restricted_campaign(rest):
    body = rest.get("/zone/energy?limit=100").json()
    assert _campaign_names(body["threats"]) == OPEN_CAMPAIGN_NODES
    assert not [n for n in body["threats"] if n.get("malware_count") is not None]
    # The actor, the indicator and the three open campaigns; the two amber campaigns are not counted.
    assert body["total"] == len(body["threats"]) == 5
    assert body["summary"]["total"] == 5


@pytest.mark.parametrize("zone", ["energy", None])
def test_the_natural_language_query_returns_no_restricted_campaign(rest, zone):
    payload = {"query": "show campaigns", "limit": 100, **({"zone": zone} if zone else {})}
    body = rest.post("/query", json=payload).json()
    assert _campaign_names(body["results"]) == OPEN_CAMPAIGN_NODES
    assert body["total"] == len(body["results"])
    assert not set(RESTRICTED_CAMPAIGN_NODES) & {n.get("name") for n in body["results"]}


@pytest.mark.parametrize("node_filter", ["{limit: 500}", '{zone: "energy", limit: 500}'])
def test_graphql_lists_a_campaign_only_when_its_own_tlp_is_open(client, monkeypatch, node_filter):
    _query_api, graphql_api = _api_modules()
    monkeypatch.setattr(graphql_api, "_client", client)
    result = graphql_api.schema.execute_sync(f"{{ campaigns(filter: {node_filter}) {{ name tlp }} }}")
    assert result.errors is None, result.errors
    assert _campaign_names(result.data["campaigns"]) == OPEN_CAMPAIGN_NODES
