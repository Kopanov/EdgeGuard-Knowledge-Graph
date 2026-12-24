"""What leaves of a link, from the MISP records to the answers, on a real Neo4j (2026-12-24, L6): the sync writes an
indicator two OTX pulses list, an open and an amber one, the settle compiles its links, and the STIX export, the REST
search and the alert enrichment are asked for it.

A technique both pulses state is an open link: the export and the search show it, with the open pulse alone as its
evidence. A technique only the amber pulse states is an amber link between two open nodes: the search does not name it,
and the STIX export marks it TLP:AMBER and names none of its records. The alert reads an indicator's malware: it names
the open pulse's, and not the amber pulse's, though both malware nodes are open.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import stix2  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402
from test_api_restricted_links_gate_neo4j import _api_modules  # noqa: E402
from test_link_records_writers_neo4j import _event, client, raw_driver  # noqa: E402, F401
from test_node_open_view_sync_neo4j import AMBER_PULSE, OPEN_PULSE, V, _fox, _otx, sync  # noqa: E402, F401
from test_record_retraction_neo4j import run  # noqa: E402, F401

from stix_exporter import StixExporter  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

BOTH, AMBER_ONLY = "T1566", "T1059"


@pytest.fixture
def graph(client, raw_driver, sync):  # noqa: F811
    with raw_driver.session() as session:
        session.run(
            "UNWIND [[$open, 'openfam'], [$amber, 'amberfam']] AS row "
            f"CREATE (r:ThreatReport:{LABEL} {{record_ref: row[0]}}) "
            f"CREATE (m:Malware:{LABEL} {{name: row[1], uuid: row[1], tlp: 'white', edgeguard_managed: true}}) "
            "CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m)",
            open=f"alienvault_otx:{OPEN_PULSE}",
            amber=f"alienvault_otx:{AMBER_PULSE}",
        ).consume()
    sync(
        (_event(81), [_fox(1)]),
        (_event(83), [_otx(3, OPEN_PULSE, "white", "openfam", "openactor", BOTH)]),
        (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "amberactor", AMBER_ONLY)]),
        reports=[(OPEN_PULSE, "white", BOTH), (AMBER_PULSE, "amber", BOTH), (AMBER_PULSE, "amber", AMBER_ONLY)],
    )
    with raw_driver.session() as session:
        rows = session.run(
            "MATCH (:Indicator {value: $v})-[r:USES_TECHNIQUE]->(t:Technique) "
            "RETURN t.mitre_id AS t, t.tlp AS node, r.tlp AS tlp, r.source_refs AS refs, r.restricted_refs AS held",
            v=V,
        ).data()
    held = [f"amber|alienvault_otx:{AMBER_PULSE}"]
    assert sorted(rows, key=lambda r: r["t"]) == [
        {"t": AMBER_ONLY, "node": "white", "tlp": "amber", "refs": [], "held": held},
        {"t": BOTH, "node": "white", "tlp": None, "refs": [f"alienvault_otx:{OPEN_PULSE}"], "held": held},
    ], "the graph is not what the rest of the test asks about"
    return client


def test_the_stix_export_marks_each_link_with_its_level_and_names_no_restricted_record(graph):
    bundle = StixExporter(graph).export_indicator(V)
    stix2.parse(json.dumps(bundle), allow_custom=True)
    technique = {
        o["id"]: ref["external_id"]
        for o in bundle["objects"]
        if o["type"] == "attack-pattern"
        for ref in o["external_references"]
        if ref["source_name"] == "mitre-attack"
    }
    links = {technique[o["target_ref"]]: o for o in bundle["objects"] if o.get("target_ref") in technique}
    assert set(links) == {BOTH, AMBER_ONLY}
    assert links[BOTH]["object_marking_refs"] == [stix2.TLP_WHITE.id]
    assert links[BOTH]["x_edgeguard_source_refs"] == [f"alienvault_otx:{OPEN_PULSE}"]
    assert [r["external_id"] for r in links[BOTH]["external_references"]] == [OPEN_PULSE]
    assert links[AMBER_ONLY]["object_marking_refs"] == [stix2.TLP_AMBER.id]
    lists = ("external_references", "x_edgeguard_match_type", "x_edgeguard_sources", "x_edgeguard_source_refs")
    lists += ("x_edgeguard_misp_event_ids",)
    assert links[BOTH]["x_edgeguard_sources"] == ["alienvault_otx"]
    assert not [name for name in lists if name in links[AMBER_ONLY]]
    for link in links.values():
        assert AMBER_PULSE not in json.dumps(link) and "restricted" not in json.dumps(link)


def test_the_rest_search_shows_the_open_link_only(graph, monkeypatch):
    from fastapi.testclient import TestClient

    query_api, _graphql_api = _api_modules()
    monkeypatch.setattr(query_api, "neo4j_client", graph)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    body = TestClient(query_api.app).post("/search/indicator", json={"value": V}).json()
    assert body["found"] is True
    rows = list(zip(body["related"], body["relationships"], strict=True))
    techniques = [n["mitre_id"] for n, r in rows if "Technique" in r["labels"]]
    assert techniques == [BOTH]
    others = [(n, r) for n, r in rows if "ThreatReport" not in r["labels"]]
    assert AMBER_PULSE not in json.dumps(others), "a report the caller's indicator is in has its own rule"
    assert "restricted" not in json.dumps(body)


def test_the_alert_enrichment_names_no_restricted_record(graph):
    from alert_processor import AlertProcessor

    answer = AlertProcessor(neo4j_client=graph).enrich_alert_read_only(
        {"alert_id": "it-l6", "zone": "finance", "threat": {"indicator": V, "type": "domain"}}
    )
    assert answer.query_metadata["indicator_found"] is True
    assert [m["name"] for m in answer.enrichment["known_malware"]] == ["openfam"]
    text = json.dumps(answer.enrichment, default=str)
    assert not [word for word in (AMBER_PULSE, AMBER_ONLY, "amberfam", "restricted") if word in text]


@pytest.mark.parametrize("open_type", ["USES_MALWARE", "ATTRIBUTED_TO"])
def test_the_object_of_two_links_depends_on_neither_depth_nor_limit(client, raw_driver, open_type):  # noqa: F811
    """An actor and a malware joined by an open and an amber link are one relationship object, the open link's. The
    export reads the two link types apart, each up to ``limit`` and one of them at depth 2 only."""
    with raw_driver.session() as session:
        session.run(
            f"CREATE (a:ThreatActor:{LABEL} {{name: 'zz actor', uuid: 'a'}}) "
            f"CREATE (m:Malware:{LABEL} {{name: 'mm family', uuid: 'm'}}) "
            f"CREATE (o1:Malware:{LABEL} {{name: 'aa first', uuid: 'o1'}}), (o2:Malware:{LABEL} {{name: 'aa second', uuid: 'o2'}}) "
            "CREATE (m)-[r1:ATTRIBUTED_TO]->(a) CREATE (a)-[r2:USES_MALWARE]->(m) "
            "FOREACH (n IN [a, m, o1, o2] | SET n.edgeguard_managed = true, n.tlp = 'white') "
            "FOREACH (r IN [r1, r2] | SET r.edgeguard_managed = true, r.updated_at = datetime('2026-12-20T00:00:00Z'), "
            "  r.tlp = 'amber', r.restricted_refs = ['amber|x:1'], r.confidence_score = 0.6) "
            "FOREACH (r IN [x IN [r1, r2] WHERE type(x) = $open] | SET r.tlp = null, r.restricted_refs = null, "
            "  r.sources = ['mitre_attck'], r.source_refs = ['mitre_attck:G0001'], r.confidence_score = 0.95) "
            # Another malware takes the one place of the open link's list.
            "FOREACH (_ IN CASE WHEN $open = 'USES_MALWARE' THEN [1] ELSE [] END | "
            "  CREATE (a)-[:USES_MALWARE {edgeguard_managed: true}]->(o1)) "
            "FOREACH (_ IN CASE WHEN $open = 'ATTRIBUTED_TO' THEN [1] ELSE [] END | "
            "  CREATE (o2)-[:ATTRIBUTED_TO {edgeguard_managed: true}]->(a))",
            open=open_type,
        ).consume()

    def the_object(**kw):
        objects = StixExporter(client).export_threat_actor("zz actor", **kw)["objects"]
        (malware,) = [o["id"] for o in objects if o.get("name") == "mm family"]
        (link,) = [o for o in objects if o["type"] == "relationship" and malware in (o["source_ref"], o["target_ref"])]
        return link

    whole = the_object(depth=2)
    assert whole["object_marking_refs"] == [stix2.TLP_WHITE.id]
    assert (whole["confidence"], whole["x_edgeguard_source_refs"]) == (95, ["mitre_attck:G0001"])
    assert the_object(depth=2, limit=1) == whole
    if open_type == "USES_MALWARE":  # else the malware is not in the list depth 1 reads
        assert the_object(depth=1) == whole
