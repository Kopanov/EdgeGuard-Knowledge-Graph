"""Feed-link levels on a real Neo4j (2026-11-29, build spec L1): the levels map, the stored level against the Python
rule, and the lists a derived link inherits.

A link keeps its open and its restricted assertions apart (``link_tlp``): ``sources``, ``source_refs`` and
``misp_event_ids`` name the open records only, a record that is not open goes to ``restricted_refs`` as
``"<level>|<ref>"`` with its events in ``restricted_event_ids``, a curated claim's level goes to ``claim_tlps``, and
``tlp`` is the least level among the link's assertions (null for white or clear, green kept). The report records
are written as the sync writes them (``merge_reports_batch``); the amber, amber+strict and red records are real
records rebuilt at that level (``tests/fixtures/link_tlp_amber_2026_11_29.json``, derived). The levels map is read
from the graph (``Neo4jClient.read_link_levels``). The link compiler's own writes are in
``tests/test_link_compiler_neo4j.py``. Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``.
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

from link_tlp_fixtures import (  # noqa: E402
    GREEN_OTX,
    WHITE_ICS,
    WHITE_OTX,
    assert_link_checks_pass,
    assert_split_invariants,
    derived_record,
    link_report,
    node_row,
    real_record,
    rel_props,
    store_links,
    write_report_nodes,
)
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

WHITE, _we, _wt = real_record(WHITE_OTX)
GREEN, _ge, _gt = real_record(GREEN_OTX)
ICS_WHITE, _ie, _it = real_record(WHITE_ICS)
AMBER, _ae, _at = derived_record("otx_amber")
AMBER2, _a2e, _a2t = derived_record("otx_amber_twin")
STRICT, _se, _st = derived_record("otx_amber_strict")
RED, _re, _rt = derived_record("otx_red")
ICS_AMBER, _iae, _iat = derived_record("ics_amber")
W, G, A, A2, S, R = (x["record_ref"] for x in (WHITE, GREEN, AMBER, AMBER2, STRICT, RED))
IW, IA = ICS_WHITE["record_ref"], ICS_AMBER["record_ref"]

FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'it.example', uuid: 'u-i', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware', uuid: 'u-m', tlp: 'white'}})
CREATE (:ThreatActor:{LABEL} {{name: 'itactor', uuid: 'u-a', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1566', uuid: 'u-t', tlp: 'white'}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'u-c', tlp: 'white'}})
CREATE (:Vulnerability:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'u-v', tlp: 'white'}})
CREATE (:Tool:{LABEL} {{mitre_id: 'S0002', name: 'ittool', uuid: 'u-tool', tlp: 'white'}})
CREATE (:Campaign:{LABEL} {{name: 'itcampaign', uuid: 'u-camp', tlp: 'white'}})
CREATE (:Sector:{LABEL} {{name: 'energy', uuid: '{compute_node_uuid("Sector", {"name": "energy"})}'}})
"""


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "cisa_ics", "misp", "mitre_attck", "threatfox", "coreideas", "misp_galaxy"):
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
        session.run(FIXTURE).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


@pytest.fixture
def reports(client, raw_driver):
    """The report nodes: white W, green G, amber A and A2, amber+strict S, red R (OTX) and a white and an amber
    CISA ICS advisory, each with report links to the indicator, the malware, the actor and the technique (the CVE
    for the advisories)."""
    write_report_nodes(
        client,
        raw_driver,
        "ThreatReport",
        [
            node_row(WHITE, _we, _wt),
            node_row(GREEN, _ge, _gt),
            node_row(AMBER, _ae, _at),
            node_row(AMBER2, _a2e, _a2t),
            node_row(STRICT, _se, _st),
            node_row(RED, _re, _rt),
        ],
        LABEL,
    )
    write_report_nodes(
        client,
        raw_driver,
        "VulnerabilityAdvisory",
        [node_row(ICS_WHITE, _ie, _it), node_row(ICS_AMBER, _iae, _iat)],
        LABEL,
    )
    for ref in (W, G, A, A2, S, R):
        link_report(raw_driver, ref, "REPORTS_INDICATOR", f"(x:Indicator:{LABEL} {{value: 'it.example'}})")
        link_report(raw_driver, ref, "REPORTS_MALWARE", f"(x:Malware:{LABEL} {{name: 'itmalware'}})")
        link_report(raw_driver, ref, "REPORTS_ACTOR", f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})")
        link_report(raw_driver, ref, "REPORTS_TECHNIQUE", f"(x:Technique:{LABEL} {{mitre_id: 'T1566'}})")
        link_report(raw_driver, ref, "REPORTS_CVE", f"(x:CVE:{LABEL} {{cve_id: 'CVE-2024-0001'}})")
    for ref in (IW, IA):
        link_report(raw_driver, ref, "ADVISES_ON_CVE", f"(x:CVE:{LABEL} {{cve_id: 'CVE-2024-0001'}})")
    levels = client.read_link_levels()
    return levels


# What states a campaign's technique link (``store_links``), a kind without a report join (``link_tlp.STATING_JOIN``).
def _camp_tech(ref, event, tlp, **extra):
    row = {
        "rel_type": "EMPLOYS_TECHNIQUE",
        "from_type": "Campaign",
        "from_key": {"name": "itcampaign"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1566"},
        "confidence": 0.6,
        "match_type": "otx_pulse",
        "source": "alienvault_otx",
        "source_refs": [ref],
        "misp_event_id": event,
        "tlp": tlp,
    }
    row.update(extra)
    return row


CAMP_TECH = f"(:Campaign:{LABEL} {{name: 'itcampaign'}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})"


def _one(raw_driver, pattern):
    props = rel_props(raw_driver, pattern)
    assert len(props) == 1, props
    assert_split_invariants(props[0])
    return props[0]


def test_the_levels_map_holds_the_report_nodes_above_white(reports):
    assert reports.levels == {G: "green", A: "amber", A2: "amber", S: "amber+strict", R: "red", IA: "amber"}
    assert reports.missing == {"alienvault_otx": [], "cisa_ics": []}
    assert reports.feeds_without_nodes == ()


# Every template of the batch writer, with one amber row (L1-T17, the sync part): the ref goes to the restricted list
# only, the open lists stay empty, the level is amber.
@pytest.mark.parametrize(
    "stated, level",
    [
        ([(W, "11", "white"), (A, "12", "amber"), (S, "14", "amber+strict")], None),
        ([(G, "13", "green"), (R, "15", "red")], "green"),
        ([(A, "12", "amber")], "amber"),
        ([(S, "14", "amber+strict"), (R, "15", "red")], "amber+strict"),
    ],
)
def test_the_rule_of_the_acceptance_check_gives_the_stored_level(raw_driver, reports, stated, level):
    # ``link_tlp.expected_level`` (the rule 18c applies) agrees with ``link_tlp.derive``, whose fields the link holds.
    store_links(raw_driver, [_camp_tech(ref, ev, lvl) for ref, ev, lvl in stated], reports.as_param(), LABEL)
    r = _one(raw_driver, CAMP_TECH)
    assert r.get("tlp") == level
    assert link_tlp.expected_level(r, reports.as_param(), [ref for ref, _ev, _lvl in stated]) == level
    assert_link_checks_pass(raw_driver, CAMP_TECH)  # 17z1, 17z2, 18a, 18b


def test_the_union_of_a_derived_link_runs_inside_periodic_iterate(raw_driver):
    # L1-T2: ``aggregated_prov_set`` runs inside ``apoc.periodic.iterate('outer', 'inner', ...)``, so it holds no
    # single quote.
    statement = "WITH $i AS i MATCH (m:Malware) MERGE (i)-[r:REFERS_TO]->(m) SET " + rp.aggregated_prov_set(
        "r", "(i)-[_z:INDICATES]->(m)", "_z", replace=True, restricted=True
    )
    assert "'" not in statement
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"CREATE (i:Indicator:{LABEL} {{value: 'it.example'}})-[:INDICATES {{sources: ['alienvault_otx'], "
            "source_refs: ['alienvault_otx:x'], misp_event_ids: ['1'], restricted_refs: ['amber|threatfox:1'], "
            f"restricted_event_ids: ['2']}}]->(:Malware:{LABEL} {{name: 'itmalware'}})"
        ).consume()
        result = session.run(
            "CALL apoc.periodic.iterate($outer, $inner, {batchSize: 10}) "
            "YIELD failedBatches, errorMessages RETURN failedBatches, errorMessages",
            outer=f"MATCH (i:Indicator:{LABEL}) RETURN i",
            inner=statement,
        ).single()
        assert (result["failedBatches"], result["errorMessages"]) == (0, {}), result
    (r,) = rel_props(raw_driver, f"(:Indicator:{LABEL})-[r:REFERS_TO]->(:Malware:{LABEL})")
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
    assert (r["source_refs"], r["restricted_refs"]) == (["alienvault_otx:x"], ["amber|threatfox:1"])


def test_a_derived_link_inherits_the_restricted_lists_apart(client, raw_driver, reports):
    # L1-2.8: ``aggregated_prov_set`` with ``restricted=True`` unites the restricted lists;
    # a ref restricted on one of the links leaves the open refs, and a feed left with no open ref leaves ``sources``.
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL}), (m:Malware:{LABEL}), (a:ThreatActor:{LABEL}) "
            "CREATE (i)-[:INDICATES {sources: ['alienvault_otx', 'threatfox'], source_refs: ['threatfox:1', $w, $a], "
            "misp_event_ids: ['1']}]->(m) "
            "CREATE (m)-[:ATTRIBUTED_TO {sources: [], source_refs: [], misp_event_ids: [], restricted_refs: [$ra], "
            "restricted_event_ids: ['2']}]->(a)",
            w=W,
            a=A,
            ra=f"amber|{A}",
        ).consume()
        path = "(i)-[_x:INDICATES]->(:Malware)-[_y:ATTRIBUTED_TO]->(a)"
        both = rp.aggregated_prov_set("r", path, ["_x", "_y"], replace=True, restricted=True)
        session.run(
            f"MATCH (i:Indicator:{LABEL})-[_x:INDICATES]->(m:Malware)-[_y:ATTRIBUTED_TO]->(a:ThreatActor) "
            f"MERGE (i)-[r:REFERS_TO]->(a) SET {both}"
        ).consume()
        aggregated = rp.aggregated_prov_set("r", "(m)-[_z:ATTRIBUTED_TO]->(a)", "_z", replace=True, restricted=True)
        session.run(
            f"MATCH (m:Malware:{LABEL})-[:ATTRIBUTED_TO]->(a:ThreatActor) MERGE (a)-[r:REFERS_TO]->(m) SET {aggregated}"
        ).consume()
    r = _one(raw_driver, f"(:Indicator:{LABEL})-[r:REFERS_TO]->(:ThreatActor:{LABEL})")
    assert r["source_refs"] == sorted(["threatfox:1", W]) and r["restricted_refs"] == [f"amber|{A}"]
    assert r["sources"] == ["alienvault_otx", "threatfox"]
    assert (r["misp_event_ids"], r["restricted_event_ids"]) == (["1"], ["2"])
    r = _one(raw_driver, f"(:ThreatActor:{LABEL})-[r:REFERS_TO]->(:Malware:{LABEL})")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == ([], [], [])
    assert (r["restricted_refs"], r["restricted_event_ids"]) == ([f"amber|{A}"], ["2"])


# The link compiler writes these kinds; the batch writer has no template for them and drops their rows.
