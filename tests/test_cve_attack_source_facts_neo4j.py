"""The CVE and ATT&CK source facts end to end on a real Neo4j, judged by acceptance group 17w (2026-11-28).

Real records go the way production takes them: NVD and KEV records of the 2026-11-07 fixtures through their
collectors and MISPWriter, the real attributes of the test MISP (NVD, KEV, CISA ICS, OTX and ATT&CK, read on
2026-11-28), the sync's ``parse_attribute`` and the batched CVE write or the MITRE merges, then
``build_relationships``' ``revoked_ids`` step. ``scripts/verify_fresh_baseline.py`` then runs its 17w statements on
this database (read transactions, as the script's Query API calls), so the Cypher, Neo4j's ``size`` and the verdicts
are checked together; a constructed defect then fails the check that judges it.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, refuses a
database that holds a node this suite did not write, and gives every node the writers create the label
``EdgeGuardIT``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from neo4j import READ_ACCESS  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import build_relationships as br  # noqa: E402
import neo4j_client  # noqa: E402
import node_view  # noqa: E402
from collectors import mitre_collector as mc  # noqa: E402
from collectors.cisa_collector import CISACollector  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from collectors.nvd_collector import NVDCollector  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

FIXTURES = TESTS / "fixtures"
SOURCE_TEXT = json.loads((FIXTURES / "cve_source_text_2026_11_07.json").read_text(encoding="utf-8"))
LARGEST = json.loads((FIXTURES / "nvd_cve_2023_44487_2026_11_07.json").read_text(encoding="utf-8"))
LIVE = json.loads((FIXTURES / "misp_cve_attack_attributes_2026_11_28.json").read_text(encoding="utf-8"))
ATTACK = json.loads((FIXTURES / "attack_source_text_objects_2026_11_07.json").read_text(encoding="utf-8"))
CHECKS = (
    "description_flags_consistent",
    "cve_cwe_names_follow_cwe",
    "cve_nvd_source_facts",
    "cve_kev_source_facts",
    "cve_kev_source_facts_only_on_kev",
    "cvss_scorer_attribution",
    "cvss_scorer_coverage",
    "attack_node_properties",
    "attack_url_on_mitre_nodes",
    "attack_platforms_and_domains_present",
    "attack_tool_aliases_present",
    "attack_revoked_ids_match_map",
    "cve_attack_values_within_caps",
)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def graph(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=sorted(neo4j_client.SOURCES)
        ).consume()
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    _write_records(client)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok  # the settle: the node's public fields
    _label_everything(raw_driver)
    yield client, raw_driver
    client.close()


def _label_everything(driver) -> None:
    """The database held only this suite's nodes when the module started (``open_test_database``): every node the
    writers created gets the suite's label, so the cleanup removes it."""
    with driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


def _cve_items() -> List[Dict[str, Any]]:
    writer, sync = MISPWriter.__new__(MISPWriter), MISPToNeo4jSync(neo4j_client=MagicMock())
    nvd = NVDCollector.__new__(NVDCollector)
    nvd.tag = nvd.source_name = "nvd"
    kev = CISACollector.__new__(CISACollector)
    kev.tag = "cisa_kev"
    items = []
    built = [
        (nvd._vulnerability_item(r), "601", "EdgeGuard-nvd-2026-11-07") for r in SOURCE_TEXT["nvd"] + LARGEST["nvd"]
    ]
    built += [(kev._kev_item(e), "602", "EdgeGuard-cisa_kev-2026-11-07") for e in SOURCE_TEXT["kev"]]
    for item, event_id, info in built:
        attribute = writer.create_vulnerability_attribute(dict(item))
        attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, event_id + item["cve_id"])), event_id=event_id)
        attribute["timestamp"] = "1"
        items.append(sync.parse_attribute(attribute, {"id": event_id, "info": info, "Tag": []}))
    # the real attributes, ICS before NVD (the drift case CVE-2026-64370 meets ICS's names first)
    rows = sorted(
        (r for r in LIVE["attributes"] if r["attribute"]["type"] == "vulnerability"),
        key=lambda r: r["source"] != "cisa_ics",
    )
    for row in rows:
        attribute = dict(row["attribute"])
        event = attribute.pop("Event")
        items.append(sync.parse_attribute(attribute, {"id": event["id"], "info": event["info"], "Tag": []}))
    return items


def _attack_items() -> List[Dict[str, Any]]:
    writer, sync = MISPWriter.__new__(MISPWriter), MISPToNeo4jSync(neo4j_client=MagicMock())
    collector = mc.MITRECollector(misp_writer=MagicMock())
    parsed = mc.MITRECollector._merge_domain_bundles(
        collector._parse_bundle(
            copy.deepcopy(ATTACK["enterprise"]), domain=mc.ATTACK_DOMAIN_ENTERPRISE, kill_chain_name="mitre-attack"
        ),
        collector._parse_bundle(
            copy.deepcopy(ATTACK["ics"]), domain=mc.ATTACK_DOMAIN_ICS, kill_chain_name=mc.ICS_KILL_CHAIN_NAME
        ),
    )
    builders = {
        "techniques": "create_technique_attribute",
        "tactics": "create_tactic_attribute",
        "actors": "create_actor_attribute",
        "malware": "create_malware_attribute",
        "tools": "create_tool_attribute",
    }
    items = []
    for key, builder in builders.items():
        for item in parsed[key]:
            attribute = getattr(writer, builder)(copy.deepcopy(item))
            if attribute is None:
                continue
            attribute.update(
                uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{key}:{item['name']}")), event_id="135", timestamp="1"
            )
            parsed_item = sync.parse_attribute(
                attribute, {"id": "135", "info": "EdgeGuard-mitre_attck-2026-11-08", "Tag": []}
            )
            if parsed_item:
                items.append(parsed_item)
    for row in LIVE["attributes"]:
        if row["source"] == "mitre_attck":
            attribute = dict(row["attribute"])
            attribute.pop("Event")
            items.append(
                sync.parse_attribute(attribute, {"id": "135", "info": "EdgeGuard-mitre_attck-2026-11-08", "Tag": []})
            )
    return items


def _write_records(client) -> None:
    items = _cve_items()
    results = client.merge_cves_batch([(i, i["tag"]) for i in items])
    assert results == [True] * len(items)
    merges = {
        "technique": "merge_technique",
        "tactic": "merge_tactic",
        "actor": "merge_actor",
        "malware": "merge_malware",
        "tool": "merge_tool",
    }
    for item in _attack_items():
        assert getattr(client, merges[item["type"]])(item, source_id=item["tag"]), item.get("name")
    # an OTX record of a MITRE malware leaves its ATT&CK facts; the revoked ids of the real map on MITRE's nodes
    record = {"a": str(uuid.uuid5(uuid.NAMESPACE_URL, "otx:Industroyer2")), "e": "136", "l": "white", "r": []}
    otx = {"name": "Industroyer2", "tag": "alienvault_otx", "source": ["alienvault_otx"], "records": [record]}
    assert client.merge_malware(otx, source_id="alienvault_otx")
    assert br._revoked_ids_step(client) == "ok"


def _script():
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_source_facts", REPO / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rows(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    with driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _judge(driver, monkeypatch, require: bool = False) -> Dict[str, Dict[str, Any]]:
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(driver, statement, params))
    checks = {}
    rep = vfb.Report()
    # the inventory's node count, as ``run_checks`` reads it (every node of this database is the suite's)
    (graph_nodes,) = [r["c"] for r in _rows(driver, "MATCH (n) RETURN count(n) AS c")]
    vfb._cve_attack_source_fact_checks(rep, require, graph_nodes)
    for c in rep.checks:
        checks[c["check"]] = c
    assert set(checks) == set(CHECKS)
    return checks


def test_a_graph_the_writers_built_passes_group_17w(graph, monkeypatch):
    _client, driver = graph
    checks = _judge(driver, monkeypatch, require=True)
    verdicts = {name: c["ok"] for name, c in checks.items()}
    assert verdicts == {
        **{name: True for name in CHECKS},
        "cve_nvd_source_facts": None,  # fewer than 100 analysed NVD CVEs in this graph
        # a warning here: of this graph's few techniques, T0829 has no platform (ATT&CK's None, dropped)
        "attack_platforms_and_domains_present": False,
    }, {n: checks[n]["detail"] for n, ok in verdicts.items() if ok is not True}
    shares = checks["attack_platforms_and_domains_present"]["detail"]["shares"]
    assert shares["groups_and_software_with_domains"] == 1.0 and shares["techniques_with_platforms"] < 1.0
    assert not checks["attack_platforms_and_domains_present"]["mandatory"]
    assert checks["description_flags_consistent"]["detail"]["nvd_cves_truncated"] >= 1
    assert checks["description_flags_consistent"]["detail"]["mitre_nodes_truncated"] >= 1
    assert checks["cve_cwe_names_follow_cwe"]["detail"]["cve_with_named_cwe"] >= 10
    assert checks["cve_kev_source_facts"]["detail"]["kev_cves"] >= 7
    assert checks["cvss_scorer_coverage"]["detail"]["nvd_with_scorer"] >= 5
    assert checks["attack_url_on_mitre_nodes"]["detail"]["judged_nodes"] >= 10
    assert checks["attack_revoked_ids_match_map"]["detail"]["judged_nodes"] >= 1


@pytest.mark.parametrize(
    "defect, check",
    [
        (
            "MATCH (c:CVE {cve_id: 'CVE-2026-64370'}) SET c.cwe_names = ['CWE-20: Improper Input Validation']",
            "cve_cwe_names_follow_cwe",
        ),
        ("MATCH (c:CVE {cve_id: 'CVE-1999-0524'}) SET c.cisa_notes = 'n'", "cve_kev_source_facts_only_on_kev"),
        ("MATCH (c:CVE {cve_id: 'CVE-2026-20127'}) REMOVE c.cisa_forensic_triage", "cve_kev_source_facts"),
        ("MATCH (c:CVE {cve_id: 'CVE-2024-3400'}) SET c.description_length = 3", "description_flags_consistent"),
        ("MATCH (c:CVE {cve_id: 'CVE-2024-3400'}) SET c.description_truncated = null", "description_flags_consistent"),
        # a cut text (truncated true) whose stated length is no longer above the stored text's: NVD's and MITRE's
        (
            "MATCH (c:CVE {cve_id: 'CVE-2022-46169'}) SET c.description_length = size(c.description)",
            "description_flags_consistent",
        ),
        (
            "MATCH (t:Technique {name: 'Supply Chain Compromise'}) SET t.description_length = size(t.description)",
            "description_flags_consistent",
        ),
        (
            "MATCH (c:CVE {cve_id: 'CVE-2014-6271'}) SET c.exploit_urls = c.exploit_urls[..3]",
            "cve_attack_values_within_caps",
        ),
        (
            "MATCH (c:CVE {cve_id: 'CVE-2014-6271'}) SET c.reference_urls = c.reference_urls + ['https://e.example/x']",
            "cve_attack_values_within_caps",
        ),
        ("MATCH (c:CVE {cve_id: 'CVE-2024-3400'}) SET c.platforms = ['Windows']", "attack_node_properties"),
        ("MATCH (t:Tool {mitre_id: 'S0039'}) SET t.attack_url = t.attack_url + '/'", "attack_url_on_mitre_nodes"),
        ("MATCH (t:Tool {mitre_id: 'S0039'}) REMOVE t.attack_url", "attack_url_on_mitre_nodes"),
        # a Tool's aliases beyond merge_tool's bounds: 51 items, an item of 201 characters
        (
            "MATCH (t:Tool {mitre_id: 'S0039'}) SET t.aliases = [x IN range(1, 51) | 'alias-' + toString(x)]",
            "cve_attack_values_within_caps",
        ),
        (
            "MATCH (t:Tool {mitre_id: 'S0039'}) "
            "SET t.aliases = coalesce(t.aliases, []) + [reduce(a = '', x IN range(1, 201) | a + 'a')]",
            "cve_attack_values_within_caps",
        ),
        ("MATCH (t:Technique {mitre_id: 'T1136'}) SET t.revoked_ids = ['T0001']", "attack_revoked_ids_match_map"),
        ("MATCH (c:CVE {cve_id: 'CVE-2024-3400'}) SET c.revoked_ids = ['T0001']", "attack_revoked_ids_match_map"),
        (
            "MATCH (:CVE {cve_id: 'CVE-2026-64370'})-[r:HAS_CVSS_v31]->(s) SET r.sources = ['cisa_ics'], s.scored_by = 'x'",
            "cvss_scorer_attribution",
        ),
    ],
)
def test_each_constructed_defect_fails_its_check(graph, monkeypatch, defect, check):
    _client, driver = graph
    with driver.session() as session:
        assert session.run(defect + " RETURN 1 AS done").single() is not None, "the defect names a node of the graph"
    checks = _judge(driver, monkeypatch, require=True)
    failed = {name for name, c in checks.items() if c["ok"] is False and c["mandatory"]}
    assert failed == {check}, {n: checks[n]["detail"] for n in failed}


@pytest.mark.parametrize(
    "node, check",
    [
        ("(n:Tool {mitre_id: 'S0039'})", "attack_url_on_mitre_nodes"),
        ("(n:CVE {cve_id: 'CVE-2026-20127'})", "cve_kev_source_facts"),
    ],
)
def test_a_node_whose_records_are_closed_lacks_no_fact(graph, monkeypatch, node, check):
    """2026-12-26: the compile takes the values of a node off when its records are closed, on purpose; these checks
    judge the nodes that hold them."""
    client, driver = graph
    with driver.session() as session:
        closed = session.run(
            f"MATCH {node}-[r:SOURCED_FROM]->() SET r.tlp = 'amber', "
            """r.record_tlps = [e IN r.record_tlps | replace(e, '"l":"white"', '"l":"amber"')] RETURN count(r) AS c"""
        ).single()["c"]
    assert closed
    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    (row,) = _rows(driver, f"MATCH {node} RETURN n.tlp AS tlp, n.attack_url AS url, n.cisa_vendor_project AS vendor")
    assert row == {"tlp": "amber", "url": None, "vendor": None}
    checks = _judge(driver, monkeypatch, require=True)
    assert checks[check]["ok"] is True, checks[check]["detail"]


def test_the_tool_aliases_bound_judges_tools_only(graph, monkeypatch):
    """An actor's alias list may grow past 50 through the alias merges (``combine``, the twin merge): 17w8 bounds a
    Tool's ``aliases`` only (constructed: 51 aliases on a MITRE group)."""
    _client, driver = graph
    with driver.session() as session:
        done = session.run(
            "MATCH (a:ThreatActor) WHERE 'mitre_attck' IN a.source WITH a LIMIT 1 "
            "SET a.aliases = [x IN range(1, 51) | 'alias-' + toString(x)] RETURN count(a) AS c"
        ).single()["c"]
    assert done == 1
    checks = _judge(driver, monkeypatch, require=True)
    assert checks["cve_attack_values_within_caps"]["ok"] is True, checks["cve_attack_values_within_caps"]["detail"]


def _legacy_edge(driver, tag: Optional[str] = None) -> None:
    """An NVD ``HAS_CVSS_v31`` edge with a scored sub-node as written before ``sources`` existed (the property
    removed); ``tag`` gives the sub-node another feed's tag."""
    with driver.session() as session:
        done = session.run(
            "MATCH (:CVE)-[r:HAS_CVSS_v31]->(s) WHERE r.sources = ['nvd'] AND s.tag = 'nvd' AND s.scored_by IS NOT NULL "
            "WITH r, s LIMIT 1 REMOVE r.sources SET s.tag = coalesce($tag, s.tag) RETURN count(r) AS c",
            tag=tag,
        ).single()["c"]
    assert done == 1, "the graph holds an NVD sub-node with a scorer"


def test_17w5_a_legacy_edge_counts_as_asserted_by_its_sub_nodes_tag(graph, monkeypatch):
    """A kept graph's edge without ``sources`` is NVD's when its sub-node's tag is (the writer's legacy rule): its
    scorer is NVD's; with another feed's tag the scorer is one NVD does not assert."""
    _client, driver = graph
    _legacy_edge(driver)
    check = _judge(driver, monkeypatch, require=True)["cvss_scorer_attribution"]
    assert check["ok"] is True and check["detail"]["scorer_without_nvd"] == 0, check["detail"]


def test_17w5_a_legacy_edge_of_another_feed_with_a_scorer_fails(graph, monkeypatch):
    _client, driver = graph
    _legacy_edge(driver, tag="cisa_ics")
    check = _judge(driver, monkeypatch, require=True)["cvss_scorer_attribution"]
    assert check["ok"] is False and check["detail"]["scorer_without_nvd"] == 1, check["detail"]


def test_lists_exactly_at_their_cap_are_not_flagged_truncated(graph):
    """The real exactly-at-cap rows of the test MISP: NVD's CVE-2026-64370 has 10 reference URLs, CVE-2026-6785 5
    advisory URLs; neither list was cut."""
    _client, driver = graph
    rows = {
        r["id"]: r
        for r in _rows(
            driver,
            "MATCH (c:CVE) WHERE c.cve_id IN ['CVE-2026-64370', 'CVE-2026-6785'] RETURN c.cve_id AS id, "
            "c.reference_urls AS reference_urls, c.reference_urls_truncated AS reference_urls_truncated, "
            "c.advisory_urls AS advisory_urls, c.advisory_urls_truncated AS advisory_urls_truncated",
        )
    }
    assert len(rows["CVE-2026-64370"]["reference_urls"]) == 10
    assert rows["CVE-2026-64370"]["reference_urls_truncated"] is False
    assert len(rows["CVE-2026-6785"]["advisory_urls"]) == 5
    assert rows["CVE-2026-6785"]["advisory_urls_truncated"] is False


@pytest.mark.parametrize("path", ["batch", "single"])
def test_a_legacy_nvd_copy_removes_a_stored_reference_urls_truncated(graph, path):
    """CVE-2014-6271's full NVD record stored the flag true; a copy written before 2026-11-07 (the collector's first
    10 URLs, no ``references``) cannot say whether NVD listed more, so its write removes the flag (it stored false
    through ``bool(None)``), on the batched and the single CVE write alike."""
    from test_cve_source_facts import TestSyncParse

    client, driver = graph
    query = (
        "MATCH (c:CVE {cve_id: 'CVE-2014-6271'}) RETURN c.reference_urls_truncated AS flag, c.reference_urls AS urls"
    )
    assert _rows(driver, query)[0]["flag"] is True
    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    attribute = TestSyncParse.legacy_nvd_attribute("CVE-2014-6271")
    item = sync.parse_attribute(attribute, {"id": "601", "info": "EdgeGuard-nvd-2026-11-07", "Tag": []})
    assert item["reference_urls_truncated"] is None
    if path == "batch":
        assert client.merge_cves_batch([(item, "nvd")]) == [True]
    else:
        assert client.merge_cve(item, "nvd") is True
    _label_everything(driver)
    (row,) = _rows(driver, query)
    assert row["flag"] is None and len(row["urls"]) == 10
