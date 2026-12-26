"""The acceptance script's own checks on a real Neo4j: each finds its defect, and only its defect.

``tests/test_verify_fresh_baseline.py`` gives ``run_checks`` fixed rows, so it judges the verdicts and not what the
statements count: a statement that counts the wrong nodes would report PASS on a bad graph. Here ``run_checks`` reads a
small correct graph, on which every check it runs passes. Then one defect is planted per check: that check must fail
with the planted count, and no other. The graph also holds what must not count as a defect: CVEs NVD has not analysed
yet, an actor another source named after a revoked ATT&CK group, an actor name with "and" in it, a restricted indicator,
a partner's link.

The groups of checks with live tests of their own (sector evidence, report nodes, link levels, source facts) are left
out of the run. Runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT`` and refuses a
database that holds any other node.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from neo4j import READ_ACCESS  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
OWN_LIVE_TESTS = (
    "_sector_evidence_checks",
    "_report_node_checks",
    "_link_level_checks",
    "_cve_attack_source_fact_checks",
    "_list_source_fact_checks",
)
# The index this check wants is a matter of the schema, which these tests leave alone.
SCHEMA_ONLY = {"vulnerability_schema"}

NODE = "edgeguard_managed: true, tlp: 'white', zone: ['global']"
MITRE = f"{NODE}, source: ['mitre_attck']"
FROM_MITRE = "SOURCED_FROM {source: 'mitre_attck', source_refs: [], misp_event_ids: ['1'], edgeguard_managed: true}"
CLAIM = "edgeguard_managed: true, sources: ['mitre_attck'], source_refs: [], misp_event_ids: ['1'], match_type: 'mitre_explicit'"

GRAPH = f"""
CREATE (:Source:{LABEL} {{source_id: 'nvd', edgeguard_managed: true}})
CREATE (otx:Source:{LABEL} {{source_id: 'alienvault_otx', edgeguard_managed: true}})
CREATE (mitre:Source:{LABEL} {{source_id: 'mitre_attck', edgeguard_managed: true}})
CREATE (energy:Sector:{LABEL} {{name: 'energy', edgeguard_managed: true}})
CREATE (:Sector:{LABEL} {{name: 'global', edgeguard_managed: true}})

CREATE (tactic:Tactic:{LABEL} {{{MITRE}, mitre_id: 'TA0011', shortname: 'command-and-control'}})
CREATE (web:Technique:{LABEL} {{{MITRE}, mitre_id: 'T1071', tactic_phases: ['command-and-control'],
        description: 'Adversaries may use application protocols.', description_source: 'mitre_attck'}})
CREATE (sub:Technique:{LABEL} {{{MITRE}, mitre_id: 'T1071.001'}})
CREATE (web)-[:{FROM_MITRE}]->(mitre)
CREATE (sub)-[:{FROM_MITRE}]->(mitre)
CREATE (web)-[:IN_TACTIC {{{CLAIM}}}]->(tactic)
CREATE (sub)-[:SUBTECHNIQUE_OF {{{CLAIM}}}]->(web)

CREATE (actor:ThreatActor:{LABEL} {{{MITRE}, name: 'apt29', uses_malware: ['WellMess'], uses_tools: ['S0002'],
        uses_techniques: ['T1071']}})
CREATE (actor)-[:{FROM_MITRE}]->(mitre)
CREATE (wellmess:Malware:{LABEL} {{{MITRE}, name: 'wellmess', mitre_id: 'S0514', uses_techniques: ['T1071']}})
CREATE (wellmess)-[:{FROM_MITRE}]->(mitre)
CREATE (:Malware:{LABEL} {{{MITRE}, name: 'cobalt strike', mitre_id: 'S0154'}})
CREATE (mimikatz:Tool:{LABEL} {{{MITRE}, name: 'mimikatz', mitre_id: 'S0002', uses_techniques: ['T1071']}})
CREATE (mimikatz)-[:{FROM_MITRE}]->(mitre)
CREATE (actor)-[:USES_MALWARE {{{CLAIM}}}]->(wellmess)
CREATE (actor)-[:USES_TOOL {{{CLAIM}}}]->(mimikatz)
CREATE (actor)-[:EMPLOYS_TECHNIQUE {{{CLAIM}}}]->(web)
CREATE (wellmess)-[:IMPLEMENTS_TECHNIQUE {{{CLAIM}}}]->(web)
CREATE (mimikatz)-[:IMPLEMENTS_TECHNIQUE {{{CLAIM}}}]->(web)

// no defects: another source's actor named after a revoked group, one name with "and" in it, software only OTX names
CREATE (:ThreatActor:{LABEL} {{{NODE}, name: 'unc2452', source: ['alienvault_otx']}})
CREATE (:ThreatActor:{LABEL} {{{NODE}, name: 'stealth mango and tangelo', source: ['alienvault_otx']}})
CREATE (:Malware:{LABEL} {{{NODE}, name: 'unlisted - s9998', source: ['alienvault_otx']}})

// two open indicators, one of an energy report, and a restricted one, which holds neither basis nor confidence
CREATE (i1:Indicator:Energy:{LABEL} {{indicator_type: 'domain', value: 'a.example.com', edgeguard_managed: true,
        tlp: 'green', zone: ['energy'], source: ['alienvault_otx'], active: true, aging_basis: 'reported',
        source_confidence: 0.5}})
CREATE (i1)-[:SOURCED_FROM {{source: 'alienvault_otx', source_refs: ['alienvault_otx:r1'], misp_event_ids: ['2'],
        zones: ['energy'], edgeguard_managed: true}}]->(otx)
CREATE (i1)-[:TARGETS {{edgeguard_managed: true, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:r1'],
        misp_event_ids: ['2'], match_type: 'zone'}}]->(energy)
CREATE (i2:Indicator:{LABEL} {{indicator_type: 'domain', value: 'b.example.com', edgeguard_managed: true, tlp: 'green',
        zone: ['global'], source: ['alienvault_otx'], active: true, aging_basis: 'reported', source_confidence: 0.5}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'c.example.com', edgeguard_managed: true, tlp: 'amber'}})
CREATE (i1)-[:SEEN_WITH]->(i2)
WITH count(*) AS created
UNWIND $attack_techniques AS id
CREATE (:Technique:{LABEL} {{{MITRE}, mitre_id: id}})
WITH count(*) AS techniques
UNWIND $attack_tools AS id
CREATE (:Tool:{LABEL} {{{MITRE}, mitre_id: id}})
"""

# 100 CVEs NVD analysed and 60 of the last days, which hold none of its lists yet. The first is described.
CVES = f"""
UNWIND range(1, 160) AS n
WITH n, n <= 100 AS analysed
CREATE (c:CVE:{LABEL} {{{NODE}, source: ['nvd'], cve_id: 'CVE-2026-' + toString(10000 + n),
        published: toString(datetime() - duration({{days: CASE WHEN analysed THEN 60 ELSE 5 END}})),
        severity: CASE WHEN analysed THEN 'HIGH' ELSE 'UNKNOWN' END}})
FOREACH (_ IN CASE WHEN n = 1 THEN [1] ELSE [] END | SET c.description = 'A flaw.', c.description_source = 'nvd')
FOREACH (_ IN CASE WHEN analysed THEN [1] ELSE [] END |
  SET c.cwe = ['CWE-79'], c.ref_tags = ['Patch'], c.cpe_type = ['a'], c.result_impacts = ['confidentiality'],
      c.cvss_score = 7.5, c.cvss_version = '3.1'
  CREATE (s:CVSSv31:{LABEL} {{cve_id: c.cve_id, base_score: 7.5, edgeguard_managed: true}})
  CREATE (c)-[:HAS_CVSS_v31 {{edgeguard_managed: true, sources: ['nvd'], misp_event_ids: ['3']}}]->(s)
  CREATE (s)-[:HAS_CVSS_v31 {{edgeguard_managed: true, sources: ['nvd'], misp_event_ids: ['3']}}]->(c))
"""

# Every writer gives the nodes it creates a uuid.
STAMP_UUIDS = f"MATCH (n:{LABEL}) WHERE n.uuid IS NULL SET n.uuid = randomUUID()"

LIST_KEYS = {
    "edges": (
        "sources",
        "source_refs",
        "misp_event_ids",
        "zones",
        "stated_zones",
        "stated_refs",
        "restricted_refs",
        "restricted_event_ids",
        "claim_tlps",
    ),
    "nodes": ("zone", "source"),
}

# Per check: the statement that plants its defect, and what the check's detail then says.
DEFECTS = {
    # two nodes of one label with one uuid; nodes of two labels may share one
    "node_uuids_are_unique": (
        "MATCH (a:Indicator {value: 'a.example.com'}), (b:Indicator {value: 'b.example.com'}), (m:Malware {name: 'wellmess'}) "
        "SET b.uuid = a.uuid, m.uuid = a.uuid",
        {"without_uuid": {}, "sharing_a_uuid": {"Indicator": 1}},
    ),
    # the marker under each property name that can hold it, on a link type no other check judges
    "no_cooccurrence_edges": (
        "MATCH (a:Indicator {value: 'a.example.com'}), (b:Indicator {value: 'b.example.com'}) "
        "CREATE (a)-[:RELATED_TO {match_type: 'misp_cooccurrence'}]->(b) "
        "CREATE (a)-[:RELATED_TO {source_id: 'misp_cooccurrence'}]->(b) "
        "CREATE (a)-[:RELATED_TO {source_ids: ['x', 'misp_cooccurrence']}]->(b)",
        {"c": 3},
    ),
    # each property just under its share, each by another number of CVEs
    "cve_resilmesh_properties_present": (
        "MATCH (c:CVE) WHERE c.cwe IS NOT NULL WITH c, toInteger(right(c.cve_id, 3)) AS n "
        "SET c.cwe = CASE WHEN n > 49 THEN null ELSE c.cwe END, "
        "c.result_impacts = CASE WHEN n > 48 THEN null ELSE c.result_impacts END, "
        "c.ref_tags = CASE WHEN n > 19 THEN null ELSE c.ref_tags END, "
        "c.cpe_type = CASE WHEN n > 18 THEN null ELSE c.cpe_type END",
        {"n": 100, "cwe": 49, "result_impacts": 48, "ref_tags": 19, "cpe_type": 18},
    ),
    "no_composite_actor_names": (
        "UNWIND ['apt28 and fancy bear', 'sandworm team & turla', 'apt28, turla'] AS name "
        f"CREATE (:ThreatActor:{LABEL} {{{NODE}, name: name, source: ['alienvault_otx']}})",
        {"c": 3, "one_name_with_a_separator": 1},
    ),
    # one node of every label the graph holds
    "tlp_on_every_node": (
        "UNWIND ['Indicator', 'CVE', 'Malware', 'ThreatActor', 'Technique', 'Tactic', 'Tool'] AS label "
        "CALL (label) { MATCH (n) WHERE label IN labels(n) AND n.tlp <> 'amber' RETURN n LIMIT 1 } REMOVE n.tlp",
        {"missing": 7},
    ),
    "no_revoked_attack_groups": (
        f"UNWIND ['MONSOON ', 'apt34'] AS name CREATE (:ThreatActor:{LABEL} {{{MITRE}, name: name}})",
        {"revoked_groups_from_mitre": 2, "revoked_names_other_sources": 1},
    ),
    "no_revoked_attack_software": (
        f"CREATE (:Malware:{LABEL} {{{MITRE}, name: 'darkmoon', mitre_id: 'S0209'}}) "
        f"CREATE (:Tool:{LABEL} {{{MITRE}, name: 'Darkmoon', mitre_id: 'S0209'}})",
        {"revoked_software": 2},
    ),
    # a second claim whose node exists: the link of the first claim does not stand for it
    "uses_malware_complete": (
        "MATCH (a:ThreatActor {name: 'apt29'}) SET a.uses_malware = ['WellMess', 'Cobalt Strike', 'Not in the graph']",
        {"claims": 3, "target_missing": 1, "edge_missing": 1},
    ),
    "uses_tool_complete": (
        "MATCH (a:ThreatActor {name: 'apt29'}) SET a.uses_tools = ['S0002', 'S0005', 'S9999']",
        {"claims": 3, "target_missing": 1, "edge_missing": 1},
    ),
    # one twin by its name, one by an alias of its own name
    "malware_attack_twins_folded": (
        "UNWIND [['cobalt strike - s0154', null], ['cs beacon', ['CS Beacon - S0154']]] AS twin "
        f"CREATE (:Malware:{LABEL} {{{NODE}, name: twin[0], aliases: twin[1], source: ['alienvault_otx']}})",
        {"foldable_remaining": 2, "without_target": 1},
    ),
    # one sub-node without its link to the CVE, one without the link from it
    "cvss_bidirectional": (
        "MATCH (:CVSSv31 {cve_id: 'CVE-2026-10001'})-[r:HAS_CVSS_v31]->(c:CVE) DELETE r "
        f"CREATE (:CVSSv30:{LABEL} {{cve_id: c.cve_id, base_score: 7.5, edgeguard_managed: true}})"
        "-[:HAS_CVSS_v30 {edgeguard_managed: true, sources: ['nvd'], misp_event_ids: ['3']}]->(c)",
        {
            "by_label": [
                {"label": "CVSSv2", "total": 0, "bidirectional": 0},
                {"label": "CVSSv30", "total": 1, "bidirectional": 0},
                {"label": "CVSSv31", "total": 100, "bidirectional": 99},
                {"label": "CVSSv40", "total": 0, "bidirectional": 0},
            ]
        },
    ),
    # every list property once as plain text, each on a link or node of its own
    "provenance_lists_are_lists": (
        "MATCH (a:Indicator {value: 'a.example.com'}), (b:Indicator {value: 'b.example.com'}) "
        f"FOREACH (key IN {list(LIST_KEYS['edges'])} | CREATE (a)-[r:SEEN_WITH {{key: key}}]->(b)) "
        f"FOREACH (key IN {list(LIST_KEYS['nodes'])} | CREATE (:Asset:{LABEL} {{key: key}})) "
        "WITH count(*) AS created MATCH (n) WHERE n.key IS NOT NULL SET n[n.key] = 'energy' "
        "WITH count(*) AS nodes MATCH ()-[r:SEEN_WITH]->() WHERE r.key IS NOT NULL SET r[r.key] = 'energy'",
        {"edges": len(LIST_KEYS["edges"]), "nodes": len(LIST_KEYS["nodes"])},
    ),
    "descriptions_name_their_source": (
        "MATCH (n) WHERE n.mitre_id = 'T1071' OR n.cve_id = 'CVE-2026-10001' REMOVE n.description_source",
        {"described": 2, "without_source": 2},
    ),
    "indicators_have_aging_basis": (
        "MATCH (a:Indicator {value: 'a.example.com'}), (b:Indicator {value: 'b.example.com'}) "
        "REMOVE a.aging_basis, b.source_confidence",
        {"indicators": 2, "without_aging_basis": 1, "without_source_confidence": 1},
    ),
}


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_acceptance_checks", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def judged(raw_driver, vfb, monkeypatch):
    """The checks of ``run_checks`` by name, on the correct graph after the given statement."""

    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode=READ_ACCESS) as session:
            return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])

    monkeypatch.setattr(vfb, "_post", post)
    for group in OWN_LIVE_TESTS:
        monkeypatch.setattr(vfb, group, lambda *_a, **_kw: None)
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            GRAPH, attack_techniques=list(vfb._MANGLED_TECHNIQUES), attack_tools=list(vfb._MANGLED_TOOLS)
        ).consume()
        session.run(CVES).consume()
        session.run(STAMP_UUIDS).consume()

    def run(planted: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        if planted:
            with raw_driver.session() as session:
                counters = session.run(planted).consume().counters
            assert counters.contains_updates, "the defect was not planted"
            with raw_driver.session() as session:
                session.run(STAMP_UUIDS).consume()
        return {c["check"]: c for c in vfb.run_checks(False, False).checks}

    return run


def _failed(checks: Dict[str, Dict[str, Any]]) -> List[str]:
    return [name for name, c in checks.items() if c["mandatory"] and c["ok"] is False and name not in SCHEMA_ONLY]


def test_the_correct_graph_passes_every_check(judged):
    """No check reports a defect the graph does not have, and each check below really judges something."""
    checks = judged()
    assert _failed(checks) == []
    assert {name: checks[name]["ok"] for name in DEFECTS} == dict.fromkeys(DEFECTS, True)
    # informational: the nodes linked to each sector, the "no sector" marker left out
    coverage = checks["sector_coverage"]
    assert coverage["ok"] is None and [(r["sector"], r["nodes"]) for r in coverage["detail"]] == [("energy", 1)]


@pytest.mark.parametrize("check", list(DEFECTS))
def test_a_planted_defect_fails_its_check_and_no_other(judged, check):
    planted, counted = DEFECTS[check]
    checks = judged(planted)
    assert _failed(checks) == [check]
    detail = checks[check]["detail"]
    assert {key: detail[key] for key in counted} == counted
