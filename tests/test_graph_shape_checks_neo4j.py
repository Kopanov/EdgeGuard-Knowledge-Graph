"""The graph-shape statements of the acceptance script on a real Neo4j with APOC (2026-11-02).

``src/graph_shape_checks.py`` judges each family of links the writers build against the claims stored on the
nodes, and the CVE score coverage. The unit tests pin the statements' text and judge the verdicts on rows; only
a database shows what the counters count, and a counter that always returns 0 passes every graph. This module
runs every statement on a small graph with stored nodes and edges and asserts each counter exactly:

* a Technique with and without its ``IN_TACTIC``, an ATT&CK for ICS Technique next to a Tactic of the same
  short name in the other domain, a Technique whose Tactic does not exist, sub-techniques; a Technique, an actor, a
  malware and a tool without an ATT&CK record, whose claims are not judged;
* MITRE actors, malware and tools with ``uses_techniques`` claims with and without their ``mitre_explicit``
  link (one only labelled ``otx_pulse``), a revoked id translated through the committed revoked-id map to a
  successor that exists, a claim whose Technique does not exist, MITRE nodes without a claim;
* indicators with ``attack_ids`` with and without their ``USES_TECHNIQUE``, stated by a report their OTX record cites or
  by none;
* zoned nodes with their Sector link, with a link of the wrong type, without one, with a sector no record gave,
  with ``global`` only;
* NVD CVEs with and without a CVSS sub-node of each version, REJECTED ones (``status`` as a list and as a
  single value), CVEs only another feed delivered and CVEs EdgeGuard did not create.

Then the link compiler (``IN_TACTIC``, ``SUBTECHNIQUE_OF``, the technique links and the links to the sectors) build the
links from the claims: every statement passes on what they wrote, and on a graph without a technique link the links the
statements miss are the ones the writers build. Last, the acceptance script itself (``run_checks``) runs on the graph,
its statements sent to this database, and reports these counters and the sizes of the sets its own statements judge.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes
only nodes labelled ``EdgeGuardIT`` (every node a writer MERGEs exists beforehand with the label), refuses any
other node.
"""

from __future__ import annotations

import importlib.util
import os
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

import attack_software_names  # noqa: E402
import graph_shape_checks as gsc  # noqa: E402
import link_compiler  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import neo4j_client  # noqa: E402
from attack_revoked import technique_successors  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"

# A revoked technique id of the committed map whose successor the graph holds.
REVOKED_ID, SUCCESSOR_ID = "T1086", "T1059.001"

# The graph. ``source`` stays a list on every node with a mitre_explicit link (the script's check 2 reads it
# with ``IN``); a single value is used where the statements read it through ``as_list``.
FIXTURE = f"""
CREATE (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}})
CREATE (nvd:Source:{LABEL} {{source_id: 'nvd'}})
CREATE (tf:Source:{LABEL} {{source_id: 'threatfox'}})
CREATE (mitre:Source:{LABEL} {{source_id: 'mitre_attck'}})
CREATE (energy:Sector:{LABEL} {{name: 'energy'}})
CREATE (finance:Sector:{LABEL} {{name: 'finance'}})
CREATE (health:Sector:{LABEL} {{name: 'healthcare'}})
CREATE (:Sector:{LABEL} {{name: 'global'}})

CREATE (exe:Tactic:{LABEL} {{mitre_id: 'TA0002', shortname: 'execution', attack_domain: 'enterprise'}})
CREATE (:Tactic:{LABEL} {{mitre_id: 'TA0003', shortname: 'persistence', attack_domain: 'enterprise'}})
CREATE (iexe:Tactic:{LABEL} {{mitre_id: 'TA0104', shortname: 'execution', attack_domain: 'ics'}})

// two phases whose Tactics exist, one linked
CREATE (t1059:Technique:{LABEL} {{mitre_id: 'T1059', attack_domain: 'enterprise',
        tactic_phases: ['execution', 'persistence']}})
CREATE (t1059)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
CREATE (t1059)-[:IN_TACTIC {{edgeguard_managed: true}}]->(exe)
// ICS: its Tactic is the ICS 'execution', not the Enterprise one (also linked, across domains)
CREATE (t0807:Technique:{LABEL} {{mitre_id: 'T0807', attack_domain: 'ics', tactic_phases: ['Execution']}})
CREATE (t0807)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
CREATE (t0807)-[:IN_TACTIC {{edgeguard_managed: true}}]->(iexe)
CREATE (t0807)-[:IN_TACTIC {{edgeguard_managed: true}}]->(exe)
// a phase without a Tactic in the graph (no attack_domain: Enterprise)
CREATE (t1001:Technique:{LABEL} {{mitre_id: 'T1001', tactic_phases: ['command-and-control']}})
CREATE (t1001)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
// its ATT&CK record is gone, its phase is not: the link compiler states no link for it, and none is demanded
CREATE (lost:Technique:{LABEL} {{mitre_id: 'T1003', tactic_phases: ['execution']}})
CREATE (lost)-[:SOURCED_FROM {{source: 'alienvault_otx', edgeguard_managed: true}}]->(otx)
CREATE (ps:Technique:{LABEL} {{mitre_id: '{SUCCESSOR_ID}'}})
CREATE (t1486:Technique:{LABEL} {{mitre_id: 'T1486'}})
CREATE (t1055:Technique:{LABEL} {{mitre_id: 'T1055'}})

// T1486 linked only as otx_pulse; T9998 not in the graph; the revoked id linked to its successor
CREATE (a1:ThreatActor:{LABEL} {{name: 'apt-one', source: ['mitre_attck'], zone: ['global'],
        uses_techniques: ['T1059', 'T1486', '{REVOKED_ID}', 'T9998']}})
CREATE (a1)-[:EMPLOYS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(t1059)
CREATE (a1)-[:EMPLOYS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(ps)
CREATE (a1)-[:EMPLOYS_TECHNIQUE {{match_type: 'otx_pulse', edgeguard_managed: true}}]->(t1486)
CREATE (a1)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
// a single claim stored as a single value
CREATE (a2:ThreatActor:{LABEL} {{name: 'apt-two', source: ['mitre_attck'], zone: ['finance'],
        uses_techniques: 'T1055'}})
CREATE (a2)-[:EMPLOYS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(t1055)
CREATE (a2)-[:SOURCED_FROM {{source: 'mitre_attck', zones: ['finance'], edgeguard_managed: true}}]->(mitre)
CREATE (a2)-[:TARGETS {{edgeguard_managed: true}}]->(finance)
// not from MITRE: no claim needed; its mitre_explicit link is the defect check 2 counts
CREATE (a3:ThreatActor:{LABEL} {{name: 'otx-actor', source: ['alienvault_otx']}})
CREATE (a3)-[:EMPLOYS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(t1055)
// from MITRE without a claim (``source`` a single value)
CREATE (:ThreatActor:{LABEL} {{name: 'apt-four', source: 'mitre_attck'}})
// no ATT&CK record, another feed's only: not judged
CREATE (a5:ThreatActor:{LABEL} {{name: 'apt-five', source: ['alienvault_otx'], uses_techniques: ['T1055', 'T9998']}})
CREATE (a5)-[:SOURCED_FROM {{source: 'alienvault_otx', edgeguard_managed: true}}]->(otx)

CREATE (m1:Malware:{LABEL} {{name: 'malware-one', source: ['mitre_attck'], zone: 'energy',
        uses_techniques: ['T1486', 'T1055']}})
CREATE (m1)-[:IMPLEMENTS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(t1486)
CREATE (m1)-[:SOURCED_FROM {{source: 'mitre_attck', zones: ['energy'], edgeguard_managed: true}}]->(mitre)
CREATE (:Malware:{LABEL} {{name: 'malware-two', source: ['threatfox']}})
CREATE (m3:Malware:{LABEL} {{name: 'malware-three', source: ['mitre_attck', 'alienvault_otx'],
        uses_techniques: ['{REVOKED_ID}']}})
CREATE (m3)-[:IMPLEMENTS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(ps)
CREATE (m3)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
// no ATT&CK record, another feed's only: not judged
CREATE (m4:Malware:{LABEL} {{name: 'malware-four', source: ['alienvault_otx'], uses_techniques: ['T1055', 'T9998']}})
CREATE (m4)-[:SOURCED_FROM {{source: 'alienvault_otx', edgeguard_managed: true}}]->(otx)
CREATE (tool1:Tool:{LABEL} {{name: 'tool-one', source: ['mitre_attck'], uses_techniques: ['T1059']}})
CREATE (tool1)-[:IMPLEMENTS_TECHNIQUE {{match_type: 'mitre_explicit', edgeguard_managed: true}}]->(t1059)
CREATE (tool1)-[:SOURCED_FROM {{source: 'mitre_attck', edgeguard_managed: true}}]->(mitre)
CREATE (:Tool:{LABEL} {{name: 'tool-two', source: ['mitre_attck']}})
// no ATT&CK record, another feed's only: not judged
CREATE (tool3:Tool:{LABEL} {{name: 'tool-three', source: ['alienvault_otx'], uses_techniques: ['T1055', 'T9998']}})
CREATE (tool3)-[:SOURCED_FROM {{source: 'alienvault_otx', edgeguard_managed: true}}]->(otx)

// OTX: T1486 without its link, T9997 not in the graph; energy linked, finance only by AFFECTS (wrong type)
CREATE (i1:Indicator:{LABEL} {{value: '203.0.113.10', source: ['alienvault_otx'], zone: ['energy', 'finance'],
        attack_ids: ['T1059', 'T1486', 'T9997']}})
CREATE (i1)-[:USES_TECHNIQUE {{edgeguard_managed: true}}]->(t1059)
CREATE (i1)-[:SOURCED_FROM {{source: 'alienvault_otx', zones: ['energy', 'finance'], edgeguard_managed: true,
        source_refs: ['alienvault_otx:r1']}}]->(otx)
CREATE (r1:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:r1', tlp: 'white', edgeguard_managed: true}})
CREATE (r1)-[:REPORTS_TECHNIQUE {{edgeguard_managed: true}}]->(t1059)
CREATE (r1)-[:REPORTS_TECHNIQUE {{edgeguard_managed: true}}]->(t1486)
CREATE (i1)-[:TARGETS {{edgeguard_managed: true}}]->(energy)
CREATE (i1)-[:AFFECTS {{edgeguard_managed: true}}]->(finance)
// no record of its feeds gave its finance zone: that sector is not judged (check 10j reports it)
CREATE (i2:Indicator:{LABEL} {{value: 'bad.example', source: ['threatfox'], zone: ['finance'], attack_ids: 'T1055'}})
CREATE (i2)-[:USES_TECHNIQUE {{edgeguard_managed: true}}]->(t1055)
CREATE (i2)-[:SOURCED_FROM {{source: 'threatfox', zones: ['global'], edgeguard_managed: true}}]->(tf)
CREATE (i2)-[:SOURCED_FROM {{source: 'alienvault_otx', zones: ['global'], edgeguard_managed: true,
        source_refs: ['alienvault_otx:r2']}}]->(otx)
CREATE (r2:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:r2', tlp: 'white', edgeguard_managed: true}})
CREATE (r2)-[:REPORTS_TECHNIQUE {{edgeguard_managed: true}}]->(t1055)
CREATE (i3:Indicator:{LABEL} {{value: '198.51.100.7', source: ['threatfox']}})
// the report its record cites does not state its claim, whatever another one or a partner's link of the report says
CREATE (i4:Indicator:{LABEL} {{value: '198.51.100.8', source: ['alienvault_otx'], attack_ids: ['T1055']}})
CREATE (i4)-[:SOURCED_FROM {{source: 'alienvault_otx', edgeguard_managed: true, source_refs: ['alienvault_otx:r5']}}]->(otx)
CREATE (r5:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:r5', tlp: 'white', edgeguard_managed: true}})
CREATE (r5)-[:REPORTS_TECHNIQUE]->(t1055)
// a partner's relationship type: not EdgeGuard's
CREATE (i3)-[:ON]->(tf)

// linked by a partner's AFFECTS (no ownership marker); EdgeGuard did not create the CVE
CREATE (cz:CVE:{LABEL} {{cve_id: 'CVE-2026-0001', source: ['nvd'], zone: ['healthcare']}})
CREATE (cz)-[:SOURCED_FROM {{source: 'nvd', zones: ['healthcare'], edgeguard_managed: true}}]->(nvd)
CREATE (cz)-[:AFFECTS]->(health)
"""

# 60 scored NVD CVEs (each CVSS version, ``source`` and ``status`` as a list, a single value or absent), 45
# unscored ones, 10 REJECTED (5 as a list, 5 as a single value), 10 scored CVEs only CISA KEV delivered and 3
# scored NVD CVEs EdgeGuard did not create.
CVES = f"""
UNWIND range(1, 60) AS i
CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-1' + right('000' + toString(i), 3), edgeguard_managed: true,
        source: CASE WHEN i <= 5 THEN 'nvd' ELSE ['nvd', 'cisa_kev'] END,
        status: CASE i % 3 WHEN 0 THEN null WHEN 1 THEN ['Analyzed'] ELSE 'Modified' END}})
FOREACH (_ IN CASE WHEN i % 4 = 0 THEN [1] ELSE [] END | CREATE (c)-[:HAS_CVSS_v2]->(:CVSSv2:{LABEL}))
FOREACH (_ IN CASE WHEN i % 4 = 1 THEN [1] ELSE [] END | CREATE (c)-[:HAS_CVSS_v30]->(:CVSSv30:{LABEL}))
FOREACH (_ IN CASE WHEN i % 4 = 2 THEN [1] ELSE [] END | CREATE (c)-[:HAS_CVSS_v31]->(:CVSSv31:{LABEL}))
FOREACH (_ IN CASE WHEN i % 4 = 3 THEN [1] ELSE [] END | CREATE (c)-[:HAS_CVSS_v40]->(:CVSSv40:{LABEL}))
WITH count(*) AS scored
UNWIND range(1, 45) AS i
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-2' + right('000' + toString(i), 3), edgeguard_managed: true,
        source: ['nvd'], status: ['Awaiting Analysis']}})
WITH count(*) AS unscored
UNWIND range(1, 10) AS i
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-3' + right('000' + toString(i), 3), edgeguard_managed: true,
        source: ['nvd'], status: CASE WHEN i <= 5 THEN ['REJECTED'] ELSE 'Rejected' END}})
WITH count(*) AS rejected
UNWIND range(1, 10) AS i
CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-4' + right('000' + toString(i), 3), edgeguard_managed: true,
        source: ['cisa_kev']}})-[:HAS_CVSS_v31]->(:CVSSv31:{LABEL})
WITH count(*) AS kev
UNWIND range(1, 3) AS i
CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-5' + right('000' + toString(i), 3), source: ['nvd']}})
        -[:HAS_CVSS_v31]->(:CVSSv31:{LABEL})
"""

# What each statement returns on that graph (``examples`` sorted).
IN_TACTIC_ROW = {
    "techniques": 7,
    "with_phases": 4,
    "without_attack_record": 1,  # T1003
    "claims_with_target": 3,  # T1059: execution, persistence; T0807: the ICS execution only
    "edge_missing": 1,  # T1059 -> persistence
    "tactic_missing": 1,  # T1001
    "missing_phases": ["enterprise|command-and-control"],
    "closed_tactics": [],
    "closed_techniques": 0,
    "attack_techniques": 3,  # T1059, T0807, T1001
    "examples": ["T1001", "T1059"],
}
EMPLOYS_ROW = {
    "claims": 7,
    "claiming_actors": 3,
    "target_missing": 1,  # apt-one's T9998
    "claims_with_target": 4,
    "edge_missing": 1,  # T1486, linked as otx_pulse only
    "examples": ["apt-one -> T1486"],
    "with_partner_link": 0,
    "without_attack_record": 2,  # apt-five
    "mitre_nodes": 3,  # apt-one, apt-two, apt-four
}
IMPLEMENTS_ROWS = {
    "Malware": {
        "claims": 5,
        "claiming_malware": 3,
        "target_missing": 0,
        "claims_with_target": 3,
        "edge_missing": 1,
        "examples": ["malware-one -> T1055"],
        "with_partner_link": 0,
        "without_attack_record": 2,  # malware-four
        "mitre_nodes": 2,
    },
    "Tool": {
        "claims": 3,
        "claiming_tools": 2,
        "target_missing": 0,
        "claims_with_target": 1,
        "edge_missing": 0,
        "examples": [],
        "with_partner_link": 0,
        "without_attack_record": 2,  # tool-three
        "mitre_nodes": 2,
    },
}
USES_ROW = {
    "claims": 5,
    "claiming_indicators": 3,
    "target_missing": 1,  # T9997
    "claims_with_target": 3,
    "edge_missing": 1,
    "examples": ["203.0.113.10 -> T1486"],
    "with_partner_link": 0,
    "not_stated_by_a_report": 1,  # 198.51.100.8
}
SECTOR_ROW = {
    "zoned_nodes": 4,  # 203.0.113.10, CVE-2026-0001, malware-one, apt-two
    "node_sectors": 5,
    "sector_link_missing": 2,
    "examples": ["Indicator 203.0.113.10 -> finance", "Malware malware-one -> energy"],
}
# The claims ATT&CK's records state, by node label, with their kind; the indicators' are the OTX reports' (K12).
COMPILED_CLAIMS = {
    label: (rel_type, label, "Technique")
    for label, _claims, rel_type, match_type in gsc.TECHNIQUE_CLAIM_LINKS
    if match_type
}
# The row of each, and its node without an ATT&CK record.
COMPILED_ROWS = {
    "ThreatActor": (EMPLOYS_ROW, "apt-five"),
    "Malware": (IMPLEMENTS_ROWS["Malware"], "malware-four"),
    "Tool": (IMPLEMENTS_ROWS["Tool"], "tool-three"),
}
COVERAGE_ROW = {"nvd_cves_not_rejected": 105, "nvd_cves_with_cvss": 60}


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def graph(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(FIXTURE)
        session.run(CVES)
    yield raw_driver
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _write(driver, statement: str, **params) -> None:
    with driver.session() as session:
        session.run(statement, **params)


def _rows(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """The statement's rows, read in a read transaction (the acceptance script sends ``accessMode: Read``)."""
    with driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _row(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _rows(driver, statement, params)
    assert len(rows) == 1, rows
    row = rows[0]
    if "examples" in row:
        row["examples"] = sorted(row["examples"])
    return row


def _technique_rows(driver, revoked: Dict[str, str]) -> Dict[str, Dict[str, Any]]:
    params = gsc.technique_params(revoked)
    return {
        "ThreatActor": _row(driver, gsc.EMPLOYS_TECHNIQUE_COMPLETE_QUERY, params),
        **{label: _row(driver, st, params) for label, st in gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES.items()},
        "Indicator": _row(driver, gsc.USES_TECHNIQUE_COMPLETE_QUERY, params),
    }


def _all_rows(driver) -> Dict[str, Dict[str, Any]]:
    return {
        "in_tactic": _row(driver, gsc.IN_TACTIC_COMPLETE_QUERY),
        **_technique_rows(driver, technique_successors()),
        "sector": _row(driver, gsc.SECTOR_LINKS_COMPLETE_QUERY, gsc.sector_params()),
        "coverage": _row(driver, gsc.CVE_CVSS_COVERAGE_QUERY),
    }


def _verdicts(rows: Dict[str, Dict[str, Any]]) -> Dict[str, Optional[bool]]:
    return {
        "in_tactic": gsc.in_tactic_verdict(rows["in_tactic"]),
        "ThreatActor": gsc.technique_claims_verdict(rows["ThreatActor"]),
        "Malware": gsc.technique_claims_verdict(rows["Malware"]),
        "Tool": gsc.technique_claims_verdict(rows["Tool"]),
        "implements": gsc.combined_verdict(
            (gsc.technique_claims_verdict(rows["Malware"]), gsc.technique_claims_verdict(rows["Tool"]))
        ),
        "Indicator": gsc.technique_claims_verdict(rows["Indicator"]),
        "sector": gsc.sector_links_verdict(rows["sector"]),
        "coverage": gsc.cvss_coverage_verdict(rows["coverage"]),
    }


def test_the_revoked_id_of_the_fixture_is_in_the_committed_map():
    assert technique_successors()[REVOKED_ID] == SUCCESSOR_ID


def test_each_statement_counts_what_the_graph_holds(graph):
    rows = _all_rows(graph)

    assert rows["in_tactic"] == IN_TACTIC_ROW
    assert rows["ThreatActor"] == EMPLOYS_ROW
    assert rows["Malware"] == IMPLEMENTS_ROWS["Malware"]
    assert rows["Tool"] == IMPLEMENTS_ROWS["Tool"]
    assert rows["Indicator"] == USES_ROW
    assert rows["sector"] == SECTOR_ROW
    assert rows["coverage"] == COVERAGE_ROW
    assert _verdicts(rows) == {
        "in_tactic": False,
        "ThreatActor": False,
        "Malware": False,
        "Tool": True,
        "implements": False,
        "Indicator": False,
        "sector": False,
        "coverage": True,  # 60 of 105
    }


def test_the_revoked_id_counts_as_its_successor_only_through_the_map(graph):
    """Without the map (it could not be read) the revoked id names no Technique: a missing target, never a
    missing link."""
    rows = _technique_rows(graph, {})
    assert rows["ThreatActor"] == dict(EMPLOYS_ROW, target_missing=2, claims_with_target=3)
    assert rows["Malware"] == dict(IMPLEMENTS_ROWS["Malware"], target_missing=1, claims_with_target=2)
    # the successor exists without a link from the claiming node: the translated claim is a missing link
    _write(graph, "MATCH (:Malware {name: 'malware-three'})-[r:IMPLEMENTS_TECHNIQUE]->() DELETE r")
    malware = _technique_rows(graph, technique_successors())["Malware"]
    assert (malware["edge_missing"], sorted(malware["examples"])) == (
        2,
        ["malware-one -> T1055", f"malware-three -> {SUCCESSOR_ID}"],
    )


def test_each_counter_follows_its_defect(graph):
    """One change at a time: the counters move by exactly what changed."""
    _write(
        graph,
        "MATCH (t:Technique {mitre_id: 'T1059'}), (tc:Tactic {shortname: 'persistence'}) CREATE (t)-[:IN_TACTIC]->(tc)",
    )
    assert _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY) == dict(IN_TACTIC_ROW, edge_missing=0, examples=["T1001"])
    _write(graph, f"CREATE (:Tactic:{LABEL} {{shortname: 'Command-And-Control', attack_domain: 'enterprise'}})")
    in_tactic = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    found = dict(IN_TACTIC_ROW, claims_with_target=4, tactic_missing=0, missing_phases=[])
    assert in_tactic == dict(found, edge_missing=1, examples=["T1001"])
    assert gsc.in_tactic_verdict(in_tactic) is False  # the Tactic exists now, its link does not

    # the otx_pulse link labelled mitre_explicit, as the link compiler labels a pair ATT&CK's list states
    _write(
        graph,
        "MATCH (:ThreatActor {name: 'apt-one'})-[r:EMPLOYS_TECHNIQUE {match_type: 'otx_pulse'}]->() "
        "SET r.match_type = 'mitre_explicit'",
    )
    employs = _technique_rows(graph, technique_successors())["ThreatActor"]
    assert employs == dict(EMPLOYS_ROW, edge_missing=0, examples=[])
    assert gsc.technique_claims_verdict(employs) is True

    # a link of another type to the right Sector is no link; the right type is
    _write(
        graph,
        "MATCH (i:Indicator {value: '203.0.113.10'}), (s:Sector {name: 'finance'}) CREATE (i)-[:TARGETS]->(s)",
    )
    assert _row(graph, gsc.SECTOR_LINKS_COMPLETE_QUERY, gsc.sector_params()) == dict(
        SECTOR_ROW, sector_link_missing=1, examples=["Malware malware-one -> energy"]
    )


def _run_writers(driver) -> None:
    """The writers of every link the statements judge, on the whole graph: the link compiler for
    ``IN_TACTIC``, ``SUBTECHNIQUE_OF``, each kind of technique claims and the sectors."""
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    try:
        sectors = (link_kinds.K17, link_kinds.K18, link_kinds.K19, link_kinds.K22, link_kinds.K21)
        for kind in (link_kinds.K1, link_kinds.K2, *COMPILED_CLAIMS.values(), link_kinds.K12, *sectors):
            compiled = link_compiler.compile_kind(
                client, link_compiler.get_kind(kind), {"link_levels": client.read_link_levels()}
            )
            assert compiled.ok, (kind, compiled)
    finally:
        client.close()


def test_the_writers_links_pass_every_statement(graph):
    """The writers on the claims: every link a statement looks for is one the writer builds, so a graph the writers
    completed passes every statement. The pair the fixture links as ``otx_pulse`` only is among them: ATT&CK's list
    states it, so the compiler gives the stored link its label."""
    _write(graph, f"CREATE (:Tactic:{LABEL} {{shortname: 'command-and-control', attack_domain: 'enterprise'}})")
    # a sub-technique ATT&CK delivered, its parent T1059 in the graph
    _write(
        graph,
        "MATCH (t:Technique {mitre_id: $id}), (s:Source {source_id: 'mitre_attck'}) "
        "CREATE (t)-[:SOURCED_FROM {edgeguard_managed: true}]->(s)",
        id=SUCCESSOR_ID,
    )
    assert _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)["edge_missing"] == 1
    _run_writers(graph)

    rows = _all_rows(graph)
    found = dict(IN_TACTIC_ROW, claims_with_target=4, tactic_missing=0, missing_phases=[])
    assert rows["in_tactic"] == dict(found, edge_missing=0, attack_techniques=4, examples=[])
    # the claims without a Technique and those without an ATT&CK record are still counted, not linked
    linked = {"ThreatActor": EMPLOYS_ROW, **IMPLEMENTS_ROWS, "Indicator": USES_ROW}
    for label, row in linked.items():
        assert rows[label] == dict(row, edge_missing=0, examples=[]), label
    assert rows["sector"] == dict(SECTOR_ROW, sector_link_missing=0, examples=[])
    assert set(_verdicts(rows).values()) == {True}
    assert gsc.subtechnique_of_verdict(_row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)) is True


def test_the_links_a_claims_statement_misses_are_the_links_its_writer_builds(graph):
    """A claims statement and its writer read the node lists alike. On a graph without a technique link a statement
    names every link it demands; the writer then builds those links, no fewer (a claim only the statement reads) and no
    more (a claim only the writer reads, which the statement would leave unjudged). Each label holds its ids as a list
    and as a single value, one of them an id ATT&CK revoked, an id without a Technique, and, for ATT&CK's claims, a node
    without an ATT&CK record; the report the indicators' records cite names what their lists do."""
    _write(graph, "MATCH ()-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE|USES_TECHNIQUE]->() DELETE r")
    for label, claims, _rel_type, _match_type in gsc.TECHNIQUE_CLAIM_LINKS:
        source = "mitre_attck" if label in COMPILED_CLAIMS else "alienvault_otx"
        for name, ids in (("one-revoked", REVOKED_ID), ("list-revoked", [REVOKED_ID, "T1055", "T9998"])):
            _write(
                graph,
                f"MATCH (s:Source {{source_id: $source}}) CREATE (n:{label}:{LABEL} {{name: $name, source: [$source], "
                f"{claims}: $ids}}) CREATE (n)-[:SOURCED_FROM {{source: $source, edgeguard_managed: true}}]->(s)",
                source=source,
                name=name,
                ids=ids,
            )
    # what the reports the two indicators' records cite state: each node's list
    for name, ref, named in (("one-revoked", "r3", [SUCCESSOR_ID]), ("list-revoked", "r4", [SUCCESSOR_ID, "T1055"])):
        _write(
            graph,
            f"MATCH (n:Indicator {{name: $name}})-[sf:SOURCED_FROM]->() SET sf.source_refs = [$ref] "
            f"CREATE (r:ThreatReport:{LABEL} {{record_ref: $ref, tlp: 'white', edgeguard_managed: true}}) "
            "WITH r MATCH (t:Technique) WHERE t.mitre_id IN $named "
            "CREATE (r)-[:REPORTS_TECHNIQUE {edgeguard_managed: true}]->(t)",
            name=name,
            ref=f"alienvault_otx:{ref}",
            named=named,
        )
    missed = _technique_rows(graph, technique_successors())
    for label, row in missed.items():
        # a statement names ten links at most: all of them here
        assert 0 < len(row["examples"]) == row["edge_missing"] == row["claims_with_target"] < 10, (label, row)
        added = {f"one-revoked -> {SUCCESSOR_ID}", f"list-revoked -> {SUCCESSOR_ID}", "list-revoked -> T1055"}
        assert added < set(row["examples"]), (label, row)

    _run_writers(graph)
    for label, _claims, rel_type, match_type in gsc.TECHNIQUE_CLAIM_LINKS:
        built = _rows(
            graph,
            f"MATCH (n:{label})-[r:{rel_type}]->(t:Technique) "
            "RETURN coalesce(n.name, n.value) + ' -> ' + t.mitre_id AS link, r.match_type AS match_type",
        )
        assert sorted(b["link"] for b in built) == missed[label]["examples"], label
        assert match_type is None or {b["match_type"] for b in built} == {match_type}, label
    for label, row in _technique_rows(graph, technique_successors()).items():
        assert row == dict(missed[label], edge_missing=0, examples=[]), label


def test_the_coverage_fails_under_half_and_judges_nothing_under_100_cves(graph):
    # ten scored CVEs lose their sub-node: 50 of 105
    _write(
        graph,
        "MATCH (c:CVE)-[r]->(s) WHERE c.cve_id IN [x IN range(1, 10) | 'CVE-2026-1' + right('000' + toString(x), 3)] "
        "DETACH DELETE s",
    )
    row = _row(graph, gsc.CVE_CVSS_COVERAGE_QUERY)
    assert row == {"nvd_cves_not_rejected": 105, "nvd_cves_with_cvss": 50}
    assert gsc.cvss_coverage_verdict(row) is False
    # six unscored CVEs fewer: 99, too few to judge
    _write(
        graph, "MATCH (c:CVE) WHERE c.cve_id STARTS WITH 'CVE-2026-2' AND c.cve_id <= 'CVE-2026-2006' DETACH DELETE c"
    )
    row = _row(graph, gsc.CVE_CVSS_COVERAGE_QUERY)
    assert row == {"nvd_cves_not_rejected": 99, "nvd_cves_with_cvss": 50}
    assert gsc.cvss_coverage_verdict(row) is None


ATTACK_RECORD = "MATCH (n {%s}), (s:Source {source_id: 'mitre_attck'}) CREATE (n)-[:SOURCED_FROM]->(s)"


def test_a_technique_without_an_attack_record_is_counted_not_judged(graph):
    """The link compiler states ``IN_TACTIC`` from ATT&CK's record of the technique. One that lost it keeps its phases
    and has no link: counted apart, no defect; the same technique with the record is judged."""
    _write(graph, "MATCH (:Technique {mitre_id: 'T1059'})-[r:SOURCED_FROM]->() DELETE r")
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    found = dict(IN_TACTIC_ROW, without_attack_record=2, attack_techniques=2, claims_with_target=1, edge_missing=0)
    assert row == dict(found, examples=["T1001"])
    _write(graph, ATTACK_RECORD % "mitre_id: 'T1003'")
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert (row["without_attack_record"], row["edge_missing"], row["examples"]) == (1, 1, ["T1001", "T1003"])


def _closed_record(node: str) -> str:
    """The item edge of *node* to ATT&CK with one amber record, as the sync writes it."""
    entry = link_records.encode({"a": "00000000-0000-4000-8000-000000000001", "e": "9", "l": "amber", "r": []})
    return f"MERGE ({node})-[r:SOURCED_FROM]->(s) SET r.record_tlps = ['{entry}'], r.tlp = 'amber'"


def test_a_closed_edge_holds_no_open_record(graph):
    """``link_records.cypher_edge_closed``: record entries and none open at its own level. A value that contains the text of
    a level is no level, and an edge without entries is not closed."""

    def entry(level, **more):
        return link_records.encode({"a": "00000000-0000-4000-8000-000000000001", "e": "9", "l": level, "r": [], **more})

    cases = [
        (["white"], False),
        (["amber"], True),
        (["amber", "red", "amber+strict"], True),
        (["red", "green"], False),
        (["clear"], False),
    ]
    rows = [{"record_tlps": [entry(level) for level in levels], "closed": closed} for levels, closed in cases]
    rows.append({"record_tlps": [entry("amber", n='"l":"white"')], "closed": True})
    rows += [{"record_tlps": [], "closed": False}, {"tlp": "amber", "closed": False}]
    query = f"UNWIND $rows AS r RETURN r.closed AS wanted, {link_records.cypher_edge_closed('r')} AS found"
    found = _rows(graph, query, {"rows": rows})
    assert len(found) == len(rows) and all(x["wanted"] is x["found"] for x in found), found


def test_a_closed_tactic_is_not_a_lost_one(graph):
    """A Tactic whose ATT&CK record closed shows no ``shortname``, so the technique of its phase reaches no Tactic: no
    defect. It accounts for the phase of its own name in its own domain only: 9 of the 12 ICS tactics share their short
    name with an Enterprise one, and a Tactic that is gone beside such a closed one is a lost one."""
    mitre = "MATCH (s:Source {source_id: 'mitre_attck'}) "
    _write(
        graph,
        f"{mitre}CREATE (c:Tactic:{LABEL} {{mitre_id: 'TA0101', name: 'Command and Control'}}) {_closed_record('c')}",
    )
    _write(
        graph,
        "MATCH (t:Technique {mitre_id: 'T1059'}), (tc:Tactic {shortname: 'persistence'}) CREATE (t)-[:IN_TACTIC]->(tc)",
    )
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert row == dict(IN_TACTIC_ROW, edge_missing=0, closed_tactics=["ics|command-and-control"], examples=["T1001"])
    assert gsc.lost_phases(row) == ["enterprise|command-and-control"]  # the ICS tactic of that name is closed
    assert gsc.in_tactic_verdict(row) is False
    _write(
        graph,
        f"{mitre}CREATE (c:Tactic:{LABEL} {{mitre_id: 'TA0011', name: 'Command and Control'}}) {_closed_record('c')}",
    )
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert (gsc.lost_phases(row), gsc.in_tactic_verdict(row)) == ([], True)
    _write(graph, "MATCH (tc:Tactic {mitre_id: 'TA0104'}) DETACH DELETE tc")  # the ICS execution: T0807's phase
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert (gsc.lost_phases(row), gsc.in_tactic_verdict(row)) == (["ics|execution"], False)
    # the first id after the ICS tactics' is an Enterprise one (Defense Impairment)
    _write(
        graph,
        f"{mitre}CREATE (c:Tactic:{LABEL} {{mitre_id: 'TA0112', name: 'Defense Impairment'}}) {_closed_record('c')}",
    )
    assert "enterprise|defense-impairment" in _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)["closed_tactics"]


def test_closed_techniques_are_counted(graph):
    """A closed technique shows no phase. While one of ATT&CK's is open the phases are judged; when none is, nothing is,
    whatever techniques only another source named the graph holds (T1003)."""
    mitre = "MATCH (s:Source {source_id: 'mitre_attck'}) "
    _write(graph, f"{mitre}MATCH (c:Technique {{mitre_id: 'T1001'}}) {_closed_record('c')} REMOVE c.tactic_phases")
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert (row["closed_techniques"], row["tactic_missing"], row["with_phases"]) == (1, 0, 3)
    _write(
        graph, f"{mitre}MATCH (c:Technique) WHERE c.mitre_id <> 'T1003' {_closed_record('c')} REMOVE c.tactic_phases"
    )
    _write(graph, "MATCH (c:Technique {mitre_id: 'T1003'}) REMOVE c.tactic_phases")
    row = _row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)
    assert (row["techniques"], row["closed_techniques"], row["attack_techniques"]) == (7, 6, 6)
    assert gsc.in_tactic_verdict(row) is None
    # one of them open again, still without its phases
    _write(
        graph,
        "MATCH (:Technique {mitre_id: 'T1059'})-[r:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'}) "
        "SET r.record_tlps = [replace(r.record_tlps[0], 'amber', 'green')]",
    )
    assert gsc.in_tactic_verdict(_row(graph, gsc.IN_TACTIC_COMPLETE_QUERY)) is False


@pytest.mark.parametrize("label", ["ThreatActor", "Malware", "Tool"])
def test_a_closed_claiming_node_is_not_asked_for_its_claims(graph, label):
    """``mitre_nodes`` counts the nodes that must carry the claims: a closed one holds none. One that only lost its
    ``source`` list is still counted."""
    query = gsc.EMPLOYS_TECHNIQUE_COMPLETE_QUERY
    query = gsc.IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES.get(label, query)
    params = gsc.technique_params({})
    _write(graph, f"MATCH (n:{label}) DETACH DELETE n")
    mitre = "MATCH (s:Source {source_id: 'mitre_attck'}) "
    _write(graph, f"{mitre}CREATE (c:{label}:{LABEL} {{name: 'itclosed', mitre_id: 'X1'}}) {_closed_record('c')}")
    row = _row(graph, query, params)
    assert (row["claims"], row["mitre_nodes"], gsc.technique_claims_verdict(row)) == (0, 0, None)
    _write(
        graph,
        f"MATCH (:{label})-[r:SOURCED_FROM]->() SET r.record_tlps = [replace(r.record_tlps[0], 'amber', 'white')]",
    )
    row = _row(graph, query, params)
    assert (row["mitre_nodes"], gsc.technique_claims_verdict(row)) == (1, False)


@pytest.mark.parametrize("label", list(COMPILED_CLAIMS))
def test_a_claiming_node_without_an_attack_record_is_counted_not_judged(graph, label):
    """The link compiler states the technique links of actors, malware and tools from ATT&CK's record of the node. A
    node that lost it keeps its list and has no link: counted apart, no defect; the same node with the record is
    judged."""
    expected, name = COMPILED_ROWS[label]
    rel_type = COMPILED_CLAIMS[label][0]
    # the fixture's own missing link is there: what is missing below is the node's
    _write(
        graph,
        f"MATCH (n:{label}), (t:Technique) WHERE n.name + ' -> ' + t.mitre_id IN $missing "
        f"MERGE (n)-[r:{rel_type}]->(t) SET r.match_type = 'mitre_explicit', r.edgeguard_managed = true",
        missing=expected["examples"],
    )
    expected = dict(expected, edge_missing=0, examples=[])
    row = _technique_rows(graph, technique_successors())[label]
    assert row == expected and gsc.technique_claims_verdict(row) is True

    _write(graph, ATTACK_RECORD % f"name: '{name}'")
    row = _technique_rows(graph, technique_successors())[label]
    assert row == dict(
        expected,
        without_attack_record=0,
        target_missing=expected["target_missing"] + 1,
        claims_with_target=expected["claims_with_target"] + 1,
        edge_missing=1,
        examples=[f"{name} -> T1055"],
    )
    assert gsc.technique_claims_verdict(row) is False
    # a partner's link holds the pair, and is counted only on a judged claim
    _write(
        graph,
        f"MATCH (n:{label} {{name: $name}}), (t:Technique {{mitre_id: 'T1055'}}) CREATE (n)-[:{rel_type}]->(t)",
        name=name,
    )
    row = _technique_rows(graph, technique_successors())[label]
    assert (row["edge_missing"], row["with_partner_link"]) == (0, 1) and gsc.technique_claims_verdict(row) is True
    # every claiming node without its record: the claims were lost, whatever the lists still hold
    _write(graph, f"MATCH (:{label})-[r:SOURCED_FROM]->() DELETE r")
    row = _technique_rows(graph, technique_successors())[label]
    assert (row["without_attack_record"], row["claims_with_target"], row["with_partner_link"]) == (row["claims"], 0, 0)
    assert row["claims"] == expected["claims"]
    assert gsc.technique_claims_verdict(row) is False


def test_an_indicator_s_claim_is_judged_by_the_reports_its_record_cites(graph):
    """The link compiler states ``USES_TECHNIQUE`` from the OTX reports. A claim no cited report states is counted apart;
    a partner's link holds a pair; with no report link to a technique at all, no claim is stated and the check fails."""
    assert _technique_rows(graph, technique_successors())["Indicator"] == USES_ROW
    _write(
        graph,
        "MATCH (n:Indicator {value: '203.0.113.10'}), (t:Technique {mitre_id: 'T1486'}) CREATE (n)-[:USES_TECHNIQUE]->(t)",
    )
    row = _technique_rows(graph, technique_successors())["Indicator"]
    assert row == dict(USES_ROW, edge_missing=0, examples=[], with_partner_link=1)
    assert gsc.technique_claims_verdict(row) is True
    # the cited report states the last claim too
    _write(
        graph,
        "MATCH (:ThreatReport {record_ref: 'alienvault_otx:r5'})-[l:REPORTS_TECHNIQUE]->(:Technique {mitre_id: 'T1055'}) "
        "SET l.edgeguard_managed = true",
    )
    row = _technique_rows(graph, technique_successors())["Indicator"]
    assert (row["edge_missing"], row["not_stated_by_a_report"]) == (1, 0)
    assert row["examples"] == ["198.51.100.8 -> T1055"] and gsc.technique_claims_verdict(row) is False
    # the reports lost their links to the techniques, and the compiler took the indicators' links with them
    _write(graph, "MATCH (:ThreatReport)-[l:REPORTS_TECHNIQUE]->() DELETE l")
    _write(graph, "MATCH ()-[l:USES_TECHNIQUE]->() DELETE l")
    row = _technique_rows(graph, technique_successors())["Indicator"]
    assert (row["claims"], row["claims_with_target"], row["edge_missing"], row["not_stated_by_a_report"]) == (
        5,
        0,
        0,
        4,
    )
    assert gsc.technique_claims_verdict(row) is False


def _pulse_row(driver) -> Dict[str, Any]:
    folded = {"agenttesla": "agent tesla"}
    with driver.session() as session:
        return dict(
            session.run(
                gsc.PULSE_INDICATES_COMPLETE_QUERY,
                **gsc.pulse_params(attack_software_names.CYPHER_SOFTWARE_ID_SUFFIX, folded),
            ).single()
        )


def test_a_pulse_family_is_judged_by_the_reports_the_indicator_s_record_cites(graph):
    """``PULSE_INDICATES_COMPLETE_QUERY``. One indicator per case, its OTX records as (families, cited reports): linked
    (by a name with an ATT&CK software id), a cited report names the malware, the cited report has no node, a record
    without a ref, every cited report has a node and none names it (another report's or a partner's link does not
    count), a family without a node, a family by a folded name, and a report without a node that another record, one
    without the family, cites (2026-12-23)."""
    p1, p2, p3, p9 = (f"alienvault_otx:{p * 24}" for p in "1239")
    strike = ["cobalt strike"]
    cases = {
        "linked": [(["Cobalt Strike - S0154"], [p1])],
        "named": [(strike, [p1])],
        "named, of another record": [(strike, [p2]), ([], [p1])],
        "no node": [(strike, [p2, p9])],
        "partner node": [(strike, [p3])],
        "no ref": [(strike, [])],
        "unnamed": [(strike, [p2])],
        "no malware": [(["nobody"], [p1])],
        "folded": [(["AgentTesla"], [p2])],
        "no node, of another record": [(strike, [p2]), (["qakbot"], [p9])],
    }
    rows = [
        {
            "value": value,
            "families": records[0][0],
            "refs": sorted({r for _pf, refs in records for r in refs}) or None,
            "records": sorted(
                link_records.record_entry(
                    {"a": f"501/{i + 1}", "e": "501", "l": "white", "r": refs, **({"pf": pf} if pf else {})}
                )
                for i, (pf, refs) in enumerate(records)
            ),
        }
        for value, records in cases.items()
    ]
    _write(graph, "MATCH (i:Indicator) REMOVE i.pulse_malware_families")
    _write(
        graph,
        f"""
        MERGE (otx:Source {{source_id: 'alienvault_otx'}})
        CREATE (a:Malware:{LABEL} {{name: 'cobalt strike'}}), (b:Malware:{LABEL} {{name: 'agent tesla'}})
        CREATE (p1:ThreatReport:{LABEL} {{record_ref: '{p1}', edgeguard_managed: true}}),
               (p2:ThreatReport:{LABEL} {{record_ref: '{p2}', edgeguard_managed: true}}),
               (p3:ThreatReport:{LABEL} {{record_ref: '{p3}'}})
        CREATE (p1)-[:REPORTS_MALWARE {{edgeguard_managed: true}}]->(a), (p2)-[:REPORTS_MALWARE]->(a),
               (p3)-[:REPORTS_MALWARE]->(a)
        WITH otx, a
        UNWIND $rows AS row
        CREATE (i:Indicator:{LABEL} {{value: row.value, pulse_malware_families: row.families}})
        CREATE (i)-[:SOURCED_FROM {{source_refs: row.refs, record_tlps: row.records}}]->(otx)
        FOREACH (_ IN CASE WHEN row.value = 'linked' THEN [1] ELSE [] END | CREATE (i)-[:INDICATES]->(a))
        """,
        rows=rows,
    )
    row = _pulse_row(graph)
    lost = ["named", "named, of another record", "no node", "no ref", "partner node"]
    assert sorted(row.pop("examples")) == [f"{who} -> cobalt strike" for who in lost]
    assert row == {
        "claims": 10,
        "target_missing": 1,
        "edge_missing": 5,
        "not_stated_by_a_report": 3,  # unnamed, folded, no node of another record
        "linked": 1,
    }
    assert gsc.pulse_indicates_verdict(row) is False
    _write(
        graph,
        "MATCH (i:Indicator), (m:Malware {name: 'cobalt strike'}) WHERE i.value IN $lost CREATE (i)-[:INDICATES]->(m)",
        lost=lost,
    )
    row = _pulse_row(graph)
    assert (row["edge_missing"], row["linked"], row["examples"]) == (0, 6, [])
    assert gsc.pulse_indicates_verdict(row) is True


def test_the_sub_techniques_attack_delivered_are_judged_and_there_must_be_one(graph):
    """``SUBTECHNIQUE_OF_COMPLETE_QUERY``: linked, unlinked, without a parent, without an ATT&CK record."""
    _write(
        graph,
        f"""
        MATCH (mitre:Source {{source_id: 'mitre_attck'}}), (p:Technique {{mitre_id: 'T1055'}})
        UNWIND [['T1055.001', true, true], ['T1055.002', true, false], ['T8888.001', true, false],
                ['T1055.003', false, false]] AS row
        CREATE (s:Technique:{LABEL} {{mitre_id: row[0]}})
        FOREACH (_ IN CASE WHEN row[1] THEN [1] ELSE [] END | CREATE (s)-[:SOURCED_FROM {{edgeguard_managed: true}}]->(mitre))
        FOREACH (_ IN CASE WHEN row[2] THEN [1] ELSE [] END | CREATE (s)-[:SUBTECHNIQUE_OF]->(p))
        """,
    )
    # the fixture's own ids: one of them, the successor of the revoked id, is dotted and has no record
    dotted = 4 + ("." in SUCCESSOR_ID)
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["subs"], row["edge_missing"], row["without_attack_record"]) == (dotted, 1, dotted - 3)
    assert gsc.subtechnique_of_verdict(row) is False
    _write(
        graph,
        "MATCH (s:Technique {mitre_id: 'T1055.002'}), (p:Technique {mitre_id: 'T1055'}) "
        "CREATE (s)-[:SUBTECHNIQUE_OF]->(p)",
    )
    assert gsc.subtechnique_of_verdict(_row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)) is True
    # a closed end shows no domain, so an ICS pair has no link: counted apart; the same pair with open ends is a defect
    _write(
        graph,
        f"MATCH (s:Source {{source_id: 'mitre_attck'}}) CREATE (p:Technique:{LABEL} {{mitre_id: 'T0843', "
        f"attack_domain: 'ics'}})-[:SOURCED_FROM]->(s) CREATE (c:Technique:{LABEL} {{mitre_id: 'T0843.001'}}) "
        + _closed_record("c"),
    )
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["closed_end"], gsc.subtechnique_of_verdict(row)) == (0, 1, True)
    _write(graph, "MATCH (:Technique {mitre_id: 'T0843.001'})-[r:SOURCED_FROM]->() REMOVE r.record_tlps")
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["closed_end"], gsc.subtechnique_of_verdict(row)) == (1, 0, False)
    # both ends closed: neither shows a domain, and the pair has its link by rule
    close = "MATCH (s:Source {source_id: 'mitre_attck'}) MATCH (n:Technique {mitre_id: '%s'}) "
    _write(graph, close % "T0843" + _closed_record("n") + " REMOVE n.attack_domain")
    _write(graph, close % "T0843.001" + _closed_record("n"))
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["closed_end"], gsc.subtechnique_of_verdict(row)) == (1, 0, False)
    _write(graph, "MATCH (n:Technique {mitre_id: 'T0843.001'}) DETACH DELETE n")
    # so has an Enterprise pair with a closed parent: its lost link is a defect
    _write(graph, close % "T1055" + _closed_record("n"))
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["closed_end"], gsc.subtechnique_of_verdict(row)) == (0, 0, True)
    _write(graph, "MATCH (:Technique {mitre_id: 'T1055.002'})-[r:SUBTECHNIQUE_OF]->() DELETE r")
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["closed_end"], gsc.subtechnique_of_verdict(row)) == (1, 0, False)
    # none of them with ATT&CK's record: nothing was judged, which is no pass
    _write(graph, "MATCH (:Technique)-[r:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'}) DELETE r")
    row = _row(graph, gsc.SUBTECHNIQUE_OF_COMPLETE_QUERY)
    assert (row["edge_missing"], row["without_attack_record"]) == (0, dotted)
    assert gsc.subtechnique_of_verdict(row) is False


def test_empty_sets_judge_nothing_and_lost_claims_fail(graph):
    # no Technique: IN_TACTIC judges nothing, and the actor's claims reach no Technique
    _write(graph, "MATCH (t:Technique) DETACH DELETE t")
    rows = _all_rows(graph)
    assert rows["in_tactic"] == {
        "techniques": 0,
        "with_phases": 0,
        "without_attack_record": 0,
        "claims_with_target": 0,
        "edge_missing": 0,
        "tactic_missing": 0,
        "missing_phases": [],
        "closed_tactics": [],
        "closed_techniques": 0,
        "attack_techniques": 0,
        "examples": [],
    }
    assert rows["ThreatActor"] == dict(EMPLOYS_ROW, target_missing=5, claims_with_target=0, edge_missing=0, examples=[])
    assert rows["Indicator"] == dict(
        USES_ROW, target_missing=5, claims_with_target=0, edge_missing=0, not_stated_by_a_report=0, examples=[]
    )
    verdicts = _verdicts(rows)
    assert (verdicts["in_tactic"], verdicts["ThreatActor"], verdicts["implements"], verdicts["Indicator"]) == (
        None,
        None,
        None,
        None,
    )

    # MITRE malware and tools whose claims were lost: nothing claimed while MITRE nodes exist
    _write(graph, "MATCH (n) WHERE n:Malware OR n:Tool REMOVE n.uses_techniques")
    rows = _technique_rows(graph, technique_successors())
    for label, claimants in (("Malware", "claiming_malware"), ("Tool", "claiming_tools")):
        assert rows[label] == {
            "claims": 0,
            claimants: 0,
            "target_missing": 0,
            "claims_with_target": 0,
            "edge_missing": 0,
            "examples": [],
            "with_partner_link": 0,
            "without_attack_record": 0,
            "mitre_nodes": 2,
        }, label
        assert gsc.technique_claims_verdict(rows[label]) is False, label
    # and without MITRE nodes of the label, nothing to judge
    _write(graph, "MATCH (n) WHERE n:Malware OR n:Tool SET n.source = ['threatfox']")
    rows = _technique_rows(graph, technique_successors())
    assert (rows["Malware"]["mitre_nodes"], rows["Tool"]["mitre_nodes"]) == (0, 0)
    assert gsc.technique_claims_verdict(rows["Malware"]) is None

    # no sector in any record: the edges list only global
    _write(graph, "MATCH ()-[sf:SOURCED_FROM]->() WHERE sf.zones IS NOT NULL SET sf.zones = ['global']")
    sector = _row(graph, gsc.SECTOR_LINKS_COMPLETE_QUERY, gsc.sector_params())
    assert sector == {"zoned_nodes": 0, "node_sectors": 0, "sector_link_missing": 0, "examples": []}
    assert gsc.sector_links_verdict(sector) is None


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_graph_shape", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_acceptance_script_reports_these_counters(graph, monkeypatch):
    """``run_checks`` with its statements sent to this database: the new checks' verdicts and details, and the
    sizes the script's own statements count (2026-11-02)."""
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(graph, statement, params))
    rep = vfb.run_checks(False, False, False, False)
    checks = {c["check"]: c for c in rep.checks}

    def detail(name: str) -> Dict[str, Any]:
        d = dict(checks[name]["detail"])
        if "examples" in d:
            d["examples"] = sorted(d["examples"])
        return d

    assert checks["in_tactic_complete"]["ok"] is False and detail("in_tactic_complete") == IN_TACTIC_ROW
    assert checks["employs_technique_complete"]["ok"] is False
    assert detail("employs_technique_complete") == dict(EMPLOYS_ROW, revoked_map=vfb.load_revoked_ids().version)
    implements = checks["implements_technique_complete"]
    assert implements["ok"] is False
    for label in ("Malware", "Tool"):
        assert (
            dict(implements["detail"][label], examples=sorted(implements["detail"][label]["examples"]))
            == (IMPLEMENTS_ROWS[label])
        )
    assert checks["uses_technique_complete"]["ok"] is False
    assert {k: v for k, v in detail("uses_technique_complete").items() if k != "revoked_map"} == USES_ROW
    assert checks["sector_links_complete"]["ok"] is False and detail("sector_links_complete") == SECTOR_ROW
    assert checks["cve_cvss_coverage"]["ok"] is True
    assert detail("cve_cvss_coverage") == dict(COVERAGE_ROW, share_with_cvss=0.571)
    for name in (
        "in_tactic_complete",
        "employs_technique_complete",
        "implements_technique_complete",
        "uses_technique_complete",
        "sector_links_complete",
        "cve_cvss_coverage",
    ):
        assert checks[name]["mandatory"] is True, name

    # check 9: three IN_TACTIC links, one across domains
    assert checks["in_tactic_same_domain"]["ok"] is False
    assert detail("in_tactic_same_domain") == {"judged_edges": 3, "c": 1}
    # check 2: seven mitre_explicit links, one from a node not from MITRE
    assert checks["mitre_explicit_only_from_mitre_nodes"]["ok"] is False
    assert detail("mitre_explicit_only_from_mitre_nodes") == {"judged_edges": 7, "c": 1}
    # the links to a Sector: four, three of them EdgeGuard's (2026-11-28: no report link states ``global`` either)
    assert checks["no_global_sector_edges"]["detail"] == {"c": 0, "stated_links_to_global": 0, "judged_edges": 4}
    assert checks["sector_links_name_only_feeds_that_gave_the_sector"]["detail"]["judged_edges"] == 3
    # the edges of EdgeGuard's types: every edge but the partner's ON
    edges = _row(
        graph, "MATCH ()-[r]->() RETURN count(r) AS all, sum(CASE WHEN type(r) = 'ON' THEN 1 ELSE 0 END) AS on"
    )
    assert edges["on"] == 1
    for name in ("ownership_marker_on_edges", "no_legacy_relationship_properties"):
        assert checks[name]["detail"]["judged_edges"] == edges["all"] - 1, name
    nodes = _row(graph, "MATCH (n) RETURN count(n) AS c")["c"]
    assert checks["ownership_marker_on_nodes"]["detail"]["examined_nodes"] == nodes


def test_a_cve_whose_nvd_record_is_closed_is_not_asked_for_nvds_values(graph, monkeypatch):
    """Of a CVE whose NVD record closed while CISA's advisory stays open the node keeps the advisory's date and weakness
    and none of NVD's values: checks 4, 17w3 and the score coverage leave it out. The same CVE with an open NVD record
    lacks them."""
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(graph, statement, params))
    entry = link_records.encode({"a": "00000000-0000-4000-8000-000000000002", "e": "9", "l": "white", "r": []})
    _write(
        graph,
        f"""
        MATCH (c:CVE) DETACH DELETE c WITH count(*) AS gone
        MATCH (nvd:Source {{source_id: 'nvd'}})
        CREATE (ics:Source:{LABEL} {{source_id: 'cisa_ics'}})
        WITH nvd, ics, '{entry}' AS white
        UNWIND range(1, 720) AS i
        CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2020-' + toString(1000 + i), edgeguard_managed: true, cwe: ['CWE-79'],
                published: '2020-01-01T00:00:00Z'}})
        CREATE (c)-[r:SOURCED_FROM]->(nvd)
        FOREACH (_ IN CASE WHEN i <= 120 THEN [1] ELSE [] END |
          SET r.record_tlps = [white], c.source = ['nvd'], c.ref_tags = ['Patch'], c.cpe_type = ['a'],
              c.result_impacts = ['x'], c.nvd_vuln_status = 'Analyzed', c.cna_vendors = ['v'], c.exploit_urls = ['u']
          CREATE (c)-[:HAS_CVSS_v31]->(:CVSSv31:{LABEL}))
        FOREACH (_ IN CASE WHEN i > 120 THEN [1] ELSE [] END |
          SET r.record_tlps = [replace(white, 'white', 'amber')], r.tlp = 'amber', c.source = ['cisa_ics']
          CREATE (c)-[:SOURCED_FROM {{record_tlps: [white]}}]->(ics))
        """,
    )
    names = ("cve_resilmesh_properties_present", "cve_nvd_source_facts", "cve_cvss_coverage")

    def judged() -> Dict[str, Any]:
        rep = vfb.run_checks(False, False, False, False)
        checks = {c["check"]: c for c in rep.checks}
        size = [checks[n]["detail"].get("n", checks[n]["detail"].get("nvd_cves_not_rejected")) for n in names]
        return {"ok": [checks[n]["ok"] for n in names], "size": size}

    assert judged() == {"ok": [True, True, True], "size": [120, 120, 120]}
    _write(
        graph,
        "MATCH (:CVE)-[r:SOURCED_FROM {tlp: 'amber'}]->() SET r.record_tlps = [replace(r.record_tlps[0], 'amber', 'white')]",
    )
    assert judged() == {"ok": [False, False, False], "size": [720, 720, 720]}  # one in six holds them


def test_ics_techniques_present_judges_the_domain_of_open_techniques(graph, monkeypatch):
    """With ``--require-ics``: a graph whose ICS techniques are all closed shows no domain and passes; an open technique
    with an ICS id and no ICS domain lost it, whatever else is closed."""
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(graph, statement, params))

    def present():
        rep = vfb.run_checks(True, False, False, False)
        (check,) = [c for c in rep.checks if c["check"] == "ics_techniques_present"]
        return check["ok"], {k: check["detail"][k] for k in ("c", "closed", "open_without_domain")}

    mitre = "MATCH (s:Source {source_id: 'mitre_attck'}) "
    assert present() == (True, {"c": 1, "closed": 0, "open_without_domain": 0})
    # its record is open, the domain was lost on the way
    lost = f"{mitre}MATCH (c:Technique {{mitre_id: 'T0807'}}) {_closed_record('c')} SET c.attack_domain = 'enterprise'"
    _write(graph, lost.replace("amber", "white"))
    assert present() == (False, {"c": 0, "closed": 0, "open_without_domain": 1})
    _write(graph, f"{mitre}CREATE (c:Technique:{LABEL} {{mitre_id: 'T0800'}}) {_closed_record('c')}")
    assert present() == (False, {"c": 0, "closed": 1, "open_without_domain": 1})
    _write(graph, f"{mitre}MATCH (c:Technique {{mitre_id: 'T0807'}}) {_closed_record('c')} REMOVE c.attack_domain")
    assert present() == (True, {"c": 0, "closed": 2, "open_without_domain": 0})
    _write(graph, "MATCH (t:Technique) WHERE t.mitre_id STARTS WITH 'T08' DETACH DELETE t")
    assert present() == (False, {"c": 0, "closed": 0, "open_without_domain": 0})


def test_the_source_statement_counts_item_and_report_edges_apart(graph):
    """2026-11-28: a report node's SOURCED_FROM (one per OTX pulse or CISA ICS advisory record) is counted apart
    from the items' edges, which INV-6 and check 15 judge."""
    before = {r["source_id"]: r for r in _rows(graph, gsc.SOURCE_SOURCED_FROM_QUERY)}
    otx = before["alienvault_otx"]
    assert otx["sourced_from"] == otx["item_sourced_from"] > 0 and otx["report_sourced_from"] == 0
    _write(
        graph,
        f"MATCH (s:Source {{source_id: 'alienvault_otx'}}) "
        f"CREATE (r:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:6a0000000000000000000001'}}) "
        f"CREATE (v:VulnerabilityAdvisory:{LABEL} {{record_ref: 'cisa_ics:ICSA-00-000-00'}}) "
        "CREATE (r)-[:SOURCED_FROM {source: 'alienvault_otx'}]->(s) CREATE (v)-[:SOURCED_FROM {source: 'x'}]->(s)",
    )
    after = {r["source_id"]: r for r in _rows(graph, gsc.SOURCE_SOURCED_FROM_QUERY)}["alienvault_otx"]
    assert after == {
        "source_id": "alienvault_otx",
        "sourced_from": otx["sourced_from"] + 2,
        "item_sourced_from": otx["item_sourced_from"],
        "report_sourced_from": 2,
    }


def test_the_actor_name_check_judges_names_as_the_sync_writes_them(graph, monkeypatch):
    """2026-12-25: a company name with its legal form is one actor to the sync, and failed the check for its comma."""
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(graph, statement, params))

    def check() -> Dict[str, Any]:
        rep = vfb.run_checks(False, False, False, False)
        return next(c for c in rep.checks if c["check"] == "no_composite_actor_names")

    before = check()["detail"]
    add = f"UNWIND $names AS name CREATE (:ThreatActor:{LABEL} {{name: name, edgeguard_managed: true}})"
    one = ["integrity technology group, inc.", "stealth mango and tangelo", "smith & co."]
    _write(graph, add, names=one)
    verdict = check()
    assert verdict["ok"] is True
    assert verdict["detail"]["judged_nodes"] == before["judged_nodes"] + 3
    assert verdict["detail"]["one_name_with_a_separator"] == before["one_name_with_a_separator"] + 3

    _write(graph, add, names=["apt28, fancy bear"])
    verdict = check()
    assert verdict["ok"] is False
    assert verdict["detail"]["c"] == 1 and verdict["detail"]["examples"] == ["apt28, fancy bear"]
