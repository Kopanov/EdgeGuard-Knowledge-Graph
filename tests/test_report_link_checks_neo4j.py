"""The report link checks on a real Neo4j (2026-11-28; acceptance checks 17i, 17j, 17k, 17m, 17n, 17o, 17p, 10a3).

``tests/test_report_link_checks.py`` judges the verdicts on rows; only a database shows what the statements count.
This module writes two report nodes as the sync writes them (``merge_reports_batch``) and their links with the link
writer (``Neo4jClient.write_report_links``: one uncapped record naming an indicator, a domain, a CVE, a malware family,
an actor, a technique and an industry, one capped record whose beyond-list member the capped join links), runs every
statement of the checks and the acceptance script's report link checks (with ``--misp`` answered by the records
themselves) and asserts that each passes; then it plants one defect at a time and asserts that the statement counts it
and its check fails (or warns). A sentinel test puts marker strings in every text a report states and checks that no
check statement, and no check detail, returns one.

Real data: the OTX record ``alienvault_otx_otx_actor_malware_energy`` of ``tests/fixtures/report_records_live_2026_11_27``
(TLP:WHITE), its members replaced by constructed ones (documentation IP ranges, ``.test`` domains). Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``, refuses a database holding any other node.
"""

from __future__ import annotations

import importlib.util
import json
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
from test_report_link_writer_neo4j import (  # noqa: E402  (the writes of the link writer tests)
    _ctx,
    _indicator,
    _node,
    _record,
    _report,
    _run,
    _write_node,
)

import misp_report_reader as mrr  # noqa: E402
import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_link_audit as audit  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
VERIFY_LINKS_SCRIPT = TESTS.parent / "scripts" / "verify_report_links.py"
TR, VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY
SENTINEL = "EGSENTINEL7f3a"
NODE_TS = 1764288000  # the report timestamp ``_write_node`` writes
CAPPED_ID = "0000000000000000000000cc"


def _rows(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    with driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _row(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _rows(driver, statement, params)
    assert len(rows) == 1, rows
    return rows[0]


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    """The client of the link writer tests: an emptied test database holding the two report sources."""
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in rr.REPORT_SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
                source_id=source_id,
                uuid=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


def _uncapped(**fields: Any) -> Dict[str, Any]:
    given = dict(
        revision=1,
        indicators=[["ip-dst", "198.51.100.1"], ["domain", "a.test"], ["vulnerability", "CVE-2026-10001"]],
        indicator_count=3,
        cve_ids=["CVE-2026-10001"],
        attack_ids=["T1190"],
        malware_families=["TestMal"],
        adversary="Sandworm",
        industries=["Energy"],
    )
    given.update(fields)
    return _record(**given)


def _capped() -> Dict[str, Any]:
    return _record(CAPPED_ID, indicators=[["ip-dst", "198.51.100.11"]], indicator_count=3)


def _targets(raw_driver, uncapped_ref: str, capped_ref: str) -> None:
    _indicator(raw_driver, "ipv4", "198.51.100.1", cites=[uncapped_ref])
    _indicator(raw_driver, "domain", "a.test", cites=[uncapped_ref])
    for n in (11, 12, 13):
        _indicator(raw_driver, "ipv4", f"198.51.100.{n}", cites=[capped_ref])
    _node(raw_driver, "CVE", "cve_id", "CVE-2026-10001")
    _run(
        raw_driver,
        "MATCH (c:CVE {cve_id: 'CVE-2026-10001'}), (s:Source {source_id: 'alienvault_otx'}) "
        "CREATE (c)-[:SOURCED_FROM {source: 'alienvault_otx', source_refs: [$ref], edgeguard_managed: true}]->(s)",
        ref=uncapped_ref,
    )
    _node(raw_driver, "Malware", "name", "testmal")
    _node(raw_driver, "ThreatActor", "name", "sandworm")
    _node(raw_driver, "Technique", "mitre_id", "T1190")
    for sector in ("energy", "finance", "global"):
        _node(raw_driver, "Sector", "name", sector)
    # the industry statement the OTX item's sync records (``stated_refs``)
    _run(
        raw_driver,
        "MATCH (:Indicator {value: '198.51.100.1'})-[sf:SOURCED_FROM]->() SET sf.stated_refs = [$entry]",
        entry=f"energy|{uncapped_ref}",
    )


@pytest.fixture
def linked(client, raw_driver):
    """The two records' nodes and links, as one sync leaves them."""
    uncapped, capped = _uncapped(), _capped()
    _targets(raw_driver, uncapped["record_ref"], capped["record_ref"])
    for record in (uncapped, capped):
        _write_node(client, raw_driver, record)
    ctx = _ctx(actors=[{"name": "sandworm"}])
    result = client.write_report_links([rl.plan_links(r, ctx, misp_event_ids=["137"]) for r in (uncapped, capped)])
    assert result.written == {uncapped["record_ref"], capped["record_ref"]} and result.beyond_list == 2
    return {"uncapped": uncapped, "capped": capped, "ctx": ctx}


def _counters(driver):
    return rgc.links_follow_counters_verdict(
        {lb: _row(driver, rgc.LINKS_FOLLOW_COUNTERS_QUERIES[lb], rgc.links_follow_counters_params()) for lb in (TR, VA)}
    )


def _evidence(driver):
    return rgc.link_evidence_verdict(
        {t: _row(driver, rgc.LINK_EVIDENCE_QUERIES[t], rgc.link_evidence_params(t)) for t in rgc.REPORT_REL_TYPES}
    )


def _sectors(driver):
    return rgc.stated_sectors_verdict(
        _row(driver, rgc.STATED_SECTORS_QUERY, rgc.stated_sectors_params()),
        _row(driver, rgc.OTX_STATED_REFS_QUERY, rgc.stated_sectors_params()),
    )


def _members(driver, retry=()):
    return rgc.members_resolve_verdict(
        _row(driver, rgc.MEMBERS_RESOLVE_QUERY, rgc.members_resolve_params(retry)), state_given=True
    )


def _names(driver):
    return rgc.names_unresolved_verdict(_row(driver, rgc.NAMES_UNRESOLVED_QUERY))


def _oracle(driver, records):
    judged = _row(driver, rgc.ORACLE_REPORTS_QUERY, rgc.oracle_params())["refs"]
    return audit.oracle_verdict(
        judged,
        records,
        _rows(driver, rgc.ORACLE_LINKED_QUERY, rgc.oracle_params()),
        _rows(driver, rgc.ORACLE_CITED_QUERY, rgc.oracle_params()),
    )


def _misp(*records: Dict[str, Any], **ts: int) -> mrr.MispReports:
    out = mrr.MispReports(unbound={"alienvault_otx": [], "cisa_ics": []}, events={"alienvault_otx": ["137"]})
    for record in records:
        ref = record["record_ref"]
        out.records[ref] = mrr.MispRecord(
            ref,
            rr.SOURCE_OTX,
            rr.record_uuid(record),
            "137",
            ("137",),
            ts.get(ref, NODE_TS),
            "white",
            record["digest"],
            record,
        )
    return out


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_report_links", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _checks(raw_driver, monkeypatch, misp=None) -> Dict[str, Dict[str, Any]]:
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    return {c["check"]: c for c in vfb.run_checks(False, False, False, False, misp=misp).checks}


def _edge(raw_driver, ref: str, rel_type: str, cypher: str, **params: Any) -> None:
    _run(
        raw_driver,
        f"MATCH (r:ThreatReport {{record_ref: $ref}})-[e:{rel_type}]->(t) WITH r, e, t LIMIT 1 {cypher}",
        ref=ref,
        **params,
    )


def _set(raw_driver, ref: str, cypher: str, **params: Any) -> None:
    _run(raw_driver, f"MATCH (r:ThreatReport {{record_ref: $ref}}) {cypher}", ref=ref, **params)


# ---------------------------------------------------------------------------------------------------- written links


def test_the_written_links_pass_every_link_check(linked, raw_driver, monkeypatch):
    ok, detail = _counters(raw_driver)
    assert ok is True, detail
    links = detail[TR]["links"]
    assert (links["indicators"], links["indicators_beyond_list"], links["cves"], links["malware"]) == (3, 2, 1, 1)
    assert (links["actors"], links["techniques"], links["sectors"]) == (1, 1, 1)
    ok, detail = _evidence(raw_driver)
    assert ok is True and detail["REPORTS_INDICATOR"]["managed"] == 5, detail
    ok, detail, revised = _sectors(raw_driver)
    assert (ok, revised) == (True, None) and detail["item_statements"]["judged_pairs"] == 1
    assert detail["nodes"]["judged_nodes"] == 2 and detail["nodes"]["links"] == 1
    (cve_ok, cve), (ind_ok, ind) = _members(raw_driver)
    assert (cve_ok, ind_ok) == (True, True) and cve["cves_linked"] == 1 and ind["indicators_linked"] == 3
    assert _names(raw_driver)[0] is True
    assert _row(raw_driver, rgc.STATED_GLOBAL_SECTOR_QUERY) == {"stated_links_to_global": 0}
    records = {linked["uncapped"]["record_ref"]: linked["uncapped"], linked["capped"]["record_ref"]: linked["capped"]}
    ok, detail = _oracle(raw_driver, records)
    assert ok is True and detail["judged_records"] == 1 and detail["records_matching_exactly"] == 1, detail
    assert detail["links"] == 3 and detail["citations"] == 3, "the capped record is not judged"
    ok, detail = rgc.misp_records_verdict(
        _misp(*records.values()).by_source(), {}, _rows(raw_driver, rgc.MISP_MATCH_NODES_QUERY), cutoff=None
    )
    assert ok is True and detail["alienvault_otx"]["judged_records"] == 2, detail
    checks = _checks(raw_driver, monkeypatch, _misp(*records.values()))
    for name in (
        "report_links_follow_counters",
        "report_links_state_their_evidence",
        "report_stated_sectors_follow_zones",
        "report_members_resolve",
        "report_indicator_members_resolve",
        "report_names_unresolved",
        "report_records_match_misp",
        "report_links_match_misp_sample",
        "no_global_sector_edges",
    ):
        assert checks[name]["ok"] is True, (name, checks[name]["detail"])
    # §3.4 / §3.5 / §3.10 contract: what the link writer stored passes the schema, text and provenance checks too
    for name in ("report_closed_schema", "provenance_lists_are_lists", "no_legacy_relationship_properties"):
        assert checks[name]["ok"] is True, (name, checks[name]["detail"])
    assert checks["report_text_within_cap"]["ok"] is not False, checks["report_text_within_cap"]["detail"]
    # 12b, the provenance contract of the six ThreatReport types (the fixture writes no advisory; the advisory types:
    # tests/test_advisory_end_to_end_neo4j.py): every link of each type is judged and carries every contract property
    # (the fixture's hand-made item SOURCED_FROM edges are not the writer's and are not judged here)
    vfb = _script()
    scan = {row["type"]: row for row in _rows(raw_driver, vfb._REL_PROVENANCE_SCAN)}
    for rel_type in rl.LINK_TYPES[TR]:
        assert scan[rel_type]["managed"] > 0 and rel_type in vfb.REL_PROVENANCE_CONTRACT, rel_type
        for prop in ("confidence_score", "tlp", "link_version"):
            assert prop in vfb.REL_PROVENANCE_CONTRACT[rel_type], (rel_type, prop)
    provenance = checks["relationship_provenance_complete"]["detail"]
    flagged = {row["type"] for row in provenance["missing_by_type"] + provenance["empty_misp_event_ids_by_type"]}
    assert not flagged & set(rl.REPORT_LINK_TYPES), provenance
    plan = checks["report_links_match_misp_sample"]["detail"]["plan"]
    assert plan["sampled"] == {"capped": 1, "restricted": 0, "others": 1} and plan["records_with_differences"] == 0
    assert plan["by_type"]["REPORTS_INDICATOR"]["linked"] == 3, "the source_report links only"


def test_a_report_without_links_is_pending_and_fails_17i(client, raw_driver):
    record = _uncapped()
    _write_node(client, raw_driver, record)
    ok, detail = _counters(raw_driver)
    assert ok is False and detail[TR]["links_pending"] == 1 and detail[TR]["null_counters"] == 0
    (example,) = detail[TR]["examples"]
    assert example["record_ref"] == record["record_ref"] and example["pending"] is True


def test_an_advisory_whose_links_are_pending_fails_17i(client, raw_driver):
    """A ``VulnerabilityAdvisory`` gets its link state from the link writer (no link type of its own yet): pending
    after its node write, not pending once the writer stamped it."""
    payload = json.loads(
        (
            TESTS / "fixtures" / "report_records_live_2026_11_27" / "records" / "cisa_ics_ics_medical_kind.json"
        ).read_text(encoding="utf-8")
    )
    row = payload["event_report_index_row"]["EventReport"]
    record = rr.record_from_content(row["content"])
    node = rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(VA, [node]).written == {record["record_ref"]}
    finally:
        _run(raw_driver, f"MATCH (n:VulnerabilityAdvisory) WHERE NOT n:{LABEL} SET n:{LABEL}")
    ok, detail = _counters(raw_driver)
    assert ok is False and detail[VA]["links_pending"] == 1 and detail[TR]["nodes"] == 0
    assert client.write_report_links([rl.plan_links(record, _ctx(), misp_event_ids=[row["event_id"]])]).written
    ok, detail = _counters(raw_driver)
    assert ok is True and detail[VA] == dict(detail[VA], nodes=1, links_pending=0)


# ---------------------------------------------------------------------------------------------------- planted defects


@pytest.mark.parametrize(
    "who, cypher, column",
    [
        ("uncapped", "SET r.indicators_linked = 5", "counter_mismatch"),
        ("uncapped", "SET r.links_pending = true", "links_pending"),
        ("uncapped", "REMOVE r.cves_linked", "null_counters"),
        ("uncapped", "SET r.unresolved_total = 4", "counter_mismatch"),
        ("uncapped", "SET r.indicator_keys = 9", "counter_mismatch"),
        ("capped", "SET r.indicators_beyond_list = 1", "counter_mismatch"),
        ("uncapped", "WITH r MATCH (r)-[e:REPORTS_TECHNIQUE]->() SET e.cited_ids = ['T1059']", "counter_mismatch"),
        ("uncapped", "SET r.revoked_ids_translated = 1", "counter_mismatch"),
        (
            "uncapped",
            "CREATE (m:Malware:EdgeGuardIT {name: 'other'}) CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m)",
            "counter_mismatch",
        ),
        ("uncapped", "WITH r MATCH (r)-[e:REPORTS_ACTOR]->() DELETE e", "counter_mismatch"),
        # one link of a type lost, the counters as written: only that type's comparison sees it
        ("uncapped", "WITH r MATCH (r)-[e:REPORTS_INDICATOR]->() WITH e LIMIT 1 DELETE e", "counter_mismatch"),
        ("uncapped", "WITH r MATCH (r)-[e:REPORTS_CVE]->() DELETE e", "counter_mismatch"),
        ("uncapped", "WITH r MATCH (r)-[e:REPORTS_TECHNIQUE]->() DELETE e", "counter_mismatch"),
        ("uncapped", "WITH r MATCH (r)-[e:STATES_TARGETED_SECTOR]->() DELETE e", "counter_mismatch"),
    ],
)
def test_each_counter_defect_fails_17i(linked, raw_driver, who, cypher, column):
    _set(raw_driver, linked[who]["record_ref"], cypher)
    ok, detail = _counters(raw_driver)
    assert ok is False and detail[TR][column] == 1, detail


def test_two_actor_links_collapsed_by_a_merge_pass_17i(linked, raw_driver):
    """The enrichment merges may leave one link where the counter says two: 1 <= links <= counter passes."""
    _set(raw_driver, linked["uncapped"]["record_ref"], "SET r.actors_linked = 2")
    assert _counters(raw_driver)[0] is True


def test_a_link_citing_its_own_technique_id_beside_a_revoked_one_counts_the_revoked_one_only(linked, raw_driver):
    """T5-9's case: a record stating T1562.001 (revoked, now T1685) and T1685 gives one link citing both; only the id
    that differs from the link's technique counts toward ``revoked_ids_translated``."""
    ref = linked["uncapped"]["record_ref"]
    _set(raw_driver, ref, "WITH r MATCH (r)-[e:REPORTS_TECHNIQUE]->() SET e.cited_ids = ['T1190', 'T1562.001']")
    assert _counters(raw_driver)[0] is False
    _set(raw_driver, ref, "SET r.revoked_ids_translated = 1")
    assert _counters(raw_driver)[0] is True


def test_a_revoked_id_whose_successor_has_no_node_leaves_17i_passing(client, raw_driver):
    """Review fix 2026-11-28 (17i failed on the live graph: 973 translations counted, 966 cited on links): a record
    stating T1562.001 (revoked, now T1685, a node) and T1441 (revoked, now T1475, ATT&CK Mobile, no node). The writer
    counts the translation of the technique it linked only, so 17i's cited ids on the links equal the node's
    ``revoked_ids_translated``."""
    from attack_revoked import load_revoked_ids

    revoked = load_revoked_ids()
    assert revoked.technique_successor("T1562.001") == "T1685" and revoked.technique_successor("T1441") == "T1475"
    record = _record(attack_ids=["T1562.001", "T1441"])
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)
    _node(raw_driver, "Technique", "mitre_id", "T1685")
    plan = rl.plan_links(record, _ctx(revoked=revoked), misp_event_ids=["137"])
    assert plan.types["REPORTS_TECHNIQUE"].counters["revoked_ids_translated"] == 2, "the record states two"
    assert client.write_report_links([plan]).written == {ref}
    node = _report(raw_driver, ref)
    assert (node["techniques_linked"], node["unresolved_techniques"], node["revoked_ids_translated"]) == (1, 1, 1)
    ok, detail = _counters(raw_driver)
    assert ok is True, detail
    assert detail[TR]["links"]["cited_translated_ids"] == 1 and detail[TR]["counter_mismatch"] == 0


@pytest.mark.parametrize(
    "rel_type, cypher, column",
    [
        ("REPORTS_INDICATOR", "SET e.tlp = 'amber'", "wrong_tlp"),
        (
            "REPORTS_CVE",
            "SET e.source_refs = [r.record_ref, 'alienvault_otx:0000000000000000000000ee']",
            "wrong_source_refs",
        ),
        ("REPORTS_MALWARE", "REMOVE e.link_version", "no_link_version"),
        ("REPORTS_ACTOR", "SET e.match_type = 'otx_pulse'", "wrong_match_type"),
        ("REPORTS_TECHNIQUE", "SET e.confidence_score = 0.5", "wrong_confidence"),
        (
            "REPORTS_INDICATOR",
            "SET e.match_type = 'otx_pulse_attribute', e.confidence_score = 0.9",
            "beyond_list_from_uncapped",
        ),
        ("STATES_TARGETED_SECTOR", "SET e.source_id = 'alienvault_otx'", "dropped_keys"),
    ],
)
def test_each_evidence_defect_fails_17j(linked, raw_driver, rel_type, cypher, column):
    _edge(raw_driver, linked["uncapped"]["record_ref"], rel_type, cypher)
    ok, detail = _evidence(raw_driver)
    assert ok is False and detail[rel_type][column] == 1, detail


def test_a_report_link_between_other_labels_fails_17j_and_a_partners_edge_is_not_judged(linked, raw_driver):
    _run(
        raw_driver,
        "MATCH (i:Indicator {value: '198.51.100.1'}), (c:CVE {cve_id: 'CVE-2026-10001'}) "
        "CREATE (i)-[:REPORTS_CVE {edgeguard_managed: true, source_refs: [], tlp: 'white', link_version: 'x', "
        "match_type: 'source_report', confidence_score: 1.0}]->(c)",
    )
    ok, detail = _evidence(raw_driver)
    assert ok is False and detail["REPORTS_CVE"]["wrong_ends"] == 1
    _run(raw_driver, "MATCH (:Indicator)-[e:REPORTS_CVE]->() REMOVE e.edgeguard_managed")
    ok, detail = _evidence(raw_driver)
    assert ok is True and detail["REPORTS_CVE"]["edges"] == 2 and detail["REPORTS_CVE"]["managed"] == 1


def test_stated_sectors_and_their_links_follow_each_other(linked, raw_driver):
    ref = linked["uncapped"]["record_ref"]
    _set(raw_driver, ref, "SET r.zone = ['energy', 'finance']")
    ok, detail, _ = _sectors(raw_driver)
    assert ok is False and detail["nodes"]["zones_without_link"] == 1
    _set(raw_driver, ref, "SET r.zone = ['energy', 'healthcare']")
    ok, detail, _ = _sectors(raw_driver)
    assert ok is True and detail["nodes"]["zones_without_sector_node"] == 1, "no healthcare node: unresolved"
    _set(raw_driver, ref, "SET r.zone = ['global']")
    ok, detail, _ = _sectors(raw_driver)
    assert ok is False and detail["nodes"]["links_without_zone"] == 1
    _set(raw_driver, ref, "SET r.zone = ['energy']")
    # an amber report holds no zone: not judged
    _set(raw_driver, ref, "SET r.tlp = 'amber', r.zone = null")
    ok, detail, _ = _sectors(raw_driver)
    assert ok is True and detail["nodes"]["judged_nodes"] == 1
    assert detail["item_statements"]["judged_pairs"] == 0, "the item statement of an amber report is not judged"


def test_an_item_recording_a_sector_its_report_does_not_state_fails_unless_revised(linked, raw_driver):
    ref = linked["uncapped"]["record_ref"]
    _run(
        raw_driver,
        "MATCH (:Indicator {value: 'a.test'})-[sf:SOURCED_FROM]->() SET sf.stated_refs = [$entry]",
        entry=f"finance|{ref}",
    )
    ok, detail, revised = _sectors(raw_driver)
    assert (ok, revised) == (False, None) and detail["item_statements"]["not_stated"] == 1
    assert detail["item_statements"]["examples"] == [{"record_ref": ref, "zone": "finance", "revised": False}]
    _set(raw_driver, ref, "SET r.revision = 2")
    ok, detail, revised = _sectors(raw_driver)
    assert (ok, revised) == (True, False) and detail["item_statements"]["not_stated_revised"] == 1


def test_unresolved_cves_and_names_are_counted(linked, raw_driver):
    ref = linked["uncapped"]["record_ref"]
    _, (_ok, before) = _members(raw_driver)
    base_linked = before["indicators_linked"]
    _set(raw_driver, ref, "SET r.cves_linked = 0, r.unresolved_cves = 1")
    (cve_ok, cve), _ = _members(raw_driver)
    assert cve_ok is False and cve["examples"] == [{"record_ref": ref, "unresolved": 1}]
    # review fix 2026-11-28: the retried record keeps linked indicators, so the test shows that both its linked and
    # its unresolved indicators leave the share (a plain sum of indicators_linked would keep its 2)
    _set(raw_driver, ref, "SET r.indicators_linked = 2, r.unresolved_indicators = 3")
    _, (ind_ok, _ind) = _members(raw_driver)
    assert ind_ok is False
    _, (ind_ok, ind) = _members(raw_driver, retry=[ref])
    assert ind_ok is True and ind["records_on_the_retry_list_left_out"] == 1
    assert ind["indicators_linked"] == base_linked - 2 and ind["unresolved_indicators"] == 0, ind
    _set(raw_driver, ref, "SET r.unresolved_malware = 1, r.unresolved_techniques = 2")
    ok, detail = _names(raw_driver)
    assert ok is False and detail["alienvault_otx"]["unresolved_techniques"] == 2
    assert detail["alienvault_otx"]["malware_examples"] == [{"record_ref": ref, "unresolved": 1}]


def test_a_report_link_to_the_global_marker_fails_10a3(linked, raw_driver, monkeypatch):
    _set(
        raw_driver,
        linked["uncapped"]["record_ref"],
        "MATCH (g:Sector {name: 'global'}) CREATE (r)-[:STATES_TARGETED_SECTOR {edgeguard_managed: true}]->(g)",
    )
    assert _row(raw_driver, rgc.STATED_GLOBAL_SECTOR_QUERY) == {"stated_links_to_global": 1}
    checks = _checks(raw_driver, monkeypatch)
    assert checks["no_global_sector_edges"]["ok"] is False
    detail = checks["no_global_sector_edges"]["detail"]
    assert detail["stated_links_to_global"] == 1 and detail["c"] == 0
    # §3.10: the count of report statements is separate; the judged set stays the TARGETS / AFFECTS links
    stated = _row(raw_driver, "MATCH ()-[r:STATES_TARGETED_SECTOR]->(:Sector) RETURN count(r) AS n")["n"]
    items = _row(raw_driver, "MATCH ()-[r:TARGETS|AFFECTS]->(:Sector) RETURN count(r) AS n")["n"]
    assert stated >= 2 and detail["judged_edges"] == items


# ---------------------------------------------------------------------------------------------------- 17o, 17p


def test_17o_fails_on_a_record_misp_no_longer_holds_or_a_changed_digest(linked, raw_driver, monkeypatch):
    uncapped, capped = linked["uncapped"], linked["capped"]
    checks = _checks(raw_driver, monkeypatch, _misp(uncapped))
    assert checks["report_records_match_misp"]["ok"] is False
    assert checks["report_records_match_misp"]["detail"]["alienvault_otx"]["examples"] == {
        "extra": [capped["record_ref"]]
    }
    changed = rr.build_record(
        rr.SOURCE_OTX,
        {k: v for k, v in uncapped.items() if k not in ("schema", "source", "record_ref", "digest")}
        | {"description": "revised neutral text"},
        max_indicators=rr.INDICATORS_HARD_MAX,
    )
    checks = _checks(raw_driver, monkeypatch, _misp(changed, capped))
    assert checks["report_records_match_misp"]["detail"]["alienvault_otx"]["digest_mismatch"] == 1


def test_17p_fails_on_a_missing_or_an_extra_link(linked, raw_driver, monkeypatch):
    uncapped, capped = linked["uncapped"], linked["capped"]
    ref = uncapped["record_ref"]
    _edge(raw_driver, ref, "REPORTS_CVE", "DELETE e")
    _set(raw_driver, ref, "SET r.cves_linked = 0, r.unresolved_cves = 1")
    checks = _checks(raw_driver, monkeypatch, _misp(uncapped, capped))
    sample = checks["report_links_match_misp_sample"]
    assert sample["ok"] is False and sample["detail"]["plan"]["by_type"]["REPORTS_CVE"]["missing"] == 1
    assert "after a DAG run's enrichment task" in sample["detail"]["hint"]
    assert sample["detail"]["plan"]["examples"] == [
        {"record_ref": ref, "REPORTS_CVE": {"missing": 1, "extra": 0, "cited_names": 0}}
    ]
    # the oracle sees it too: the CVE cites the report, which lists it, and has no link
    assert sample["detail"]["citations"]["defects"]["listed_not_linked"] == 1
    _node(raw_driver, "Malware", "name", "unstated")
    _set(
        raw_driver,
        ref,
        "MATCH (m:Malware {name: 'unstated'}) CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true, "
        "match_type: 'source_report'}]->(m)",
    )
    checks = _checks(raw_driver, monkeypatch, _misp(uncapped, capped))
    assert checks["report_links_match_misp_sample"]["detail"]["plan"]["by_type"]["REPORTS_MALWARE"]["extra"] == 1


def _stored_unresolved(raw_driver, ref: str) -> Dict[str, int]:
    row = _row(
        raw_driver,
        "MATCH (r:ThreatReport {record_ref: $ref}) "
        "RETURN [k IN keys(r) WHERE k STARTS WITH 'unresolved_' | [k, r[k]]] AS counters",
        {"ref": ref},
    )
    return {k: v for k, v in row["counters"]}


def test_17p_and_verify_report_links_count_unresolved_members_as_the_sync(client, raw_driver, monkeypatch):
    """2026-11-28: the audit's unresolved count per link type equals the node's ``unresolved_<kind>`` the link writer
    left. The record names a family with its ATT&CK software id whose base name is a node (resolved, although the name
    with the id has no node), two placeholder families (unresolved: no planned target), two actor names an actor node
    folded (one target) and one name no node has. Then the family's base node is deleted and the record linked again:
    the family counts once, not once per planned name."""
    spec = importlib.util.spec_from_file_location("verify_report_links_unresolved", VERIFY_LINKS_SCRIPT)
    assert spec is not None and spec.loader is not None
    vrl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vrl)
    record = _uncapped(
        malware_families=["TestMal - S9999", "Spyware", "Ransomware"], adversary="Sandworm, APT-C-13, Ghost Group Zz"
    )
    ref = record["record_ref"]
    _indicator(raw_driver, "ipv4", "198.51.100.1", cites=[ref])
    _indicator(raw_driver, "domain", "a.test", cites=[ref])
    _node(raw_driver, "CVE", "cve_id", "CVE-2026-10001")
    _node(raw_driver, "Malware", "name", "testmal")
    _node(raw_driver, "ThreatActor", "name", "sandworm team", merged_from=["sandworm", "apt-c-13"])
    _node(raw_driver, "Technique", "mitre_id", "T1190")
    _node(raw_driver, "Sector", "name", "energy")
    _write_node(client, raw_driver, record)
    ctx = _ctx(actors=[{"name": "sandworm team", "merged_from": ["sandworm", "apt-c-13"]}])
    plan = rl.plan_links(record, ctx, misp_event_ids=["137"])
    assert [r["name"] for r in plan.types[rl.REPORTS_MALWARE].rows] == ["testmal - s9999", "testmal"]
    assert plan.types[rl.REPORTS_MALWARE].unresolvable == 2 and plan.types[rl.REPORTS_ACTOR].unresolvable == 1

    def post(statement, params=None, timeout=180):
        return _rows(raw_driver, statement, params)

    for expected_malware in (2, 3):
        assert client.write_report_links([plan]).written == {ref}
        stored = _stored_unresolved(raw_driver, ref)
        assert (stored["unresolved_malware"], stored["unresolved_actors"]) == (expected_malware, 1), stored
        sample = _checks(raw_driver, monkeypatch, _misp(record))["report_links_match_misp_sample"]["detail"]["plan"]
        assert sample["records_with_differences"] == 0, sample
        result = vrl.verify(_misp(record), post=post)
        assert result["differing_written"] == [], result
        (item,) = result["results"]
        for rel_type in rl.LINK_TYPES[TR]:
            key = rl.unresolved_key(rel_type)
            assert sample["by_type"][rel_type]["unresolved"] == stored[key], (rel_type, sample["by_type"][rel_type])
            assert item["types"][rel_type]["unresolved"] == stored[key], (rel_type, item["types"][rel_type])
        assert item["types"][rl.REPORTS_MALWARE]["planned"] == 2
        # the base name's node is deleted: the next write links no name of the family
        _run(raw_driver, "MATCH (m:Malware {name: 'testmal'}) DETACH DELETE m")


# The planned target of each ThreatReport link type that a partner's edge joins to the report.
_PARTNER_TARGETS = {
    "REPORTS_INDICATOR": "(t:Indicator {indicator_type: 'ipv4', value: '198.51.100.1'})",
    "REPORTS_CVE": "(t:CVE {cve_id: 'CVE-2026-10001'})",
    "REPORTS_MALWARE": "(t:Malware {name: 'testmal'})",
    "REPORTS_ACTOR": "(t:ThreatActor {name: 'sandworm'})",
    "REPORTS_TECHNIQUE": "(t:Technique {mitre_id: 'T1190'})",
    "STATES_TARGETED_SECTOR": "(t:Sector {name: 'energy'})",
}


@pytest.mark.parametrize("order", ["before_the_first_write", "before_a_rebuild"])
def test_17p_and_verify_report_links_count_a_partners_edge_apart_from_missing(client, raw_driver, monkeypatch, order):
    """2026-11-28: a partner's edge of each ThreatReport link type (no ``edgeguard_managed``) joins the report to one
    planned target, before the first link write or before a rebuild of links EdgeGuard wrote. The link writer leaves
    each pair to the partner (a rebuild's token delete removes EdgeGuard's link of it) and the node counts each member
    unresolved. 17p and ``verify_report_links.py`` count each target as ``partner_edge``, not missing: no difference,
    both pass, and their unresolved counts equal the node's. The oracle explains the indicator and the CVE the same
    way (``partner_edge``). Before, the plan half failed with ``missing`` 1 per type."""
    spec = importlib.util.spec_from_file_location("verify_report_links_partner", VERIFY_LINKS_SCRIPT)
    assert spec is not None and spec.loader is not None
    vrl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vrl)
    record = _uncapped()
    ref = record["record_ref"]
    _targets(raw_driver, ref, _capped()["record_ref"])
    _write_node(client, raw_driver, record)
    plan = rl.plan_links(record, _ctx(actors=[{"name": "sandworm"}]), misp_event_ids=["137"])

    def partner_edges():
        for rel_type, target in _PARTNER_TARGETS.items():
            _run(
                raw_driver,
                f"MATCH (r:ThreatReport {{record_ref: $ref}}), {target} "
                f"CREATE (r)-[:{rel_type} {{sources: ['partner'], tlp: 'white'}}]->(t)",
                ref=ref,
            )

    if order == "before_the_first_write":
        partner_edges()
    else:
        assert client.write_report_links([plan]).written == {ref}
        assert _stored_unresolved(raw_driver, ref)["unresolved_total"] == 0
        partner_edges()
    assert client.write_report_links([plan]).written == {ref}
    managed = _rows(
        raw_driver,
        "MATCH (r:ThreatReport {record_ref: $ref})-[e]->(t) WHERE type(e) IN $types "
        "RETURN type(e) AS type, coalesce(e.edgeguard_managed, false) AS managed, count(*) AS n ORDER BY type, managed",
        {"ref": ref, "types": list(_PARTNER_TARGETS)},
    )
    assert {(r["type"], r["managed"]): r["n"] for r in managed} == {
        **{(t, False): 1 for t in _PARTNER_TARGETS},
        ("REPORTS_INDICATOR", True): 1,  # the domain only
    }
    stored = _stored_unresolved(raw_driver, ref)
    assert stored["unresolved_total"] == 6 and all(stored[rl.unresolved_key(t)] == 1 for t in _PARTNER_TARGETS)

    sample = _checks(raw_driver, monkeypatch, _misp(record))["report_links_match_misp_sample"]
    plan_detail = sample["detail"]["plan"]
    assert sample["ok"] is True and plan_detail["records_with_differences"] == 0, sample["detail"]
    for rel_type in rl.LINK_TYPES[TR]:
        totals = plan_detail["by_type"][rel_type]
        expected = 1 if rel_type in _PARTNER_TARGETS else 0
        assert (totals["partner_edge"], totals["missing"]) == (expected, 0), (rel_type, totals)
        assert totals["unresolved"] == stored[rl.unresolved_key(rel_type)], (rel_type, totals)
    citations = sample["detail"]["citations"]
    assert citations["explained"]["partner_edge"] == 2 and sum(citations["defects"].values()) == 0, citations

    def post(statement, params=None, timeout=180):
        return _rows(raw_driver, statement, params)

    result = vrl.verify(_misp(record), post=post)
    assert result["differing_written"] == [] and result["not_planned"] == 0, result
    (item,) = result["results"]
    for rel_type, counts in item["types"].items():
        expected = 1 if rel_type in _PARTNER_TARGETS else 0
        assert (counts["partner_edge"], counts["missing"]) == (expected, 0), (rel_type, counts)
        assert counts["unresolved"] == stored[rl.unresolved_key(rel_type)], (rel_type, counts)
    # the partner's edges gone (the partner deleted them), the targets are missing again: 17p fails; an EdgeGuard edge
    # of another match type is no partner's edge (the link writer would rewrite it), so its target is missing too
    _run(raw_driver, "MATCH (:ThreatReport)-[e]->() WHERE e.sources = ['partner'] DELETE e")
    _run(
        raw_driver,
        f"MATCH (r:ThreatReport {{record_ref: $ref}}), {_PARTNER_TARGETS['REPORTS_INDICATOR']} "
        "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true, match_type: 'otx_pulse_attribute'}]->(t)",
        ref=ref,
    )
    sample = _checks(raw_driver, monkeypatch, _misp(record))["report_links_match_misp_sample"]
    assert sample["ok"] is False
    by_type = sample["detail"]["plan"]["by_type"]
    assert all((by_type[t]["missing"], by_type[t]["partner_edge"]) == (1, 0) for t in _PARTNER_TARGETS), by_type
    result = vrl.verify(_misp(record), post=post)
    assert result["differing_written"] == [ref] and result["by_type"]["REPORTS_INDICATOR"]["partner_edge"] == 0


def test_the_oracle_explains_a_stale_citation_and_a_dedup_and_fails_otherwise(linked, raw_driver):
    uncapped, capped = linked["uncapped"], linked["capped"]
    ref = uncapped["record_ref"]
    records = {ref: uncapped, capped["record_ref"]: capped}
    # a node MISP held from another pulse: linked, not cited
    _run(
        raw_driver,
        "MATCH (:Indicator {value: 'a.test'})-[sf:SOURCED_FROM]->() SET sf.source_refs = ['alienvault_otx:other']",
    )
    ok, detail = _oracle(raw_driver, records)
    assert ok is True and detail["explained"]["cross_event_dedup"] == 1 and detail["records_matching_exactly"] == 0
    # a node citing the report without a link, the record unrevised: a defect
    _indicator(raw_driver, "ipv4", "198.51.100.77", cites=[ref])
    ok, detail = _oracle(raw_driver, records)
    assert (
        ok is False
        and detail["defects"]["cited_not_listed"] == 1
        and detail["defect_examples"] == {"cited_not_listed": [ref]}
    )
    # the same for a revised record: a stale citation (MISP keeps the attributes of every version)
    revised = rr.build_record(
        rr.SOURCE_OTX,
        {k: v for k, v in uncapped.items() if k not in ("schema", "source", "record_ref", "digest")} | {"revision": 2},
        max_indicators=rr.INDICATORS_HARD_MAX,
    )
    ok, detail = _oracle(raw_driver, {ref: revised, capped["record_ref"]: capped})
    assert ok is True and detail["explained"]["revision"] == 1


def test_the_compared_names_are_counted_on_the_written_links(linked, client, raw_driver, monkeypatch):
    """2026-11-29 (the iMac run of 2026-11-27): 17p and ``verify_report_links.py`` count, per REPORTS_MALWARE /
    REPORTS_ACTOR type, the links whose names were compared, on links the link writer wrote. The fixture's two records
    state their family and actor by the nodes' names: links compared, 0 names. A third record states the family with
    its ATT&CK software id and the actor by a name the alias merge folded into the node: its links cite those names,
    1 each. A fourth, amber, states the same: its links hold no name, 0. No difference in any run."""
    rm, ra = rl.REPORTS_MALWARE, rl.REPORTS_ACTOR
    uncapped, capped = linked["uncapped"], linked["capped"]

    def post(statement, params=None, timeout=180):
        return _rows(raw_driver, statement, params)

    spec = importlib.util.spec_from_file_location("verify_report_links_cited_count", VERIFY_LINKS_SCRIPT)
    assert spec is not None and spec.loader is not None
    vrl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vrl)

    plan = _checks(raw_driver, monkeypatch, _misp(uncapped, capped))["report_links_match_misp_sample"]["detail"]["plan"]
    assert plan["records_with_differences"] == 0 and plan["cited_names_compared"] == {rm: 0, ra: 0}, plan
    assert plan["by_type"][rm]["linked"] == 1 and plan["by_type"][ra]["linked"] == 1, "links compared, no name"
    result = vrl.verify(_misp(uncapped, capped), post=post)
    assert result["differing_written"] == [] and result["cited_names_compared"] == {rm: 0, ra: 0}

    _run(raw_driver, "MATCH (a:ThreatActor {name: 'sandworm'}) SET a.merged_from = ['testbear group']")
    stated = dict(malware_families=["TestMal - S0154"], adversary="Testbear Group")
    named = _record("0000000000000000000000d1", **stated)
    amber = _record("0000000000000000000000d2", tlp="amber", **stated)
    assert amber["tlp"] == "amber"
    for record in (named, amber):
        _write_node(client, raw_driver, record)
    ctx = _ctx(actors=[{"name": "sandworm", "merged_from": ["testbear group"]}])
    assert client.write_report_links([rl.plan_links(r, ctx, misp_event_ids=["137"]) for r in (named, amber)]).written
    cited = _rows(
        raw_driver,
        "MATCH (r:ThreatReport)-[e:REPORTS_MALWARE|REPORTS_ACTOR]->() WHERE e.cited_names IS NOT NULL "
        "RETURN r.record_ref AS ref, type(e) AS type ORDER BY type",
    )
    assert cited == [{"ref": named["record_ref"], "type": ra}, {"ref": named["record_ref"], "type": rm}], cited

    records = (uncapped, capped, named, amber)
    sample = _checks(raw_driver, monkeypatch, _misp(*records))["report_links_match_misp_sample"]
    plan = sample["detail"]["plan"]
    assert sample["ok"] is True and plan["records_with_differences"] == 0, sample["detail"]
    assert plan["sampled"] == {"capped": 1, "restricted": 1, "others": 2}, plan["sampled"]
    assert plan["cited_names_compared"] == {rm: 1, ra: 1}, plan["cited_names_compared"]
    assert (plan["by_type"][rm]["linked"], plan["by_type"][rm]["cited_names_compared"]) == (3, 1), plan["by_type"][rm]
    assert (plan["by_type"][ra]["linked"], plan["by_type"][ra]["cited_names_compared"]) == (3, 1), plan["by_type"][ra]
    assert "testbear" not in json.dumps(sample, default=str).lower(), "counts only"
    result = vrl.verify(_misp(*records), post=post)
    assert result["differing_written"] == [] and result["cited_names_compared"] == {rm: 1, ra: 1}
    per_record = {item["record_ref"]: item["types"] for item in result["results"]}
    assert (
        per_record[named["record_ref"]][rm]["cited_names_compared"],
        per_record[named["record_ref"]][ra]["cited_names_compared"],
    ) == (1, 1)
    for ref in (uncapped["record_ref"], capped["record_ref"], amber["record_ref"]):
        assert (per_record[ref][rm]["cited_names_compared"], per_record[ref][ra]["cited_names_compared"]) == (0, 0), ref
    assert per_record[amber["record_ref"]][rm]["linked"] == 1 and per_record[amber["record_ref"]][ra]["linked"] == 1
    assert "testbear" not in json.dumps(result).lower(), "counts only"

    # a name planted on the amber report's actor link and the names taken off the named report's family link (two
    # defects): each is compared and a difference, both counted, none named
    _run(
        raw_driver,
        "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_ACTOR]->() SET e.cited_names = ['plantedalias']",
        ref=amber["record_ref"],
    )
    _run(
        raw_driver,
        "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_MALWARE]->() SET e.cited_names = null",
        ref=named["record_ref"],
    )
    sample = _checks(raw_driver, monkeypatch, _misp(*records))["report_links_match_misp_sample"]
    plan = sample["detail"]["plan"]
    assert sample["ok"] is False and plan["cited_names_compared"] == {rm: 1, ra: 2}, plan["cited_names_compared"]
    assert (plan["by_type"][ra]["cited_names"], plan["by_type"][ra]["cited_names_compared"]) == (1, 2)
    assert (plan["by_type"][rm]["cited_names"], plan["by_type"][rm]["cited_names_compared"]) == (1, 1)
    assert "plantedalias" not in json.dumps(sample, default=str), "counts only"
    result = vrl.verify(_misp(*records), post=post)
    assert sorted(result["differing_written"]) == sorted([named["record_ref"], amber["record_ref"]])
    assert result["cited_names_compared"] == {rm: 1, ra: 2} and "plantedalias" not in json.dumps(result)


# ---------------------------------------------------------------------------------------------------- the sentinel


def test_no_link_check_returns_a_reports_text(client, raw_driver, monkeypatch):
    """Marker strings in every text a report states (title, description, adversary, industries, tags, family names; a
    family whose node name differs in case puts one in ``cited_names``): no check statement and no check detail of
    17i-17p returns one."""
    record = _uncapped(
        title=f"{SENTINEL} title",
        description=f"{SENTINEL} description",
        adversary=f"{SENTINEL} Group",
        industries=["Energy", f"{SENTINEL} industry"],
        tags=[f"{SENTINEL} tag"],
        malware_families=[f"{SENTINEL}Mal - S0154"],
    )
    capped = _capped()
    _targets(raw_driver, record["record_ref"], capped["record_ref"])
    _node(raw_driver, "Malware", "name", f"{SENTINEL}Mal".lower())
    _run(
        raw_driver,
        "MATCH (a:ThreatActor {name: 'sandworm'}) SET a.merged_from = [$folded]",
        folded=f"{SENTINEL} group".lower(),
    )
    for r in (record, capped):
        _write_node(client, raw_driver, r)
    ctx = _ctx(actors=[{"name": "sandworm", "merged_from": [f"{SENTINEL} group".lower()]}])
    assert client.write_report_links([rl.plan_links(r, ctx, misp_event_ids=["137"]) for r in (record, capped)]).written
    cited = _run(
        raw_driver,
        "MATCH ()-[e:REPORTS_MALWARE|REPORTS_ACTOR]->() WHERE e.cited_names IS NOT NULL "
        "RETURN type(e) AS type, e.cited_names AS c ORDER BY type",
    )
    assert cited == [
        {"type": "REPORTS_ACTOR", "c": [f"{SENTINEL} Group"]},
        {"type": "REPORTS_MALWARE", "c": [f"{SENTINEL}Mal - S0154"]},
    ], "the stated spellings are on the edges"
    # defects whose examples the statements return
    _set(raw_driver, record["record_ref"], "SET r.indicators_linked = 7, r.unresolved_malware = 1, r.revision = 1")
    _indicator(raw_driver, "ipv4", "198.51.100.88", cites=[record["record_ref"]])
    answers = [
        *[
            _rows(raw_driver, rgc.LINKS_FOLLOW_COUNTERS_QUERIES[lb], rgc.links_follow_counters_params())
            for lb in (TR, VA)
        ],
        *[_rows(raw_driver, rgc.LINK_EVIDENCE_QUERIES[t], rgc.link_evidence_params(t)) for t in rgc.REPORT_REL_TYPES],
        _rows(raw_driver, rgc.STATED_SECTORS_QUERY, rgc.stated_sectors_params()),
        _rows(raw_driver, rgc.OTX_STATED_REFS_QUERY, rgc.stated_sectors_params()),
        _rows(raw_driver, rgc.MEMBERS_RESOLVE_QUERY, rgc.members_resolve_params()),
        _rows(raw_driver, rgc.NAMES_UNRESOLVED_QUERY),
        _rows(raw_driver, rgc.STATED_GLOBAL_SECTOR_QUERY),
        _rows(raw_driver, rgc.MISP_MATCH_NODES_QUERY),
        _rows(raw_driver, rgc.ORACLE_REPORTS_QUERY, rgc.oracle_params()),
        _rows(raw_driver, rgc.ORACLE_LINKED_QUERY, rgc.oracle_params()),
        _rows(raw_driver, rgc.ORACLE_CITED_QUERY, rgc.oracle_params()),
    ]
    dumped = json.dumps(answers, default=str)
    assert SENTINEL.lower() not in dumped.lower()
    checks = _checks(raw_driver, monkeypatch, _misp(record, capped))
    details = json.dumps({k: v["detail"] for k, v in checks.items() if k.startswith("report_")}, default=str)
    assert SENTINEL.lower() not in details.lower()
    # the defects were seen (the statements read the marked nodes, they did not miss them)
    assert checks["report_links_follow_counters"]["ok"] is False and checks["report_names_unresolved"]["ok"] is False
    assert checks["report_links_match_misp_sample"]["detail"]["citations"]["defects"]["cited_not_listed"] == 1
    assert _report(raw_driver, record["record_ref"])["title"].startswith(SENTINEL), "the marker is on the node"
