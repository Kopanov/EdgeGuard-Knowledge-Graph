"""The report node checks on a real Neo4j (2026-11-28, ``report_graph_checks``; acceptance checks 17a-17h and 17u).

``tests/test_report_graph_checks.py`` judges the verdicts on rows; only a database shows what the statements count.
This module writes report nodes as the sync writes them (``report_nodes.node_row`` of records of the test MISP,
``Neo4jClient.merge_reports_batch``), runs every statement and the acceptance script's report checks on them, and
asserts that each passes; then it plants one defect at a time (a key removed, a date stored as a string, a second
``SOURCED_FROM``, a wrong uuid, a text over its cap, raw text, a title on an amber report, a sector label on it, an
edge with stated text, an OTX pulse copy of an amber pulse, an item citing a record without its node, a key outside
the schema) and asserts that the statement counts it and the verdict fails. A sentinel test puts marker strings in
every text a report holds and checks that no statement returns one. Last, the delivery statements: a CISA ICS
graph whose CVE edges were lost fails check 10 although its advisory nodes hold 1,030 edges.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only
nodes labelled ``EdgeGuardIT`` (the report nodes get the label after each write), refuses a database holding any
other node. The indexes the schema test creates are dropped again.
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

import graph_shape_checks as gsc  # noqa: E402
import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
TR, VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY
ENERGY = "alienvault_otx_otx_actor_malware_energy"  # white, its description over 500 characters
GREEN = "alienvault_otx_otx_tlp_green"
ADVISORY = "cisa_ics_ics_medical_kind"
SENTINEL = "EGSENTINEL7f3a"


def _fixture(name):
    fixture = json.loads((LIVE / "records" / f"{name}.json").read_text(encoding="utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _node_row(record, row, *, tlp=None):
    return rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=tlp or record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )


def _rebuilt(record, **fields):
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _label_report_nodes(raw_driver):
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}"
        ).consume()


@pytest.fixture
def client(raw_driver):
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
    _label_report_nodes(raw_driver)
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _write(client, raw_driver, rows_by_label: Dict[str, list]):
    try:
        for label, rows in rows_by_label.items():
            result = client.merge_reports_batch(label, rows)
            assert result.failed == {}, result.failed
    finally:
        _label_report_nodes(raw_driver)


@pytest.fixture
def reports(client, raw_driver):
    """Three white / green records written as the sync writes them: two OTX pulses (one description over 500
    characters), one CISA ICS advisory."""
    energy, erow = _fixture(ENERGY)
    green, grow = _fixture(GREEN)
    advisory, arow = _fixture(ADVISORY)
    _write(
        client,
        raw_driver,
        {TR: [_node_row(energy, erow), _node_row(green, grow)], VA: [_node_row(advisory, arow)]},
    )
    return {"energy": energy, "green": green, "advisory": advisory, "rows": {"energy": erow, "advisory": arow}}


def _run(driver, statement: str, **params) -> None:
    with driver.session() as session:
        session.run(statement, **params).consume()


def _rows(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    with driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _row(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _rows(driver, statement, params)
    assert len(rows) == 1, rows
    return rows[0]


def _by_label(driver, queries) -> Dict[str, Dict[str, Any]]:
    return {label: _row(driver, queries[label], rgc.node_params(label)) for label in rgc.REPORT_NODE_LABELS}


def _complete(driver):
    return rgc.nodes_complete_verdict(_by_label(driver, rgc.NODES_COMPLETE_QUERIES), {})


def _text(driver):
    return rgc.text_within_cap_verdict(
        _by_label(driver, rgc.TEXT_NODES_QUERIES), _by_label(driver, rgc.TEXT_EDGES_QUERIES)
    )


def _restricted(driver):
    return rgc.restricted_verdict(_by_label(driver, rgc.RESTRICTED_QUERIES))


def _closed(driver):
    return rgc.closed_schema_verdict(_by_label(driver, rgc.CLOSED_SCHEMA_QUERIES))


def _uuids(driver):
    return rgc.uuids_verdict(
        {label: _rows(driver, rgc.NODE_UUIDS_QUERIES[label]) for label in rgc.REPORT_NODE_LABELS}, rr.report_uuid
    )


def _refs(driver, excluded=()):
    return rgc.refs_resolve_verdict(
        _rows(driver, rgc.REFS_RESOLVE_QUERY, rgc.refs_resolve_params(excluded)), state_given=bool(excluded)
    )


def _set(driver, ref: str, cypher: str, **params) -> None:
    _run(
        driver,
        f"MATCH (n {{record_ref: $ref}}) WHERE n:ThreatReport OR n:VulnerabilityAdvisory {cypher}",
        ref=ref,
        **params,
    )


# ---------------------------------------------------------------------------------------------------- written nodes


def test_the_written_nodes_pass_every_check(reports, raw_driver):
    complete = _by_label(raw_driver, rgc.NODES_COMPLETE_QUERIES)
    assert {lb: (r["nodes"], r["open_nodes"]) for lb, r in complete.items()} == {TR: (2, 2), VA: (1, 1)}
    assert all(complete[lb][c] == 0 for lb in complete for c in rgc.NODES_COMPLETE_DEFECTS), complete
    assert _complete(raw_driver)[0] is True
    assert _uuids(raw_driver)[0] is True
    ok, detail = _text(raw_driver)
    assert ok is True and detail["nodes"][TR]["cut_descriptions"] == 1 and detail["edges_exercised"] is False
    assert detail["edges"][TR]["edges"] == 2 and detail["edges"][VA]["edges"] == 1, "each node's SOURCED_FROM"
    assert _restricted(raw_driver)[0] is None, "no restricted report: not exercised"
    assert _closed(raw_driver)[0] is True
    inventory = _rows(raw_driver, rgc.INVENTORY_NODES_QUERY)
    assert [(r["label"], r["tlp"], r["nodes"], r["managed"]) for r in inventory] == [
        (TR, "green", 1, 1),
        (TR, "white", 1, 1),
        (VA, "white", 1, 1),
    ]
    assert _rows(raw_driver, rgc.INVENTORY_LINKS_QUERY, rgc.inventory_params()) == []
    assert _row(raw_driver, rgc.INVENTORY_COUNTERS_QUERIES[TR])["counters"]["indicators_linked"] == 0
    assert _row(raw_driver, rgc.REPORT_NODE_COUNTS_QUERY) == {TR: 2, VA: 1}
    sources = {r["source_id"]: r for r in _rows(raw_driver, gsc.SOURCE_SOURCED_FROM_QUERY)}
    assert sources["alienvault_otx"] == {
        "source_id": "alienvault_otx",
        "sourced_from": 2,
        "item_sourced_from": 0,
        "report_sourced_from": 2,
    }


def test_an_amber_report_passes_the_restricted_check_and_text_on_it_fails(reports, client, raw_driver):
    """T4-29: the green record rebuilt as amber; the node keeps ids, dates, counts; then each defect fails 17f."""
    green, row = reports["green"], _fixture(GREEN)[1]
    amber = _rebuilt(green, tlp="amber")
    _write(client, raw_driver, {TR: [_node_row(amber, row, tlp="amber")]})
    ok, detail = _restricted(raw_driver)
    assert ok is True and detail[TR]["restricted_nodes"] == 1
    assert _complete(raw_driver)[0] is True and _closed(raw_driver)[0] is True
    ref = amber["record_ref"]
    # 2026-11-28: a stated name list of the link phase is text a restricted node does not hold
    _set(raw_driver, ref, "SET n.actor_names = ['Stated Actor']")
    assert _restricted(raw_driver)[0] is False
    assert _by_label(raw_driver, rgc.RESTRICTED_QUERIES)[TR]["with_other_keys"] == 1
    _set(raw_driver, ref, "REMOVE n.actor_names SET n.actor_names_dropped = 2, n.technique_ids = ['T1190']")
    assert _restricted(raw_driver)[0] is True, "a count and ids stay"
    _set(raw_driver, ref, "SET n.title = 'kept text'")
    assert _restricted(raw_driver)[0] is False
    assert _by_label(raw_driver, rgc.RESTRICTED_QUERIES)[TR]["with_other_keys"] == 1
    _set(raw_driver, ref, "REMOVE n.title SET n:Energy")
    assert _by_label(raw_driver, rgc.RESTRICTED_QUERIES)[TR]["with_sector_label"] == 1
    _set(raw_driver, ref, "REMOVE n:Energy")
    _run(
        raw_driver,
        f"MATCH (n:ThreatReport {{record_ref: $ref}}) CREATE (m:Malware:{LABEL} {{name: 'stated-malware'}}) "
        "CREATE (n)-[:REPORTS_MALWARE {cited_names: ['Stated']}]->(m)",
        ref=ref,
    )
    assert _by_label(raw_driver, rgc.RESTRICTED_QUERIES)[TR]["edges_with_text"] == 1
    assert _restricted(raw_driver)[0] is False


def test_a_report_without_a_tlp_counts_as_restricted(reports, raw_driver):
    _set(raw_driver, reports["advisory"]["record_ref"], "REMOVE n.tlp")
    rows = _by_label(raw_driver, rgc.RESTRICTED_QUERIES)
    assert rows[VA]["restricted_nodes"] == 1 and rows[VA]["with_other_keys"] == 1  # it holds its title
    assert _restricted(raw_driver)[0] is False
    assert _complete(raw_driver)[0] is False, "tlp is required"


# ---------------------------------------------------------------------------------------------------- planted defects


@pytest.mark.parametrize(
    "who, cypher, column",
    [
        ("energy", "REMOVE n.record_digest", "missing_required"),
        ("advisory", "REMOVE n.cve_count", "missing_required"),
        ("energy", "SET n.published = '2026-11-01T00:00:00Z'", "dates_not_datetime"),
        ("advisory", "SET n.record_id = 'ICSA-00-000-00'", "record_ref_mismatch"),
        ("energy", "SET n.source = ['cisa_ics']", "wrong_source"),
        ("energy", "SET n:VulnerabilityAdvisory", "wrong_source"),
        ("advisory", "SET n.active = true", "aging_keys"),
        ("energy", "WITH n MATCH (n)-[r:SOURCED_FROM]->() SET r.raw_data = '{}'", "wrong_sourced_from"),
        (
            "energy",
            "WITH n MATCH (n)-[r:SOURCED_FROM]->() SET r.source_refs = ['alienvault_otx:other']",
            "wrong_sourced_from",
        ),
        (
            "advisory",
            "WITH n MATCH (s:Source {source_id: 'alienvault_otx'}) CREATE (n)-[:SOURCED_FROM]->(s)",
            "wrong_sourced_from",
        ),
        ("advisory", "WITH n MATCH (n)-[r:SOURCED_FROM]->() DELETE r", "wrong_sourced_from"),
        # a second edge to the node's own Source naming the record alone: only "exactly one" catches it
        (
            "energy",
            "WITH n MATCH (s:Source {source_id: 'alienvault_otx'}) "
            "CREATE (n)-[:SOURCED_FROM {source_refs: [n.record_ref]}]->(s)",
            "wrong_sourced_from",
        ),
        (
            "advisory",
            "WITH n MATCH (s:Source {source_id: 'cisa_ics'}) CREATE (n)-[:SOURCED_FROM {source_refs: [n.record_ref]}]->(s)",
            "wrong_sourced_from",
        ),
    ],
)
def test_each_completeness_defect_is_counted_and_fails(reports, raw_driver, who, cypher, column):
    _set(raw_driver, reports[who]["record_ref"], cypher)
    rows = _by_label(raw_driver, rgc.NODES_COMPLETE_QUERIES)
    assert sum(rows[lb][column] for lb in rows) >= 1, rows
    assert _complete(raw_driver)[0] is False


def test_a_wrong_uuid_fails(reports, raw_driver):
    _set(raw_driver, reports["advisory"]["record_ref"], "SET n.uuid = $uuid", uuid=rr.report_uuid("cisa_ics:x", VA))
    ok, detail = _uuids(raw_driver)
    assert ok is False and detail[VA]["examples"] == [reports["advisory"]["record_ref"]]


@pytest.mark.parametrize(
    "cypher, column",
    [
        ("SET n.title = $long", "over_cap"),
        ("SET n.report_tags = ['ok', $item]", "over_cap"),
        ("SET n.description = 'the whole description'", "raw_text"),
        ("WITH n MATCH (n)-[r:SOURCED_FROM]->() SET r.raw_data = '{}'", "raw_text"),
        ("WITH n MATCH (n)-[r:SOURCED_FROM]->() SET r.note = $long", "over_cap"),
    ],
)
def test_text_over_its_cap_or_raw_text_fails(reports, raw_driver, cypher, column):
    _set(raw_driver, reports["energy"]["record_ref"], cypher, long="x" * 601, item="y" * 501)
    ok, detail = _text(raw_driver)
    assert ok is False
    assert detail["nodes"][TR][column] + detail["edges"][TR][column] == 1


def test_a_product_name_over_300_characters_fails_on_an_advisory(reports, raw_driver):
    _set(raw_driver, reports["advisory"]["record_ref"], "SET n.products = [$name]", name="p" * 301)
    assert _text(raw_driver)[0] is False
    _set(raw_driver, reports["advisory"]["record_ref"], "SET n.products = [$name]", name="p" * 300)
    assert _text(raw_driver)[0] is True


def test_a_key_outside_the_schema_fails_and_a_partners_node_is_not_judged(reports, raw_driver):
    _set(raw_driver, reports["green"]["record_ref"], "SET n.legacy_prop = 1")
    ok, detail = _closed(raw_driver)
    assert ok is False and detail[TR]["extra_keys"] == ["legacy_prop"]
    _set(raw_driver, reports["green"]["record_ref"], "REMOVE n.edgeguard_managed SET n.edgeguard_enriched = true")
    ok, detail = _closed(raw_driver)
    assert ok is True and detail[TR]["partner_nodes"] == 1


def _otx_indicator(driver, value: str, refs: List[str], raw: Optional[Dict[str, Any]] = None) -> None:
    _run(
        driver,
        f"MATCH (s:Source {{source_id: 'alienvault_otx'}}) CREATE (i:Indicator:{LABEL} {{value: $value}}) "
        "CREATE (i)-[:SOURCED_FROM {source: 'alienvault_otx', source_refs: $refs, raw_data: $raw, "
        "edgeguard_managed: true}]->(s)",
        value=value,
        refs=refs,
        raw=json.dumps(raw, default=str) if raw is not None else None,
    )


def test_an_indicator_citing_a_record_without_its_node_fails_unless_listed(reports, raw_driver):
    ref = reports["energy"]["record_ref"]
    _otx_indicator(raw_driver, "203.0.113.1", [ref])
    ok, detail = _refs(raw_driver)
    assert ok is True and detail["by_source"][0]["resolved"] == 1
    _otx_indicator(raw_driver, "203.0.113.2", [ref, "alienvault_otx:6a0000000000000000000001", "threatfox:9"])
    ok, detail = _refs(raw_driver)
    (row,) = detail["by_source"]
    assert ok is False and (row["refs"], row["unresolved"], row["examples"]) == (
        2,
        1,
        ["alienvault_otx:6a0000000000000000000001"],
    )
    ok, detail = _refs(raw_driver, excluded=["alienvault_otx:6a0000000000000000000001"])
    assert ok is True and detail["by_source"][0]["excluded_refs"] == ["alienvault_otx:6a0000000000000000000001"]
    # a CISA ICS CVE citing an advisory without its node
    _run(
        raw_driver,
        f"MATCH (s:Source {{source_id: 'cisa_ics'}}) CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-1'}}) "
        "CREATE (c)-[:SOURCED_FROM {source: 'cisa_ics', source_refs: ['cisa_ics:ICSA-26-999-01', $ref]}]->(s)",
        ref=reports["advisory"]["record_ref"],
    )
    ok, detail = _refs(raw_driver, excluded=["alienvault_otx:6a0000000000000000000001"])
    ics = next(r for r in detail["by_source"] if r["source"] == "cisa_ics")
    assert ok is False and ics["examples"] == ["cisa_ics:ICSA-26-999-01"] and ics["resolved"] == 1


def test_an_otx_copy_of_a_pulse_that_is_not_public_must_carry_no_pulse_text(reports, raw_driver):
    _otx_indicator(raw_driver, "203.0.113.3", [], {"value": "203.0.113.3", "pulse_tlp": "white", "pulse_name": "P"})
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    assert rgc.pulse_copies_verdict(row)[0] is None, "a white pulse's copy is not judged"
    _otx_indicator(raw_driver, "203.0.113.4", [], {"value": "203.0.113.4", "pulse_tlp": "amber", "pulse_name": ""})
    _otx_indicator(raw_driver, "203.0.113.5", [], {"value": "203.0.113.5", "pulse_tlp": ""})
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    assert (row["judged_edges"], row["with_copies"]) == (2, 0) and rgc.pulse_copies_verdict(row)[0] is True
    _otx_indicator(
        raw_driver,
        "203.0.113.6",
        [],
        {"value": "203.0.113.6", "pulse_tlp": "TLP:RED", "pulse_tags": ["stated"], "description": "text"},
    )
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    assert (row["judged_edges"], row["with_copies"]) == (3, 1) and rgc.pulse_copies_verdict(row)[0] is False
    assert row["examples"] == [
        {"kind": "indicator", "tlp": "red", "source_refs": [], "keys": ["pulse_tags", "description"]}
    ]


def _otx_cve(driver, cve_id: str, raw: Dict[str, Any]) -> None:
    _run(
        driver,
        f"MATCH (s:Source {{source_id: 'alienvault_otx'}}) CREATE (c:CVE:{LABEL} {{cve_id: $cve_id}}) "
        "CREATE (c)-[:SOURCED_FROM {source: 'alienvault_otx', source_refs: [], raw_data: $raw}]->(s)",
        cve_id=cve_id,
        raw=json.dumps(raw, default=str),
    )


def test_an_otx_cve_copy_that_is_not_public_must_carry_no_description(reports, raw_driver):
    """2026-11-28: an OTX indicator of type CVE carries the IOC's description; its copy is judged by the item's TLP
    (raised by the sync's gate to a stricter known pulse level)."""
    _otx_cve(raw_driver, "CVE-2026-0001", {"type": "vulnerability", "tlp": "white", "description": "public text"})
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    assert rgc.pulse_copies_verdict(row)[0] is None, "a white item's copy is not judged"
    _otx_cve(raw_driver, "CVE-2026-0002", {"type": "vulnerability", "tlp": "amber", "description": None})
    _otx_cve(raw_driver, "CVE-2026-0003", {"type": "vulnerability", "tlp": "amber", "description": ""})
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    # a null description is not even parsed; an empty one is judged and holds no text
    assert (row["judged_edges"], row["judged_cve_edges"], row["with_copies"]) == (1, 1, 0)
    assert rgc.pulse_copies_verdict(row)[0] is True
    _otx_cve(raw_driver, "CVE-2026-0004", {"type": "vulnerability", "tlp": "TLP:AMBER", "description": "amber text"})
    row = _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())
    assert (row["judged_edges"], row["judged_cve_edges"], row["with_copies"]) == (2, 2, 1)
    assert rgc.pulse_copies_verdict(row)[0] is False
    assert row["examples"] == [{"kind": "cve", "tlp": "amber", "source_refs": [], "keys": ["description"]}]
    assert "amber text" not in json.dumps(row, default=str)


def test_the_schema_check_on_the_indexes_the_sync_creates(client, raw_driver):
    def names():
        with raw_driver.session() as session:
            return {r["name"] for r in session.run("SHOW INDEXES YIELD name RETURN name")} | {
                r["name"] for r in session.run("SHOW CONSTRAINTS YIELD name RETURN name")
            }

    before = names()
    try:
        assert (
            rgc.schema_verdict(
                _rows(raw_driver, rgc.SCHEMA_INDEXES_QUERY, rgc.schema_params("indexes")),
                _rows(raw_driver, rgc.SCHEMA_CONSTRAINTS_QUERY, rgc.schema_params("constraints")),
            )[0]
            is False
        ), "nothing created yet"
        _made, constraint_errors = client.create_constraints()
        assert constraint_errors == 0
        _created, errors = client.create_indexes()
        assert errors == 0
        _run(raw_driver, "CALL db.awaitIndexes(120)")
        ok, detail = rgc.schema_verdict(
            _rows(raw_driver, rgc.SCHEMA_INDEXES_QUERY, rgc.schema_params("indexes")),
            _rows(raw_driver, rgc.SCHEMA_CONSTRAINTS_QUERY, rgc.schema_params("constraints")),
        )
        assert ok is True, detail["problems"]
        _run(raw_driver, "DROP INDEX report_text IF EXISTS")
        ok, detail = rgc.schema_verdict(
            _rows(raw_driver, rgc.SCHEMA_INDEXES_QUERY, rgc.schema_params("indexes")),
            _rows(raw_driver, rgc.SCHEMA_CONSTRAINTS_QUERY, rgc.schema_params("constraints")),
        )
        assert ok is False and detail["problems"] == ["report_text: missing"]
    finally:
        with raw_driver.session() as session:
            constraints = {r["name"] for r in session.run("SHOW CONSTRAINTS YIELD name RETURN name")}
            for name in sorted(constraints - before):
                session.run(f"DROP CONSTRAINT `{name}` IF EXISTS").consume()
            indexes = {r["name"] for r in session.run("SHOW INDEXES YIELD name RETURN name")}
            for name in sorted(indexes - before):
                session.run(f"DROP INDEX `{name}` IF EXISTS").consume()
    assert names() == before


def test_no_statement_returns_a_reports_text(client, raw_driver):
    """The sentinel test: marker strings in the title, summary and stated names of public and amber reports, on the
    edges' stated text and in an OTX pulse copy; every report statement runs, and none of its answers holds one."""
    energy, erow = _fixture(ENERGY)
    advisory, arow = _fixture(ADVISORY)
    marked = _rebuilt(
        energy,
        title=f"{SENTINEL} title",
        description=f"{SENTINEL} description " + "word " * 200,
        industries=[f"{SENTINEL} industry", "Energy"],
        tags=[f"{SENTINEL} tag"],
        adversary=f"{SENTINEL} actor",
    )
    amber = _rebuilt(marked, record_id="0" * 24, tlp="amber")
    ics = _rebuilt(advisory, title=f"{SENTINEL} advisory", vendors=[f"{SENTINEL} vendor"], products=[f"{SENTINEL} p"])
    _write(
        client,
        raw_driver,
        {TR: [_node_row(marked, erow), _node_row(amber, erow, tlp="amber")], VA: [_node_row(ics, arow)]},
    )
    # planted defects whose examples the statements return: a long text, raw text, a key outside the schema
    _set(raw_driver, marked["record_ref"], "SET n.note = $t, n.description = $t", t=f"{SENTINEL} " * 100)
    _set(raw_driver, amber["record_ref"], "SET n.title = $t", t=SENTINEL)
    _run(
        raw_driver,
        f"MATCH (n:ThreatReport {{record_ref: $ref}}) CREATE (m:Malware:{LABEL} {{name: 'x'}}) "
        "CREATE (n)-[:REPORTS_MALWARE {cited_names: [$t], summary: $t}]->(m)",
        ref=amber["record_ref"],
        t=SENTINEL,
    )
    _otx_indicator(
        raw_driver,
        "203.0.113.9",
        [marked["record_ref"], f"alienvault_otx:{'f' * 24}"],
        {"value": "203.0.113.9", "pulse_tlp": "amber", "pulse_name": SENTINEL, "description": SENTINEL},
    )
    answers = [
        _rows(raw_driver, rgc.SCHEMA_INDEXES_QUERY, rgc.schema_params("indexes")),
        _rows(raw_driver, rgc.INVENTORY_NODES_QUERY),
        _rows(raw_driver, rgc.INVENTORY_LINKS_QUERY, rgc.inventory_params()),
        _rows(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params()),
        _rows(raw_driver, rgc.REFS_RESOLVE_QUERY, rgc.refs_resolve_params()),
        _rows(raw_driver, rgc.REPORT_NODE_COUNTS_QUERY),
    ]
    for queries in (
        rgc.INVENTORY_COUNTERS_QUERIES,
        rgc.NODES_COMPLETE_QUERIES,
        rgc.NODE_UUIDS_QUERIES,
        rgc.TEXT_NODES_QUERIES,
        rgc.TEXT_EDGES_QUERIES,
        rgc.RESTRICTED_QUERIES,
        rgc.CLOSED_SCHEMA_QUERIES,
    ):
        for label in rgc.REPORT_NODE_LABELS:
            answers.append(_rows(raw_driver, queries[label], rgc.node_params(label)))
    dumped = json.dumps(answers, default=str)
    assert SENTINEL not in dumped
    # the defects were seen (the statements read the marked values, they did not miss them)
    assert rgc.restricted_defects(_by_label(raw_driver, rgc.RESTRICTED_QUERIES)) >= 2
    assert _text(raw_driver)[0] is False
    assert _row(raw_driver, rgc.PULSE_COPIES_QUERY, rgc.pulse_copies_params())["with_copies"] == 1


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_report_nodes", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_acceptance_script_reports_the_report_checks(reports, raw_driver, monkeypatch):
    """``run_checks`` with its statements sent to this database: the report checks' verdicts on the written nodes,
    and check 17c failing once OTX's items are in the graph without their reports."""
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    checks = {c["check"]: c for c in vfb.run_checks(False, False, False, False).checks}
    assert checks["report_schema_present"]["ok"] is False  # this database holds none of the indexes
    assert checks["report_nodes_complete"]["ok"] is True
    assert checks["report_uuids_follow_record_ref"]["ok"] is True
    assert checks["report_text_within_cap"]["ok"] is True
    assert checks["restricted_reports_carry_no_text"]["ok"] is None
    assert checks["restricted_pulse_copies_withheld"]["ok"] is None
    assert checks["report_refs_resolve"]["ok"] is None, "no item cites a record"
    assert checks["report_closed_schema"]["ok"] is True
    nodes = {(r["label"], r["tlp"]): r["nodes"] for r in checks["report_nodes_inventory"]["detail"]["nodes"]}
    assert nodes == {(TR, "green"): 1, (TR, "white"): 1, (VA, "white"): 1}

    _run(raw_driver, "MATCH (n:ThreatReport) DETACH DELETE n")
    _otx_indicator(raw_driver, "203.0.113.20", [reports["energy"]["record_ref"]])
    checks = {c["check"]: c for c in vfb.run_checks(False, False, False, False).checks}
    assert checks["report_nodes_complete"]["ok"] is False
    assert checks["report_nodes_complete"]["detail"]["labels_without_nodes"] == [TR]
    assert checks["report_refs_resolve"]["ok"] is False


def test_advisory_edges_do_not_stand_for_lost_cve_edges(client, raw_driver, monkeypatch):
    """§3.9: 1,030 advisory nodes at cisa_ics and every CVE edge lost: check 10 fails under ``--require-cisa-ics``,
    10i counts no CISA ICS record, and the source statement gives 0 item edges beside 1,030 report edges."""
    _run(
        raw_driver,
        f"MATCH (s:Source {{source_id: 'cisa_ics'}}) UNWIND range(1, 1030) AS i "
        f"CREATE (a:VulnerabilityAdvisory:{LABEL} {{record_ref: 'cisa_ics:ICSA-26-' + toString(i)}}) "
        "CREATE (a)-[:SOURCED_FROM {source: 'cisa_ics', source_refs: [a.record_ref], zones: ['global']}]->(s)",
    )
    sources = {r["source_id"]: r for r in _rows(raw_driver, gsc.SOURCE_SOURCED_FROM_QUERY)}
    assert (sources["cisa_ics"]["item_sourced_from"], sources["cisa_ics"]["report_sourced_from"]) == (0, 1030)
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    checks = {c["check"]: c for c in vfb.run_checks(False, True, False, False).checks}
    assert checks["cisa_ics_source_present"]["ok"] is False
    assert checks["cisa_ics_source_present"]["detail"] == {"present": True, "edges": 0}
    assert checks["cisa_ics_contribution"]["detail"]["cisa_records"] == 0
    assert "cisa_ics" in checks["default_sources_delivered"]["detail"]["default_sources_without_data"]
    # one CVE item edge: check 10 passes
    _run(
        raw_driver,
        f"MATCH (s:Source {{source_id: 'cisa_ics'}}) CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-2'}}) "
        "CREATE (c)-[:SOURCED_FROM {source: 'cisa_ics', source_refs: ['cisa_ics:ICSA-26-1']}]->(s)",
    )
    checks = {c["check"]: c for c in vfb.run_checks(False, True, False, False).checks}
    assert checks["cisa_ics_source_present"]["ok"] is True and checks["cisa_ics_source_present"]["detail"]["edges"] == 1
