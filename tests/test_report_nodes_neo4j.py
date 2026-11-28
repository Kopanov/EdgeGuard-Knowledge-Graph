"""Report node writes on a real Neo4j (2026-11-28, build spec PR4-7 / PR4-8, test T4-27).

``Neo4jClient.merge_reports_batch`` writes a report node with a closed schema: on a node EdgeGuard created it
replaces every property with the node's markers and link-phase properties, then sets the row, so a key the row no
longer sets (an amber record's title) or one nothing writes (a legacy key) goes, while the link counters the link
writer set stay. The sector labels of a ``ThreatReport`` follow its ``zone``; a ``VulnerabilityAdvisory`` has
none. A partner's node of the same key keeps what it has. ``report_node_states`` reads the stored state back and
``delete_report_nodes`` deletes EdgeGuard's nodes only.

The rows are ``report_nodes.node_row`` of records read from the test MISP (``tests/fixtures/
report_records_live_2026_11_27``). Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT`` (the report nodes get the label after each
write), refuses a database holding any other node.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
TR, VA = "ThreatReport", "VulnerabilityAdvisory"
ENERGY = "alienvault_otx_otx_actor_malware_energy"  # white, industries Energy + Government -> zone ['energy']
ADVISORY = "cisa_ics_ics_medical_kind"  # white, deployed in healthcare
SECTOR_LABELS = {"Energy", "Finance", "Healthcare"}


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
    """The record with *fields* changed, rebuilt as the collector builds it (new digest and self-digest)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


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


def _label_report_nodes(raw_driver):
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}"
        ).consume()


def _write(client, raw_driver, label, rows, *, with_states=True):
    """``merge_reports_batch`` as the report phase calls it (with the stored states), then the suite's label."""
    try:
        states = None
        if with_states:
            read = client.report_node_states()
            assert read is not None
            states = {s["record_ref"]: s for s in read}
        return client.merge_reports_batch(label, rows, states=states)
    finally:
        _label_report_nodes(raw_driver)


def _node(raw_driver, ref):
    with raw_driver.session() as session:
        rec = session.run(
            "MATCH (n {record_ref: $ref}) WHERE n:ThreatReport OR n:VulnerabilityAdvisory "
            "OPTIONAL MATCH (n)-[r:SOURCED_FROM]->(s:Source) "
            "RETURN properties(n) AS props, labels(n) AS labels, collect(properties(r)) AS edges, "
            "collect(s.source_id) AS sources",
            ref=ref,
        ).single()
    if rec is None:
        return None
    return dict(rec["props"]), set(rec["labels"]) - {LABEL}, [dict(e) for e in rec["edges"]], list(rec["sources"])


def _set(raw_driver, ref, cypher, **params):
    with raw_driver.session() as session:
        session.run(f"MATCH (n {{record_ref: $ref}}) {cypher}", ref=ref, **params).consume()


def test_white_amber_white_keeps_identity_and_link_state_and_drops_everything_else(client, raw_driver):
    record, row = _fixture(ENERGY)
    ref = record["record_ref"]
    white = _node_row(record, row)
    amber = _node_row(record, row, tlp="amber")

    result = _write(client, raw_driver, TR, [white])
    assert result.written == {ref} and result.failed == {}
    props, labels, edges, sources = _node(raw_driver, ref)
    assert props["uuid"] == rr.report_uuid(ref, TR) and props["edgeguard_managed"] is True
    assert "edgeguard_enriched" not in props
    assert set(props) == {k for k, v in white.props.items() if v is not None} | {
        "uuid",
        "edgeguard_managed",
        "first_imported_at",
        "last_updated",
        "links_pending",
    }
    assert props["title"] == white.props["title"] and props["zone"] == ["energy"] and props["tlp"] == "white"
    # stored as DATE_TIME (the driver reads it back as neo4j.time.DateTime), not as a string
    assert type(props["published"]).__name__ == "DateTime" and props["published"].tzinfo is not None
    assert props["links_pending"] is True, "a new node's links are pending"
    assert labels & SECTOR_LABELS == {"Energy"} and TR in labels
    assert sources == ["alienvault_otx"] and len(edges) == 1
    edge = edges[0]
    assert edge["source"] == "alienvault_otx" and edge["source_refs"] == [ref] and edge["misp_event_ids"] == ["137"]
    assert edge["edgeguard_managed"] is True and edge["src_uuid"] == props["uuid"]
    assert edge["trg_uuid"] == compute_node_uuid("Source", {"source_id": "alienvault_otx"})
    assert not {"raw_data", "source_id", "zones", "stated_zones", "stated_refs"} & set(edge)
    uuid, first_imported_at = props["uuid"], props["first_imported_at"]

    # what the link writer set, a key nothing writes any more, and a raw_data copy on the edge
    _set(
        raw_driver,
        ref,
        "SET n.indicators_linked = 7, n.link_versions = ['REPORTS_INDICATOR:abc'], n.links_pending = false, "
        "n.legacy_prop = 'stale' WITH n MATCH (n)-[r:SOURCED_FROM]->() SET r.raw_data = '{}', r.zones = ['energy']",
    )

    assert _write(client, raw_driver, TR, [amber]).written == {ref}
    props, labels, edges, _sources = _node(raw_driver, ref)
    assert set(props) <= rn.RESTRICTED_KEEP[TR], set(props) - rn.RESTRICTED_KEEP[TR]
    for gone in ("title", "summary", "summary_truncated", "description_length", "zone", "industries", "legacy_prop"):
        assert gone not in props, gone
    assert props["tlp"] == "amber" and props["indicator_count"] == white.props["indicator_count"]
    assert props["indicators_linked"] == 7 and props["link_versions"] == ["REPORTS_INDICATOR:abc"]
    assert props["links_pending"] is True, "the gating level changed: the links are rebuilt"
    assert props["uuid"] == uuid and props["first_imported_at"] == first_imported_at
    assert labels & SECTOR_LABELS == set(), "a restricted report carries no sector label"
    assert not {"raw_data", "zones"} & set(edges[0]) and edges[0]["source_refs"] == [ref]

    _set(raw_driver, ref, "SET n.links_pending = false")
    assert _write(client, raw_driver, TR, [white]).written == {ref}
    props, labels, _edges, _sources = _node(raw_driver, ref)
    assert props["title"] == white.props["title"] and props["zone"] == ["energy"] and props["tlp"] == "white"
    assert props["links_pending"] is True and props["indicators_linked"] == 7
    assert labels & SECTOR_LABELS == {"Energy"}
    assert props["uuid"] == uuid and props["first_imported_at"] == first_imported_at
    assert set(props) <= rn.ALLOWED[TR]

    # the same state again: the content did not change, so the links stay as the link writer left them
    _set(raw_driver, ref, "SET n.links_pending = false")
    assert _write(client, raw_driver, TR, [white]).written == {ref}
    assert _node(raw_driver, ref)[0]["links_pending"] is False
    with raw_driver.session() as session:
        assert session.run("MATCH (n:ThreatReport) RETURN count(n) AS c").single()["c"] == 1
        assert session.run("MATCH (:ThreatReport)-[r:SOURCED_FROM]->() RETURN count(r) AS c").single()["c"] == 1


def test_a_zone_change_swaps_the_sector_labels_and_advisories_carry_none(client, raw_driver):
    record, row = _fixture(ENERGY)
    ref = record["record_ref"]
    assert _write(client, raw_driver, TR, [_node_row(record, row)]).written == {ref}
    assert _node(raw_driver, ref)[1] & SECTOR_LABELS == {"Energy"}

    finance = _rebuilt(record, industries=["Banking", "Government"])
    assert finance["record_ref"] == ref and finance["digest"] != record["digest"]
    assert _write(client, raw_driver, TR, [_node_row(finance, row)]).written == {ref}
    props, labels, _edges, _sources = _node(raw_driver, ref)
    assert props["zone"] == ["finance"] and props["industries"] == ["Banking", "Government"]
    assert labels & SECTOR_LABELS == {"Finance"}

    unstated = _rebuilt(record, industries=[])
    assert _write(client, raw_driver, TR, [_node_row(unstated, row)]).written == {ref}
    props, labels, _edges, _sources = _node(raw_driver, ref)
    assert props["zone"] == ["global"] and "industries" not in props and labels & SECTOR_LABELS == set()

    advisory, arow = _fixture(ADVISORY)
    va_row = _node_row(advisory, arow)
    assert va_row.props["deployment_zones"] == ["healthcare"]
    assert _write(client, raw_driver, VA, [va_row]).written == {advisory["record_ref"]}
    props, labels, edges, sources = _node(raw_driver, advisory["record_ref"])
    assert labels & SECTOR_LABELS == set() and "zone" not in props
    assert props["deployment_zones"] == ["healthcare"] and sources == ["cisa_ics"]
    assert set(props) <= rn.ALLOWED[VA]


def test_a_partner_node_keeps_its_properties_and_labels(client, raw_driver):
    record, row = _fixture(ENERGY)
    ref = record["record_ref"]
    with raw_driver.session() as session:
        session.run(
            f"CREATE (n:ThreatReport:Finance:{LABEL} {{record_ref: $ref, uuid: 'partner-uuid', "
            "partner_note: 'kept', zone: ['finance']})",
            ref=ref,
        ).consume()
    assert _write(client, raw_driver, TR, [_node_row(record, row)]).written == {ref}
    props, labels, edges, _sources = _node(raw_driver, ref)
    assert props["partner_note"] == "kept" and props["uuid"] == "partner-uuid"
    assert props["edgeguard_enriched"] is True and "edgeguard_managed" not in props
    assert props["title"] == record["title"] and props["zone"] == ["energy"], "the row is added"
    assert labels & SECTOR_LABELS == {"Finance"}, "the write sets no label on a partner's node, and removes none"
    assert len(edges) == 1 and edges[0]["edgeguard_managed"] is True

    deleted = client.delete_report_nodes(TR, [ref], "row_deleted")
    assert deleted == neo4j_client.ReportDeleteResult((), True)
    assert _node(raw_driver, ref) is not None, "a partner's node is never deleted"


def test_states_read_back_and_delete_removes_the_node_and_its_edges(client, raw_driver):
    energy, erow = _fixture(ENERGY)
    advisory, arow = _fixture(ADVISORY)
    assert _write(client, raw_driver, TR, [_node_row(energy, erow)], with_states=False).written
    assert _write(client, raw_driver, VA, [_node_row(advisory, arow)]).written
    _set(raw_driver, energy["record_ref"], "SET n.links_retry_after = datetime('2026-12-01T00:00:00Z')")

    states = {s["record_ref"]: s for s in client.report_node_states()}
    assert set(states) == {energy["record_ref"], advisory["record_ref"]}
    tr_state = states[energy["record_ref"]]
    assert tr_state["label"] == TR and states[advisory["record_ref"]]["label"] == VA
    assert tr_state["uuid"] == rr.report_uuid(energy["record_ref"], TR)
    assert tr_state["misp_event_ids"] == [erow["event_id"]] and tr_state["record_digest"] == energy["digest"]
    assert tr_state["misp_report_timestamp"] == int(erow["timestamp"]) and tr_state["tlp"] == "white"
    assert tr_state["node_rules_version"] == rn.node_rules_version() and tr_state["edgeguard_managed"] is True
    assert isinstance(tr_state["links_retry_after"], datetime) and tr_state["links_pending"] is True

    result = client.delete_report_nodes(TR, [energy["record_ref"], "alienvault_otx:absent"], "absent_in_event")
    assert result == neo4j_client.ReportDeleteResult((energy["record_ref"],), True)
    assert _node(raw_driver, energy["record_ref"]) is None
    with raw_driver.session() as session:
        left = session.run("MATCH (:Source)<-[r:SOURCED_FROM]-(n) RETURN collect(n.record_ref) AS refs").single()
    assert left["refs"] == [advisory["record_ref"]], "the deleted node's edge went with it"


def test_a_missing_source_node_writes_nothing(client, raw_driver):
    advisory, arow = _fixture(ADVISORY)
    with raw_driver.session() as session:
        session.run("MATCH (s:Source {source_id: 'cisa_ics'}) DETACH DELETE s").consume()
    result = _write(client, raw_driver, VA, [_node_row(advisory, arow)])
    assert result.written == frozenset() and result.failed == {advisory["record_ref"]: "not written"}
    assert _node(raw_driver, advisory["record_ref"]) is None, "no node without its SOURCED_FROM edge"


def _index_names(raw_driver):
    with raw_driver.session() as session:
        return {r["name"] for r in session.run("SHOW INDEXES YIELD name RETURN name")}


def test_create_indexes_creates_the_report_indexes_and_amber_text_is_not_indexed(client, raw_driver):
    """``create_indexes`` (PR4-8 item 3, B31): the uuid and published range indexes of both labels and the two
    full-text indexes. A restricted report holds no title or summary, so ``report_text`` cannot find it; the
    public copy of the same text is found. The indexes this test creates are dropped again."""
    before = _index_names(raw_driver)
    try:
        _created, errors = client.create_indexes()
        assert errors == 0
        with raw_driver.session() as session:
            session.run("CALL db.awaitIndexes(120)").consume()
            indexes = {
                r["name"]: (r["type"], sorted(r["labelsOrTypes"] or []), list(r["properties"] or []), r["state"])
                for r in session.run("SHOW INDEXES YIELD name, type, labelsOrTypes, properties, state")
            }
        for label in (TR, VA):
            prefix = label.lower()
            assert indexes[f"{prefix}_uuid"] == ("RANGE", [label], ["uuid"], "ONLINE")
            assert indexes[f"{prefix}_published"] == ("RANGE", [label], ["published"], "ONLINE")
        assert indexes["report_text"] == ("FULLTEXT", sorted([TR, VA]), ["title", "summary"], "ONLINE")
        assert indexes["entity_text"] == (
            "FULLTEXT",
            sorted(["ThreatActor", "Malware", "Tool", "Technique", "Tactic"]),
            ["name", "description"],
            "ONLINE",
        )

        record, row = _fixture(ENERGY)
        amber_copy = _rebuilt(record, record_id="0" * 24)
        assert amber_copy["title"] == record["title"]
        assert _write(client, raw_driver, TR, [_node_row(record, row)]).written
        assert _write(client, raw_driver, TR, [_node_row(amber_copy, row, tlp="amber")]).written
        with raw_driver.session() as session:
            session.run("CALL db.awaitIndexes(120)").consume()
            found = [
                r["ref"]
                for r in session.run(
                    "CALL db.index.fulltext.queryNodes('report_text', 'IOCONTROL') YIELD node RETURN node.record_ref AS ref"
                )
            ]
        assert found == [record["record_ref"]], "the amber copy holds no text to index"
    finally:
        with raw_driver.session() as session:
            for name in sorted(_index_names(raw_driver) - before):
                session.run(f"DROP INDEX `{name}` IF EXISTS").consume()
    assert _index_names(raw_driver) == before


def test_a_record_now_restricted_loses_the_stated_name_lists_and_keeps_the_rest_of_the_link_state(client, raw_driver):
    """2026-11-28: the link-phase lists of stated names (``LINK_PHASE_STATED_LISTS``) go when the row is restricted;
    the counters, ids and link state stay. A public row keeps them."""
    record, row = _fixture(ENERGY)
    ref = record["record_ref"]
    assert _write(client, raw_driver, TR, [_node_row(record, row)]).written == {ref}
    _set(
        raw_driver,
        ref,
        "SET n.actor_names = ['Stated Actor'], n.malware_names = ['StatedRAT'], n.invalid_attack_ids = ['T9x'], "
        "n.actor_names_dropped = 1, n.technique_ids = ['T1190'], n.indicators_linked = 3",
    )
    assert _write(client, raw_driver, TR, [_node_row(record, row)]).written == {ref}
    props = _node(raw_driver, ref)[0]
    assert props["actor_names"] == ["Stated Actor"] and props["malware_names"] == ["StatedRAT"], "public: kept"

    assert _write(client, raw_driver, TR, [_node_row(record, row, tlp="amber")]).written == {ref}
    props = _node(raw_driver, ref)[0]
    assert not {"actor_names", "malware_names", "invalid_attack_ids"} & set(props)
    assert props["actor_names_dropped"] == 1 and props["technique_ids"] == ["T1190"] and props["indicators_linked"] == 3
    assert set(props) <= rn.RESTRICTED_KEEP[TR]


def test_restrict_rewrites_a_node_in_place_as_a_restricted_node(client, raw_driver):
    record, row = _fixture(ENERGY)
    ref = record["record_ref"]
    assert _write(client, raw_driver, TR, [_node_row(record, row)]).written == {ref}
    _set(raw_driver, ref, "SET n.actor_names = ['Stated Actor'], n.indicators_linked = 3, n.links_pending = false")
    before, labels, _edges, _sources = _node(raw_driver, ref)
    assert "Energy" in labels and before["title"]

    try:
        result = client.restrict_report_nodes(TR, [{"record_ref": ref, "tlp": "amber", "report_tag_tlp": "amber"}])
    finally:
        _label_report_nodes(raw_driver)
    assert result.written == {ref} and result.failed == {}
    props, labels, edges, _sources = _node(raw_driver, ref)
    assert set(props) <= rn.RESTRICTED_KEEP[TR], set(props) - rn.RESTRICTED_KEEP[TR]
    # 2026-11-28: the statement re-stamps the node's links itself, so links_pending keeps its value (false here)
    assert props["tlp"] == "amber" and props["report_tag_tlp"] == "amber" and props["links_pending"] is False
    assert "title" not in props and "summary" not in props and "actor_names" not in props
    assert props["indicators_linked"] == 3 and props["uuid"] == before["uuid"]
    assert props["first_imported_at"] == before["first_imported_at"]
    assert labels & SECTOR_LABELS == set()
    assert len(edges) == 1 and edges[0]["source_refs"] == [ref], "the SOURCED_FROM edge stays"

    # a partner's node of the same key is never matched
    _set(raw_driver, ref, "REMOVE n.edgeguard_managed SET n.partner_prop = 'kept'")
    try:
        result = client.restrict_report_nodes(TR, [{"record_ref": ref, "tlp": "red", "report_tag_tlp": None}])
    finally:
        _label_report_nodes(raw_driver)
    assert result.written == frozenset() and result.failed == {ref: "not written"}
    props = _node(raw_driver, ref)[0]
    assert props["tlp"] == "amber" and props["partner_prop"] == "kept"
