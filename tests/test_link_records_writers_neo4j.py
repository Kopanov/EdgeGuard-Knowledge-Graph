"""The record entries of ``SOURCED_FROM`` on a real Neo4j (2026-12-19, build spec S1b: S1-2, S1-3, S1-6, S1-T5, S1-T9).

Every MISP attribute the sync writes is one entry of ``record_tlps`` on its node's edge to its feed (build spec 0.2.2):
its key ``a`` (the attribute uuid), event ``e``, own level ``l``, refs ``r`` and the other keys. A re-read replaces the
entry of its record; a record that moves to another feed leaves the old feed's edge; the edge's events, refs, zones and
``tlp`` follow its entries (so ``tlp`` may loosen, O-D1); an edge without entries keeps the rule it had. The three
writers of the edge are checked: the single write (``merge_node_with_source``), the batched indicator write and the
batched CVE write. Also: the bounds of 0.2.4, the sorted node list caps (GC-P-CAPS) and the event cap of Python and
Cypher on the same ids. Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import json
import logging
import os
import random
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SOURCES = ("alienvault_otx", "misp", "nvd", "mitre_attck", "threatfox")


def _uuid(n: int) -> str:
    return f"33333333-3333-4333-8333-{n:012d}"


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _label_all(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _label_all(raw_driver)


@pytest.fixture
def sync():
    s = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    s.stats = {}
    return s


def _edges(raw_driver, label, key, value):
    """The node's SOURCED_FROM edges by feed: their properties, the entries read as maps under ``_entries``."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{label} {{{key}: $v}})-[r:SOURCED_FROM]->(s:Source) RETURN s.source_id AS s, properties(r) AS p",
            v=value,
        ).data()
    out = {}
    for row in rows:
        props = dict(row["p"])
        props["_entries"] = [json.loads(x) for x in props.get("record_tlps") or []]
        out[row["s"]] = props
    return out


def _removed_at(raw_driver, label, key, value):
    """The node's ``sourced_removed_at`` (2026-12-19, S2c): set when a write deleted one of its ``SOURCED_FROM``
    edges, so the settle's touched read finds the node (0.7.2)."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{label} {{{key}: $v}}) RETURN n.{link_records.SOURCED_REMOVED_AT} AS t", v=value
        ).data()
    return rows[0]["t"]


def _event(event_id, source="misp", tags=()):
    return {"id": str(event_id), "info": f"EdgeGuard-{source}-2026-12-19", "Tag": [{"name": t} for t in tags]}


def _attr(n, value, tags=(), attr_type="domain"):
    return {
        "type": attr_type,
        "value": value,
        "uuid": _uuid(n),
        "id": str(1000 + n),
        "category": "Network activity",
        "Tag": [{"name": t} for t in tags],
    }


def _parse(sync, attribute, event):
    item, _rows = sync.parse_attribute(attribute, event)
    assert item is not None
    return item


def _write_items(client, raw_driver, items):
    by_source = {}
    for item in rm._dedupe_parsed_items(items):
        by_source.setdefault(item["tag"], []).append(item)
    for source_id, rows in by_source.items():
        assert client.merge_indicators_batch(rows, source_id=source_id) == (len(rows), 0)
    _label_all(raw_driver)


def _record(n, e, level, refs=(), **extra):
    return dict({"a": _uuid(n), "e": str(e), "l": level, "r": list(refs)}, **extra)


def _otx_source_tag():
    return next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == "alienvault_otx")


# --------------------------------------------------------------------------------------------- S1-T5: the entries
def test_copies_keep_their_uuids_and_a_reread_replaces_the_entry(client, raw_driver, sync):
    # GC-F5 H1 inputs: two attributes of one value in one feed, white (82) and amber (83), no ref. Both stay, each
    # with its own key, event and level; the edge's tlp is the strictest, its events both.
    v = "copies.it.example"
    white = _parse(sync, _attr(1, v, ["tlp:white"]), _event(82))
    amber = _parse(sync, _attr(2, v, ["tlp:amber"]), _event(83))
    _write_items(client, raw_driver, [white, amber])
    edge = _edges(raw_driver, "Indicator", "value", v)["misp"]
    assert [(m["a"], m["e"], m["l"]) for m in edge["_entries"]] == [
        (_uuid(1), "82", "white"),
        (_uuid(2), "83", "amber"),
    ]
    assert edge["record_tlps"] == sorted(edge["record_tlps"])
    assert (edge["tlp"], edge["misp_event_ids"], edge["source_refs"]) == ("amber", ["83", "82"], [])
    # The amber copy re-tagged white alone: its entry is replaced (the prefix list), and the edge loosens (O-D1).
    _write_items(client, raw_driver, [_parse(sync, _attr(2, v, ["tlp:white"]), _event(83))])
    edge = _edges(raw_driver, "Indicator", "value", v)["misp"]
    assert [(m["a"], m["l"]) for m in edge["_entries"]] == [(_uuid(1), "white"), (_uuid(2), "white")]
    assert edge["tlp"] == "white" and edge["misp_event_ids"] == ["83", "82"]
    # A re-tag white to amber leaves exactly one entry of that key.
    _write_items(client, raw_driver, [_parse(sync, _attr(1, v, ["tlp:amber"]), _event(82))])
    edge = _edges(raw_driver, "Indicator", "value", v)["misp"]
    assert [(m["a"], m["l"]) for m in edge["_entries"]] == [(_uuid(1), "amber"), (_uuid(2), "white")]
    assert edge["tlp"] == "amber"
    assert "records" not in json.loads(edge["raw_data"])


def test_gc_f5_h2_a_reread_replaces_the_record(client, raw_driver, sync):
    v = "h2.it.example"
    _write_items(client, raw_driver, [_parse(sync, _attr(3, v, ["tlp:white"]), _event(84))])
    _write_items(client, raw_driver, [_parse(sync, _attr(3, v, ["tlp:amber"]), _event(84))])
    edge = _edges(raw_driver, "Indicator", "value", v)["misp"]
    assert [(m["a"], m["e"], m["l"]) for m in edge["_entries"]] == [(_uuid(3), "84", "amber")]
    assert (edge["tlp"], edge["misp_event_ids"]) == ("amber", ["84"])


def test_gc_f5_h3_refs_and_levels_per_record(client, raw_driver):
    item = {
        "indicator_type": "ipv4",
        "value": "203.0.113.30",
        "tag": "threatfox",
        "source_refs": ["threatfox:1", "threatfox:2"],
        "misp_event_id": "80",
        "records": [_record(4, 80, "white", ["threatfox:1"]), _record(5, 80, "amber", ["threatfox:2"])],
    }
    assert client.merge_indicators_batch([item], source_id="threatfox") == (1, 0)
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Indicator", "value", "203.0.113.30")["threatfox"]
    assert [(m["e"], m["l"], m["r"]) for m in edge["_entries"]] == [
        ("80", "white", ["threatfox:1"]),
        ("80", "amber", ["threatfox:2"]),
    ]
    assert (edge["tlp"], edge["source_refs"], edge["misp_event_ids"]) == (
        "amber",
        ["threatfox:1", "threatfox:2"],
        ["80"],
    )
    # A re-read that drops a ref shrinks the edge's refs (the S1 header: the edge is a function of its records).
    item["records"] = [_record(4, 80, "white", ["threatfox:1"]), _record(5, 80, "amber", [])]
    assert client.merge_indicators_batch([item], source_id="threatfox") == (1, 0)
    edge = _edges(raw_driver, "Indicator", "value", "203.0.113.30")["threatfox"]
    assert edge["source_refs"] == ["threatfox:1"] and [m.get("r") for m in edge["_entries"]] == [["threatfox:1"], []]


def test_gc_same_event_two_records_of_one_event_on_the_cve_batch(client, raw_driver):
    # GC-SAME-EVENT inputs: a clear and a red record of one feed in event 52 keep two entries (attribute-uuid keys).
    record = {
        "cve_id": "CVE-2024-0052",
        "tag": "misp",
        "source": ["misp"],
        "confidence_score": 0.5,
        "description": "x",
        "zone": ["healthcare"],
        "misp_event_id": "52",
        "records": [_record(6, 52, "clear", z=["healthcare"]), _record(7, 52, "red", z=["healthcare"])],
    }
    assert client.merge_cves_batch([(record, "misp")]) == [True]
    _label_all(raw_driver)
    edge = _edges(raw_driver, "CVE", "cve_id", "CVE-2024-0052")["misp"]
    assert [(m["a"], m["e"], m["l"]) for m in edge["_entries"]] == [(_uuid(6), "52", "clear"), (_uuid(7), "52", "red")]
    assert (edge["tlp"], edge["misp_event_ids"], edge["source_refs"], edge["zones"]) == (
        "red",
        ["52"],
        [],
        ["healthcare"],
    )
    assert "records" not in json.loads(edge["raw_data"])


def test_gc_i1_events_per_record_on_the_single_write(client, raw_driver):
    # GC-I1 inputs: records 52 (amber) and 53 (white), written one after the other, each with its own event.
    data = {"name": "itfamily", "tag": "misp", "source": ["misp"], "confidence_score": 0.5}
    assert client.merge_malware(dict(data, misp_event_id="52", records=[_record(8, 52, "amber")]), source_id="misp")
    assert client.merge_malware(dict(data, misp_event_id="53", records=[_record(9, 53, "white")]), source_id="misp")
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Malware", "name", "itfamily")["misp"]
    assert [(m["e"], m["l"]) for m in edge["_entries"]] == [("52", "amber"), ("53", "white")]
    assert (edge["tlp"], edge["misp_event_ids"]) == ("amber", ["53", "52"])
    assert "records" not in json.loads(edge["raw_data"])
    # The re-tagged amber record loosens the edge.
    assert client.merge_malware(dict(data, misp_event_id="52", records=[_record(8, 52, "green")]), source_id="misp")
    assert _edges(raw_driver, "Malware", "name", "itfamily")["misp"]["tlp"] == "green"


def test_a_record_moved_to_another_feed_leaves_the_old_edge(client, raw_driver, sync):
    v = "moved.it.example"
    one = _parse(sync, _attr(10, v, ["tlp:amber"]), _event(90))
    two = _parse(sync, _attr(11, v, ["tlp:white"]), _event(91))
    _write_items(client, raw_driver, [one, two])
    assert set(_edges(raw_driver, "Indicator", "value", v)) == {"misp"}
    # The amber record's source: tag moves it to OTX: the MISP edge keeps the white record and recomputes its values.
    moved = _parse(sync, _attr(10, v, ["tlp:amber", _otx_source_tag()]), _event(90))
    assert moved["tag"] == "alienvault_otx"
    _write_items(client, raw_driver, [moved])
    edges = _edges(raw_driver, "Indicator", "value", v)
    assert [m["a"] for m in edges["alienvault_otx"]["_entries"]] == [_uuid(10)]
    assert [m["a"] for m in edges["misp"]["_entries"]] == [_uuid(11)]
    assert (edges["misp"]["tlp"], edges["misp"]["misp_event_ids"]) == ("white", ["91"])
    assert _removed_at(raw_driver, "Indicator", "value", v) is None, "no edge was deleted"
    # The white record moves too: the MISP edge has no entry and no fact left, and goes.
    _write_items(client, raw_driver, [_parse(sync, _attr(11, v, ["tlp:white", _otx_source_tag()]), _event(91))])
    edges = _edges(raw_driver, "Indicator", "value", v)
    assert set(edges) == {"alienvault_otx"}
    assert _removed_at(raw_driver, "Indicator", "value", v) is not None, "the deletion stamps the node (S2c)"
    assert [m["a"] for m in edges["alienvault_otx"]["_entries"]] == [_uuid(10), _uuid(11)]
    assert edges["alienvault_otx"]["misp_event_ids"] == ["91", "90"]


def test_a_record_moved_to_another_feed_leaves_the_old_edge_on_the_single_write(client, raw_driver):
    # S1-3 on merge_node_with_source: the record's prefix is stripped from the node's other item edges in the same
    # statement; the old edge is recomputed from the record left, then deleted when it holds none.
    data = {"name": "movefamily", "confidence_score": 0.5}
    misp = dict(data, tag="misp", source=["misp"])
    assert client.merge_malware(dict(misp, misp_event_id="93", records=[_record(13, 93, "amber")]), source_id="misp")
    assert client.merge_malware(dict(misp, misp_event_id="94", records=[_record(14, 94, "white")]), source_id="misp")
    tf = dict(data, tag="threatfox", source=["threatfox"])
    assert client.merge_malware(
        dict(tf, misp_event_id="93", records=[_record(13, 93, "amber", ["threatfox:9"])]), source_id="threatfox"
    )
    _label_all(raw_driver)
    edges = _edges(raw_driver, "Malware", "name", "movefamily")
    assert [m["a"] for m in edges["threatfox"]["_entries"]] == [_uuid(13)]
    assert [m["a"] for m in edges["misp"]["_entries"]] == [_uuid(14)]
    assert (edges["misp"]["tlp"], edges["misp"]["misp_event_ids"]) == ("white", ["94"]), "recomputed"
    assert _removed_at(raw_driver, "Malware", "name", "movefamily") is None
    assert client.merge_malware(dict(tf, misp_event_id="94", records=[_record(14, 94, "white")]), source_id="threatfox")
    _label_all(raw_driver)
    edges = _edges(raw_driver, "Malware", "name", "movefamily")
    assert set(edges) == {"threatfox"}, "the old edge, left with no entry and no fact, is deleted"
    assert _removed_at(raw_driver, "Malware", "name", "movefamily") is not None, "the deletion stamps the node"
    assert [m["a"] for m in edges["threatfox"]["_entries"]] == [_uuid(13), _uuid(14)]


def test_a_record_moved_to_another_feed_leaves_the_old_edge_on_the_cve_batch(client, raw_driver):
    base = {"cve_id": "CVE-2024-0095", "confidence_score": 0.5, "description": "x"}
    nvd = dict(base, tag="nvd", source=["nvd"])
    records = [_record(15, 95, "amber"), _record(16, 96, "white")]
    assert client.merge_cves_batch([(dict(nvd, misp_event_id="95", records=records), "nvd")]) == [True]
    misp = dict(base, tag="misp", source=["misp"])
    assert client.merge_cves_batch([(dict(misp, misp_event_id="95", records=records[:1]), "misp")]) == [True]
    _label_all(raw_driver)
    edges = _edges(raw_driver, "CVE", "cve_id", "CVE-2024-0095")
    assert [m["a"] for m in edges["misp"]["_entries"]] == [_uuid(15)]
    assert [m["a"] for m in edges["nvd"]["_entries"]] == [_uuid(16)]
    assert (edges["nvd"]["tlp"], edges["nvd"]["misp_event_ids"]) == ("white", ["96"]), "recomputed"
    assert _removed_at(raw_driver, "CVE", "cve_id", "CVE-2024-0095") is None
    assert client.merge_cves_batch([(dict(misp, misp_event_id="96", records=records[1:]), "misp")]) == [True]
    _label_all(raw_driver)
    edges = _edges(raw_driver, "CVE", "cve_id", "CVE-2024-0095")
    assert set(edges) == {"misp"}, "the old edge, left with no entry and no fact, is deleted"
    assert _removed_at(raw_driver, "CVE", "cve_id", "CVE-2024-0095") is not None, "the deletion stamps the node"
    assert [m["a"] for m in edges["misp"]["_entries"]] == [_uuid(15), _uuid(16)]


def test_an_old_edge_with_a_fact_left_stays_and_stores_null(client, raw_driver):
    data = {"indicator_type": "domain", "value": "facts.it.example", "confidence_score": 0.5}
    rec = _record(12, 92, "white")
    assert client.merge_indicators_batch([dict(data, tag="misp", records=[rec])], source_id="misp") == (1, 0)
    _label_all(raw_driver)
    with raw_driver.session() as session:
        session.run(
            "MATCH (:Indicator {value: 'facts.it.example'})-[r:SOURCED_FROM]->(:Source {source_id: 'misp'}) "
            "SET r.link_facts = ['{}']"
        ).consume()
    assert client.merge_indicators_batch([dict(data, tag="threatfox", records=[rec])], source_id="threatfox") == (1, 0)
    _label_all(raw_driver)
    edges = _edges(raw_driver, "Indicator", "value", "facts.it.example")
    assert set(edges) == {"misp", "threatfox"}
    assert "record_tlps" not in edges["misp"], "null, never []"
    assert [m["a"] for m in edges["threatfox"]["_entries"]] == [_uuid(12)]


def test_two_rows_of_one_edge_in_one_batch_both_keep_their_entry(client, raw_driver):
    item = {"indicator_type": "domain", "value": "rows.it.example", "tag": "misp", "confidence_score": 0.5}
    rows = [dict(item, misp_event_id=str(e), records=[_record(20 + e, e, "white")]) for e in range(5)]
    assert client.merge_indicators_batch(rows, source_id="misp") == (5, 0)
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Indicator", "value", "rows.it.example")["misp"]
    assert [m["a"] for m in edge["_entries"]] == [_uuid(20 + e) for e in range(5)]
    assert edge["misp_event_ids"] == ["4", "3", "2", "1", "0"]


def test_the_entries_hold_the_pulse_lists_and_the_record_dates(client, raw_driver, sync):
    base = {
        "indicator_type": "domain",
        "tag": "alienvault_otx",
        "misp_event_id": "501",
        "tlp": "white",
        "source_refs": ["alienvault_otx:p1"],
        "zone": ["energy", "global"],
        "pulse_malware_families": ["fam-b", "fam-a"],
        "pulse_malware_actor_pairs": ["fam-a::actor-x", "fam-b::actor-y::p1"],
        "several_actor_pulses": ["p1"],
    }
    dated = dict(
        base,
        value="dates.it.example",
        misp_attribute_id=_uuid(30),
        first_seen_at_source="2025-06-01T10:00:00.123+02:00",
        reported_at="2025-07-01T00:00:00Z",
        recorded_at="2025-07-02T00:00:00Z",
    )
    same = dict(
        base,
        value="same.it.example",
        misp_attribute_id=_uuid(31),
        reported_at="2025-07-01T00:00:00Z",
        recorded_at="2025-07-01T00:00:00Z",
    )
    bad = dict(base, value="bad.it.example", misp_attribute_id=_uuid(32), first_seen_at_source="not a date")
    items = []
    for item in (dated, same, bad):
        record = rm._item_record(item)
        assert record is not None
        items.append(dict(item, records=[record]))
    items[2].pop("first_seen_at_source")  # the node writer's own dates are not under test here
    sync._count_record_inputs(items)
    assert sync.stats["record_dates_unparsed"] == 1 and "records_without_uuid" not in sync.stats
    assert client.merge_indicators_batch(items, source_id="alienvault_otx") == (3, 0)
    _label_all(raw_driver)

    def entry(value):
        (m,) = _edges(raw_driver, "Indicator", "value", value)["alienvault_otx"]["_entries"]
        return m

    m = entry("dates.it.example")
    assert (m["fs"], m["ls"]) == ("2025-06-01T08:00:00Z", "2025-07-01T00:00:00Z")
    assert (m["pf"], m["pp"], m["sa"], m["r"], m["z"]) == (
        ["fam-a", "fam-b"],
        ["fam-a::actor-x", "fam-b::actor-y::p1"],
        ["p1"],
        ["alienvault_otx:p1"],
        ["energy", "global"],
    )
    assert _edges(raw_driver, "Indicator", "value", "dates.it.example")["alienvault_otx"]["zones"] == ["energy"]
    m = entry("same.it.example")
    assert m["fs"] == m["ls"] == "2025-07-01T00:00:00Z"
    m = entry("bad.it.example")
    assert "fs" not in m and "ls" not in m


def test_an_edge_without_entries_keeps_the_rule_it_had(client, raw_driver):
    item = {"indicator_type": "domain", "value": "old.it.example", "tag": "misp", "confidence_score": 0.5}
    client.merge_indicators_batch([dict(item, tlp="amber", misp_event_id="1")], source_id="misp")
    client.merge_indicators_batch([dict(item, tlp="white", misp_event_id="2")], source_id="misp")
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Indicator", "value", "old.it.example")["misp"]
    assert "record_tlps" not in edge and edge["tlp"] == "amber" and sorted(edge["misp_event_ids"]) == ["1", "2"]


# ------------------------------------------------------------------------------------------- 0.2.4: the bounds
def test_a_large_list_is_logged_and_counted_and_stored_whole(client, raw_driver, caplog):
    item = {"indicator_type": "domain", "value": "large.it.example", "tag": "misp", "confidence_score": 0.5}
    records = [_record(100 + n, 1, "white") for n in range(link_records.LARGE_LIST_ENTRIES + 1)]
    client.take_link_input_counts()
    with caplog.at_level(logging.WARNING, logger="neo4j_client"):
        assert client.merge_indicators_batch([dict(item, records=records)], source_id="misp") == (1, 0)
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Indicator", "value", "large.it.example")["misp"]
    assert len(edge["record_tlps"]) == link_records.LARGE_LIST_ENTRIES + 1
    assert client.take_link_input_counts() == {"link_inputs_large": 1}
    assert client.take_link_input_counts() == {"link_inputs_large": 0}
    (line,) = [r.getMessage() for r in caplog.records if "[LINK-INPUTS-LARGE]" in r.getMessage()]
    assert edge["src_uuid"] in line and "record_tlps" in line


def test_an_oversize_list_is_an_error_and_a_metric(client, raw_driver, caplog, monkeypatch):
    counted = []
    monkeypatch.setattr(neo4j_client, "_record_link_inputs_oversize", counted.append)
    refs = [f"threatfox:{n:060d}" for n in range(300)]  # one entry above 16 KiB
    data = {"name": "oversize", "tag": "threatfox", "source": ["threatfox"], "confidence_score": 0.5}
    with caplog.at_level(logging.ERROR, logger="neo4j_client"):
        assert client.merge_malware(dict(data, records=[_record(200, 1, "white", refs)]), source_id="threatfox")
    _label_all(raw_driver)
    edge = _edges(raw_driver, "Malware", "name", "oversize")["threatfox"]
    assert len(edge["record_tlps"][0]) > link_records.MAX_ENTRY_BYTES and edge["source_refs"] == sorted(refs)
    assert counted == ["record_tlps"]
    assert any(
        "[LINK-INPUTS-OVERSIZE]" in r.getMessage() and edge["src_uuid"] in r.getMessage() for r in caplog.records
    )
    # Above 4,096 entries on the CVE batch: an error too, and the list is stored whole.
    counted.clear()
    record = {"cve_id": "CVE-2024-4097", "tag": "nvd", "source": ["nvd"], "confidence_score": 0.9, "description": "x"}
    records = [_record(300 + n, 1, "white") for n in range(link_records.MAX_LIST_ENTRIES + 1)]
    assert client.merge_cves_batch([(dict(record, records=records), "nvd")]) == [True]
    _label_all(raw_driver)
    assert len(_edges(raw_driver, "CVE", "cve_id", "CVE-2024-4097")["nvd"]["record_tlps"]) == len(records)
    assert counted == ["record_tlps"]


# --------------------------------------------------------------------------------------- S1-T9: GC-P-CAPS
def test_gc_p_caps_two_arrival_orders_keep_the_same_items(client, raw_driver):
    techniques = [f"T{1000 + n}" for n in range(600)]
    shuffled = list(techniques)
    random.Random(20261219).shuffle(shuffled)
    data = {"tag": "mitre_attck", "source": ["mitre_attck"], "confidence_score": 0.9}
    # One write of the whole list in two orders, and the list written in two halves in two orders.
    assert client.merge_actor(dict(data, name="caps-a", uses_techniques=techniques), source_id="mitre_attck")
    assert client.merge_actor(
        dict(data, name="caps-b", uses_techniques=list(reversed(shuffled))), source_id="mitre_attck"
    )
    for name, halves in (("caps-c", (shuffled[:300], shuffled[300:])), ("caps-d", (shuffled[300:], shuffled[:300]))):
        for half in halves:
            assert client.merge_actor(dict(data, name=name, uses_techniques=half), source_id="mitre_attck")
    _label_all(raw_driver)
    with raw_driver.session() as session:
        kept = {
            r["name"]: r["t"]
            for r in session.run("MATCH (a:ThreatActor) RETURN a.name AS name, a.uses_techniques AS t").data()
        }
    expected = sorted(techniques)[:512]
    assert {name: sorted(t) for name, t in kept.items()} == {
        n: expected for n in ("caps-a", "caps-b", "caps-c", "caps-d")
    }


def test_gc_p_caps_text_beyond_the_basic_plane_keeps_the_same_items_in_any_order(client, raw_driver):
    # Neo4j orders strings by UTF-16 code unit: U+1F600 (a surrogate pair, D83D) sorts before U+FF01, the reverse of
    # Python's code-point order. The Python cut of an incoming list uses Neo4j's order, so one write of 257 names and
    # the same names in two writes keep the same 256.
    names = [f"a{n:03d}" for n in range(254)] + ["\uff01x", "\U0001f600x", "b"]
    data = {"tag": "mitre_attck", "source": ["mitre_attck"], "confidence_score": 0.9}
    assert client.merge_actor(dict(data, name="caps-e", uses_malware=names), source_id="mitre_attck")
    first, second = [n for n in names if n != "\uff01x"], ["\uff01x"]
    for half in (first, second):
        assert client.merge_actor(dict(data, name="caps-f", uses_malware=half), source_id="mitre_attck")
    _label_all(raw_driver)
    with raw_driver.session() as session:
        kept = {
            r["name"]: sorted(r["m"])
            for r in session.run(
                "MATCH (a:ThreatActor) WHERE a.name IN ['caps-e', 'caps-f'] RETURN a.name AS name, a.uses_malware AS m"
            ).data()
        }
    assert kept["caps-e"] == kept["caps-f"] and len(kept["caps-e"]) == 256
    assert "\U0001f600x" in kept["caps-e"] and "\uff01x" not in kept["caps-e"] and "b" in kept["caps-e"]


# --------------------------------------------------------------------------- D5: the event cap, Python = Cypher
def test_capped_event_ids_in_cypher_equals_the_python_cap(raw_driver):
    edge_cases = [
        "0362",
        "362",
        "1.5",
        "-3",
        " 7",
        "7 ",
        "+7",
        "1e3",
        "1e5",
        "1e19",  # 2026-12-19 (S2a): scientific notation above 64 bits made toInteger raise
        "9e18",
        "1E400",
        "0x1F",
        "1_000",
        "",
        "00",
        "0",
        "١٢",
        "１２",
        "123456789012345678",
        "1234567890123456789",
        "9" * 30,
        "abc",
        "52",
        52,
    ]
    rng = random.Random(5)
    cases = [edge_cases]
    for _ in range(40):
        cases.append([rng.choice(edge_cases + [str(rng.randint(0, 10 ** rng.randint(1, 20)))]) for _ in range(12)])
    with raw_driver.session() as session:
        for ids in cases:
            for limit in (3, 200):
                got = session.run(f"RETURN {rp.capped_event_ids('$ids', limit)} AS c", ids=ids).single()["c"]
                assert got == link_tlp.cap_event_ids(ids, limit), ids
