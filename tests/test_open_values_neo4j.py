"""The values of an open node come from its open records only, on a real Neo4j (2026-12-26): a record beside an open one
is tagged stricter, closed by its report, deleted in MISP or opened again, and the node is then what a fresh build of the
same MISP gives, for every label (``MISPToNeo4jSync._rebuild_open_values``). MISP is a ``FakeMisp``."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Sequence, Tuple

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_misp import FakeMisp  # noqa: E402
from restricted_records import RECORDS, plain_attribute, rich_attribute  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402
from test_link_records_writers_neo4j import (  # noqa: E402, F401
    _attr,
    _event,
    _label_all,
    _uuid,
    client,
    raw_driver,
)
from test_node_open_view_sync_neo4j import AMBER_PULSE, FOX, OPEN_PULSE, OTX, V, _fox, _otx, _reports  # noqa: E402
from test_record_retraction_neo4j import run  # noqa: E402, F401

import link_records  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

# Written with each write of a node, so not the same in two builds; and when a node lost its last record of a feed.
CLOCK = ("first_imported_at", "last_updated", "aging_evaluated_at", link_records.SOURCED_REMOVED_AT)
# The ATT&CK id names an actor or malware, it is no value of the record (class I): it stays when the record goes.
NAMED_ID = ("Malware", "ThreatActor")


@pytest.fixture
def misp() -> FakeMisp:
    return FakeMisp()


@pytest.fixture
def sync(client, raw_driver, run, misp):  # noqa: F811
    """One sync over *events* with the *reports* of the run, the retraction and the settle; its counts."""
    with raw_driver.session() as session:
        for source in ("cisa_kev",):
            session.run(
                f"MERGE (s:Source {{source_id: $id}}) SET s:{LABEL}, s.uuid = $uuid",
                id=source,
                uuid=compute_node_uuid("Source", {"source_id": source}),
            ).consume()

    def go(*events: Any, reports: Sequence[Tuple[str, str, str]] = (), ok: bool = True, **kw: Any) -> Dict[str, Any]:
        misp.put(events)
        s = rm.MISPToNeo4jSync(neo4j_client=client)
        start = s._read_run_start()
        run(*events, **kw)
        _reports(raw_driver, *reports)
        s.stats = dict(rm._report_phase_stats())
        s._run_start = start
        s._report_phase_failed = {feed: False for feed in link_tlp.REPORT_FEEDS}
        misp.attach(s)._settle_link_tlp()
        assert (int(s.stats.get("link_tlp_errors", 0) or 0) == 0) is ok
        _label_all(raw_driver)
        if ok:
            _holds(client)
        return s.stats

    return go


def _holds(client) -> None:  # noqa: F811
    """Acceptance check 18g on every label, and a second node compile that finds nothing to write."""
    levels = client.read_link_levels()
    for label in node_view.NODE_LABELS:
        (row,) = client.run_strict(node_view.check_statement(label), node_view.view_params(label, levels))
        assert (row["defects"], row["restricted_open"], row["fields"]) == (0, 0, {}), (label, row)
    assert node_view.compile_nodes(client, levels).total("written") == 0


def _nodes(driver) -> Dict[str, Dict[str, Any]]:  # noqa: F811
    """Every node with a record, by uuid, without the clocks, and with its CVSS scores."""
    with driver.session() as session:
        rows = session.run(
            f"MATCH (n:{LABEL}) WHERE EXISTS {{ (n)-[:SOURCED_FROM]->() }} "
            "OPTIONAL MATCH (n)-[:HAS_CVSS_v31]->(s) "
            "RETURN properties(n) AS p, collect(s.base_score) AS scores, any(l IN labels(n) WHERE l IN $named) AS named",
            named=list(NAMED_ID),
        )
        return {
            r["p"]["uuid"]: {
                **{k: v for k, v in r["p"].items() if k not in CLOCK and not (r["named"] and k == "mitre_id")},
                "scores": r["scores"],
            }
            for r in rows
        }


def _node(driver) -> Dict[str, Any]:  # noqa: F811
    with driver.session() as session:
        return dict(session.run("MATCH (n:Indicator {value: $v}) RETURN properties(n) AS p", v=V).single()["p"])


def _differences(updated: Dict[str, Dict[str, Any]], fresh: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """``{uuid: {property: (updated, fresh)}}`` of what is not the same in both."""
    out = {}
    for uid in sorted({*updated, *fresh}):
        a, b = updated.get(uid) or {}, fresh.get(uid) or {}
        changed = {k: (a.get(k), b.get(k)) for k in sorted({*a, *b}) if a.get(k) != b.get(k)}
        if changed:
            out[uid] = changed
    return out


def _wipe(driver) -> None:  # noqa: F811
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE NOT n:Source DETACH DELETE n").consume()


def _pulse(level: str = "white", tag: str = "white", n: int = 3) -> Dict[str, Any]:
    row = _otx(n, OPEN_PULSE, tag, "pulsefam", "pulseactor", "T1566")
    meta = json.loads(row["comment"][len("OTX_META:") :])
    meta.update(targeted_countries=["Atlantis"], pulse_tlp=tag)
    return dict(row, comment="OTX_META:" + json.dumps(meta))


FOX_ROW = _fox(1, "white", malware_family="foxfam")
OTHER = (_event(81), [FOX_ROW])
WHITE, AMBER = (OPEN_PULSE, "white", "T1566"), (OPEN_PULSE, "amber", "T1566")
# What one MISP state becomes, and what the node must no longer say.
CHANGES = {
    "own tag amber": (((_event(83), [_pulse(tag="amber")]),), (WHITE,)),
    "report amber": ((), (AMBER,)),
    "report amber, record read again": (((_event(83), [_pulse()]),), (AMBER,)),
    "deleted": (((_event(83), []),), (WHITE,)),
}


@pytest.mark.parametrize("change", CHANGES)
def test_a_record_that_closes_beside_an_open_one_takes_its_values_with_it(sync, raw_driver, misp, change):  # noqa: F811
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    before = _node(raw_driver)
    assert before["tlp"] == "white" and before["source"] == [OTX, FOX]
    assert before["targeted_countries"] == ["Atlantis"], "the pulse gives the node a value"

    events, reports = CHANGES[change]
    sync(*events, reports=reports)
    after = _node(raw_driver)
    assert after["source"] == [FOX] and after["tlp"] == "white"
    assert after["malware_family"] == "foxfam", "what the open record says stays"
    stated = json.dumps({k: v for k, v in after.items() if not hasattr(v, "iso_format")}, default=str)
    assert not [w for w in ("Atlantis", _uuid(3), OTX, OPEN_PULSE, "pulsefam") if w in stated]
    assert after["last_reported_ref"] == _uuid(1) and after["last_reported_source"] == FOX
    assert link_records.VALUES_STALE not in after

    updated = _nodes(raw_driver)
    _wipe(raw_driver)
    sync(*misp.events.values(), reports=reports)
    assert _differences(updated, _nodes(raw_driver)) == {}


def test_a_report_that_opens_again_brings_the_values_back(sync, raw_driver):  # noqa: F811
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    before = _nodes(raw_driver)
    sync(reports=[AMBER])
    assert "targeted_countries" not in _node(raw_driver)
    sync(reports=[WHITE])
    assert _nodes(raw_driver) == before


def test_a_node_no_open_record_keeps_open_is_left_to_the_compile(sync, raw_driver, misp):  # noqa: F811
    """Its only record is closed by its report: the values stay, unserved, and come back with it; MISP is not asked."""
    sync((_event(83), [_pulse()]), reports=[WHITE])
    before = _nodes(raw_driver)
    misp.asked.clear()
    sync(reports=[AMBER])
    closed = _node(raw_driver)
    assert closed["tlp"] == "amber" and closed["targeted_countries"] == ["Atlantis"]
    sync(reports=[WHITE])
    assert _nodes(raw_driver) == before and misp.asked == []


def test_a_node_whose_records_are_all_open_is_not_read_again(sync, misp):
    stats = sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    assert stats["open_values_nodes"] == 0 and misp.asked == []


@pytest.mark.parametrize("name", list(RECORDS))
@pytest.mark.parametrize("change", ["own tag amber", "deleted"])
def test_every_label_is_what_a_fresh_build_gives(sync, raw_driver, misp, name, change):  # noqa: F811
    record = RECORDS[name]
    plain = (_event(81), [plain_attribute(name)])
    sync(plain, (_event(82), [rich_attribute(name, "white")]))
    ((_uuid_of, before),) = [(u, p) for u, p in _nodes(raw_driver).items() if p.get(record.key[0]) == record.key[1]]
    assert not [p for p in record.gives if before.get(p) in (None, [], "")], "the rich record gives every value"

    sync((_event(82), [rich_attribute(name, "amber")] if change == "own tag amber" else []))
    updated = _nodes(raw_driver)
    _wipe(raw_driver)
    sync(*misp.events.values())
    assert _differences(updated, _nodes(raw_driver)) == {}


@pytest.mark.parametrize("fault", ["down", "event gone", "write"])
def test_a_failed_rebuild_keeps_the_values_off_and_the_next_run_makes_it(
    sync,
    raw_driver,  # noqa: F811
    misp,
    client,  # noqa: F811
    monkeypatch,
    caplog,
    fault,
):
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    kept = dict(misp.events)
    with monkeypatch.context() as m, caplog.at_level(logging.ERROR):
        if fault == "down":
            misp.down = True
        elif fault == "event gone":
            m.setattr(misp, "metadata", lambda event_id: None)
        else:
            m.setattr(client, "merge_indicators_batch", lambda items, source_id: (0, len(items)))
        sync(reports=[AMBER], ok=False)
    assert "[LINK-TLP-FAILED]" in caplog.text and "stage=values" in caplog.text
    node = _node(raw_driver)
    assert node[link_records.VALUES_STALE] is True
    assert not [k for k in node_view.GATED_PROPERTIES["Indicator"] if node.get(k) not in (None, [], "")]
    misp.down, misp.events = False, kept
    # The next run touches nothing: the mark alone names the node.
    sync()
    node = _node(raw_driver)
    assert node["malware_family"] == "foxfam" and "targeted_countries" not in node
    assert link_records.VALUES_STALE not in node


def test_a_record_a_report_closes_is_not_written_on_the_open_node(client, sync, raw_driver):  # noqa: F811
    """Until the settle a reader would see it: the writes of the run hold the values back."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[AMBER])
    s = rm.MISPToNeo4jSync(neo4j_client=client)
    s._read_held_values()
    assert s._held_values == {_uuid(3)}
    item = s._hold_values(s.parse_attribute(_pulse(), _event(83)))
    assert not node_view.values_open(item)
    client.merge_indicators_batch([item], source_id=OTX)
    assert "targeted_countries" not in _node(raw_driver)
    assert node_view.values_open(s._hold_values(s.parse_attribute(FOX_ROW, _event(81))))


@pytest.mark.parametrize("held", ["merged_from", link_records.MERGED_FROM_RESTRICTED])
def test_a_name_folded_into_an_actor_gives_its_alias_again(client, sync, raw_driver, held):  # noqa: F811
    """The enrichment moved the records of a second name to the actor: the rebuild writes them there, not on a new node."""
    name = next(n for n, r in RECORDS.items() if r.label == "ThreatActor")
    key = RECORDS[name].key[1]
    second = dict(plain_attribute(name), value="Second Name", uuid=_uuid(40), id="1040")
    gone = dict(rich_attribute(name, "white"))
    sync((_event(81), [plain_attribute(name)]), (_event(82), [gone]), (_event(84), [second]))
    with raw_driver.session() as session:
        session.run(
            "MATCH (c:ThreatActor {name: $c})-[r:SOURCED_FROM]->(s:Source {source_id: 'misp'}) "
            "MATCH (d:ThreatActor {name: 'second name'})-[q:SOURCED_FROM]->(s) "
            "SET r.record_tlps = apoc.coll.sort(r.record_tlps + q.record_tlps), "
            f"c.{held} = ['second name'] DETACH DELETE d",
            c=key,
        ).consume()
    sync((_event(82), []))
    with raw_driver.session() as session:
        rows = [dict(r["p"]) for r in session.run("MATCH (n:ThreatActor) RETURN properties(n) AS p")]
    assert [r["name"] for r in rows] == [key] and "second name" in rows[0]["aliases"]
    assert rows[0]["description"] == "Plain text." and link_records.VALUES_STALE not in rows[0]


def test_an_amber_pulse_alone_changes_nothing(sync, raw_driver):  # noqa: F811
    """The pulse was amber from the start: the node never held its values."""
    sync(
        OTHER,
        (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "x", "T1059")]),
        reports=[(AMBER_PULSE, "amber", "T1059")],
    )
    first = _nodes(raw_driver)
    sync(
        OTHER,
        (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "x", "T1059")]),
        reports=[(AMBER_PULSE, "amber", "T1059")],
    )
    assert _nodes(raw_driver) == first


def test_the_check_names_a_value_of_a_record_that_is_not_open(client, sync, raw_driver):  # noqa: F811
    """18g sees what the rebuild prevents: a feed or a record none of the open records is, and an unfinished rebuild."""
    sync(
        OTHER,
        (_event(84), [_otx(4, AMBER_PULSE, "amber", "amberfam", "x", "T1059")]),
        reports=[(AMBER_PULSE, "amber", "T1059")],
    )
    params = node_view.view_params("Indicator", client.read_link_levels())
    for value in (
        {"last_reported_source": OTX},
        {"last_reported_ref": _uuid(4)},
        {"last_imported_from": OTX},
        {link_records.VALUES_STALE: True},
    ):
        with raw_driver.session() as session:
            before = session.run("MATCH (n:Indicator {value: $v}) RETURN properties(n) AS p", v=V).single()["p"]
            session.run("MATCH (n:Indicator {value: $v}) SET n += $value", v=V, value=value).consume()
            (row,) = client.run_strict(node_view.check_statement("Indicator"), params)
            session.run("MATCH (n:Indicator {value: $v}) SET n = $p", v=V, p=before).consume()
        assert (row["defects"], row["fields"]) == (1, dict.fromkeys(value, 1)), value
    (row,) = client.run_strict(node_view.check_statement("Indicator"), params)
    assert row["defects"] == 0
