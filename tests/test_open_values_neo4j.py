"""The values of an open node come from its open records only, on a real Neo4j (2026-12-26): a record beside an open one
is tagged stricter, closed by its report, deleted in MISP or opened again, and the node is then what a fresh build of the
same MISP gives, for every label (``MISPToNeo4jSync._rebuild_open_values``). MISP is a ``FakeMisp``."""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Sequence, Tuple

import pytest
import requests
from neo4j import exceptions as neo4j_exceptions

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_misp import FakeMisp  # noqa: E402
from restricted_records import RECORDS, plain_attribute, rich_attribute  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402
from test_link_records_writers_neo4j import (  # noqa: E402, F401
    _attr,
    _event,
    _label_all,
    _otx_source_tag,
    _uuid,
    client,
    raw_driver,
)
from test_node_open_view_sync_neo4j import AMBER_PULSE, FOX, OPEN_PULSE, OTX, V, _fox, _otx, _reports  # noqa: E402
from test_record_retraction_neo4j import run  # noqa: E402, F401

import cve_feed_enrichment  # noqa: E402
import enrichment_jobs  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402
from stix_exporter import StixExporter  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

# Written with each write of a node, so not the same in two builds; and when a node lost its last record of a feed.
CLOCK = ("first_imported_at", "last_updated", "aging_evaluated_at", link_records.SOURCED_REMOVED_AT)
# The ATT&CK id names an actor or malware, it is no value of the record (class I): it stays when the record goes.
NAMED_ID = ("Malware", "ThreatActor")
MITRE_TAG = next(f"source:{tag}" for tag, feed in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if feed == "mitre_attck")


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

    def report_refs() -> set:
        with raw_driver.session() as session:
            return set(session.run("MATCH (r:ThreatReport) RETURN collect(r.record_ref) AS refs").single()["refs"])

    def go(
        *events: Any,
        reports: Sequence[Tuple[str, str, str]] = (),
        no_report: Sequence[str] = (),
        ok: bool = True,
        lost: int = 0,
        **kw: Any,
    ) -> Dict[str, Any]:
        misp.put(events)
        s = rm.MISPToNeo4jSync(neo4j_client=client)
        start = s._read_run_start()
        s._read_held_values()
        run(*events, held=s._held_values, **kw)
        before = report_refs()
        _reports(raw_driver, *reports)
        with raw_driver.session() as session:
            refs = [f"{OTX}:{pulse}" for pulse in no_report]
            session.run("MATCH (r:ThreatReport) WHERE r.record_ref IN $refs DETACH DELETE r", refs=refs).consume()
        s._note_report_nodes_changed(before ^ report_refs())
        s.stats = dict(rm._report_phase_stats())
        s._run_start = start
        s._report_phase_failed = {feed: False for feed in link_tlp.REPORT_FEEDS}
        misp.attach(s)._settle_link_tlp()
        assert (int(s.stats.get("link_tlp_errors", 0) or 0) == 0) is ok
        _label_all(raw_driver)
        if ok:
            _holds(client, lost)
        return s.stats

    return go


def _holds(client, lost: int = 0) -> None:  # noqa: F811
    """Acceptance check 18g on every label, and a second node compile that finds nothing to write. *lost*: the indicators
    with an open record that MISP did not give, which the check names until it does."""
    levels = client.read_link_levels()
    for label in node_view.NODE_LABELS:
        (row,) = client.run_strict(node_view.check_statement(label), node_view.view_params(label, levels))
        fields = {link_records.VALUES_LEFT_OUT: lost} if lost and label == "Indicator" else {}
        assert (row["defects"], row["restricted_open"], row["fields"]) == (len(fields), 0, fields), (label, row)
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
    public = {k: v for k, v in after.items() if k not in node_view.INTERNAL_PROPERTIES}
    stated = json.dumps({k: v for k, v in public.items() if not hasattr(v, "iso_format")}, default=str)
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


def test_a_report_that_is_deleted_and_comes_back_brings_the_values_back(sync, raw_driver):  # noqa: F811
    """The report node is new and white, so its level did not change: that it was created names it."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE, (AMBER_PULSE, "white", "T1059")])
    before = _nodes(raw_driver)
    sync(no_report=[OPEN_PULSE])
    assert "targeted_countries" not in _node(raw_driver) and _node(raw_driver)["source"] == [FOX]
    sync((_event(83), [_pulse()]), reports=[WHITE])
    assert _nodes(raw_driver) == before


def test_a_decommission_by_hand_is_kept(client, sync, raw_driver):  # noqa: F811
    """No record says so, and nothing would write it again: neither the rebuild nor the compile of a closed node drops
    it."""

    def state() -> Tuple[Any, Any, Any]:
        node = _node(raw_driver)
        return node.get("active"), node.get("retired_by"), node["tlp"]

    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    with raw_driver.session() as session:
        session.run(
            "MATCH (n:Indicator {value: $v}) SET n.active = false, n.retired_at = datetime(), n.retired_by = 'analyst'",
            v=V,
        ).consume()
    sync(reports=[AMBER])
    assert state() == (False, "analyst", "white")
    sync(
        (_event(81), [dict(FOX_ROW, Tag=[{"name": "tlp:amber"}, *FOX_ROW["Tag"][1:]])]),
        (_event(83), [_pulse(tag="amber")]),
    )
    assert state() == (False, "analyst", "amber")
    sync(OTHER)
    assert state() == (False, "analyst", "white")


def test_the_values_are_written_in_the_order_of_a_full_sync(sync, raw_driver):  # noqa: F811
    """The smallest event first, whatever its id: of two open records of one feed the same one still has the last word."""
    small = (_event(90), [_fox(1, "white", malware_family="smallfam")])
    others = [_attr(n, f"other{n}.it.example", ["tlp:white"]) for n in (21, 22)]
    big = (_event(80), [_fox(2, "white", malware_family="bigfam"), *others])
    sync(small, (_event(83), [_pulse()]), big, reports=[WHITE])
    assert _node(raw_driver)["malware_family"] == "bigfam"
    sync((_event(83), []))
    assert _node(raw_driver)["malware_family"] == "bigfam" and _node(raw_driver)["source"] == [FOX]


def test_a_held_record_whose_value_is_edited_gives_its_new_node_its_values(sync, raw_driver, misp):  # noqa: F811
    """On its new node it is the only record: the values wait there, unserved, until its report opens."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[AMBER])
    sync((_event(83), [dict(_pulse(), value="moved.it.example")]))
    sync(reports=[WHITE])
    updated = _nodes(raw_driver)
    assert [n["targeted_countries"] for n in updated.values() if n["value"] == "moved.it.example"] == [["Atlantis"]]
    _wipe(raw_driver)
    sync(*misp.events.values(), reports=[WHITE])
    assert _differences(updated, _nodes(raw_driver)) == {}


def test_a_record_that_misp_gives_another_value_meanwhile_is_left_to_the_next_sync(sync, raw_driver, misp, caplog):  # noqa: F811
    """Edited after the run read its event: it must not make a node of its own outside the run's own writes."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    misp.put([(_event(81), [dict(FOX_ROW, value="moved.it.example")])])
    with caplog.at_level(logging.WARNING):
        sync(reports=[AMBER], lost=1)
    assert "1 more not found there" in caplog.text
    assert [n["value"] for n in _nodes(raw_driver).values() if "value" in n] == [V]
    sync((_event(81), [dict(FOX_ROW, value="moved.it.example")]))
    values = {n["value"]: n.get("malware_family") for n in _nodes(raw_driver).values() if n["source"]}
    assert values == {"moved.it.example": "foxfam"}


def _with_techniques(name: str, technique: str, n: int, tlp: str = "white") -> Dict[str, Any]:
    """A second ATT&CK record of *name*, which states *technique*."""
    row = dict(rich_attribute(name, tlp), uuid=_uuid(n), id=str(1000 + n))
    assert "T1003" in row["comment"]
    return dict(row, comment=row["comment"].replace("T1003", technique))


@pytest.mark.parametrize("name", [n for n, r in RECORDS.items() if "uses_techniques" in r.gives])
def test_an_attack_list_holds_what_the_open_records_of_attack_state(sync, raw_driver, name):  # noqa: F811
    prop, value = RECORDS[name].key

    def techniques() -> Any:
        ((stated),) = [n.get("uses_techniques") for n in _nodes(raw_driver).values() if n.get(prop) == value]
        return sorted(stated or [])

    sync((_event(81), [rich_attribute(name, "white")]), (_event(82), [_with_techniques(name, "T1059", 41)]))
    assert techniques() == ["T1003", "T1059"]
    sync((_event(82), [_with_techniques(name, "T1059", 41, "amber")]))
    assert techniques() == ["T1003"]


def test_a_link_rests_on_the_names_the_open_records_give(sync, raw_driver):  # noqa: F811
    """The link kinds are compiled over the rebuilt values: the alias of a record that closed leads nowhere any more."""
    name = next(n for n, r in RECORDS.items() if r.label == "Malware")
    links = "MATCH (:Indicator {value: $v})-[r:INDICATES]->(m:Malware) RETURN m.name AS name, r.tlp AS tlp"

    def indicates() -> list:
        with raw_driver.session() as session:
            return [r["name"] for r in session.run(links, v=V)]

    sync(
        (_event(80), [plain_attribute(name)]),
        (_event(81), [_fox(1, "white", malware_family="RichAlias")]),
        (_event(82), [rich_attribute(name, "white")]),
    )
    assert indicates() == [RECORDS[name].key[1]]
    sync((_event(82), [rich_attribute(name, "amber")]))
    assert indicates() == []


@pytest.mark.parametrize("fault", ["stale_statement", "mixed_statement", "reset_values_statement"])
@pytest.mark.parametrize("start", ["open", "closed"])
def test_a_node_whose_values_could_not_be_judged_is_closed(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    caplog,
    fault,
    start,
):
    """The open record comes, or the report closes, in the run in which Neo4j fails: no value of the closed record is
    served, and the next run opens the node."""
    if start == "open":
        sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
        change: Tuple[Any, ...] = ()
    else:
        sync((_event(83), [_pulse()]), reports=[AMBER])
        change = (OTHER,)
    failing, strict, tried = getattr(node_view, fault)("Indicator"), client.run_strict, []

    def run_strict(statement: str, params: Any = None, **kw: Any) -> Any:
        if statement == failing:
            tried.append(1)
            raise ConnectionError("gone")
        return strict(statement, params, **kw)

    with monkeypatch.context() as m, caplog.at_level(logging.ERROR):
        m.setattr(client, "run_strict", run_strict)
        sync(*change, reports=[AMBER], ok=False)
    assert re.search(r"\[LINK-TLP-FAILED\] stage=values ConnectionError at \w+\.py:\d+ rel_type=Indicator", caplog.text)
    assert len(tried) == 2
    node = _node(raw_driver)
    assert node["tlp"] == "amber" if fault != "stale_statement" else "targeted_countries" not in node
    # A build before the next sync opens the node, without the values nobody judged.
    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    node = _node(raw_driver)
    assert node["tlp"] == "white" and "targeted_countries" not in node
    sync()
    node = _node(raw_driver)
    assert (node["tlp"], node["source"], node["malware_family"]) == ("white", [FOX], "foxfam")
    assert "targeted_countries" not in node and link_records.VALUES_STALE not in node


def test_a_text_a_partner_wrote_is_no_defect(client, sync, raw_driver):  # noqa: F811
    """``merge_resilmesh_cve`` fills a CVE without a description: 18g judges the values of the feeds' records."""
    name = next(n for n, r in RECORDS.items() if r.label == "CVE")
    cve = RECORDS[name].key[1]
    sync((_event(81), [dict(plain_attribute(name), comment="")]))
    assert client.merge_resilmesh_cve({"cve_id": cve, "description": "A partner's text."})
    ((node),) = _nodes(raw_driver).values()
    assert node["description_source"] == "resilmesh"
    assert node_view.compile_nodes(client, client.read_link_levels()).ok  # takes the call's own tag off
    ((node),) = _nodes(raw_driver).values()
    assert node["description"] == "A partner's text."
    _holds(client)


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
    """An indicator retired by its age counts as retired until its open records are written again and decide it."""
    recent = (_event(81), [dict(FOX_ROW, timestamp=str(int(time.time())))])
    assert sync(recent, (_event(83), [_pulse()]), reports=[WHITE])["open_values_nodes"] == 0  # its report is new
    assert _node(raw_driver)["active"] is True
    with raw_driver.session() as session:
        session.run(
            "MATCH (n:Indicator {value: $v}) SET n.active = false, n.retired_at = datetime(), n.retired_by = 'decay'",
            v=V,
        ).consume()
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
    assert [k for k in node_view.GATED_PROPERTIES["Indicator"] if node.get(k) not in (None, [], "")] == ["active"]
    assert node_view.compile_nodes(client, client.read_link_levels()).ok and _node(raw_driver)["active"] is False
    misp.down, misp.events = False, kept
    # The next run touches nothing: the mark alone names the node.
    sync()
    node = _node(raw_driver)
    assert node["malware_family"] == "foxfam" and "targeted_countries" not in node and node["active"] is True
    assert link_records.VALUES_STALE not in node


def test_a_record_deleted_while_the_run_goes_on_ends_without_values_and_without_an_error(
    sync,
    raw_driver,  # noqa: F811
    misp,
    caplog,
):
    """MISP returns none of the node's open records any more: the next sync that reads their event retracts them."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    misp.put([(_event(81), [])])
    with caplog.at_level(logging.WARNING):
        stats = sync(reports=[AMBER], lost=1)
    assert stats["open_values_nodes"] == 1 and "values from 0 open record(s) of MISP; 1 more" in caplog.text
    node = _node(raw_driver)
    assert link_records.VALUES_STALE not in node and "malware_family" not in node and "targeted_countries" not in node


def test_a_record_a_report_closes_is_not_written_on_the_open_node(client, sync, raw_driver):  # noqa: F811
    """Until the settle a reader would see it: the writes of the run hold the values back."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[AMBER])
    s = rm.MISPToNeo4jSync(neo4j_client=client)
    s._read_held_values()
    assert s._held_values == {_uuid(3): {_node(raw_driver)["uuid"]}}
    item = s._hold_values(s.parse_attribute(_pulse(), _event(83)))
    assert not node_view.values_open(item)
    client.merge_indicators_batch([item], source_id=OTX)
    assert "targeted_countries" not in _node(raw_driver)
    assert node_view.values_open(s._hold_values(s.parse_attribute(FOX_ROW, _event(81))))


def test_a_run_that_cannot_read_the_records_left_out_ends_before_it_writes(client, monkeypatch, caplog):  # noqa: F811
    s = rm.MISPToNeo4jSync(neo4j_client=client)
    failing, strict, tried = node_view.left_out_statement("CVE"), client.run_strict, []

    def run_strict(statement: str, params: Any = None, **kw: Any) -> Any:
        if statement == failing:
            tried.append(1)
            raise ConnectionError("gone")
        return strict(statement, params, **kw)

    monkeypatch.setattr(client, "run_strict", run_strict)
    with pytest.raises(rm.RunStartUnreadable) as raised:
        s._read_held_values()
    assert re.fullmatch(r"ConnectionError at run_misp_to_neo4j\.py:\d+", raised.value.error_type) and len(tried) == 2


SECOND_PULSE = "ab" * 12
CITED = {"another open report": SECOND_PULSE, "none any more": None}


@pytest.mark.parametrize("cited", CITED)
def test_a_record_left_out_that_cites_another_report_gives_its_values_again(sync, raw_driver, misp, cited):  # noqa: F811
    """No report's level changes: the write of the record holds its values back, the settle finds it open."""
    second = (SECOND_PULSE, "white", "T1566")
    sync(OTHER, (_event(83), [_pulse()]), reports=[AMBER, second])
    assert "targeted_countries" not in _node(raw_driver)
    row = _pulse()
    meta = json.loads(row["comment"][len("OTX_META:") :])
    for key in ("pulse_id", "sap", "pa"):
        del meta[key]
    if CITED[cited] is not None:
        meta.update(pulse_id=CITED[cited], sap=[SECOND_PULSE], pa=[])
    sync((_event(83), [dict(row, comment="OTX_META:" + json.dumps(meta))]))
    updated = _nodes(raw_driver)
    assert _node(raw_driver)["targeted_countries"] == ["Atlantis"]
    _wipe(raw_driver)
    sync(*misp.events.values(), reports=[AMBER, second])
    assert _differences(updated, _nodes(raw_driver)) == {}


def _killed(sync, monkeypatch, events: Sequence[Any] = (), **kw: Any) -> None:
    """A run that ends after its report phase, before the settle rebuilds a value."""
    with monkeypatch.context() as m:

        def gone(*a: Any, **k: Any) -> Any:
            raise ConnectionError("gone")

        m.setattr(rm.link_compiler, "read_touched", gone)
        sync(*events, ok=False, **kw)


def _killed_before_the_links(sync, monkeypatch, *events: Any, **kw: Any) -> None:
    """A run that ends after the settle compiled the nodes, before it compiled a link."""
    with monkeypatch.context() as m:

        def gone(*a: Any, **k: Any) -> Any:
            raise KeyboardInterrupt

        m.setattr(rm.link_compiler, "compile_kind", gone)
        with pytest.raises(KeyboardInterrupt):
            sync(*events, **kw)


def _query(driver, text: str, **params: Any) -> list:  # noqa: F811
    with driver.session() as session:
        return [dict(row) for row in session.run(text, **params)]


def test_a_report_that_came_in_a_run_that_failed_brings_the_values_back_in_the_next(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    present = (AMBER_PULSE, "white", "T1059")  # the feed has a report node, the pulse of the record has none
    sync(OTHER, (_event(83), [_pulse()]), reports=[present])
    assert _node(raw_driver)[link_records.VALUES_LEFT_OUT] == [_uuid(3)]
    _killed(sync, monkeypatch, reports=[WHITE])
    assert "targeted_countries" not in _node(raw_driver)
    sync()
    node = _node(raw_driver)
    assert node["targeted_countries"] == ["Atlantis"] and link_records.VALUES_LEFT_OUT not in node


def test_a_report_that_went_in_a_run_that_failed_takes_the_values_with_it_in_the_next(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    present = (AMBER_PULSE, "white", "T1059")
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE, present])
    _killed(sync, monkeypatch, no_report=[OPEN_PULSE])
    sync()
    node = _node(raw_driver)
    assert "targeted_countries" not in node and node[link_records.VALUES_LEFT_OUT] == [_uuid(3)]


def test_a_run_killed_after_the_rebuild_leaves_no_node_open_that_only_a_closed_record_gives(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """The run took the deleted record off and gave the node its values again; it ends before the compile. The next run
    reads nothing new of the node: it visits what was written since the last settle that succeeded."""
    due = "MATCH (s:Source {source_id: 'misp'}) RETURN s.settle_due_since AS due"
    sync(OTHER, (_event(83), [_pulse(tag="amber")]), reports=[WHITE])
    with raw_driver.session() as session:
        assert session.run(due).single()["due"] is None, "the settle succeeded"
    with monkeypatch.context() as m:

        def gone(*a: Any, **k: Any) -> Any:
            raise KeyboardInterrupt

        m.setattr(rm.link_compiler, "_compile_nodes", gone)
        with pytest.raises(KeyboardInterrupt):
            sync((_event(81), []))
    node = _node(raw_driver)
    assert node["tlp"] == "white" and link_records.VALUES_STALE not in node, "as the killed run left it"
    with raw_driver.session() as session:
        assert session.run(due).single()["due"] is not None
    sync()
    node = _node(raw_driver)
    assert (node["tlp"], node["source"]) == ("amber", []) and "malware_family" not in node
    with raw_driver.session() as session:
        assert session.run(due).single()["due"] is None


def test_a_build_after_a_killed_run_opens_a_node_without_the_values_of_its_closed_record(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """No record kept the node open: it holds what its record gives until the report opens. An open record comes in a run
    that ends before its settle, and a build by hand opens the node."""
    sync((_event(83), [_pulse()]), reports=[AMBER])
    assert _node(raw_driver)["targeted_countries"] == ["Atlantis"] and _node(raw_driver)["tlp"] == "amber"
    _killed(sync, monkeypatch, events=[OTHER])
    levels = client.read_link_levels()
    assert node_view.compile_nodes(client, levels).ok
    node = _node(raw_driver)
    assert node["tlp"] == "white" and "targeted_countries" not in node and node[link_records.VALUES_STALE] is True
    assert node_view.compile_nodes(client, levels).total("written") == 0
    sync()
    node = _node(raw_driver)
    assert (node["malware_family"], node["source"]) == ("foxfam", [FOX]) and "targeted_countries" not in node
    assert node[link_records.VALUES_LEFT_OUT] == [_uuid(3)] and link_records.VALUES_STALE not in node


@pytest.mark.parametrize("how", ["a failed rebuild", "a build after a killed run"])
def test_a_node_that_waits_for_its_values_gets_none_before_the_settle(
    client,  # noqa: F811
    sync,
    run,  # noqa: F811
    raw_driver,  # noqa: F811
    misp,
    monkeypatch,
    how,
):
    """The node is open and has no list of the records it leaves out yet: the next run reads every record again and must
    not write the closed one's values on it, where they would be served until the settle, or for good if it ends first."""
    pulse = (_event(83), [_pulse()])
    if how == "a failed rebuild":
        sync(OTHER, pulse, reports=[WHITE])
        misp.down = True
        sync(reports=[AMBER], ok=False)
        misp.down = False
    else:
        sync(pulse, reports=[AMBER])
        _killed(sync, monkeypatch, events=[OTHER])
        assert node_view.compile_nodes(client, client.read_link_levels()).ok
    waiting = _node(raw_driver)
    assert waiting["tlp"] == "white" and waiting[link_records.VALUES_STALE] is True
    assert link_records.VALUES_LEFT_OUT not in waiting
    s = rm.MISPToNeo4jSync(neo4j_client=client)
    s._read_run_start()
    s._read_held_values()
    run(OTHER, pulse, held=s._held_values)
    node = _node(raw_driver)
    given = [k for k in node_view.GATED_PROPERTIES["Indicator"] if k != "active" and node.get(k) not in (None, [], "")]
    assert (node["tlp"], given) == ("white", [])
    sync(OTHER, pulse)
    node = _node(raw_driver)
    assert node["malware_family"] == "foxfam" and "targeted_countries" not in node
    assert node[link_records.VALUES_LEFT_OUT] == [_uuid(3)] and link_records.VALUES_STALE not in node


@pytest.mark.parametrize("label", ["Indicator", "ThreatActor"])
def test_a_source_another_system_linked_closes_nothing(client, sync, raw_driver, label):  # noqa: F811
    """Its link has no entry of a record and gave the node no value: a build and a sync leave the node as it is."""
    names = [n for n, r in RECORDS.items() if r.label in ("ThreatActor", "Technique", "Malware")]
    sync(OTHER, (_event(82), [rich_attribute(name, "white") for name in names]))
    before = _nodes(raw_driver)
    _query(
        raw_driver,
        f"MERGE (s:Source:{LABEL} {{source_id: 'partner_b'}}) WITH s MATCH (n:{label}) CREATE (n)-[:SOURCED_FROM]->(s)",
    )
    assert node_view.compile_nodes(client, client.read_link_levels()).total("written") == 0
    sync()
    assert _nodes(raw_driver) == before


@pytest.mark.parametrize("levels", [(AMBER, WHITE), (WHITE, AMBER)], ids=["amber, white, amber", "white, amber, white"])
def test_a_level_set_back_after_a_run_that_ended_before_its_links_is_carried_on(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    levels,
):
    """The report no longer lists the indicator, whose record cites it. The killed run gave the node the report's new
    level; the report is then as its last settle left it, so nothing but the time of its write names it."""
    old, new = levels
    unlisted = "old.it.example"
    q = "MATCH (n:Indicator {value: $v}) RETURN properties(n) AS p"
    sync((_event(83), [_pulse(), dict(_pulse(n=7), value=unlisted)]), reports=[old])
    before = _nodes(raw_driver)
    _killed_before_the_links(sync, monkeypatch, reports=[new])
    assert link_tlp.is_open(_query(raw_driver, q, v=unlisted)[0]["p"]["tlp"]) is (new is WHITE), "carried to the node"
    sync(reports=[old])
    assert _nodes(raw_driver) == before


def test_a_node_of_another_system_that_lost_its_last_record_loses_its_link_in_the_next_run(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """The killed run took the record off the node and compiled it; the link EdgeGuard gave it is still there."""
    q = "MATCH (:Indicator {value: $v})-[r:INDICATES {edgeguard_managed: true}]->(:Malware) RETURN r.tlp AS tlp"
    stamp = f"MATCH (n:Indicator {{value: $v}}) RETURN n.{link_records.SOURCED_REMOVED_AT} IS NULL AS free"
    _query(
        raw_driver,
        f"CREATE (:Indicator:{LABEL} {{value: $v, indicator_type: 'domain', uuid: 'partner-1'}}) "
        f"CREATE (:Malware:{LABEL} {{name: 'foxfam', uuid: 'mal-1', edgeguard_managed: true, tlp: 'white'}})",
        v=V,
    )
    malware = next(n for n, r in RECORDS.items() if r.label == "Malware")
    sync(OTHER, (_event(82), [rich_attribute(malware, "white")]))
    assert _query(raw_driver, q, v=V) == [{"tlp": None}], "an open link"
    _killed_before_the_links(sync, monkeypatch, (_event(81), []))
    assert _query(raw_driver, q, v=V) and _query(raw_driver, stamp, v=V) == [{"free": False}]
    assert client.clear_edgeguard_managed("Tool"), "a clear of one label leaves it to the next run"
    sync()
    assert _query(raw_driver, q, v=V) == [] and _query(raw_driver, stamp, v=V) == [{"free": True}]
    node = _node(raw_driver)
    assert node["edgeguard_enriched"] is False and node_view.PARTNER_VALUES not in node and node["source"] == []


@pytest.mark.parametrize("seen", [True, False], ids=["restricted in an earlier run", "deleted while restricted"])
def test_a_node_of_another_system_whose_restricted_record_is_gone_is_never_served(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    seen,
):
    """EdgeGuard cannot tell what the record gave the node from its creator's values: the node is closed while its links
    are compiled, and after a run in which a link kind failed; then it is its creator's again."""
    served = f"MATCH (n:Indicator {{value: $v}}) RETURN {link_tlp.node_served('n')} AS s, n.malware_family AS family"
    _query(raw_driver, f"CREATE (:Indicator:{LABEL} {{value: $v, indicator_type: 'domain', uuid: 'partner-1'}})", v=V)
    sync(OTHER)
    assert _query(raw_driver, served, v=V) == [{"s": True, "family": "foxfam"}]
    event = _event(81)
    if seen:
        sync((event, [_fox(1, "amber", malware_family="foxfam")]))
        assert _query(raw_driver, served, v=V) == [{"s": False, "family": "foxfam"}]
    during, compile_kind = [], rm.link_compiler.compile_kind

    def watched(client, spec, *a: Any, **k: Any) -> Any:  # noqa: F811
        during.append(_query(raw_driver, served, v=V)[0]["s"])
        result = compile_kind(client, spec, *a, **k)
        return dataclasses.replace(result, ok=False, failed=["planted"]) if len(during) == 1 else result

    with monkeypatch.context() as m:
        m.setattr(rm.link_compiler, "compile_kind", watched)
        sync((event, []), ok=False)
    assert len(during) > 1 and set(during) == {False}
    assert _query(raw_driver, served, v=V) == [{"s": False, "family": "foxfam"}]
    sync()
    assert not _query(raw_driver, served, v=V)[0]["s"] and _node(raw_driver)["edgeguard_enriched"] is False


# A node another system created, by the record that names it: its label, its key and the record's attribute.
PARTNERS = {
    "indicator": ("Indicator", {"value": V, "indicator_type": "domain"}, _fox),
    **{
        name: (r.label, dict([r.key]), lambda _n, tlp, name=name: rich_attribute(name, tlp))
        for name, r in RECORDS.items()
    },
}


class Partner:
    """A node of *name* another system created, with the level *own* or none."""

    def __init__(self, client: Any, driver: Any, name: str, own: Any = None) -> None:  # noqa: F811
        self.client, self.driver = client, driver
        self.label, self.key, self.row = PARTNERS[name]
        self.match = f"MATCH (n:{self.label}) WHERE " + " AND ".join(f"n.{k} = ${k}" for k in self.key)
        props = {**self.key, **({"tlp": own} if own else {})}
        _query(driver, f"CREATE (n:{self.label}:{LABEL}) SET n = $p", p=props)

    def event(self, *levels: str) -> Tuple[Dict[str, Any], list]:
        """The event of its record, at the level given, or without it."""
        return _event(81), [self.row(1, level) for level in levels]

    def state(self) -> Tuple[Any, bool, Any]:
        """``(tlp, whether it is served, edgeguard_enriched)``."""
        served, open_ = (f"coalesce({part('n')}, false)" for part in (link_tlp.node_served, link_tlp.node_open_to_all))
        read = f"{self.match} RETURN n.tlp AS tlp, {served} AS served, {open_} AS open, n.edgeguard_enriched AS mark"
        (row,) = _query(self.driver, read, **self.key)
        assert row["served"] == (row["open"] and row["mark"] is True)
        return row["tlp"], row["served"], row["mark"]

    def set_level(self, level: Any) -> None:
        _query(self.driver, f"{self.match} SET n.tlp = $level", level=level, **self.key)

    def link_source(self, level: Any) -> None:
        """A ``SOURCED_FROM`` link its creator draws itself."""
        link = f"MERGE (s:Source {{source_id: 'partner_b'}}) ON CREATE SET s:{LABEL} CREATE (n)-[r:SOURCED_FROM]->(s)"
        _query(self.driver, f"{self.match} {link} SET r.tlp = $level", level=level, **self.key)

    def enrich(self) -> None:
        """What EdgeGuard writes on it without a record: an alert names it, or the EPSS file does."""
        if self.label == "CVE":
            row = {"cve": self.key["cve_id"], "epss": 0.5, "percentile": 0.5}
            params = {"score_date": "2026-12-27", "model_version": "v1"}
            assert _query(self.driver, cve_feed_enrichment._EPSS_CYPHER, rows=[row], **params) == [{"updated": 1}]
        else:
            assert self.client.create_indicator_from_alert(V, "domain", "global")


@pytest.mark.parametrize("name", list(PARTNERS))
def test_a_node_another_system_created_without_a_level_has_that_of_its_open_records(client, sync, raw_driver, name):  # noqa: F811
    """No level EdgeGuard writes on it counts as its creator's: it goes when a record is open, and with the last one."""
    node = Partner(client, raw_driver, name)
    for _ in range(2):  # the second time on the node EdgeGuard gave back
        sync(node.event("amber"))
        assert node.state() == ("amber", False, False)
        sync(node.event("white"))
        assert node.state() == ("white", True, True)
        sync(node.event())
        assert node.state() == (None, False, False)


@pytest.mark.parametrize("own", [None, "white"])
@pytest.mark.parametrize("name", ["indicator", "kev"])
def test_no_reader_gets_a_node_of_another_system_until_a_compile_judged_its_first_record(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    name,
    own,
):
    """Whatever level its creator gave it, and although an alert or a score had it served before."""
    node = Partner(client, raw_driver, name, own)
    node.enrich()
    own = "white" if name == "indicator" else own  # the alert gives a node without a level the default
    assert node.state() == (own, True, True)
    _killed(sync, monkeypatch, events=[node.event("white")])
    assert node.state() == (own, False, False)
    node.enrich()
    with monkeypatch.context() as m:
        m.setattr(node_view, "compile_statement", lambda label: "RETURN 1 AS nothing")
        sync(node.event("white"), ok=False)
    assert node.state()[1:] == (False, False)
    sync()
    assert node.state() == ("white", True, True)


def test_a_node_of_another_system_opens_with_the_report_its_record_cites(client, sync, raw_driver):  # noqa: F811
    node = Partner(client, raw_driver, "indicator")
    sync((_event(83), [_pulse()]), reports=[WHITE])
    assert node.state() == ("white", True, True)
    sync(reports=[AMBER])
    assert node.state() == ("amber", False, False)


CLEAN, KILLED, FAILED = "clean", "killed before the settle", "the compile failed twice"


def _runs(sync, monkeypatch, how: str, *events: Any, **kw: Any) -> None:
    if how == CLEAN:
        sync(*events, **kw)
    elif how == KILLED:
        _killed(sync, monkeypatch, events=events, **kw)
    else:
        with monkeypatch.context() as m:
            m.setattr(node_view, "compile_statement", lambda label: "RETURN 1 AS nothing")
            sync(*events, ok=False, **kw)


# What became of the only record of a node before it is deleted: the runs, and the level each read.
HISTORIES = {
    "open": [(CLEAN, "white")],
    "restricted from the start": [(CLEAN, "amber")],
    "made stricter": [(CLEAN, "white"), (CLEAN, "amber")],
    "made stricter, then open again": [(CLEAN, "white"), (CLEAN, "red"), (CLEAN, "white")],
    "made stricter after a killed run": [(KILLED, "white"), (CLEAN, "amber")],
    "made stricter after a failed compile": [(FAILED, "white"), (CLEAN, "amber")],
    "open in a killed run only": [(CLEAN, "amber"), (KILLED, "white"), (CLEAN, "amber")],
    "made stricter in a killed run": [(CLEAN, "white"), (KILLED, "amber")],
    "read in a killed run only": [(KILLED, "white")],
}


@pytest.mark.parametrize("own", [None, "white"])
@pytest.mark.parametrize("name", ["indicator", "kev"])
@pytest.mark.parametrize("history", HISTORIES)
def test_a_node_of_another_system_is_its_creators_again_after_its_last_record_and_not_served(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    history,
    name,
    own,
):
    """A value of the record may be left on it, and nothing says which of its values are its creator's. An alert, a score
    or a level its creator sets does not have it served; a record that is open does."""
    node = Partner(client, raw_driver, name, own)
    for how, level in HISTORIES[history]:
        _runs(sync, monkeypatch, how, node.event(level))
    sync(node.event())
    assert node.state() == (own, False, False)
    node.enrich()
    sync()
    assert node.state()[1:] == (False, False)
    node.set_level("white")
    assert node.state() == ("white", False, False)
    sync(node.event("amber"))
    assert node.state() == ("amber", False, False)
    sync(node.event("white"))
    assert node.state() == ("white", True, True)


@pytest.mark.parametrize("own", [None, "white"])
@pytest.mark.parametrize("how", [KILLED, FAILED, "only the release failed"])
def test_a_run_that_fails_while_the_last_record_goes_leaves_its_creators_level_to_the_next(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    how,
    own,
):
    node = Partner(client, raw_driver, "kev", own)
    sync(node.event("white"))
    if how == "only the release failed":
        compile_nodes = node_view.compile_nodes

        def fails(client, levels, ids=None, *, release=False):  # noqa: F811
            return compile_nodes(client, None if release else levels, ids, release=release)

        with monkeypatch.context() as m:
            m.setattr(node_view, "compile_nodes", fails)
            sync(node.event(), ok=False)
        assert node.state() == ("amber", False, False)
    else:
        _runs(sync, monkeypatch, how, node.event())
    sync()
    assert node.state() == (own, False, False)


@pytest.mark.parametrize("linked", [None, "white", "red"])
@pytest.mark.parametrize("name", list(PARTNERS))
def test_a_source_its_creator_linked_is_no_record_of_a_node(client, sync, raw_driver, name, linked):  # noqa: F811
    """The creator draws a ``SOURCED_FROM`` link of its own, with a level or without: only EdgeGuard's records open the
    node, and it is judged when the last one is gone."""
    node = Partner(client, raw_driver, name, "green")
    node.link_source(linked)
    sync(node.event("amber"))
    assert node.state() == ("amber", False, False)
    sync(node.event("white"))
    assert node.state() == ("green", True, True)
    sync(node.event("red"))
    assert node.state() == ("red", False, False)
    sync(node.event("white"))
    sync(node.event())
    assert node.state() == ("green", False, False)
    (left,) = _query(raw_driver, f"{node.match} RETURN n.source AS s, n.misp_event_ids AS e, n.tags AS t", **node.key)
    assert not any(left.values()), "nothing the compile put is left"
    sync()
    assert node_view.compile_nodes(client, client.read_link_levels()).total("written") == 0
    assert node.state() == ("green", False, False)


@pytest.mark.parametrize("name", ["indicator", "kev", "malware"])
def test_a_source_another_system_linked_opens_no_node_of_edgeguard(client, sync, raw_driver, name):  # noqa: F811
    """With an open level, on a node EdgeGuard created: its restricted record stays closed, and so does the node after it."""
    label, key, row = PARTNERS[name]
    sync((_event(81), [row(1, "white")]))
    where = f"MATCH (n:{label}) WHERE " + " AND ".join(f"n.{k} = ${k}" for k in key)
    link = "MERGE (s:Source {source_id: 'partner_b'}) ON CREATE SET s:" + LABEL
    _query(raw_driver, f"{where} {link} CREATE (n)-[:SOURCED_FROM {{tlp: 'white'}}]->(s)", **key)
    read = f"{where} RETURN coalesce({link_tlp.node_served('n')}, false) AS served, n.source AS source"
    sync((_event(81), [row(1, "white")]))
    (now,) = _query(raw_driver, read, **key)
    assert now["served"] and "partner_b" not in now["source"]
    for rows in ([row(1, "red")], []):
        sync((_event(81), rows))
        assert _query(raw_driver, read, **key) == [{"served": False, "source": []}]


@pytest.mark.parametrize("before", ["served", "restricted", "given back without a mark"])
@pytest.mark.parametrize("name", ["indicator", "kev", "malware"])
def test_the_clear_of_edgeguard_s_nodes_gives_a_node_of_another_system_back(client, sync, raw_driver, name, before):  # noqa: F811
    """Its records go with the ``Source`` nodes. It has its creator's level and lists again and is not served, also after
    an alert or a score, until a sync reads an open record of it."""
    node = Partner(client, raw_driver, name, "green")
    _query(raw_driver, f"{node.match} SET n.tags = ['mine']", **node.key)
    sync(node.event("red" if before == "restricted" else "white"))
    if before == "given back without a mark":  # as a version before 2026-12-27 left it
        sync(node.event())
        _query(raw_driver, f"{node.match} SET n.edgeguard_enriched = null", **node.key)
    untouched = "MATCH (n:Malware {name: 'never named'}) RETURN properties(n) AS p"
    _query(raw_driver, f"CREATE (:Malware:{LABEL} {{name: 'never named', tlp: 'white', edgeguard_enriched: true}})")
    kept = _query(raw_driver, untouched)
    _query(raw_driver, "MATCH (s:Source) SET s.edgeguard_managed = true")  # as ``ensure_sources`` creates them
    for _ in range(2):
        assert client.clear_edgeguard_managed()
        assert node.state() == ("green", False, False)
        read = f"{node.match} RETURN n.source AS s, n.misp_event_ids AS e, n.tags AS t, n.partner_values AS v"
        (left,) = _query(raw_driver, read, **node.key)
        assert (left["s"] or [], left["e"] or [], left["t"], left["v"]) == ([], [], ["mine"], None)
        assert _query(raw_driver, untouched) == kept, "one no record named keeps its mark"
    if name != "malware":
        node.enrich()
        assert not node.state()[1]
    client.ensure_sources()
    sync(node.event("white"))
    assert node.state() == ("green", True, True)


@pytest.mark.parametrize("how", ["its compile failed", "it was killed", "Neo4j was away for a moment"])
@pytest.mark.parametrize("name", ["indicator", "kev"])
def test_a_clear_that_ended_early_gives_the_nodes_of_other_systems_back_in_its_next_run(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    name,
    how,
):
    node = Partner(client, raw_driver, name, "green")
    sync(node.event("white"))
    _query(raw_driver, "MATCH (s:Source) SET s.edgeguard_managed = true")  # as ``ensure_sources`` creates them
    with monkeypatch.context() as m:
        if how == "its compile failed":
            m.setattr(node_view, "compile_statement", lambda label: "RETURN 1 AS nothing")
            assert client.clear_edgeguard_managed() is False
        elif how == "it was killed":

            def gone(*a, **k):
                raise KeyboardInterrupt

            m.setattr(node_view, "compile_nodes", gone)
            with pytest.raises(KeyboardInterrupt):
                client.clear_edgeguard_managed()
        else:
            answers = [neo4j_exceptions.ServiceUnavailable("away"), client.read_link_levels()]

            def read_link_levels():
                answer = answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return answer

            m.setattr(client, "read_link_levels", read_link_levels)
            assert client.clear_edgeguard_managed(), "the retry finishes it"
    assert not node.state()[1]
    assert client.clear_edgeguard_managed()
    assert node.state() == ("green", False, False)
    held = f"{node.match} RETURN n.{node_view.PARTNER_VALUES} AS held, n.{link_records.SOURCED_REMOVED_AT} AS gone"
    assert _query(raw_driver, held, **node.key) == [{"held": None, "gone": None}]


def test_the_clear_gives_back_a_node_of_another_system_that_was_closed_before(client, sync, raw_driver):  # noqa: F811
    """Its open record is gone and the other one is restricted: a sync marked it as the clear would."""
    node = Partner(client, raw_driver, "indicator", "green")
    sync(node.event("red"), (_event(83), [_pulse()]), reports=[WHITE])
    assert node.state() == ("green", True, True)
    sync((_event(83), []))
    assert node.state() == ("red", False, False)
    _query(raw_driver, "MATCH (s:Source) SET s.edgeguard_managed = true")
    assert client.clear_edgeguard_managed()
    assert node.state() == ("green", False, False)


def test_a_level_its_creator_writes_after_a_failed_compile_does_not_open_a_node(client, sync, raw_driver, monkeypatch):  # noqa: F811
    """Its record became restricted in that run, whose compile failed: the node is closed until the next one."""
    node = Partner(client, raw_driver, "kev", "white")
    sync(node.event("white"))
    _runs(sync, monkeypatch, FAILED, node.event("red"))
    assert node.state() == ("amber", False, False)
    node.set_level("green")
    assert node.state() == ("green", False, False)
    sync()
    assert node.state() == ("red", False, False)
    sync(node.event("white"))
    assert node.state() == ("green", True, True)


@pytest.mark.parametrize("why", ["the event was read incompletely", "held back by the limit"])
def test_a_record_whose_removal_waits_closes_a_node_of_another_system_until_it_goes(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    why,
):
    node = Partner(client, raw_driver, "indicator", "green")
    sync(node.event("white"))
    assert node.state() == ("green", True, True)
    if why == "held back by the limit":
        with monkeypatch.context() as m:
            m.setenv("EDGEGUARD_RECORD_RETRACTION_MAX", "0")
            sync(node.event())
    else:
        sync(node.event(), listed={"81": 1})
    assert node.state() == ("amber", False, False)
    sync(node.event())
    assert node.state() == ("green", False, False)


@pytest.mark.parametrize("reports", [[WHITE], [AMBER], [AMBER, WHITE]])
@pytest.mark.parametrize("how", [CLEAN, KILLED, FAILED])
@pytest.mark.parametrize("beside", [False, True], ids=["its only record", "beside an open one"])
def test_a_value_of_a_record_that_cites_a_report_is_not_served_after_the_last_record(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    beside,
    how,
    reports,
):
    """The record is open at its own level, so the sync writes its values before it knows the report's."""
    node = Partner(client, raw_driver, "indicator", "white")
    if beside:
        sync(node.event("white"))
    _runs(sync, monkeypatch, how, (_event(83), [_pulse()]), reports=reports[:1])
    for report in reports[1:]:
        sync(reports=[report])
    assert _node(raw_driver)["targeted_countries"] == ["Atlantis"]
    if not beside:
        assert node.state()[1] is (how == CLEAN and reports[-1] == WHITE or len(reports) > 1)
    sync((_event(83), []))
    sync(node.event())
    assert node.state() == ("white", False, False)
    node.enrich()
    assert node.state() == ("white", False, False)


@pytest.mark.parametrize("name", ["indicator", "kev", "malware"])
def test_a_level_its_creator_set_or_took_back_is_the_creators(client, sync, raw_driver, name):  # noqa: F811
    node = Partner(client, raw_driver, name, "red")
    sync(node.event("white"))
    assert node.state() == ("red", False, True), "a level of its own is not taken for EdgeGuard's"
    # Its creator takes the level back, and a write of a restricted record meets the node without one.
    node.set_level(None)
    sync(node.event("amber"))
    assert node.state() == ("amber", False, False)
    sync(node.event("white"))
    assert node.state() == ("white", True, True)
    node.set_level("amber")
    sync(node.event("white"))
    assert node.state() == ("amber", False, True), "a level it sets afterwards holds"
    sync(node.event())
    assert node.state() == ("amber", False, False)


@pytest.mark.parametrize("own", [None, "white"])
@pytest.mark.parametrize("name", ["indicator", "kev"])
def test_a_level_its_creator_lowers_to_the_one_the_node_had_before_is_the_creators(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    name,
    own,
):
    node = Partner(client, raw_driver, name, own)
    sync(node.event("amber"))
    for level in ("red", "amber"):  # the node was amber, by its record, before its creator said red
        node.set_level(level)
        sync(node.event("amber"))
        assert node.state() == (level, False, False)
    sync(node.event("white"))
    assert node.state() == ("amber", False, True)


@pytest.mark.parametrize("level", [None, "white", "green"])
@pytest.mark.parametrize("name", list(PARTNERS))
def test_a_level_its_creator_writes_does_not_open_a_node_whose_records_are_restricted(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    name,
    level,
):
    """The other system writes its node when it likes, and no sync judges the node before its next record or build."""
    node = Partner(client, raw_driver, name, "white")
    sync(node.event("white"))
    sync(node.event("amber"))  # what the open record gave is still on the node
    node.set_level(level)
    assert node.state() == (level, False, False)
    sync(node.event("amber"))
    assert node.state() == ("amber", False, False)


@pytest.mark.parametrize("own, served", [(None, False), ("white", True)])
@pytest.mark.parametrize("alert", [False, True])
def test_a_node_without_a_level_counts_at_the_default_beside_a_record_too(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    own,
    served,
    alert,
):
    """``EDGEGUARD_DEFAULT_TLP`` amber: what another system gave no level is not served, whatever EdgeGuard adds to it."""
    monkeypatch.setattr("config.EDGEGUARD_DEFAULT_TLP", "amber")
    node = Partner(client, raw_driver, "indicator", own)
    if alert:  # states no level: the default
        node.enrich()
    sync(node.event("white"))
    assert node.state() == ("white" if served else "amber", served, True)
    sync(node.event())
    assert node.state()[1:] == (False, False)


def test_a_report_made_in_a_run_that_failed_opens_the_nodes_that_cite_it_in_the_next(
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """Two pulses: one amber, one without a report node yet. No record is open, so the node has no list."""
    second = dict(
        _pulse(n=4), comment=_pulse(n=4)["comment"].replace(OPEN_PULSE, SECOND_PULSE).replace("Atlantis", "Oz")
    )
    sync((_event(83), [_pulse()]), (_event(84), [second]), reports=[AMBER])
    assert _node(raw_driver)["tlp"] == "amber"
    _killed(sync, monkeypatch, reports=[(SECOND_PULSE, "white", "T1566")])
    sync()
    node = _node(raw_driver)
    assert (node["tlp"], node["targeted_countries"]) == ("white", ["Oz"])


@pytest.mark.parametrize("fault", [None, requests.exceptions.ReadTimeout, requests.exceptions.ChunkedEncodingError])
def test_an_open_record_misp_did_not_give_is_asked_for_again(sync, raw_driver, misp, monkeypatch, fault):  # noqa: F811
    """Not in a search, and its event could not be read whole: gone, or MISP does not answer in time. The run succeeds."""

    def view(event_id: str) -> None:
        if fault is not None:
            raise fault("no whole event")

    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    misp.filtered = {_uuid(1)}
    with monkeypatch.context() as m:
        m.setattr(misp, "view", view)
        sync(reports=[AMBER], lost=1)
    node = _node(raw_driver)
    assert "malware_family" not in node and node[link_records.VALUES_LEFT_OUT] == [_uuid(1), _uuid(3)]
    sync()
    node = _node(raw_driver)
    assert node["malware_family"] == "foxfam" and node[link_records.VALUES_LEFT_OUT] == [_uuid(3)]


def test_a_record_misp_leaves_out_of_every_search_is_read_from_its_event(sync, raw_driver, misp):  # noqa: F811
    """An Allowedlist entry of MISP, or a search filter of the sync account: the event lists the attribute, a search does not."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    misp.filtered = {_uuid(1)}
    sync(reports=[AMBER])
    node = _node(raw_driver)
    assert node["malware_family"] == "foxfam" and node[link_records.VALUES_LEFT_OUT] == [_uuid(3)]
    assert misp.viewed == ["81"]
    sync()
    assert misp.viewed == ["81"], "a node whose list is right is not read again"


def test_a_record_that_cites_another_report_meanwhile_gives_nothing_before_its_event_is_read(sync, raw_driver, misp):  # noqa: F811
    """Edited in MISP after the run read its event: the levels the run judged it by are not those of what it cites now."""
    second = (SECOND_PULSE, "white", "T1566")
    also_open = dict(_pulse(n=4), comment=_pulse(n=4)["comment"].replace(OPEN_PULSE, SECOND_PULSE))
    sync(OTHER, (_event(83), [_pulse()]), (_event(84), [also_open]), reports=[WHITE, second])
    edited = dict(_pulse(n=4), comment=_pulse(n=4)["comment"].replace("Atlantis", "Lemuria"))
    misp.put([(_event(84), [edited])])
    sync(reports=[AMBER], lost=1)
    node = _node(raw_driver)
    assert node["tlp"] == "white" and "targeted_countries" not in node and node["malware_family"] == "foxfam"
    sync((_event(84), [edited]))
    node = _node(raw_driver)
    assert "targeted_countries" not in node and node[link_records.VALUES_LEFT_OUT] == [_uuid(3), _uuid(4)]


def test_links_to_a_source_that_no_sync_wrote_ask_misp_for_nothing(sync, raw_driver, misp):  # noqa: F811
    """A partner's own ``SOURCED_FROM`` links stand beside EdgeGuard's, without record entries: no records of EdgeGuard's,
    so nothing of the node is rebuilt, whatever their level."""
    sync(OTHER)
    with raw_driver.session() as session:
        for source, tlp in (("partner_a", "white"), ("partner_b", "amber")):
            session.run(
                f"MATCH (n:Indicator {{value: $v}}) MERGE (s:Source:{LABEL} {{source_id: $s}}) "
                "CREATE (n)-[:SOURCED_FROM {tlp: $tlp}]->(s)",
                v=V,
                s=source,
                tlp=tlp,
            ).consume()
    misp.asked.clear()
    for events in ((OTHER,), ()):
        assert sync(*events)["open_values_nodes"] == 0 and misp.asked == []
        node = _node(raw_driver)
        assert node["malware_family"] == "foxfam" and link_records.VALUES_LEFT_OUT not in node


def test_an_entry_no_read_understands_is_a_closed_record(sync, raw_driver):  # noqa: F811
    """What the record of a damaged entry gave cannot be told from it: the node keeps the values of the readable ones."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    assert _node(raw_driver)["targeted_countries"] == ["Atlantis"]
    with raw_driver.session() as session:
        session.run(
            "MATCH (:Indicator {value: $v})-[r:SOURCED_FROM]->(:Source {source_id: $s}) SET r.record_tlps = ['{not json']",
            v=V,
            s=OTX,
        ).consume()
    sync(OTHER)
    node = _node(raw_driver)
    assert (node["tlp"], node["malware_family"]) == ("white", "foxfam") and "targeted_countries" not in node
    assert node[link_records.VALUES_LEFT_OUT] == [""]


def test_a_sync_without_a_change_writes_no_node_whose_report_is_missing(sync, raw_driver, misp):  # noqa: F811
    sync(OTHER, (_event(83), [_pulse()]), reports=[(AMBER_PULSE, "white", "T1059")])
    before = _node(raw_driver)
    misp.asked.clear()
    assert sync()["open_values_nodes"] == 0 and misp.asked == []
    assert _node(raw_driver) == before


@pytest.mark.parametrize("gone", ["deleted", "of another feed now"])
def test_a_deleted_record_takes_the_times_its_source_gave_with_it(client, sync, raw_driver, gone):  # noqa: F811
    """The feed's edge holds the first and last times of all its records; the export reads them once the edge is open."""

    def served() -> Tuple[Any, Any, Any]:
        (found,) = [o for o in StixExporter(client).export_indicator(V)["objects"] if o["type"] == "indicator"]
        return tuple(  # type: ignore[return-value]
            found.get(k) for k in ("x_edgeguard_first_seen_at_source", "x_edgeguard_last_seen_at_source", "tlp")
        )

    white = _fox(1, "white", first_seen="2026-10-01 00:00:00 UTC", last_seen="2026-10-02 00:00:00 UTC")
    amber = _fox(2, "amber", first_seen="2026-01-05 00:00:00 UTC", last_seen="2026-11-20 00:00:00 UTC")
    sync((_event(81), [white]))
    fresh = served()
    assert str(fresh[0]).startswith("2026-10-01") and str(fresh[1]).startswith("2026-10-02")
    sync((_event(83), [amber]))
    assert served()[:2] == (None, None), "an edge with a closed record gives no times"
    moved = dict(amber, Tag=[t if "ource" not in t["name"] else {"name": _otx_source_tag()} for t in amber["Tag"]])
    sync((_event(83), [] if gone == "deleted" else [moved]))
    assert served() == fresh


@pytest.mark.parametrize("fault", ["down", "deleted", "killed, then a build"])
def test_the_aging_job_leaves_a_retired_indicator_without_values_retired(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    misp,
    monkeypatch,
    fault,
):
    """Without a report time the job would age it from its import, which is recent, and make it active."""
    sync(OTHER, (_event(83), [_pulse()]), reports=[WHITE])
    assert _node(raw_driver)["active"] is False and _node(raw_driver)["retired_by"] == "decay"
    if fault == "down":
        misp.down = True
    elif fault == "deleted":
        misp.put([(_event(81), [])])
    if fault.startswith("killed"):
        _killed(sync, monkeypatch, reports=[AMBER])
        assert node_view.compile_nodes(client, client.read_link_levels()).ok
        assert _node(raw_driver)[link_records.VALUES_STALE] is True
    else:
        sync(reports=[AMBER], ok=fault != "down", lost=int(fault == "deleted"))
    enrichment_jobs.decay_ioc_confidence(client)
    node = _node(raw_driver)
    assert "last_reported_at" not in node and (node["active"], node["retired_by"]) == (False, "decay")


# Three names of one actor in the public reference, and the MISP event each record is in.
ACTORS = {"turla": 81, "snake": 82, "uroburos": 82}


def _actor(name: str, tlp: str = "white", **comment: Any) -> Dict[str, Any]:
    n = 50 + list(ACTORS).index(name)
    return dict(_attr(n, name.title(), [f"tlp:{tlp}"]), type="threat-actor", comment=f"What {name} is.")


@pytest.fixture
def merged(client, sync, raw_driver, misp, monkeypatch):  # noqa: F811
    """One sync over *rows* (level per name; None: deleted) and the enrichment's merge of the names: the one actor."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)

    def go(merge: bool = True, **rows: Any) -> Dict[str, Any]:
        events = {
            str(event): [_actor(n, rows[n]) for n, e in ACTORS.items() if e == event and rows.get(n)]
            for event in {ACTORS[n] for n in rows}
        }
        sync(*((_event(int(e)), attributes) for e, attributes in sorted(events.items())))
        if merge:
            enrichment_jobs.merge_alias_duplicate_actors(client)
            _label_all(raw_driver)
            _holds(client)
        (node,) = _nodes(raw_driver).values()
        return node

    return go


def _folded(node: Dict[str, Any]) -> Tuple[Any, Any, Any]:
    names = (node.get("merged_from"), node.get(link_records.MERGED_FROM_RESTRICTED), node.get("aliases"))
    return tuple(sorted(n or []) for n in names)  # type: ignore[return-value]


@pytest.mark.parametrize("change", ["amber", None], ids=["amber", "deleted"])
def test_a_folded_name_is_public_while_an_open_record_gives_it(merged, sync, raw_driver, misp, change):  # noqa: F811
    """``snake`` and ``uroburos``, two attributes of one event, are folded into ``turla``."""
    node = merged(turla="white", snake="white", uroburos="white")
    assert _folded(node) == (["snake", "uroburos"], [], ["snake", "uroburos"])
    # A record of another event goes, no name is read again by the sync: the rebuild alone gives both names.
    extra = dict(_actor("turla"), uuid=_uuid(60), id="1060")
    sync((_event(85), [extra]))
    sync((_event(85), []))
    ((node),) = _nodes(raw_driver).values()
    assert _folded(node) == (["snake", "uroburos"], [], ["snake", "uroburos"])

    node = merged(snake=change, uroburos="white")
    assert _folded(node) == (["uroburos"], ["snake"], ["uroburos"])
    _wipe(raw_driver)
    fresh = merged(turla="white", snake=change, uroburos="white")
    if change is None:  # the name stays among those no surface shows
        assert _folded(fresh) == (["uroburos"], [], ["uroburos"])
        fresh[link_records.MERGED_FROM_RESTRICTED] = ["snake"]
    assert _differences({"n": node}, {"n": fresh}) == {}

    assert _folded(merged(snake="white", uroburos="white")) == (["snake", "uroburos"], [], ["snake", "uroburos"])


@contextmanager
def _unjudged_actors(client, monkeypatch) -> Iterator[None]:  # noqa: F811
    """The settle cannot judge the values of the actors."""
    failing, strict = node_view.mixed_statement("ThreatActor"), client.run_strict

    def run_strict(statement: str, params: Any = None, **kw: Any) -> Any:
        if statement == failing:
            raise ConnectionError("gone")
        return strict(statement, params, **kw)

    with monkeypatch.context() as m:
        m.setattr(client, "run_strict", run_strict)
        yield


def test_a_build_after_a_failed_rebuild_opens_an_actor_without_its_folded_names(
    client,  # noqa: F811
    merged,
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """Which of them an open record gives is not judged yet; the merge keeps it that way, the next sync finds it."""
    merged(turla="white", snake="white", uroburos="white")
    with _unjudged_actors(client, monkeypatch):
        sync((_event(82), [_actor("snake", "amber"), _actor("uroburos")]), ok=False)

    def turla() -> Dict[str, Any]:
        return next(n for n in _nodes(raw_driver).values() if n["name"] == "turla")

    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    assert turla()["tlp"] == "white" and _folded(turla())[0] == []
    enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)
    assert "snake" not in (turla().get("merged_from") or []) and "snake" not in (turla().get("aliases") or [])
    sync()
    assert _folded(turla()) == (["uroburos"], ["snake"], ["uroburos"])


def test_a_duplicate_that_waits_for_its_rebuild_is_rebuilt_after_the_merge(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    second = dict(_actor("snake"), uuid=_uuid(61), id="1061")
    sync((_event(81), [_actor("turla")]), (_event(82), [_actor("snake")]), (_event(84), [second]))
    with _unjudged_actors(client, monkeypatch):
        sync((_event(82), [_actor("snake", "amber")]), ok=False)
    enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)
    sync()
    ((node),) = _nodes(raw_driver).values()
    assert _folded(node) == (["snake"], [], ["snake"])


def test_a_folded_name_comes_back_when_the_report_of_its_record_opens(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
):
    """Its record is then the only one of the actor: no closed one is beside it."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    comment = "MITRE_USES_TECHNIQUES:" + json.dumps({"t": [], "pid": OPEN_PULSE})
    snake = dict(_attr(51, "Snake", ["tlp:white", _otx_source_tag()]), type="threat-actor", comment=comment)
    sync((_event(81), [_actor("turla")]), (_event(82), [snake]), reports=[WHITE])
    enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)

    def names() -> Tuple[Any, Any, Any]:
        ((node),) = _nodes(raw_driver).values()
        return _folded(node)

    assert names() == (["snake"], [], ["snake"])
    sync(reports=[AMBER])
    assert names() == ([], ["snake"], [])
    sync((_event(81), []))
    assert names()[:2] == ([], ["snake"])
    sync(reports=[WHITE])
    assert names() == (["snake"], [], ["snake"])


# The source tag of the actor's own record, and the confidence tag of the folded name's.
ORIGINS = {"of ATT&CK": (MITRE_TAG, None), "of less confidence": (None, "confidence:high")}


@pytest.mark.parametrize("origin", ORIGINS)
def test_a_rebuilt_actor_keeps_what_the_merge_kept_of_its_own_records(
    client,  # noqa: F811
    sync,
    raw_driver,  # noqa: F811
    monkeypatch,
    origin,
):
    """Its confidence and the feed it was last taken from are its own records', not those of a name folded into it."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    own_tag, confidence = ORIGINS[origin]

    def actor(n: int, name: str, *tags: Any) -> Dict[str, Any]:
        return dict(
            _attr(n, name, ["tlp:white", *(t for t in tags if t)]), type="threat-actor", comment=f"What {n} is."
        )

    own = actor(50, "Turla", own_tag)
    folded = actor(51, "Snake", _otx_source_tag(), confidence)
    sync((_event(81), [own]), (_event(82), [folded]))
    enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)
    fresh = _nodes(raw_driver)
    assert len(fresh) == 1
    sync((_event(85), [actor(60, "Turla")]))
    sync((_event(85), []))
    assert _differences(_nodes(raw_driver), fresh) == {}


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
        {link_records.VALUES_LEFT_OUT: [_uuid(1)]},
    ):
        with raw_driver.session() as session:
            before = session.run("MATCH (n:Indicator {value: $v}) RETURN properties(n) AS p", v=V).single()["p"]
            session.run("MATCH (n:Indicator {value: $v}) SET n += $value", v=V, value=value).consume()
            (row,) = client.run_strict(node_view.check_statement("Indicator"), params)
            session.run("MATCH (n:Indicator {value: $v}) SET n = $p", v=V, p=before).consume()
        assert (row["defects"], row["fields"]) == (1, dict.fromkeys(value, 1)), value
    (row,) = client.run_strict(node_view.check_statement("Indicator"), params)
    assert row["defects"] == 0
