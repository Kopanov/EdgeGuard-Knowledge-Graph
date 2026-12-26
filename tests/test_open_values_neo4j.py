"""The values of an open node come from its open records only, on a real Neo4j (2026-12-26): a record beside an open one
is tagged stricter, closed by its report, deleted in MISP or opened again, and the node is then what a fresh build of the
same MISP gives, for every label (``MISPToNeo4jSync._rebuild_open_values``). MISP is a ``FakeMisp``."""

from __future__ import annotations

import json
import logging
import sys
import time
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

import enrichment_jobs  # noqa: E402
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

    def report_refs() -> set:
        with raw_driver.session() as session:
            return set(session.run("MATCH (r:ThreatReport) RETURN collect(r.record_ref) AS refs").single()["refs"])

    def go(
        *events: Any,
        reports: Sequence[Tuple[str, str, str]] = (),
        no_report: Sequence[str] = (),
        ok: bool = True,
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
        sync(reports=[AMBER])
    assert "1 of them not found there" in caplog.text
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
    assert "[LINK-TLP-FAILED] stage=values ConnectionError rel_type=Indicator" in caplog.text and len(tried) == 2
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
        stats = sync(reports=[AMBER])
    assert stats["open_values_nodes"] == 1 and "values from 0 open record(s) of MISP; 1 of them" in caplog.text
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
