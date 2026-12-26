"""What MISP no longer holds leaves the graph, through the sync's own path (``_process_fetched_event``, then
``_retract_records``), on a throwaway Neo4j. The graph after a retraction equals the one a fresh build gives."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_actor_alias_merge_neo4j import URI  # noqa: E402
from test_link_records_writers_neo4j import (  # noqa: E402, F401
    _attr,
    _edges,
    _event,
    _label_all,
    _otx_source_tag,
    _removed_at,
    _uuid,
    client,
    raw_driver,
)

import enrichment_jobs  # noqa: E402
import link_records  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
import sync_state  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

V, W = "one.retract.example", "two.retract.example"
LATER = datetime.now(timezone.utc) + timedelta(days=1)
EDGE_VALUES = (
    "tlp",
    "misp_event_ids",
    "source_refs",
    "zones",
    "stated_zones",
    "stated_refs",
    "record_tlps",
    "link_facts",
)


@pytest.fixture
def run(client, raw_driver, monkeypatch):  # noqa: F811
    """One sync over *events* (``(event, attributes)``): the writes, then the retraction. *changed* false: an incremental
    run in which no attribute changed. *listed*: the index's attribute counts, where they differ from what is read.
    *held*: the records whose values stay off their node (``_read_held_values``)."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")

    def go(
        *events,
        mode="incremental",
        changed=True,
        listed=None,
        gone=(),
        untrusted=(),
        tags=None,
        state_file=None,
        held=None,
    ):
        s = rm.MISPToNeo4jSync(neo4j_client=client)
        s._held_values = held
        s.sync_state_file = state_file
        s.known_event_tags = tags
        s._attr_since = None if changed else LATER
        s._record_writes = client.note_record_writes()
        s._untrusted_events = set(untrusted)
        s._event_index_rows = {
            e["id"]: dict(e, attribute_count=(listed or {}).get(e["id"], len(attrs))) for e, attrs in events
        }
        s.fetch_event_meta = lambda event_id, relink=False: {} if event_id in gone else {"id": event_id}
        for e, attrs in events:
            event = dict(e, Attribute=[{"timestamp": "1700000000", **a} for a in attrs])
            _written, errors = s._process_fetched_event(e["id"], event)
            assert errors == 0
        s._retract_records(mode)
        _label_all(raw_driver)
        go.tags = s.event_tags_after()
        return s.stats

    return go


def _state(raw_driver, *values):  # noqa: F811
    """Per value and feed the edge's values, the entries decoded: what a fresh build is compared on."""
    return {
        value: {
            feed: {k: p.get(k) for k in EDGE_VALUES}
            for feed, p in _edges(raw_driver, "Indicator", "value", value).items()
        }
        for value in values
    }


def _wipe(raw_driver):  # noqa: F811
    with raw_driver.session() as session:
        session.run("MATCH (n:Indicator) WHERE n.value ENDS WITH '.retract.example' DETACH DELETE n").consume()


@pytest.mark.parametrize("changed", [True, False], ids=["full read", "nothing changed"])
def test_a_deleted_copy_leaves_the_edge_as_a_fresh_build_writes_it(run, raw_driver, changed):  # noqa: F811
    white, amber = _attr(1, V, ["tlp:white", "zone:energy"]), _attr(2, V, ["tlp:amber", "zone:finance"])
    run((_event(82), [white]), (_event(83), [amber]))
    assert _edges(raw_driver, "Indicator", "value", V)["misp"]["tlp"] == "amber"
    stats = run((_event(83), []), changed=changed)
    assert (stats["records_retracted"], stats["records_closed"], stats["events_incomplete"]) == (1, 0, 0)
    after = _state(raw_driver, V)
    assert after[V]["misp"]["tlp"] == "white" and after[V]["misp"]["misp_event_ids"] == ["82"]
    _wipe(raw_driver)
    run((_event(82), [white]), (_event(83), []))
    assert _state(raw_driver, V) == after


def test_the_last_entry_takes_the_edge_and_leaves_the_node(run, raw_driver):  # noqa: F811
    run((_event(82), [_attr(1, V), _attr(2, W)]))
    stats = run((_event(82), [_attr(2, W)]), changed=False)
    assert stats["records_retracted"] == 1
    assert _edges(raw_driver, "Indicator", "value", V) == {} and set(_edges(raw_driver, "Indicator", "value", W)) == {
        "misp"
    }
    assert _removed_at(raw_driver, "Indicator", "value", V) is not None  # the settle visits it


def test_an_edited_value_moves_the_record_to_its_new_node(run, raw_driver):  # noqa: F811
    run((_event(82), [_attr(1, V)]))
    stats = run((_event(82), [_attr(1, W)]))
    assert stats["records_retracted"] == 1 and stats["records_moved_unconfirmed"] == 0
    assert _edges(raw_driver, "Indicator", "value", V) == {}
    assert [e["a"] for e in _edges(raw_driver, "Indicator", "value", W)["misp"]["_entries"]] == [_uuid(1)]


def test_a_second_run_with_nothing_new_retracts_nothing(run, raw_driver):  # noqa: F811
    events = [(_event(82), [_attr(1, V), _attr(2, V, ["tlp:amber"])]), (_event(83), [_attr(3, W)])]
    run(*events)
    before = _state(raw_driver, V, W)
    for mode, changed in (("full", True), ("incremental", True), ("incremental", False)):
        stats = run(*events, mode=mode, changed=changed)
        assert (stats["records_retracted"], stats["records_closed"], stats["records_moved_unconfirmed"]) == (0, 0, 0)
        assert _state(raw_driver, V, W) == before


def test_an_incomplete_read_closes_what_it_does_not_list(run, raw_driver, caplog):  # noqa: F811
    run((_event(82), [_attr(1, V, ["tlp:white"]), _attr(2, W, ["tlp:white"])]))
    with caplog.at_level(logging.WARNING):
        stats = run((_event(82), [_attr(2, W, ["tlp:white"])]), listed={"82": 2}, changed=False)
    assert (stats["records_retracted"], stats["records_closed"], stats["events_incomplete"]) == (0, 1, 1)
    edge = _edges(raw_driver, "Indicator", "value", V)["misp"]
    assert edge["tlp"] == "amber" and edge["_entries"][0]["x"] is True
    assert _edges(raw_driver, "Indicator", "value", W)["misp"]["tlp"] == "white"
    assert "[RECORD-RETRACT-INCOMPLETE]" in caplog.text and V not in caplog.text


def test_above_the_cap_nothing_goes_and_the_run_fails(run, raw_driver, monkeypatch, caplog):  # noqa: F811
    run((_event(82), [_attr(1, V, ["tlp:white"]), _attr(2, W, ["tlp:white"])]))
    monkeypatch.setenv("EDGEGUARD_RECORD_RETRACTION_MAX", "1")
    with caplog.at_level(logging.ERROR):
        stats = run((_event(82), []), changed=False)
    assert stats["record_retraction_errors"] == 1 and stats["records_retraction_refused"] == 2
    assert stats["records_retracted"] == 0 and "[RECORD-RETRACT-REFUSED]" in caplog.text
    for value in (V, W):
        edge = _edges(raw_driver, "Indicator", "value", value)["misp"]
        assert edge["tlp"] == "amber" and [e["x"] for e in edge["_entries"]] == [True]
    monkeypatch.setenv("EDGEGUARD_RECORD_RETRACTION_MAX", "2")
    stats = run((_event(82), []), changed=False)
    assert stats["records_retracted"] == 2 and _edges(raw_driver, "Indicator", "value", V) == {}


def test_an_event_of_an_untrusted_organisation_counts_as_gone(run, raw_driver):  # noqa: F811
    """MISP still holds the event, but its creator organisation is not (or no longer) in the allowlist: the sync does not
    read it, and a full sync takes off what an earlier one wrote from it. Above the limit nothing goes, so an allowlist
    set wrong does not empty the graph."""
    keep = (_event(82), [_attr(1, V)])
    run(keep, (_event(83), [_attr(2, W)]))
    assert run(keep, untrusted=("83",))["records_retracted"] == 0
    stats = run(keep, mode="full", untrusted=("83",))
    assert (stats["records_retracted"], stats["events_unread_kept"]) == (1, 0)
    assert _edges(raw_driver, "Indicator", "value", W) == {} and set(_edges(raw_driver, "Indicator", "value", V)) == {
        "misp"
    }


def test_a_gone_event_goes_on_a_full_sync_once_misp_confirms_it(run, raw_driver):  # noqa: F811
    keep = (_event(82), [_attr(1, V)])
    run(keep, (_event(83), [_attr(2, W)]))
    assert run(keep)["records_retracted"] == 0  # incremental: an event it did not list says nothing
    stats = run(keep, mode="full")
    assert stats["records_retracted"] == 0 and stats["events_unread_kept"] == 1  # MISP still holds it
    assert run(keep, mode="full", gone=("83",))["records_retracted"] == 1
    assert _edges(raw_driver, "Indicator", "value", W) == {} and set(_edges(raw_driver, "Indicator", "value", V)) == {
        "misp"
    }


def test_a_sector_sync_retracts_nothing(run, raw_driver):  # noqa: F811
    run((_event(82), [_attr(1, V)]))
    stats = run((_event(82), []), mode="listed")
    assert stats["records_retracted"] == 0 and _edges(raw_driver, "Indicator", "value", V)


def test_the_facts_of_a_deleted_attribute_go_with_its_record(run, raw_driver):  # noqa: F811
    tags = [_otx_source_tag(), "exploits:CVE-2024-0001", "tlp:white"]
    run((_event(82), [_attr(1, V, tags), _attr(2, V, tags)]))
    edge = next(iter(_edges(raw_driver, "Indicator", "value", V).values()))
    held = {link_records.decode(x)["a"] for x in edge.get("link_facts") or []}
    assert held == {_uuid(1), _uuid(2)}
    stats = run((_event(82), [_attr(2, V, tags)]), changed=False)
    edge = next(iter(_edges(raw_driver, "Indicator", "value", V).values()))
    assert [e["a"] for e in edge["_entries"]] == [_uuid(2)]
    assert {link_records.decode(x)["a"] for x in edge.get("link_facts") or []} == held - {_uuid(1)}
    assert stats["facts_retracted"] == 1


def test_a_changed_event_tag_reaches_every_attribute(run, raw_driver):  # noqa: F811
    """MISP moves no attribute timestamp when an event's own tag changes: the digest finds it."""
    attrs = [_attr(1, V), _attr(2, W)]
    run((_event(82, tags=["tlp:white"]), attrs), mode="full", tags={})
    tags = run.tags
    assert set(tags) == {"82"} and _edges(raw_driver, "Indicator", "value", V)["misp"]["tlp"] == "white"
    stats = run((_event(82, tags=["tlp:white"]), attrs), changed=False, tags=tags)
    assert stats["events_reread_for_tags"] == 0 and run.tags == tags
    amber = (_event(82, tags=["tlp:amber"]), attrs)
    stats = run(amber, changed=False, tags=tags)
    assert stats["events_reread_for_tags"] == 1 and run.tags != tags
    for value in (V, W):
        assert _edges(raw_driver, "Indicator", "value", value)["misp"]["tlp"] == "amber"
    assert run(amber, changed=False, tags=run.tags)["events_reread_for_tags"] == 0


def test_an_event_read_incompletely_is_read_in_full_the_next_time(run, raw_driver):  # noqa: F811
    both = (_event(82, tags=["tlp:white"]), [_attr(1, V), _attr(2, W)])
    run(both, mode="full", tags={})
    run((both[0], both[1][1:]), changed=False, listed={"82": 2}, tags=run.tags)
    assert run.tags == {} and _edges(raw_driver, "Indicator", "value", V)["misp"]["tlp"] == "amber"
    stats = run(both, changed=False, tags=run.tags)
    assert stats["events_reread_for_tags"] == 1 and stats["records_closed"] == 0
    edge = _edges(raw_driver, "Indicator", "value", V)["misp"]
    assert edge["tlp"] == "white" and "x" not in edge["_entries"][0]


@pytest.mark.parametrize("history", ["tags put back", "read incompletely"])
def test_a_run_that_fails_leaves_no_digest_the_graph_does_not_match(run, raw_driver, tmp_path, history):  # noqa: F811
    """Only a run that succeeds writes the state file. A failed one wrote the event under other tags, or closed an entry;
    MISP is then as it was before, so by the saved digest alone the next run would find nothing to do."""
    path = str(tmp_path / sync_state.STATE_FILE_NAME)
    level = "amber" if history == "tags put back" else "white"
    both = (_event(82, tags=[f"tlp:{level}"]), [_attr(1, V), _attr(2, W)])
    run(both, mode="full", tags={})
    Path(path).write_text(json.dumps({"event_tags": run.tags}), encoding="utf-8")
    if history == "tags put back":
        run((_event(82, tags=["tlp:white"]), both[1]), changed=False, tags=run.tags, state_file=path)
    else:
        run((both[0], both[1][1:]), changed=False, listed={"82": 2}, tags=run.tags, state_file=path)
    assert _edges(raw_driver, "Indicator", "value", V)["misp"]["tlp"] != level, "the run changed the graph"
    # That run fails after its writes: the file is not stamped. The next one reads what the file holds.
    run(both, changed=False, tags=sync_state.event_tags(path), state_file=path)
    edge = _edges(raw_driver, "Indicator", "value", V)["misp"]
    assert edge["tlp"] == level and "x" not in edge["_entries"][0]


def _named(n, name, attr_type="threat-actor", level="white"):
    return dict(_attr(n, name, [f"tlp:{level}", _otx_source_tag()]), type=attr_type, category="Attribution")


@pytest.mark.parametrize("level", ["white", "amber"])
@pytest.mark.parametrize("limit", ["1000", "1", "0"])
def test_a_full_sync_after_an_alias_merge_spends_no_removal(run, raw_driver, client, monkeypatch, limit, level):  # noqa: F811
    """The merge folds "conti" into "wizard spider" with its entries; a full sync writes "conti" again. Its entries on
    the merged node go, uncounted, and the next merge brings them back: one entry per attribute, as before. So too when
    only amber records name "conti", whose name then goes to ``merged_from_restricted``."""
    monkeypatch.setenv("EDGEGUARD_RECORD_RETRACTION_MAX", limit)
    events = [(_event(80), [_named(1, "Wizard Spider")])] + [
        (_event(100 + i), [_named(100 + i, "Conti", level=level)]) for i in (1, 2)
    ]

    def entries(name):
        edge = _edges(raw_driver, "ThreatActor", "name", name).get("alienvault_otx") or {"_entries": []}
        return sorted((m["a"], m["l"], m.get("x", False)) for m in edge["_entries"])

    run(*events, mode="full", tags={})
    enrichment_jobs.merge_alias_duplicate_actors(client)
    merged = entries("wizard spider")
    assert len(merged) == 3 and entries("conti") == []
    stats = run(*events, mode="full", tags={})
    assert not stats.get("records_retraction_refused") and not stats.get("record_retraction_errors")
    assert stats["records_closed"] == 0 and len(entries("wizard spider")) == 1 and len(entries("conti")) == 2
    enrichment_jobs.merge_alias_duplicate_actors(client)
    assert entries("wizard spider") == merged


@pytest.mark.parametrize("attr_type, label", [("threat-actor", "ThreatActor"), ("malware-type", "Malware")])
def test_an_attribute_edited_to_a_placeholder_name_leaves_its_old_node(run, raw_driver, attr_type, label):  # noqa: F811
    run((_event(82), [_named(1, "Madeupname", attr_type)]), mode="full", tags={})
    assert set(_edges(raw_driver, label, "name", "madeupname")) == {"alienvault_otx"}
    stats = run((_event(82), [_named(1, "unknown", attr_type)]))
    assert (stats["records_retracted"], stats["records_moved_unconfirmed"]) == (1, 0)
    assert _edges(raw_driver, label, "name", "madeupname") == {}
