"""What a sync takes off the graph because MISP no longer holds it: the decisions (``record_retraction``), without Neo4j."""

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

import link_records  # noqa: E402
from record_retraction import EdgeEntries, EventRead, close_lists, closed_text, plan  # noqa: E402

A, B, C = (f"44444444-4444-4444-8444-{n:012d}" for n in (1, 2, 3))


def _edge(edge, node, source, *entries):
    return EdgeEntries(edge, node, source, tuple(entries))


def _read(live, parsed=(), empty=(), complete=True, written=True):
    return EventRead(live=set(live), parsed=set(parsed), empty=set(empty), complete=complete, written=written)


def test_an_attribute_gone_from_a_complete_event_loses_its_entry():
    out = plan([_edge("r1", "n1", "misp", (A, "7"), (B, "7"))], {"7": _read([A])}, {})
    assert out.remove == {"r1": {B}} and out.close == {}
    assert (out.deleted, out.moved, out.gone, out.closed) == (1, 0, 0, 0)
    assert out.events == {"7"} and out.by_feed == {"misp": 1}


def test_an_incomplete_event_removes_nothing_and_closes_what_it_does_not_list():
    out = plan([_edge("r1", "n1", "misp", (A, "7"), (B, "7"))], {"7": _read([A], complete=False)}, {})
    assert out.remove == {} and out.close == {"r1": {B}} and out.closed == 1


def test_an_event_with_a_failed_write_is_left_alone():
    out = plan([_edge("r1", "n1", "misp", (B, "7"))], {"7": _read([A], parsed=[A], written=False)}, {})
    assert out.remove == {} and out.close == {}


def test_an_event_the_run_did_not_read_keeps_its_entries():
    out = plan([_edge("r1", "n1", "misp", (B, "8"))], {"7": _read([A])}, {})
    assert out.remove == {} and out.close == {}


def test_the_entries_of_an_event_confirmed_gone_go():
    edges = [_edge("r1", "n1", "misp", (B, "8")), _edge("r2", "n2", "nvd", (C, "9"))]
    out = plan(edges, {"7": _read([A])}, {}, gone={"8"})
    assert out.remove == {"r1": {B}} and out.gone == 1


@pytest.mark.parametrize("old", [("n1", "misp"), ("n2", "nvd")], ids=["another node", "another feed"])
def test_a_moved_attribute_leaves_its_old_edge_only(old):
    edges = [_edge("old", *old, (A, "7")), _edge("new", "n2", "misp", (A, "7"))]
    out = plan(edges, {"7": _read([A], parsed=[A])}, {A: {("n2", "misp")}})
    assert out.remove == {"old": {A}} and out.moved == 1 and out.moved_unconfirmed == 0


def test_a_moved_attribute_not_found_where_it_was_written_keeps_its_old_entry():
    """A wrong target never deletes a live record: the write must be seen in the graph first."""
    out = plan([_edge("old", "n1", "misp", (A, "7"))], {"7": _read([A], parsed=[A])}, {A: {("n2", "misp")}})
    assert out.remove == {} and out.moved_unconfirmed == 1


def test_an_attribute_whose_finished_write_states_nothing_leaves_every_edge():
    """A curated package attribute edited to name another subject and no claim: nothing is written for it, and what it
    stated on the first subject goes. An event with a failed write is still left alone."""
    edges = [_edge("r1", "n1", "coreideas", (A, "7"))]
    out = plan(edges, {"7": _read([A], parsed=[A])}, {A: set()})
    assert out.remove == {"r1": {A}} and (out.moved, out.moved_unconfirmed) == (1, 0)
    assert plan(edges, {"7": _read([A], parsed=[A], written=False)}, {A: set()}).remove == {}
    assert plan(edges, {"7": _read([]), "8": _read([A], parsed=[A])}, {A: set()}).remove == {"r1": {A}}


@pytest.mark.parametrize("gone", [set(), {"8"}], ids=["not read", "confirmed gone"])
def test_an_attribute_written_under_another_event_leaves_the_event_the_run_did_not_read(gone):
    edges = [_edge("old", "n1", "misp", (A, "8")), _edge("new", "n2", "misp", (A, "7"))]
    out = plan(edges, {"7": _read([A], parsed=[A])}, {A: {("n2", "misp")}}, gone=gone)
    assert out.remove == {"old": {A}} and (out.moved, out.gone) == (1, 0)
    out = plan(edges[:1], {"7": _read([A], parsed=[A])}, {A: {("n2", "misp")}}, gone=gone)
    assert out.remove == {}, "the write is not seen in the graph"


def test_an_unchanged_attribute_the_run_did_not_parse_is_left_alone():
    out = plan([_edge("r1", "n1", "misp", (A, "7"))], {"7": _read([A])}, {})
    assert out.remove == {} and out.moved_unconfirmed == 0


def test_an_attribute_that_gives_no_item_any_more_loses_its_entry():
    reads = {"7": _read([A, B], parsed=[A, B], empty=[A])}
    out = plan([_edge("r1", "n1", "misp", (A, "7"), (B, "7"))], reads, {})
    assert out.remove == {"r1": {A}} and out.moved == 1
    assert out.moved_unconfirmed == 1  # B gave an item that was not written


def test_an_attribute_moved_to_another_event_follows_its_write():
    """MISP keeps the uuid: the old event no longer lists it, the new one does and was written this run."""
    edges = [_edge("old", "n1", "misp", (A, "7")), _edge("new", "n2", "misp", (A, "8"))]
    out = plan(edges, {"7": _read([]), "8": _read([A], parsed=[A])}, {A: {("n2", "misp")}})
    assert out.remove == {"old": {A}}


def _merged_pair():
    """An actor node a duplicate was merged into, and the duplicate a full sync has just created again."""
    merged = EdgeEntries("e1", "n1", "otx", (("a", "1"), ("b", "1")), "wizard spider", frozenset({"conti"}))
    return merged, EdgeEntries("e2", "n2", "otx", (("a", "1"),), "conti")


@pytest.mark.parametrize("read", [True, False], ids=["event read", "event not read"])
def test_the_entry_of_a_duplicate_created_again_is_counted_apart_and_passes_the_cap(read):
    reads = {"1": _read({"a", "b"}, parsed={"a"})} if read else {}
    out = plan(_merged_pair(), reads, {"a": {("n2", "otx")}})
    assert (out.removals, out.unmerged, out.removed_keys()) == (0, 1, {"e1": {"a"}})
    out.refuse()
    assert out.removed_keys() == {"e1": {"a"}} and out.close == {}


def test_an_attribute_edited_to_another_actor_is_a_move():
    merged, other = _merged_pair()
    out = plan([merged, EdgeEntries("e2", "n2", "otx", (("a", "1"),), "ryuk")], {}, {"a": {("n2", "otx")}})
    assert (out.moved, out.unmerged, out.remove) == (1, 0, {"e1": {"a"}})
    both = [merged, other, EdgeEntries("e3", "n3", "otx", (("a", "1"),), None)]
    assert plan(both, {}, {"a": {("n2", "otx"), ("n3", "otx")}}).moved == 1, "one of its nodes was never merged"


def test_a_refused_plan_closes_what_it_would_remove():
    out = plan([_edge("r1", "n1", "misp", (A, "7"), (B, "7"))], {"7": _read([])}, {})
    assert out.removals == 2
    out.refuse()
    assert out.remove == {} and out.close == {"r1": {A, B}}


@pytest.mark.parametrize(
    "level, closed", [("white", "amber"), ("green", "amber"), ("amber+strict", "amber+strict"), ("red", "red")]
)
def test_a_closed_record_is_at_least_amber_and_keeps_the_rest(level, closed):
    text = link_records.record_entry({"a": A, "e": "7", "l": level, "r": ["CVE-2024-0001"], "z": ["energy"]})
    out = link_records.decode(closed_text(text, link_records.RECORD_TLPS))
    assert out == {"a": A, "e": "7", "l": closed, "r": ["CVE-2024-0001"], "x": True, "z": ["energy"]}
    assert link_records.is_closed_entry(out)


def test_a_closed_entry_is_of_the_entry_form_the_readers_parse():
    record = link_records.record_entry({"a": A, "e": "7", "l": "green", "r": ['a "e":"9" b']})
    fact = link_records.fact_entry(
        {"a": A, "t": "INDICATES", "to": "Malware", "k": "x", "q": "F", "f": "misp", "l": "white", "e": "7"}
    )
    for text, name in ((record, link_records.RECORD_TLPS), (fact, link_records.LINK_FACTS)):
        closed = closed_text(text, name)
        assert link_records.has_entry_form(closed, name) and closed_text(closed, name) == closed
    assert "x" not in link_records.decode(closed_text(fact, link_records.LINK_FACTS))


def test_only_the_named_entries_are_closed_and_a_broken_one_stays_as_it_is():
    mine = link_records.record_entry({"a": A, "e": "7", "l": "white"})
    other = link_records.record_entry({"a": B, "e": "7", "l": "white"})
    broken = link_records.record_prefix(A) + "oops"
    recs, facts = close_lists([mine, other, broken], [], {A})
    assert facts == [] and broken in recs and len(recs) == 2 and other not in recs
