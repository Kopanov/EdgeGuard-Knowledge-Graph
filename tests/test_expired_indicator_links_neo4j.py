"""The links of an indicator its OTX report no longer lists (2026-12-22, owner decision), on a real Neo4j: K7
``INDICATES`` Indicator -> CVE and, since 2026-12-23, K6 ``INDICATES`` Indicator -> Malware and K12 ``USES_TECHNIQUE``
Indicator -> Technique. Every test runs for each of them (``KIND``).

OTX takes an IPv4 address off a report's list about 30 days after publication, so the report node loses its
``REPORTS_INDICATOR`` link to it, while the indicator's own MISP record still cites the report. The link to the CVEs,
malware and techniques the report names stays while that record cites it (generator ``cited_report``), never more open
than the report join gave it. The cases:

* the link stays, with the values the report join gave it; check 18e passes and a second build writes nothing;
* its level, per input that raises it: the report, the indicator's record, the CVE's record (a technique's
  records are ATT&CK's and are not read), a closed record, an entry a read skips on either end or on another indicator's edge that cites the report;
* what states no link: an entry a read skips alone, another feed's record, a report node or a report link that is not
  EdgeGuard's;
* a pair a report joins gets nothing from the new generator, whatever the indicator's expired reports say;
* the settle: per change of an input, the settle's graph is the build's (the next build writes nothing);
* what a pass and a batch read, and a per-run read that fails.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import A2, OTX, A, Edge, W, World, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import BAD_ENTRY, build, compile_, debug, fields, levels, own, params  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KIND: link_tlp.Kind = link_kinds.K7  # the kind of the running test (the fixture ``every_kind``)
MODEL = {link_kinds.K6: lambda world, lvl: mdl.k6(world, lvl, {}), link_kinds.K7: mdl.k7, link_kinds.K12: mdl.k12}
LABELS = {link_kinds.K6: "otx_pulse", link_kinds.K7: "otx_pulse", link_kinds.K12: "otx_attack_ids"}
PAIR = ("i1", "c1")
REPORT = "(r:ThreatReport:" + LABEL + " {record_ref: $ref})"


@pytest.fixture(autouse=True, params=list(MODEL), ids=["K6", "K7", "K12"])
def every_kind(request, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "KIND", request.param)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def names() -> str:
    """The report link to the kind's end nodes."""
    return link_tlp.STATING_JOIN[KIND][1]


def add_end(world: World, i: int, **kw: Any) -> None:
    """End node ``c<i>`` of the kind: a CVE, a malware or a technique."""
    if KIND[2] == "Malware":
        world.add("Malware", f"c{i}", f"fuzz {i}", **kw)
    elif KIND[2] == "CVE":
        world.add("CVE", f"c{i}", f"CVE-2024-000{i}", **kw)
    else:
        world.add(KIND[2], f"c{i}", f"Fuzz {i}", props={"mitre_id": f"T930{i}"}, **kw)


def run(driver, statement: str, **values: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **values)]


def otx(*records: Dict[str, Any], **kw: Any) -> Edge:
    return Edge(OTX, records=list(records), **kw)


def expired_world(
    level: Optional[str] = "white",
    ind: Optional[List[Edge]] = None,
    end: Optional[List[Edge]] = None,
    listed: bool = False,
) -> World:
    """Report W (*level*) names c1 (a CVE, a malware or a technique) and still lists i2; i1's record cites W, and W lists i1 only when *listed*.
    *ind*, *end*: the item edges of i1 and c1 (default: one white OTX record citing W on i1, none on c1)."""
    world = World()
    world.add("Indicator", "i1", "198.51.100.7", edges=[otx(record("501", "white", [W]))] if ind is None else ind)
    world.add("Indicator", "i2", "198.51.100.8", edges=[otx(record("502", "white", [W]))])
    add_end(world, 1, edges=end or [])
    add_end(world, 2)
    world.report(W, level, ["501"], ["i2", "c1"] + (["i1"] if listed else []))
    world.report(A2, "white", ["507"])
    return world


def expire(driver, uuid: str = "i1", ref: str = W) -> None:
    """The report's list no longer holds the indicator (the report link pass wrote its links again without it)."""
    run(
        driver,
        f"MATCH {REPORT}-[l:REPORTS_INDICATOR]->(:Indicator:{LABEL} {{uuid: $u}}) DELETE l",
        ref=ref,
        u=uuid,
    )


def link_report(driver, ref: str, uuid: str, rel: str, managed: bool = True) -> None:
    run(
        driver,
        f"MATCH {REPORT}, (n:{LABEL} {{uuid: $u}}) CREATE (r)-[:{rel} {{edgeguard_managed: $m}}]->(n)",
        ref=ref,
        u=uuid,
        m=managed,
    )


def unlink_report(driver, ref: str, uuid: str) -> None:
    run(driver, f"MATCH {REPORT}-[l]->(:{LABEL} {{uuid: $u}}) DELETE l", ref=ref, u=uuid)


def set_records(driver, uuid: str, *records: Dict[str, Any]) -> None:
    """The sync wrote this node's OTX item edge in this run."""
    edge = otx(*records)
    run(
        driver,
        f"MATCH (n:{LABEL} {{uuid: $u}})-[r:SOURCED_FROM]->(:Source {{source_id: $f}}) "
        "SET r += $p, r.updated_at = datetime()",
        u=uuid,
        f=OTX,
        p={**mdl.entry_props(edge), **mdl.folded(edge)},
    )


def settle(client, start: Any, report_refs: Tuple[str, ...] = (), **kw: Any) -> lc.CompileResult:
    """The sync's settle of the kind (``MISPToNeo4jSync._settle_compiled_kinds``) after a healthy report phase."""
    result = lc.settle_kinds(
        client,
        client.read_link_levels(),
        run_start=start,
        refs=kw.pop("refs", ()),
        report_refs=report_refs,
        report_phase_failed={},
        kinds=[KIND],
    )
    assert not result.touched_failed
    return result.results[0]


def generators(client) -> Dict[Tuple[str, str], List[Tuple[str, str]]]:
    return {pair: sorted((x["g"], x["key"]) for x in row["assertions"]) for pair, row in debug(client, KIND).items()}


def assert_model(client, world: World) -> None:
    """The compiler's assertions are the Python model's (``link_kinds_model.k6``, ``k7``, ``k12``)."""
    want = mdl.model_bags(MODEL[KIND](world, levels(client)))
    assert mdl.debug_bags(debug(client, KIND).values()) == want


# --------------------------------------------------------------------------- #
# The link stays
# --------------------------------------------------------------------------- #


def test_an_indicator_its_report_no_longer_lists_keeps_its_link(client, raw_driver):
    """W listed i1 and took it off its list; i1's own record still cites W. The link the report join gave stays with
    the same values (18e finds no defect), and nothing is written for it, now or in the next build."""
    build(raw_driver, expired_world(listed=True))
    compile_(client, KIND)
    before = own(raw_driver, KIND)
    assert set(before) == {PAIR, ("i2", "c1")}
    expire(raw_driver)
    result = compile_(client, KIND)
    assert (result.stats["lost"], result.stats["deleted"], result.stats["written"]) == (0, 0, 0)
    assert own(raw_driver, KIND) == before
    link = before[PAIR]
    assert (link["source_refs"], link["sources"], link["misp_event_ids"]) == ([W], [OTX], ["501"])
    assert (link["match_type"], link["confidence_score"]) == (LABELS[KIND], 0.6)
    assert generators(client) == {PAIR: [("cited_report", W)], ("i2", "c1"): [("report_join", W)]}
    (x,) = debug(client, KIND)[PAIR]["assertions"]
    assert x["stated"] is False and x["events"] == ["501"], "no report links both ends; the report node's events"
    assert_model(client, expired_world())
    check = lc.check_kind(client, KIND, params(client))
    assert {d: check[d] for d in lc.LINK_CHECK_DEFECTS} == dict.fromkeys(lc.LINK_CHECK_DEFECTS, 0)
    assert check["own"] == 2


def test_a_fresh_graph_links_every_type_of_indicator_a_report_no_longer_lists(client, raw_driver):
    """The rule is not one of IPv4 addresses: an indicator of any type whose record cites the report is linked, by a
    build that never saw the report list it."""
    world = expired_world()
    types = ["ipv4", "domain", "url", "sha256"]
    for i, _kind in enumerate(types):
        world.add("Indicator", f"t{i}", f"value-{i}", edges=[otx(record("503", "white", [W]))])
    build(raw_driver, world)
    for i, kind in enumerate(types):
        run(raw_driver, f"MATCH (n:Indicator:{LABEL} {{uuid: $u}}) SET n.indicator_type = $t", u=f"t{i}", t=kind)
    assert compile_(client, KIND).stats["created"] == 6
    assert set(own(raw_driver, KIND)) == {(u, "c1") for u in ("i1", "i2", "t0", "t1", "t2", "t3")}
    assert compile_(client, KIND).stats["written"] == 0


# --------------------------------------------------------------------------- #
# Its level: never more open than the report join
# --------------------------------------------------------------------------- #

# The level a case reads at where a technique's own records do not count (K12): a skipped entry on an OTX edge still reads
# its refs red graph-wide (D3).
END_CASES_K12 = {
    "the end's amber record": "white",
    "the end's closed record": "white",
    "a skipped entry on the end's edge": "red",
    "a skipped entry on the end's edge of another feed": "white",
}
# Per case: the report's level, i1's item edges, c1's item edges and the level the link's ref reads at.
LEVEL_CASES: Dict[str, Tuple[str, Callable[[], Dict[str, Any]], str]] = {
    "white report": ("white", lambda: {}, "white"),
    "green report": ("green", lambda: {}, "green"),
    "amber report": ("amber", lambda: {}, "amber"),
    "red report": ("red", lambda: {}, "red"),
    "amber record": ("white", lambda: {"ind": [otx(record("501", "amber", [W]))]}, "amber"),
    "red record beside a white one": (
        "white",
        lambda: {"ind": [otx(record("501", "white", [W]), record("503", "red", [W]))]},
        "red",
    ),
    "closed record": ("white", lambda: {"ind": [otx(record("501", "white", [W], x=True))]}, "amber"),
    "amber record of another feed": (
        "white",
        lambda: {"ind": [otx(record("501", "white", [W])), Edge("misp", records=[record("51", "amber", [W])])]},
        "amber",
    ),
    "the end's amber record": ("white", lambda: {"end": [otx(record("501", "amber", [W]))]}, "amber"),
    "the end's closed record": ("white", lambda: {"end": [otx(record("501", "white", [W], x=True))]}, "amber"),
    "a skipped entry beside the record": (
        "white",
        lambda: {"ind": [otx(record("501", "white", [W]), corrupt=[BAD_ENTRY])]},
        "red",
    ),
    "a skipped fact beside the record": (
        "white",
        lambda: {"ind": [otx(record("501", "white", [W]), corrupt_facts=[BAD_ENTRY])]},
        "red",
    ),
    "a skipped entry on the end's edge": (
        "white",
        lambda: {"end": [otx(record("501", "white", [W]), corrupt=[BAD_ENTRY])]},
        "red",
    ),
    # An edge of a feed without report nodes forces no ref red graph-wide: the generator's own raise decides.
    "a skipped entry on another feed's edge": (
        "white",
        lambda: {
            "ind": [
                otx(record("501", "white", [W])),
                Edge("misp", records=[record("51", "white", [W])], corrupt=[BAD_ENTRY]),
            ]
        },
        "red",
    ),
    "a skipped entry on the end's edge of another feed": (
        "white",
        lambda: {"end": [Edge("misp", records=[record("51", "white", [W])], corrupt=[BAD_ENTRY])]},
        "red",
    ),
    "an edge without entries": ("white", lambda: {"ind": [Edge(OTX, tlp="amber", refs=[W], events=["501"])]}, "amber"),
}


@pytest.mark.parametrize("case", list(LEVEL_CASES))
def test_the_link_reads_at_the_level_the_report_join_gave_it(client, raw_driver, case):
    """The ref's map level raised by the records of both ends that carry it, as the report join reads it: the build
    after the report let go of the indicator keeps every derived field, and opens nothing."""
    level, edges, want = LEVEL_CASES[case]
    if KIND == link_kinds.K12:
        want = END_CASES_K12.get(case, want)
    build(raw_driver, expired_world(level, listed=True, **edges()))
    compile_(client, KIND)
    joined = own(raw_driver, KIND)[PAIR]
    expire(raw_driver)
    result = compile_(client, KIND)
    assert (result.stats["deleted"], result.stats["written"]) == (0, 0)
    link = own(raw_driver, KIND)[PAIR]
    assert link == joined
    (x,) = debug(client, KIND)[PAIR]["assertions"]
    assert (x["g"], x["level"]) == ("cited_report", want)
    if want in ("white", "green"):
        assert (link["source_refs"], link.get("restricted_refs")) == ([W], None)
        assert link.get("tlp") == (None if want == "white" else want)
    else:
        assert (link["sources"], link["source_refs"], link["misp_event_ids"]) == ([], [], [])
        assert (link["restricted_refs"], link["restricted_event_ids"]) == ([f"{want}|{W}"], ["501"])
        assert link["tlp"] == want
    fresh = expired_world(level, **edges())
    mdl_rows = mdl.model_bags(MODEL[KIND](fresh, levels(client)))
    assert mdl.debug_bags(debug(client, KIND).values()) == mdl_rows


def test_a_ref_an_entry_elsewhere_forces_red_closes_the_link(client, raw_driver):
    """Another indicator's OTX edge that cites W holds an entry the reads skip: W reads red graph-wide (D3), here too."""
    world = expired_world()
    world.nodes["i2"].edges[0].corrupt = [BAD_ENTRY]
    build(raw_driver, world)
    assert client.read_link_levels().forced == (W,)
    compile_(client, KIND)
    link = own(raw_driver, KIND)[PAIR]
    assert (link["source_refs"], link["restricted_refs"], link["tlp"]) == ([], [f"red|{W}"], "red")
    assert_model(client, world)


def test_two_reports_that_let_go_read_at_the_strictest_level(client, raw_driver):
    """i1 cites W (white) and A2 (amber), both name c1. While they list i1 the link reads at the most open report that
    links both ends; once neither lists it no report does (0.5.6), so the link reads amber: never more open than the
    join, here stricter. Its refs and events do not change."""

    def world(listed: bool) -> World:
        out = expired_world(ind=[otx(record("501", "white", [W]), record("507", "white", [A2]))], listed=listed)
        out.reports[A2].tlp = "amber"
        out.reports[A2].links = ["c1"] + (["i1"] if listed else [])
        return out

    build(raw_driver, world(True))
    compile_(client, KIND)
    joined = own(raw_driver, KIND)[PAIR]
    expire(raw_driver)
    expire(raw_driver, ref=A2)
    result = compile_(client, KIND)
    assert (result.stats["deleted"], result.stats["written"], result.stats["unjoined"]) == (0, 1, 1)
    link = own(raw_driver, KIND)[PAIR]
    assert (joined.get("tlp"), link["tlp"]) == (None, "amber")
    for f in ("source_refs", "restricted_refs", "misp_event_ids", "restricted_event_ids", "match_type"):
        assert link[f] == joined[f], f
    assert (link["source_refs"], link["restricted_refs"]) == ([W], [f"amber|{A2}"])
    assert_model(client, world(False))


# --------------------------------------------------------------------------- #
# What states no link
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("how", ["an entry a read skips", "another feed", "both", "another report", "no edge"])
def test_an_indicator_no_otx_record_of_which_cites_the_report_gets_no_link(client, raw_driver, how):
    """Only a record of the indicator's OTX edge states the pair. An entry a read skips says nothing readable (as for a
    family of K6: it only closes what the edge's other records state), though the edge's ``source_refs`` hold its ref;
    a record of another feed that carries the ref raises a level, as in the report join, and states nothing."""
    edges = {
        "an entry a read skips": [otx(record("503", "white"), corrupt=[BAD_ENTRY], refs=[W])],
        "another feed": [Edge("misp", records=[record("51", "white", [W])])],
        "both": [
            otx(record("503", "white"), corrupt=[BAD_ENTRY], refs=[W]),
            Edge("misp", records=[record("51", "white", [W])]),
        ],
        "another report": [otx(record("503", "white", [A2]))],
        "no edge": [],
    }[how]
    world = expired_world(ind=edges)
    build(raw_driver, world)
    compile_(client, KIND)
    assert set(own(raw_driver, KIND)) == {("i2", "c1")}
    assert_model(client, world)


@pytest.mark.parametrize("what", ["report node", "report link"])
def test_a_partner_s_report_or_report_link_states_nothing(client, raw_driver, what):
    """Without EdgeGuard's mark a report node, or its link to the end node, gives the indicator no link."""
    build(raw_driver, expired_world())
    compile_(client, KIND)
    assert PAIR in own(raw_driver, KIND)
    if what == "report node":
        run(raw_driver, f"MATCH {REPORT} REMOVE r.edgeguard_managed", ref=W)
    else:
        run(raw_driver, f"MATCH {REPORT}-[l:{names()}]->() REMOVE l.edgeguard_managed", ref=W)
    compile_(client, KIND)
    assert PAIR not in own(raw_driver, KIND)


def test_a_partner_s_list_link_does_not_make_the_report_list_the_indicator(client, raw_driver):
    """W let go of i1 and a partner's REPORTS_INDICATOR joins them: EdgeGuard's report still does not list i1, so the
    record that cites W states the link."""
    build(raw_driver, expired_world())
    link_report(raw_driver, W, "i1", "REPORTS_INDICATOR", managed=False)
    compile_(client, KIND)
    assert generators(client)[PAIR] == [("cited_report", W)]
    assert own(raw_driver, KIND)[PAIR]["source_refs"] == [W]


def test_a_partner_s_link_from_a_report_that_let_go_states_nothing(client, raw_driver):
    """W names c1 through EdgeGuard's link and c2 through a partner's: i1 keeps its link to c1 and gets none to c2."""
    build(raw_driver, expired_world())
    link_report(raw_driver, W, "c2", names(), managed=False)
    compile_(client, KIND)
    assert set(own(raw_driver, KIND)) == {PAIR, ("i2", "c1")}


@pytest.mark.parametrize("level", ["white", "red"])
def test_a_pair_a_report_joins_gets_nothing_from_a_report_that_let_go(client, raw_driver, level):
    """Report A2 lists i1 and names c1; i1's record cites W too, which let go of i1 and names c1 and c2. The pair
    (i1, c1) keeps the value A2's join alone gives it, whatever W's level; W gives i1 its link to c2 only."""
    world = expired_world(level, ind=[otx(record("501", "white", [W]), record("507", "white", [A2]))])
    world.reports[A2].links = ["i1", "c1"]
    build(raw_driver, world)
    unlink_report(raw_driver, W, "c1")
    compile_(client, KIND)
    alone = own(raw_driver, KIND)[PAIR]
    assert (alone["source_refs"], alone.get("restricted_refs")) == ([A2], None)
    link_report(raw_driver, W, "c1", names())
    link_report(raw_driver, W, "c2", names())
    world.reports[W].links.append("c2")
    compile_(client, KIND)
    assert own(raw_driver, KIND)[PAIR] == alone, "not even written"
    named = generators(client)
    assert named[PAIR] == [("report_join", A2)] and named[("i1", "c2")] == [("cited_report", W)]
    assert_model(client, world)


# --------------------------------------------------------------------------- #
# The settle: every change of an input, and the graph the build gives
# --------------------------------------------------------------------------- #


def _end_created(driver, ref: str = W) -> None:
    run(
        driver,
        f"MATCH {REPORT} CREATE (c:{KIND[2]}:{LABEL} {{uuid: 'c3', name: 'new', first_imported_at: datetime()}}) "
        f"CREATE (r)-[:{names()} {{edgeguard_managed: true}}]->(c)",
        ref=ref,
    )


def _report_appears(driver) -> None:
    run(
        driver,
        f"MATCH (c:{KIND[2]}:{LABEL} {{uuid: 'c2'}}) CREATE (r:ThreatReport:{LABEL} {{record_ref: $ref, tlp: 'white', "
        f"misp_event_ids: ['506'], edgeguard_managed: true}}) CREATE (r)-[:{names()} {{edgeguard_managed: true}}]->(c)",
        ref=A,
    )


def _edge_moved(driver) -> None:
    """A ``source:`` tag edit moved i1's record to another feed: the sync deleted its OTX edge and stamped the node."""
    run(
        driver,
        f"MATCH (n:Indicator:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $otx}}) DELETE sf "
        f"SET n.{lc.SOURCED_REMOVED_AT} = datetime()",
        otx=OTX,
    )


def _set_tlp(driver, level: str) -> None:
    run(driver, f"MATCH {REPORT} SET r.tlp = $t", ref=W, t=level)


def _delete_report(driver, ref: str) -> None:
    run(driver, f"MATCH {REPORT} DETACH DELETE r", ref=ref)


def _joined_elsewhere() -> World:
    """i1 cites W, which let go of it, and A2, which joins (i1, c1)."""
    world = expired_world(ind=[otx(record("501", "white", [W]), record("507", "white", [A2]))])
    world.reports[A2].links = ["i1", "c1"]
    return world


def _citing_a() -> World:
    """i1 cites W and A; A has no report node."""
    return expired_world(ind=[otx(record("501", "white", [W]), record("506", "white", [A]))])


W_OPEN, W_AMBER = ([W], None), ([], [f"amber|{W}"])
# Per case: the world, the change, the refs the report phase passes to the settle, and i1's links after it (end ->
# open refs, restricted refs).
SETTLE_CASES: Dict[str, Tuple[Callable[[], World], Callable[[Any], None], Tuple[str, ...], Dict[str, Any]]] = {
    "the report lets go of the indicator": (
        lambda: expired_world(listed=True),
        lambda d: expire(d),
        (W,),
        {"c1": W_OPEN},
    ),
    "the report lists the indicator again": (
        expired_world,
        lambda d: link_report(d, W, "i1", "REPORTS_INDICATOR"),
        (W,),
        {"c1": W_OPEN},
    ),
    "the report names another end": (
        expired_world,
        lambda d: link_report(d, W, "c2", names()),
        (W,),
        {"c1": W_OPEN, "c2": W_OPEN},
    ),
    "the report no longer names the end": (expired_world, lambda d: unlink_report(d, W, "c1"), (W,), {}),
    "the report's level changes": (expired_world, lambda d: _set_tlp(d, "amber"), (W,), {"c1": W_AMBER}),
    "the report is deleted": (expired_world, lambda d: _delete_report(d, W), (W,), {}),
    "a report node appears": (_citing_a, _report_appears, (A,), {"c1": W_OPEN, "c2": ([A], None)}),
    "an end node is created": (expired_world, _end_created, (W,), {"c1": W_OPEN, "c3": W_OPEN}),
    "the first end node of a report is created": (  # no own link cites A2 yet: only the lookup finds i1
        lambda: expired_world(ind=[otx(record("501", "white", [W]), record("507", "white", [A2]))]),
        lambda d: _end_created(d, A2),
        (A2,),
        {"c1": W_OPEN, "c3": ([A2], None)},
    ),
    "the indicator's record is re-tagged": (
        expired_world,
        lambda d: set_records(d, "i1", record("501", "amber", [W])),
        (),
        {"c1": W_AMBER},
    ),
    "the indicator's record no longer cites the report": (
        expired_world,
        lambda d: set_records(d, "i1", record("501", "white")),
        (),
        {},
    ),
    "the indicator's record cites the report": (
        lambda: expired_world(ind=[otx(record("501", "white"))]),
        lambda d: set_records(d, "i1", record("501", "white", [W])),
        (),
        {"c1": W_OPEN},
    ),
    "the indicator's otx edge goes": (expired_world, _edge_moved, (), {}),
    "the end's record is re-tagged": (
        lambda: expired_world(end=[otx(record("501", "white", [W]))]),
        lambda d: set_records(d, "c1", record("501", "amber", [W])),
        (),
        {"c1": W_AMBER},
    ),
    "another report that joined the pair lets go too": (
        _joined_elsewhere,
        lambda d: expire(d, ref=A2),
        (A2,),
        {"c1": ([W, A2], None)},
    ),
    "another report that joined the pair is deleted": (
        _joined_elsewhere,
        lambda d: _delete_report(d, A2),
        (A2,),
        {"c1": W_OPEN},
    ),
    "another report joins the pair": (
        lambda: expired_world(ind=[otx(record("501", "white", [W]), record("507", "white", [A2]))]),
        lambda d: (link_report(d, A2, "c1", names()), link_report(d, A2, "i1", "REPORTS_INDICATOR")),
        (A2,),
        {"c1": ([A2], None)},
    ),
}


@pytest.mark.parametrize("case", list(SETTLE_CASES))
def test_the_settle_gives_the_build_s_graph_whatever_input_changed(client, raw_driver, case):
    make, change, report_refs, want = SETTLE_CASES[case]
    if KIND == link_kinds.K12 and case == "the end's record is re-tagged":
        want = {"c1": W_OPEN}  # a technique's own record raises no level
    build(raw_driver, make())
    compile_(client, KIND)
    assert (PAIR in own(raw_driver, KIND)) is (case != "the indicator's record cites the report")
    start = lc.read_run_start(client)
    change(raw_driver)
    result = settle(client, start, report_refs)
    assert result.ok, result
    links = own(raw_driver, KIND)
    got = {e: (x["source_refs"], x.get("restricted_refs")) for (s, e), x in links.items() if s == "i1"}
    assert got == want
    second = compile_(client, KIND)
    assert (second.stats["written"], second.stats["deleted"]) == (0, 0), "the settle's graph is the build's"
    assert own(raw_driver, KIND) == links


def test_the_settle_visits_the_indicators_that_cite_a_changed_report_and_no_other(client, raw_driver):
    """W's change visits i1 (it cites W, which does not list it) and i2 (W lists it), not i3, which cites A2 only (A2
    lets go of it too, and names another CVE). A run that touched nothing visits nothing."""
    world = expired_world()
    world.add("Indicator", "i3", "198.51.100.9", edges=[otx(record("503", "white", [A2]))])
    add_end(world, 3)
    world.reports[A2].links = ["c3"]
    build(raw_driver, world)
    compile_(client, KIND)
    assert set(own(raw_driver, KIND)) == {PAIR, ("i2", "c1"), ("i3", "c3")}
    start = lc.read_run_start(client)
    link_report(raw_driver, W, "c2", names())
    result = settle(client, start, (W,))
    assert (result.stats["nodes"], result.stats["written"]) == (2, 2)
    quiet = settle(client, lc.read_run_start(client))
    assert (quiet.stats["nodes"], quiet.stats["written"]) == (0, 0)


# --------------------------------------------------------------------------- #
# What a pass and a batch read
# --------------------------------------------------------------------------- #


def test_the_reports_that_let_go_are_read_once_per_pass_and_a_batch_gets_its_own_rows(client, raw_driver, monkeypatch):
    """One read per pass (``cited_reports_query``), whatever the number of batches; a batch is sent the rows of its own
    start nodes only, and nothing is read per batch for them (a plan batch counts the skipped entries of its nodes, as
    for every kind). The text of each statement is one for every batch."""
    world = expired_world()
    for i in range(3, 8):
        world.add("Indicator", f"i{i}", f"198.51.100.{i}", edges=[otx(record("503", "white", [W]))])
    build(raw_driver, world)
    spec = lc.get_kind(KIND)
    small = dataclasses.replace(spec, batch_size=2)
    sent: List[Tuple[str, Dict[str, Any]]] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    given = params(client)
    monkeypatch.setattr(client, "run_strict", spy)
    result = lc.compile_kind(client, small, given, report_phase_failed={})
    assert result.ok and result.stats["written"] == 7 and result.stats["batches"] == 4
    texts = [q for q, _p in sent]
    assert texts.count(link_kinds.cited_reports_query(KIND)) == 1
    per_batch = [(q, p) for q, p in sent if "lc_ids" in p and q != link_kinds.K6_BATCH_REFS_QUERY]
    plans = [lc.plan_statement(small), lc.BATCH_MALFORMED_STATEMENT] * 4
    assert [q for q, _p in per_batch] == plans + [lc.compile_statement(small)] * 4
    if KIND != link_kinds.K6:  # K6 reads its family names and the reports' events too (tests/test_link_kinds.py)
        assert len(texts) == 3 + 12, "the per-run read, the outer rows and the own count, once each; then the batches"
    whole = lc.get_kind(KIND).read_params(client)["cited_reports"]
    assert len(whole) == 6, "i2 is listed"
    for _q, p in (x for x in per_batch if x[0] != lc.BATCH_MALFORMED_STATEMENT):
        assert p["cited_reports"] == {i: whole[i] for i in p["lc_ids"] if i in whole}


def test_a_failed_per_run_read_closes_every_link_the_run_s_changes_reach(client, raw_driver, monkeypatch):
    """W turns amber and the settle cannot read which reports let go of an indicator: the kind fails and closes the
    links of its visit set; i1's link, which cites W, is among them, so nothing stays open. The next settle opens or
    restricts them again as the build does."""
    build(raw_driver, expired_world())
    compile_(client, KIND)
    start = lc.read_run_start(client)
    _set_tlp(raw_driver, "amber")
    real = client.run_strict

    def failing(query, p=None):
        if query == link_kinds.cited_reports_query(KIND):
            raise RuntimeError("injected")
        return real(query, p)

    with monkeypatch.context() as m:
        m.setattr(client, "run_strict", failing)
        result = settle(client, start, (W,))
    assert not result.ok
    for pair in (PAIR, ("i2", "c1")):
        link = own(raw_driver, KIND)[pair]
        assert (link["source_refs"], link["restricted_refs"]) == W_AMBER, pair
    assert settle(client, start, (W,)).ok
    assert fields(own(raw_driver, KIND)[PAIR]) == fields(debug(client, KIND)[PAIR]["derived"])
    assert compile_(client, KIND).stats["written"] == 0
