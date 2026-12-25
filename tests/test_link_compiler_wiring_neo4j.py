"""The wiring of the link compiler on a real Neo4j (2026-12-19, build spec slice S2c: S2-6, S2-8, S2-9).

The settle (``link_compiler.settle_kinds``, as the sync's ``_settle_link_tlp`` runs it) and the build's step 2d
(``build_relationships._compile_kinds_step``) compile K5 ``ATTRIBUTED_TO`` Malware->ThreatActor, K6 ``INDICATES``
Indicator->Malware and K7 ``INDICATES`` Indicator->CVE:

* S2-T8: amber end to end per kind, through the settle and through the build: the stored link is the golden value;
  no ref of a record above green is in ``source_refs``; the acceptance checks 17z1, 17z2, 18a, 18b, 18c, 18e and 18f
  pass on the graph;
* S2-T13: the settle's cases: 30% of a kind's nodes changed (all visited, the next build writes nothing); K5 when only
  the actor's OTX record is re-tagged (the malware is visited); K5 when a pulse joins the several-actor set; a
  deleted report's ends; the run start from Neo4j's clock with a skewed Python clock; the plan-pass scope (6 vs 600
  lost of 100 visited among 10,000 own links, share 0.05, floor 0); end nodes created in the run;
* S2-T16: a caplog sentinel over a settle and a build with an amber fixture; one ``[LINK-COMPILE]`` line per kind and
  pass, with its seconds;
* follow-up (c): a closed link keeps its ``updated_at`` from pass to pass (the closed form is written on a change);
* follow-up (f): the compiler's statements (``Neo4jClient.run_strict``) raise no ``UNRECOGNIZED`` notification, so the
  driver logs no statement text.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import importlib.util
import logging
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kind_k6_neo4j as k6t  # noqa: E402
import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import A2, OTX, A, Edge, W, World, fact, folded, pid, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import CASES, assert_fields, build, compile_, own  # noqa: E402

import build_relationships  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K5, K6, K7 = link_kinds.K5, link_kinds.K6, link_kinds.K7
PAIRS = {K5: ("m1", "a1"), K6: ("i1", "m1"), K7: ("i1", "c1")}
AMBER_CASES = {
    "GC-I2 W amber": (K5, lambda: k57t.GOLDEN_WORLDS["GC-I2 W amber"][1]()),
    "GC-T6 2d-9108-pairs-edge": (K5, lambda: k57t.GOLDEN_WORLDS["GC-T6 2d-9108-pairs-edge"][1]()),
    "GC-R6": (K6, lambda: k6t.GOLDEN_WORLDS["GC-R6"][0]()),
    "GC-I5 late-threatfox-open-9": (K6, lambda: k6t.GOLDEN_WORLDS["GC-I5 late-threatfox-open-9"][0]()),
    "GC-R4": (K7, lambda: k57t.GOLDEN_WORLDS["GC-R4"][1]()),
    "GC-RJ-RAISE": (K7, lambda: k57t.GOLDEN_WORLDS["GC-RJ-RAISE"][1]()),
}
# The cases on which check 18a is a strict xfail (``assert_checks_pass`` judges 18a last). None since the owner's
# decision of 2026-12-19 (S2c): 18a's level_mismatch fails an R entry more open than its report's map level only, so
# a report join the compiler raised to the level of the record that carries it (GC-RJ-RAISE: an amber record citing a
# white report gives ``amber|W``) passes.
CHECK_18A_OPEN: Set[str] = set()
# The acceptance checks S2-T8 names, by their report names.
CHECKS = {
    "17z1": "feed_links_rest_on_an_open_record",
    "17z2": "source_refs_name_open_records_only",
    "18a": "restricted_lists_well_formed",
    "18b": "curated_claim_levels",
    "18c": "feed_link_levels_follow_records",
    "18e": "links_match_their_records",
    "18f": "link_inputs_well_formed",
}


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("vfb_wiring_live", ROOT / "scripts" / "verify_fresh_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _run(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def touch(driver, uuids: Optional[List[str]] = None) -> None:
    """The sync wrote these nodes' item edges in this run (all the test's nodes when None)."""
    where = "" if uuids is None else "WHERE n.uuid IN $u "
    _run(driver, f"MATCH (n:{LABEL})-[r:SOURCED_FROM]->(:Source) {where}SET r.updated_at = datetime()", u=uuids or [])


def settle(client, start: Any, **kw: Any) -> lc.SettleResult:
    """The sync's settle of the compiled kinds (``MISPToNeo4jSync._settle_compiled_kinds``) with a healthy report
    phase."""
    return lc.settle_kinds(client, client.read_link_levels(), run_start=start, report_phase_failed={}, **kw)


def build_step(client) -> Tuple[int, Any]:
    stats = build_relationships._StepStats()
    return build_relationships._compile_kinds_step(client, client.read_link_levels(), stats), stats


def by_kind(result: lc.SettleResult) -> Dict[link_tlp.Kind, lc.CompileResult]:
    labels = {lc.get_kind(k).label: tuple(k) for k in link_tlp.COMPILED_KINDS}
    return {labels[r.kind]: r for r in result.results}


def run_checks(vfb, monkeypatch, driver) -> Dict[str, Dict[str, Any]]:
    """The acceptance script's link checks (``_link_level_checks``: 17z1-18b, 19a-19c, 18c, 18f, 18e), every read
    through the test driver in a read session."""

    def post(statement: str, p: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    return {c["check"]: c for c in rep.checks}


def _require(condition: bool, reason: str) -> None:
    """A precondition of a strict xfail case: ``pytest.fail`` is no ``AssertionError``, so it fails the case instead of
    counting as the expected failure."""
    if not condition:
        pytest.fail(reason)


def assert_checks_pass(
    vfb, monkeypatch, driver, judged: Tuple[str, ...], guard: bool = False
) -> Dict[str, Dict[str, Any]]:
    """Every check of S2-T8 is not False and those of *judged* are True; 18a is judged last. With *guard* (a strict
    xfail case on 18a) every other check fails the case through ``_require`` and 18a is left to the caller."""
    checks = run_checks(vfb, monkeypatch, driver)
    for number, name in CHECKS.items():
        if number == "18a":
            continue
        ok = checks[name]["ok"] is not False and (number not in judged or checks[name]["ok"] is True)
        if guard:
            _require(ok, f"{number}: {checks[name]}")
        assert ok, (number, checks[name])
    if not guard:
        assert checks[CHECKS["18a"]]["ok"] is not False, ("18a", checks[CHECKS["18a"]])
    return checks


def open_refs_only(stored: Dict[str, Any], levels: Dict[str, str]) -> None:
    """No ref of a record above green in ``source_refs``: every ref there reads open in the levels map, and none is in
    ``restricted_refs``."""
    restricted = {str(x).split("|", 1)[1] for x in stored.get("restricted_refs") or []}
    for ref in stored.get("source_refs") or []:
        assert link_tlp.level_of(levels.get(ref, "white")) in link_tlp.PUBLIC_TLP, ref
        assert ref not in restricted, ref


# --------------------------------------------------------------------------- #
# S2-T8: amber end to end per kind
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("pass_name", ["settle", "build"])
@pytest.mark.parametrize(
    "case_id",
    [
        pytest.param(
            c,
            marks=pytest.mark.xfail(
                strict=True, raises=AssertionError, reason="check 18a level_mismatch vs the record raise: owner"
            ),
        )
        if c in CHECK_18A_OPEN
        else c
        for c in sorted(AMBER_CASES)
    ],
)
def test_s2_t8_amber_end_to_end(client, raw_driver, vfb, monkeypatch, case_id, pass_name):
    kind, make = AMBER_CASES[case_id]
    case = CASES[case_id]
    assert tuple(case["kind"]) == kind and case["expected"]["restricted_refs"], "an amber case"
    open_18a = case_id in CHECK_18A_OPEN
    start = lc.read_run_start(client)
    world = make()
    build(raw_driver, world)
    if pass_name == "settle":
        touch(raw_driver)  # the sync wrote the item edges in this run ...
        result = settle(client, start, report_refs=sorted(world.reports))  # ... and the reports' links
        ran = result.ok and by_kind(result)[kind].stats["written"] == 1
    else:
        failures, stats = build_step(client)
        result = (failures, stats)
        ran = failures == 0 and stats[lc.get_kind(kind).stat_key] >= 1
    _expect(open_18a, ran, f"the {pass_name}: {result}")
    stored = own(raw_driver, kind)
    _expect(open_18a, set(stored) == {PAIRS[kind]}, f"the link: {stored}")
    try:
        assert_fields(stored[PAIRS[kind]], case["expected"], case_id)
        open_refs_only(stored[PAIRS[kind]], client.read_link_levels().as_param())
    except AssertionError as e:
        _expect(open_18a, False, f"the golden value: {e}")
    others = {other: own(raw_driver, other) for other in set(link_tlp.COMPILED_KINDS) - {kind}}
    _expect(open_18a, all(v == {} for v in others.values()), f"no other kind's link: {others}")
    # 18e always judges the link; 18f judges the item edges' entries, so only where the world holds some (GC-R4's link
    # rests on its report links alone); 17z1, 17z2, 18b and 18c judge no amber-only link (informational, not False).
    has_inputs = any(e.records or e.facts for n in world.nodes.values() for e in n.edges)
    judged = ("18e", "18f") if has_inputs else ("18e",)
    checks = assert_checks_pass(vfb, monkeypatch, raw_driver, judged, guard=open_18a)
    if open_18a:  # the expected failure, and the only one: one level_mismatch on the kind
        detail = checks[CHECKS["18a"]]["detail"]
        by_type = detail["by_type"][kind[0]]
        _require(
            detail["defects"] == by_type["defects"] == by_type["level_mismatch"] == 1,
            f"18a's defect is the level mismatch alone: {by_type}",
        )
        assert checks[CHECKS["18a"]]["ok"] is not False, f"18a level_mismatch {by_type['level_mismatch']}"


# --------------------------------------------------------------------------- #
# Check 18a's level_mismatch is one-sided (2026-12-19, S2c, owner decision)
# --------------------------------------------------------------------------- #


def _18a(vfb, monkeypatch, driver, rel: str) -> Tuple[Any, Dict[str, Any]]:
    """Check 18a's verdict and its counts for the link type *rel*."""
    check = run_checks(vfb, monkeypatch, driver)[CHECKS["18a"]]
    return check["ok"], check["detail"]["by_type"].get(rel, {})


def _raised_world(case: str) -> Tuple[link_tlp.Kind, World]:
    """The raises of S2-T20 the compiler makes (a restricted entry stricter than its report's map level)."""
    if case == "a g9 raise":
        world = k6t.k6_world(k6t.otx(record("501", "amber", [W], mf="Emotet")))
        world.report(W, "white", ["501"])
        return K6, world
    if case == "an end-node raise":
        world = k6t.k6_world(k6t.otx(record("501", "white", [W])))
        world.nodes["m1"].edges.append(k6t.otx(record("501", "amber", [W])))
        world.report(W, "white", ["501"], ["i1", "m1"])
        return K6, world
    if case == "a g2d pid pair":
        world = k57t.pair_world()
        world.report(W, "white", ["501"])
        world.add(
            "Indicator", "i1", edges=[Edge(OTX, records=[record("72", "amber", pp=[f"kazuar::turla::{pid(W)}"])])]
        )
        return K5, world
    if case == "a closed entry (K7)":
        return K7, k57t._k7_world(W, "white", ["501"], "white", x=True)
    if case == "a closed entry (K6 g9)":
        world = k6t.k6_world(k6t.otx(record("501", "white", [W], mf="Emotet", x=True)))
        world.report(W, "white", ["501"])
        return K6, world
    assert case == "a report join raise (GC-RJ-RAISE)"
    return K7, k57t._k7_world(W, "white", ["501"], "amber")


@pytest.mark.parametrize(
    "case",
    [
        "a g9 raise",
        "an end-node raise",
        "a g2d pid pair",
        "a closed entry (K7)",
        "a closed entry (K6 g9)",
        "a report join raise (GC-RJ-RAISE)",
    ],
)
def test_18a_passes_an_entry_the_compiler_raised_above_its_report(client, raw_driver, vfb, monkeypatch, case):
    """S2-T20 (a), (b), (c), (e), (f): the compiler gives ``amber|W`` for a white report W; 18a passes it."""
    kind, world = _raised_world(case)
    build(raw_driver, world)
    compile_(client, kind)
    (link,) = own(raw_driver, kind).values()
    assert link["restricted_refs"] == [f"amber|{W}"], link
    ok, counts = _18a(vfb, monkeypatch, raw_driver, kind[0])
    assert ok is True and counts["level_mismatch"] == 0, counts


def test_18a_fails_an_entry_more_open_than_its_report_on_a_compiled_kind(client, raw_driver, vfb, monkeypatch):
    """The K7 link carries ``amber|W``; report W turns red and no pass has run since: the entry is more open than its
    report, and 18a fails on it (18e reports the link too)."""
    build(raw_driver, k57t._k7_world(W, "white", ["501"], "amber"))
    compile_(client, K7)
    assert own(raw_driver, K7)[("i1", "c1")]["restricted_refs"] == [f"amber|{W}"]
    _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}) SET r.tlp = 'red'", w=W)
    ok, counts = _18a(vfb, monkeypatch, raw_driver, "INDICATES")
    assert ok is False and counts["level_mismatch"] == 1, counts


@pytest.mark.parametrize(
    "entry, report, fails",
    [("amber", "red", True), ("amber", "amber+strict", True), ("amber", "amber", False), ("red", "amber", False)],
    ids=["amber-in-red", "amber-in-amber+strict", "equal", "stricter"],
)
def test_18a_judges_an_old_writer_kind_one_sided(client, raw_driver, vfb, monkeypatch, entry, report, fails):
    """A Campaign's ``EMPLOYS_TECHNIQUE`` link (no compiled kind: the sync's writer writes it) with the entry
    ``<entry>|A`` for report A at *report*: 18a fails it only when the entry is more open than the report."""
    assert ("EMPLOYS_TECHNIQUE", "Campaign", "Technique") not in link_tlp.COMPILED_KINDS, "a kind of the old writer"
    world = World()
    world.report(A, report, ["506"])
    build(raw_driver, world)
    _run(
        raw_driver,
        f"CREATE (c:Campaign:{LABEL} {{uuid: 'k1', name: 'a campaign'}}) "
        f"CREATE (t:Technique:{LABEL} {{uuid: 't1', mitre_id: 'T1566'}}) "
        "CREATE (c)-[:EMPLOYS_TECHNIQUE {edgeguard_managed: true, sources: [], source_refs: [], "
        "restricted_refs: [$e], tlp: $e_level}]->(t)",
        e=f"{entry}|{A}",
        e_level=entry,
    )
    ok, counts = _18a(vfb, monkeypatch, raw_driver, "EMPLOYS_TECHNIQUE")
    assert counts["level_mismatch"] == (1 if fails else 0), counts
    assert (ok is False) is fails, (ok, counts)


def _expect(guard: bool, condition: bool, reason: str) -> None:
    """An assertion of S2-T8; in a strict xfail case a precondition (``_require``), so only 18a can be the expected
    failure."""
    if guard:
        _require(condition, reason)
    assert condition, reason


# --------------------------------------------------------------------------- #
# S2-T13: the settle
# --------------------------------------------------------------------------- #


def _k7_many(n: int) -> World:
    world = World()
    for i in range(n):
        ref = f"alienvault_otx:{i:024x}"
        world.add("Indicator", f"i{i}", f"198.51.100.{i}", edges=[Edge(OTX, records=[record("501", "white", [ref])])])
        world.add("CVE", f"c{i}", f"CVE-2024-{i:04d}")
        world.report(ref, "white", ["501"], [f"i{i}", f"c{i}"])
    return world


def _set_records(driver, uuid: str, *records: Dict[str, Any]) -> None:
    """The sync rewrote this node's OTX item edge in this run."""
    edge = Edge(OTX, records=list(records))
    values = {k: v for k, v in folded(edge).items() if v is not None}
    _run(
        driver,
        f"MATCH (n:{LABEL} {{uuid: $u}})-[r:SOURCED_FROM]->(:Source {{source_id: $f}}) "
        "SET r.record_tlps = $t, r += $p, r.updated_at = datetime()",
        u=uuid,
        f=OTX,
        t=sorted(link_records.record_entry(x) for x in records),
        p=values,
    )


def test_s2_t13_thirty_percent_changed_all_visited_and_the_next_build_writes_nothing(client, raw_driver):
    world = _k7_many(20)
    build(raw_driver, world)
    compile_(client, K7)
    before = own(raw_driver, K7)
    assert len(before) == 20 and all(link["source_refs"] for link in before.values())
    start = lc.read_run_start(client)
    changed = [f"i{i}" for i in range(0, 20, 3)][:6]
    for uuid in changed:
        ref = world.nodes[uuid].edges[0].records[0]["r"][0]
        _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $ref}}) SET r.tlp = 'amber'", ref=ref)
        _set_records(raw_driver, uuid, record("501", "amber", [ref]))
    result = settle(client, start)
    assert result.ok, result
    k7 = by_kind(result)[K7]
    assert k7.stats["nodes"] == 6, "the changed nodes, all of them, and no other"
    assert k7.stats["written"] == 6
    after = own(raw_driver, K7)
    for (s, e), link in after.items():
        if s in changed:
            assert link["source_refs"] == [] and link["restricted_refs"], s
        else:
            assert link == before[(s, e)], s
    assert compile_(client, K7).stats["written"] == 0, "the settle's values equal the next build's"


def _k5_report_world() -> World:
    """A white pulse W that links kazuar and turla, both with a white OTX record citing it (report_join)."""
    world = k57t.pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(Edge(OTX, records=[record("501", "white", [W])]))
    world.report(W, "white", ["501"], ["m1", "a1"])
    return world


def test_s2_t13_k5_when_only_the_actor_s_otx_record_is_re_tagged_the_malware_is_visited(client, raw_driver):
    build(raw_driver, _k5_report_world())
    compile_(client, K5)
    before = own(raw_driver, K5)[("m1", "a1")]
    assert before["source_refs"] == [W]
    start = lc.read_run_start(client)
    _set_records(raw_driver, "a1", record("501", "amber", [W]))  # the actor's record alone changes
    result = settle(client, start)
    assert result.ok and by_kind(result)[K5].stats["nodes"] == 1, "the malware, through the actor"
    assert own(raw_driver, K5)[("m1", "a1")] != before, "the actor's record changed the link"
    assert compile_(client, K5).stats["written"] == 0, "the settle's values equal the next build's"


def test_s2_t13_k5_when_a_pulse_joins_the_several_actor_set(client, raw_driver, monkeypatch):
    """The pulse pair kazuar::turla of W (g2d) holds while W names one actor; an indicator's OTX record in this run
    marks W as naming several actors (``sa``), and the settle visits the malware through K5's lookup: the link goes.
    Without the lookup the visit set does not hold the malware; without the per-run values the lookup reads its
    superset (2026-12-19, S2c review: every own link with an OTX assertion), which holds it."""
    world = k57t.pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(Edge(OTX, records=[record("71", "white")]))
    world.report(W, "white", ["501"])
    world.add(
        "Indicator", "i1", edges=[Edge(OTX, records=[record("72", "white", [W], pp=[f"kazuar::turla::{pid(W)}"])])]
    )
    world.add("Indicator", "i2", edges=[Edge(OTX, records=[record("73", "white")])])
    build(raw_driver, world)
    compile_(client, K5)
    assert set(own(raw_driver, K5)) == {("m1", "a1")}
    start = lc.read_run_start(client)
    _set_records(raw_driver, "i2", record("73", "white", [W], sa=[pid(W)]))
    touched = lc.read_touched(client, [lc.get_kind(K5)], start)
    malware = {r["id"] for r in _run(raw_driver, f"MATCH (m:Malware:{LABEL}) RETURN elementId(m) AS id")}
    spec = lc.get_kind(K5)
    with monkeypatch.context() as m:
        m.setitem(lc._REGISTRY, spec.kind, dataclasses.replace(spec, visit_lookup=None))
        assert not malware & set(lc.visit_set(client, K5, touched, None)), "no path reaches it without the lookup"
    assert malware <= set(lc.visit_set(client, K5, touched, None)), "the superset without the values holds it"
    values = link_kinds.read_k5_params(client)
    assert malware <= set(lc.visit_set(client, K5, touched, values))
    result = settle(client, start)
    assert result.ok and by_kind(result)[K5].stats["deleted"] == 1
    assert own(raw_driver, K5) == {}


def test_s2_t13_a_deleted_report_s_ends_are_visited(client, raw_driver):
    world = k57t._k7_world(W, "white", ["501"], "white")
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    compile_(client, K7)
    assert set(own(raw_driver, K7)) == {("i1", "c1")}
    start = lc.read_run_start(client)
    _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}) DETACH DELETE r", w=W)
    quiet = settle(client, start)
    assert quiet.ok and by_kind(quiet)[K7].stats["nodes"] == 0 and set(own(raw_driver, K7)) == {("i1", "c1")}
    result = settle(client, start, report_refs=[W])
    assert result.ok and by_kind(result)[K7].stats["nodes"] == 1 and by_kind(result)[K7].stats["deleted"] == 1
    assert own(raw_driver, K7) == {}


def _sync_settle(client, start: Any) -> Any:
    """A sync whose report phase ran healthy, ready for its settle (``MISPToNeo4jSync._settle_link_tlp``)."""
    import run_misp_to_neo4j

    sync = run_misp_to_neo4j.MISPToNeo4jSync.__new__(run_misp_to_neo4j.MISPToNeo4jSync)
    sync.neo4j = client
    sync.stats = dict(run_misp_to_neo4j._report_phase_stats())
    sync._run_start = start
    sync._report_phase_failed = {feed: False for feed in link_tlp.REPORT_FEEDS}
    return sync


@pytest.mark.parametrize(
    "unreadable, level",
    [("levels", "amber"), ("changed", "amber"), ("changed", "red")],
    ids=["levels-white-amber", "changed-white-amber", "changed-white-red"],
)
def test_s2_t13_an_unreadable_settle_read_leaves_no_own_link_of_a_re_levelled_report_open(
    client, raw_driver, monkeypatch, unreadable, level
):
    """Build spec 0.8, 'Levels map unreadable (settle)' (2026-12-19, S2c review): report P (W) is white and one own
    link of each compiled kind cites it; the next run's report phase restricts P (*level*) and touches no node citing
    P; the settle cannot read the levels map, or (read twice) the report nodes whose level changed. Without the map
    every own link citing P takes the closed form; without the changed refs every report above white stands in for
    them, so every own link citing P is compiled against the map (its fresh value). Neither leaves P's ref in
    ``source_refs``; the run fails and P is not stamped; the next clean settle writes the fresh links and stamps P."""
    import neo4j_client

    world = k57t.pair_world()
    world.add("Indicator", "i1", "198.51.100.7")
    world.add("CVE", "c1", "CVE-2024-0001")
    for uuid in ("m1", "a1", "i1"):
        world.nodes[uuid].edges.append(Edge(OTX, records=[record("501", "white", [W])]))
    world.report(W, "white", ["501"], ["m1", "a1", "i1", "c1"])
    build(raw_driver, world)
    pairs = {K5: ("m1", "a1"), K6: ("i1", "m1"), K7: ("i1", "c1")}
    for kind in pairs:
        compile_(client, kind)
    before = {kind: own(raw_driver, kind) for kind in pairs}
    for kind, pair in pairs.items():
        assert set(before[kind]) == {pair} and before[kind][pair]["source_refs"] == [W], (kind, before[kind])
    # P as the report phase keeps it, its level carried to its links (stamped white).
    _run(
        raw_driver,
        f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}) SET r.edgeguard_managed = true, r.link_tlp_settled = 'white'",
        w=W,
    )
    assert client.read_link_tlp_changed() == []

    # The next run: its report phase restricts P (the statement it runs for a record whose TLP tightened).
    start = lc.read_run_start(client)
    rows = [{"record_ref": W, "tlp": level, "report_tag_tlp": level}]
    (restricted,) = _run(raw_driver, neo4j_client.REPORT_RESTRICT_QUERIES["ThreatReport"], rows=rows)
    assert restricted["refs"] == [W]
    assert client.read_link_tlp_changed() == [W]
    specs = [lc.get_kind(kind) for kind in pairs]
    assert lc.read_touched(client, specs, start).size == 0, "no node citing P was touched"

    def down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("down")

    failed = _sync_settle(client, start)
    with monkeypatch.context() as m:
        m.setattr(client, "read_link_levels" if unreadable == "levels" else "read_link_tlp_changed", down)
        failed._settle_link_tlp()
    assert client.read_link_tlp_changed() == [W], "P is not stamped"
    params = {"link_levels": client.read_link_levels()}
    if unreadable == "levels":
        # The levels read, the nodes' open view and every compiled kind (each closes what it visits without the map and
        # fails): the run fails.
        assert failed.stats["link_tlp_errors"] == 2 + len(link_tlp.COMPILED_KINDS)
    else:
        # The changed read (read twice, counted once); the kinds compile against the map and succeed.
        assert failed.stats["link_tlp_errors"] == 1
    for kind, pair in pairs.items():
        stored = own(raw_driver, kind)
        assert set(stored) == {pair}, (kind, stored)
        assert W not in stored[pair]["source_refs"] and f"|{W}" in " ".join(stored[pair]["restricted_refs"]), kind
        if unreadable == "levels":
            closed = link_tlp.closed_form(before[kind][pair])
            assert {f: stored[pair].get(f) for f in link_tlp.CLOSED_FORM_FIELDS} == {
                f: closed.get(f) for f in link_tlp.CLOSED_FORM_FIELDS
            }, kind
        for row in lc.debug_kind(client, kind, params):  # never more open than fresh
            fresh = row["derived"]
            assert W not in (fresh.get("source_refs") or []), (kind, fresh)
            assert link_tlp.rank(stored[pair]["tlp"]) >= link_tlp.rank(fresh.get("tlp")), (kind, fresh)
    if unreadable == "changed":
        for kind in pairs:  # compiled against the map: the fresh value is stored
            again = compile_(client, kind)
            assert again.stats["written"] == again.stats["deleted"] == again.stats["closed"] == 0, (kind, again.stats)

    # A later run: the clean settle writes the fresh links and stamps P.
    clean = _sync_settle(client, lc.read_run_start(client))
    clean._settle_link_tlp()
    assert clean.stats["link_tlp_errors"] == 0
    assert client.read_link_tlp_changed() == [], "P is stamped"
    for kind in pairs:
        again = compile_(client, kind)
        assert again.stats["written"] == again.stats["deleted"] == again.stats["closed"] == 0, (kind, again.stats)


def test_s2_t13_the_run_start_is_neo4j_s_clock_not_python_s(client, raw_driver):
    """The sync's item writes stamp ``updated_at`` with Neo4j's ``datetime()``; the run start is read from the same
    clock, so a Python clock minutes ahead of Neo4j's does not hide them (as a run start from that clock would)."""
    build(raw_driver, _k5_report_world())
    start = lc.read_run_start(client)
    python_start = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=7)  # the skewed Python clock
    touch(raw_driver, ["m1"])
    spec = lc.get_kind(K5)
    assert lc.read_touched(client, [spec], start).size == 1
    assert lc.read_touched(client, [spec], python_start).size == 0, "a Python run start would miss the write"
    assert by_kind(settle(client, start))[K5].stats["nodes"] == 1


def test_s2_t13_a_stamp_in_the_run_start_s_millisecond_is_touched(client, raw_driver):
    """The sync's stamps are offset values (``...Z``); the run start goes back to Neo4j as one too, so a stamp of the
    same instant reads as written in the run (a named-zone run start, ``...Z[UTC]``, orders after it)."""
    build(raw_driver, _k5_report_world())
    start = lc.read_run_start(client)
    _run(
        raw_driver,
        f"MATCH (n:{LABEL} {{uuid: 'm1'}})-[r:SOURCED_FROM]->(:Source) "
        "SET r.updated_at = datetime({epochMillis: $s.epochMillis})",
        s=start,
    )
    (row,) = _run(
        raw_driver, f"MATCH (n:{LABEL} {{uuid: 'm1'}})-[r:SOURCED_FROM]->() RETURN r.updated_at = $s AS same", s=start
    )
    assert row["same"] is True, "the stamp is the run start's instant"
    assert lc.read_touched(client, [lc.get_kind(K5)], start).size == 1


TOTAL_OWN = 10_000


def _scope_graph(driver, holders: int, per_holder: int) -> List[str]:
    """10,000 own K7 links, none with an input (a build would lose them all): 100 visited indicators, the first
    *holders* of them with *per_holder* links each, and the rest of the links on 100 indicators outside the visit
    set. Returns the visited indicators' element ids."""
    lost = holders * per_holder
    _run(driver, f"UNWIND range(0, 99) AS j CREATE (:CVE:{LABEL} {{uuid: 'sc' + j, cve_id: 'CVE-2025-' + j}})")
    _run(driver, f"UNWIND range(0, 99) AS i CREATE (:Indicator:{LABEL} {{uuid: 'si' + i, n: i, inside: true}})")
    _run(driver, f"UNWIND range(0, 99) AS i CREATE (:Indicator:{LABEL} {{uuid: 'so' + i, n: i, inside: false}})")
    link = "CREATE (i)-[:INDICATES {edgeguard_managed: true, sources: ['alienvault_otx']}]->(c)"
    _run(
        driver,
        f"MATCH (i:Indicator:{LABEL} {{inside: true}}) WHERE i.n < $h "
        f"MATCH (c:CVE:{LABEL}) WHERE toInteger(substring(c.uuid, 2)) < $k {link}",
        h=holders,
        k=per_holder,
    )
    _run(
        driver,
        f"UNWIND range(0, $n - 1) AS k MATCH (i:Indicator:{LABEL} {{inside: false, n: k % 100}}) "
        f"MATCH (c:CVE:{LABEL} {{uuid: 'sc' + (k / 100)}}) {link}",
        n=TOTAL_OWN - lost,
    )
    (count,) = _run(driver, f"MATCH (:Indicator:{LABEL})-[r:INDICATES]->(:CVE:{LABEL}) RETURN count(r) AS c")
    assert count["c"] == TOTAL_OWN
    return [r["id"] for r in _run(driver, f"MATCH (i:Indicator:{LABEL} {{inside: true}}) RETURN elementId(i) AS id")]


def _spy_batches(client, monkeypatch, kind: link_tlp.Kind) -> Dict[str, List[str]]:
    """The start node ids the plan and the compile batches of *kind* bind from now on (``$lc_ids``), in sent order."""
    spec = lc.get_kind(kind)
    names = {lc.plan_statement(spec): "plan", lc.compile_statement(spec): "compile"}
    sent: Dict[str, List[str]] = {"plan": [], "compile": []}
    real = client.run_strict

    def run_strict(query, params=None, **kw):
        if query in names:
            sent[names[query]] += params["lc_ids"]
        return real(query, params, **kw)

    monkeypatch.setattr(client, "run_strict", run_strict)
    return sent


@pytest.mark.parametrize("holders, per_holder, refused", [(6, 1, False), (100, 6, True)], ids=["6-lost", "600-lost"])
def test_s2_t13_the_plan_reads_the_visit_set_and_the_share_is_of_every_own_link(
    client, raw_driver, monkeypatch, holders, per_holder, refused
):
    """Plan-pass scope (0.6.1.4), for ``INDICATES`` (K7; K6 visits the same way): 100 visited indicators among 10,000
    own links, share 0.05 and floor 0: 6 lost links are deleted (6 <= 0.05 x 10,000), 600 are refused (closed, not
    deleted). The plan and compile batches bind the visited indicators and no other (2026-12-21: a spy on what is sent;
    the counts alone would hold too for a plan that read the whole kind and judged the visit set). K5 reads its whole
    kind when the run touched an OTX input of it (the next test)."""
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0.05")
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    ids = _scope_graph(raw_driver, holders, per_holder)
    lost = holders * per_holder
    sent = _spy_batches(client, monkeypatch, K7)
    result = lc.compile_kind(client, K7, {"link_levels": client.read_link_levels()}, ids, report_phase_failed={})
    assert len(ids) == 100 and result.stats["nodes"] == 100
    assert result.stats["own"] == TOTAL_OWN, "the denominator is every own link of the kind"
    assert result.stats["lost"] == lost, "lost counts the visit set's links only"
    assert sorted(sent["plan"]) == sorted(ids) and sorted(sent["compile"]) == sorted(ids), "the visit set, each once"
    if refused:
        assert not result.ok and result.failed == ["refused"]
        assert result.stats["deleted"] == 0 and result.stats["closed"] == lost
    else:
        assert result.ok and result.stats["deleted"] == lost
    (left,) = _run(raw_driver, f"MATCH (:Indicator:{LABEL})-[r:INDICATES]->(:CVE:{LABEL}) RETURN count(r) AS c")
    assert left["c"] == TOTAL_OWN - (0 if refused else lost), "no link outside the visit set is touched"


@pytest.mark.parametrize(
    "touched",
    [
        "an OTX actor",
        "an actor of another feed",
        "a MISP-only malware",
        "an OTX actor, no levels map",
        "a merge onto an OTX actor",
    ],
)
def test_s2_t13_k5_s_plan_reads_the_whole_kind_when_an_otx_input_is_touched(client, raw_driver, monkeypatch, touched):
    """K5's plan-pass scope (2026-12-19, S2c, owner decision; the deviation from 0.6.1.4 / 0.7.4): 100 own
    ``ATTRIBUTED_TO`` links no record states, share 0.05 and floor 0. A sync run that touched an OTX input of the kind
    (an actor's OTX record; 2026-12-25: an actor's record of any feed) visits the whole kind: the plan counts its 100 lost links, the guard refuses (closed, not
    deleted) and the settle fails. The same run without a levels map closes its visit set, so every own link of the
    kind (the failure's reach follows the whole-kind visit; an owner question). A run that touched only a malware
    without an OTX edge keeps the narrow visit set: its one lost link is deleted (1 <= 0.05 x 100) and the settle
    succeeds. The compile after a merge onto that OTX actor is no sync run: it keeps the narrow lookups and visits no
    malware (the actor has no own link)."""
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0.05")
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    world = World()
    for i in range(100):
        world.add("Malware", f"m{i}", f"fam{i}")
        world.add("ThreatActor", f"a{i}", f"actor{i}")
    world.nodes["m0"].edges.append(Edge("misp", records=[record("1", "white")]))
    world.nodes["a0"].edges.append(Edge("misp", records=[record("1", "white")]))
    world.add("ThreatActor", "ax", "turla", edges=[Edge(OTX, records=[record("507", "white", [A2])])])
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL}), (a:ThreatActor:{LABEL}) WHERE substring(m.uuid, 1) = substring(a.uuid, 1) "
        "CREATE (m)-[:ATTRIBUTED_TO {edgeguard_managed: true, sources: ['misp'], misp_event_ids: ['1']}]->(a)",
    )
    assert len(own(raw_driver, K5)) == 100
    if touched == "a merge onto an OTX actor":
        (ax,) = _run(raw_driver, f"MATCH (a:ThreatActor:{LABEL} {{uuid: 'ax'}}) RETURN elementId(a) AS id")
        results = {r.kind: r for r in lc.compile_after_merge(client, "ThreatActor", [ax["id"]], {})}
        k5 = results[lc.get_kind(K5).label]
        assert k5.ok and k5.stats["nodes"] == 0, "the narrow lookups: no malware reaches the actor"
        assert len(own(raw_driver, K5)) == 100 and not [p for p in own(raw_driver, K5).values() if p.get("tlp")]
        return
    start = lc.read_run_start(client)
    touch(raw_driver, [{"a MISP-only malware": "m0", "an actor of another feed": "a0"}.get(touched, "ax")])
    if touched == "an OTX actor, no levels map":
        result = lc.settle_kinds(client, None, run_start=start, report_phase_failed={})
    else:
        result = settle(client, start)
    k5 = by_kind(result)[K5]
    if touched == "an OTX actor, no levels map":
        assert not k5.ok and not result.ok and k5.stats["nodes"] == 100
        assert k5.stats["closed"] == 100 and all(p.get("tlp") for p in own(raw_driver, K5).values()), (
            "every own link of the kind"
        )
        return
    assert k5.stats["own"] == 100, "the denominator is every own link of the kind"
    if touched != "a MISP-only malware":
        assert k5.stats["nodes"] == 100 and k5.stats["lost"] == 100, "the whole kind, its lost links counted"
        assert not k5.ok and k5.failed == ["refused"] and not result.ok, "a refusal fails the settle"
        assert k5.stats["deleted"] == 0 and k5.stats["closed"] == 100
        assert len(own(raw_driver, K5)) == 100, "closed, not deleted"
    else:
        assert k5.stats["nodes"] == 1 and k5.stats["lost"] == 1, "the narrow visit set"
        assert k5.ok and result.ok and k5.stats["deleted"] == 1
        assert len(own(raw_driver, K5)) == 99


def test_s2_t13_end_nodes_created_in_the_run(client, raw_driver):
    """A malware and an actor the sync creates in this run (``first_imported_at``; their item edges carry no stamp of
    the run, so only the creation reaches them) give at that settle the malware's K6 links from existing indicators'
    ``mf``, ``pf`` and MISP tag facts (one names an alias of the malware), and the K5 link of an existing pair-table row
    naming both: each end node's creation visits the start nodes through its kind's lookup."""
    world = World()
    world.add(
        "Indicator",
        "i1",
        "198.51.100.1",
        edges=[Edge("threatfox", records=[record("80", "white", ["threatfox:1"], mf="Emotet")])],
    )
    world.add(
        "Indicator", "i2", "198.51.100.2", edges=[Edge(OTX, records=[record("501", "white", [W], pf=["emotet"])])]
    )
    tag = fact("INDICATES", "Malware", "emotet", "misp", "white", "52", m="misp_attribute_tag", c=0.5)
    world.add("Indicator", "i3", "198.51.100.3", edges=[Edge("misp", facts=[tag])])
    alias = fact("INDICATES", "Malware", "geodo", "misp", "white", "53", m="misp_attribute_tag", c=0.5)
    world.add("Indicator", "i5", "198.51.100.5", edges=[Edge("misp", facts=[alias])])
    world.add(
        "Indicator", "i4", edges=[Edge(OTX, records=[record("72", "white", [W], pp=[f"emotet::turla::{pid(W)}"])])]
    )
    world.report(W, "white", ["501"], ["i2"])
    build(raw_driver, world)
    for kind in (K5, K6):
        compile_(client, kind)
        assert own(raw_driver, kind) == {}
    start = lc.read_run_start(client)
    _run(
        raw_driver,
        f"MATCH (s:Source:{LABEL} {{source_id: $otx}}) "
        f"CREATE (m:Malware:{LABEL} {{uuid: 'm1', name: 'emotet', aliases: ['geodo'], first_imported_at: datetime()}}) "
        "CREATE (m)-[:SOURCED_FROM {record_tlps: $t}]->(s) "
        f"CREATE (a:ThreatActor:{LABEL} {{uuid: 'a1', name: 'turla', first_imported_at: datetime()}}) "
        "CREATE (a)-[:SOURCED_FROM {record_tlps: $t}]->(s)",
        otx=OTX,
        t=[link_records.record_entry(record("71", "white"))],
    )
    _run(
        raw_driver,
        f"MATCH (r:ThreatReport:{LABEL}), (m:Malware:{LABEL}) CREATE (r)-[:REPORTS_MALWARE {{edgeguard_managed: true}}]->(m)",
    )
    # the report phase notes the report whose links it rebuilt; i4 only cites it
    result = settle(client, start, report_refs=(W,))
    assert result.ok, result
    assert set(own(raw_driver, K6)) == {("i1", "m1"), ("i2", "m1"), ("i3", "m1"), ("i4", "m1"), ("i5", "m1")}
    assert set(own(raw_driver, K5)) == {("m1", "a1")}
    for kind in (K5, K6):
        assert compile_(client, kind).stats["written"] == 0, "the settle's values equal the next build's"


# --------------------------------------------------------------------------- #
# S2-T16: the log lines of a settle and a build with an amber fixture
# --------------------------------------------------------------------------- #

SENTINELS = ("SENTINEL-MW-NAME", "SENTINEL-ACTOR-NAME", "SENTINEL-TITLE", "SENTINEL-DESCRIPTION")


def test_s2_t16_one_line_per_kind_and_pass_with_its_seconds_and_no_sentinel(client, raw_driver, caplog):
    world = k57t.pair_world("SENTINEL-MW-NAME", "SENTINEL-ACTOR-NAME")
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(Edge(OTX, records=[record("501", "amber", [A])]))
    world.report(A, "amber", ["506"], ["m1", "a1"])
    world.add(
        "Indicator",
        "i1",
        "198.51.100.9",
        edges=[Edge(OTX, records=[record("506", "amber", [A], mf="SENTINEL-MW-NAME")])],
    )
    world.add("CVE", "c1", "CVE-2024-0001")
    world.reports[A].links += ["i1", "c1"]
    start = lc.read_run_start(client)
    build(raw_driver, world)
    _run(
        raw_driver,
        f"MATCH (n:{LABEL}) WHERE n:Malware OR n:ThreatActor OR n:ThreatReport "
        "SET n.title = 'SENTINEL-TITLE', n.description = 'SENTINEL-DESCRIPTION', n.tlp = 'amber'",
    )
    touch(raw_driver)
    loggers = ("link_compiler", "link_kinds", "build_relationships", "run_misp_to_neo4j", "neo4j_client")
    for name in loggers:
        caplog.set_level(logging.DEBUG, logger=name)
    caplog.set_level(logging.INFO, logger="neo4j.notifications")
    assert logging.getLogger("neo4j").getEffectiveLevel() > logging.DEBUG, "the driver logger stays above DEBUG"
    caplog.clear()  # the world's own writes (the test's statements, not the compiler's) are not judged
    result = settle(client, start)
    failures, _stats = build_step(client)
    assert result.ok and failures == 0
    assert {k: len(own(raw_driver, k)) for k in (K5, K6, K7)} == {K5: 1, K6: 1, K7: 1}
    summary = re.compile(r"\[LINK-COMPILE\] (\S+) (settle|build): ")
    lines = [r.getMessage() for r in caplog.records if summary.match(r.getMessage())]
    labels = [lc.get_kind(k).label for k in link_tlp.COMPILED_KINDS]
    expected = [(label, p) for p in ("settle", "build") for label in labels]
    got = [(m.group(1), m.group(2)) for m in (summary.match(x) for x in lines) if m]
    assert got == expected, lines
    for line in lines:
        assert re.search(r"; \d+\.\d s \(plan \d+\.\d s\)$", line), line
    # 2026-12-19 (S2c review, follow-up f): no driver notification at all, so no statement text in the log (the
    # levels map, the input-health reads and the compiler's statements run in the compiler's session settings).
    assert [r.getMessage()[:80] for r in caplog.records if r.name.startswith("neo4j.notifications")] == []
    for rec in caplog.records:
        message = rec.getMessage()
        assert not any(s in message for s in SENTINELS), message
        assert "|" not in message, "no entry text"


# --------------------------------------------------------------------------- #
# Follow-up (c): the closed form is written only on a change
# --------------------------------------------------------------------------- #


def test_a_held_link_keeps_its_closed_form_and_updated_at_from_pass_to_pass(client, raw_driver, monkeypatch):
    world = k57t._k7_world(W, "white", ["501"], "white")
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    compile_(client, K7)
    _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}) DETACH DELETE r", w=W)
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    first = lc.compile_kind(client, K7, {"link_levels": client.read_link_levels()})
    assert first.stats["closed"] == 1 and first.stats["deleted"] == 0
    (closed,) = own(raw_driver, K7).values()
    for _ in range(2):
        again = lc.compile_kind(client, K7, {"link_levels": client.read_link_levels()})
        assert again.stats["deleted"] == 0
        (now,) = own(raw_driver, K7).values()
        assert now == closed, "nothing written: the closed form and updated_at stay"


# --------------------------------------------------------------------------- #
# Follow-up (f): no UNRECOGNIZED notification from the compiler's statements
# --------------------------------------------------------------------------- #

UNKNOWN_KEY = "lc_wiring_never_written_key"


def test_the_input_health_and_levels_reads_raise_no_unrecognized_notification(client, raw_driver, caplog, monkeypatch):
    """2026-12-19 (S2c review, follow-up f): the reads every pass makes besides its statements (the levels map, the
    stored report phase result, a feed's refs, the changed report nodes) open their sessions in the compiler's session
    settings, so a key a graph holds only after a failed report phase (``report_phase_failed_at``) or a label it does
    not hold yet gets no notification and the driver logs no statement."""
    import neo4j_client

    opened: List[Dict[str, Any]] = []

    class Recording:
        def __init__(self, driver: Any) -> None:
            self._driver = driver

        def session(self, **kwargs: Any) -> Any:
            opened.append(kwargs)
            return self._driver.session(**kwargs)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._driver, name)

    caplog.set_level(logging.INFO, logger="neo4j.notifications")
    monkeypatch.setattr(client, "driver", Recording(client.driver))
    client.read_link_levels()
    client.read_report_phase_failed()
    for feed in link_tlp.REPORT_FEEDS:
        client.report_feed_has_refs(feed)
    client.read_link_tlp_changed()
    assert len(opened) == 3 + len(link_tlp.REPORT_FEEDS)
    disabled = neo4j_client.COMPILER_SESSION_CONFIG["notifications_disabled_categories"]
    assert all(kw.get("notifications_disabled_categories") == disabled for kw in opened), opened
    assert [r.getMessage()[:80] for r in caplog.records if r.name.startswith("neo4j")] == []


def test_run_strict_raises_no_unrecognized_notification(client, raw_driver, caplog):
    statement = f"MATCH (n:{LABEL}) WHERE n.{UNKNOWN_KEY} = 1 RETURN count(n) AS c"
    caplog.set_level(logging.INFO, logger="neo4j.notifications")
    with raw_driver.session() as session:  # the control: a session with the server's notifications on
        summary = session.run(statement).consume()
    assert any(UNKNOWN_KEY in str(n) for n in (summary.summary_notifications or [])), "the control sees one"
    assert [r for r in caplog.records if UNKNOWN_KEY in r.getMessage()], "and the driver logs it, statement and all"
    caplog.clear()
    assert client.run_strict(statement) == [{"c": 0}]
    assert not [r for r in caplog.records if UNKNOWN_KEY in r.getMessage()], "no notification line"
