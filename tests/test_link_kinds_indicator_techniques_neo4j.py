"""K12 ``USES_TECHNIQUE`` Indicator -> Technique on a real Neo4j (2026-12-23, slice S3, S3-3.1): the techniques of the OTX
reports that list the indicator, exact per report (``report_join``), and of those its own OTX record still cites after
they let go of it (``cited_report``).

* the golden cases of the kind at compile level. The corpus states them with the retired generator over the node's
  ``attack_ids``; each case says here which reports state it now, and five of them read otherwise, with the reason;
* conformance: the generators equal their Python model (``link_kinds_model.k12``) on a seeded fixture that holds every
  level, closed and unreadable records, reports that name a technique by a revoked id (and by its own, which is not
  cited), reports that let go of an indicator, another feed's report and a technique's own record that cites a report;
  the compile stores the debug entry's derive, a second compile writes nothing, and the batch plan has no scan it must
  not have;
* the node's ``attack_ids`` state nothing, on their own or beside a report.

``tests/test_expired_indicator_links_neo4j.py`` holds the rule of a report that let go, input by input, and the settle.
Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import A2, MITRE, OTX, A, Edge, W, World, record  # noqa: E402
from test_actor_alias_merge_neo4j import URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import (  # noqa: E402
    CASES,
    _operators,
    _shape_problems,
    assert_fields,
    build,
    compile_,
    debug,
    fields,
    levels,
    own,
    params,
)

import graph_shape_checks as gsc  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K12 = link_kinds.K12
PAIR = ("n1", "e1")
SEED = 20261224


def _technique(world: World, uuid: str, mitre_id: str, **kw: Any) -> None:
    world.add("Technique", uuid, f"Fuzz {uuid}", props={"mitre_id": mitre_id}, **kw)


# --------------------------------------------------------------------------- #
# The golden cases
# --------------------------------------------------------------------------- #

GOLDEN = {cid: c for cid, c in CASES.items() if tuple(c["kind"]) == K12}


def _world(
    records: Optional[List[Dict[str, Any]]] = None,
    reports: Tuple[Tuple[str, str, str, bool], ...] = (),
    cited: Tuple[str, ...] = (),
) -> World:
    """Indicator ``n1`` names technique ``e1`` in its list. *records*: its OTX edge (None: no edge); *reports*: (ref,
    level, event, whether it lists ``n1``), each naming ``e1``, by the ids *cited*."""
    world = World()
    edges = [] if records is None else [Edge(OTX, records=records)]
    world.add("Indicator", "n1", "fuzz.example", edges=edges, props={"attack_ids": ["T9301", *cited]})
    _technique(world, "e1", "T9301")
    for ref, level, event, lists in reports:
        report = world.report(ref, level, [event], (["n1"] if lists else []) + ["e1"])
        if cited:
            report.cited["e1"] = list(cited)
    return world


_NO_LINK = None
_LEFT = "the corpus' value"
_AMBER_ONLY = {
    "sources": [],
    "source_refs": [],
    "restricted_refs": [f"amber|{A}"],
    "misp_event_ids": [],
    "restricted_event_ids": ["506"],
    "claim_tlps": None,
    "attribute_tlp": None,
    "tlp": "amber",
    "match_type": "otx_attack_ids",
    "confidence_score": 0.6,
    "cited_ids": ["T1562.001"],
    "unjoined": False,
}
# Per case: its world, the generators that state it, and the expected link: the corpus' own, or the value the exact
# rule gives (2026-12-22, owner decision: the reports state the pair, not the node's list).
WORLDS: Dict[str, Tuple[Callable[[], World], List[str], Any]] = {
    "GC-S1-2 node green, no OTX edge": (lambda: _world(), [], _LEFT),
    "GC-S1-2 node without tlp, no OTX edge": (lambda: _world(), [], _LEFT),
    "GC-S1-8": (
        lambda: _world([record("501", "white", [W, A])], ((W, "white", "501", True), (A, "amber", "506", True))),
        ["report_join", "report_join"],
        _LEFT,
    ),
    # A record without a pulse id: no report states its list.
    "GC-R2 g8": (lambda: _world([record("71", "amber")]), [], _NO_LINK),
    "GC-H6 -4 (g8)": (lambda: _world([record("71", "white")]), [], _NO_LINK),
    "GC-I5 late-otx-open-8": (
        lambda: _world([record("506", "amber", [A])], ((A, "amber", "506", False),)),
        ["cited_report"],
        _LEFT,
    ),
    "GC-I5 late-otx-rank-8": (
        lambda: _world([record("506", "red", [A])], ((A, "amber", "506", False),)),
        ["cited_report"],
        _LEFT,
    ),
    # W let go of the indicator and A lists it: a pair a report joins rests on that report alone.
    "GC-OB-cited8": (
        lambda: _world(
            [record("501", "white", [W])],
            ((W, "white", "501", False), (A, "amber", "506", True)),
            cited=("T1562.001",),
        ),
        ["report_join"],
        _AMBER_ONLY,
    ),
    # The report is deleted: what it named went with it.
    "GC-DEL-REPORT broad g8 citing the deleted W": (lambda: _world([record("501", "white", [W])]), [], _NO_LINK),
}


def test_every_golden_case_of_the_kind_has_a_world():
    assert set(GOLDEN) == set(WORLDS)
    assert {a["g"] for c in GOLDEN.values() for a in c["assertions"]} == {"g8"}


@pytest.mark.parametrize("case_id", sorted(WORLDS))
def test_the_golden_case_at_compile_level(client, raw_driver, case_id):
    make, stated_by, want = WORLDS[case_id]
    expected = GOLDEN[case_id]["expected"] if want is _LEFT else want
    build(raw_driver, make())
    rows = debug(client, K12)
    compile_(client, K12)
    assert sorted(a["g"] for row in rows.values() for a in row["assertions"]) == stated_by
    if expected is None:
        assert rows == {} and own(raw_driver, K12) == {}
        return
    assert set(rows) == {PAIR}
    if want is _LEFT:
        # The corpus' assertions, but for the generator's name.
        assert mdl.bag(rows[PAIR]["assertions"]) == mdl.bag(
            [{**a, "g": g} for a, g in zip(GOLDEN[case_id]["assertions"], stated_by, strict=True)]
        )
    assert_fields(own(raw_driver, K12)[PAIR], expected, case_id)


def test_the_node_s_list_states_nothing(client, raw_driver):
    """``attack_ids`` names two techniques that exist; the one report that lists the indicator names one of them."""
    world = _world([record("501", "white", [W])], ((W, "white", "501", True),))
    _technique(world, "e2", "T9302")
    world.nodes["n1"].props["attack_ids"].append("T9302")
    build(raw_driver, world)
    compile_(client, K12)
    assert set(own(raw_driver, K12)) == {PAIR}


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside-an-open-report"])
@pytest.mark.parametrize("level", ["white", "amber"])
def test_a_link_names_the_replaced_id_an_open_report_gave(client, raw_driver, level, beside):
    """W (at *level*) names the technique by an id ATT&CK revoked; *beside*, A2 (white) names it by its own. The link
    names the replaced id unless only a restricted report beside an open one gave it. The acceptance check
    (``graph_shape_checks.TRANSLATED_INDICATOR_LINKS_QUERY``) judges the links that cite W openly and passes on them; a
    link that lost the id fails it."""
    reports = ((W, level, "501", True),) + (((A2, "white", "507", True),) if beside else ())
    world = _world([record("501", "white", [W, A2])], reports)
    world.reports[W].cited["e1"] = ["T1086"]
    build(raw_driver, world)
    compile_(client, K12)
    named = None if level == "amber" and beside else ["T1086"]
    assert own(raw_driver, K12)[PAIR].get("cited_ids") == named

    def check() -> Tuple[int, int, int]:
        with raw_driver.session() as session:
            row = session.run(gsc.TRANSLATED_INDICATOR_LINKS_QUERY).single()
        return row["cited_revoked_ids"], row["linked"], row["recorded"]

    judged = int(level == "white")
    assert check() == (1, judged, judged)
    with raw_driver.session() as session:
        # the report gave the current id too: it is on the report's link, never on the indicator's
        session.run(
            "MATCH (:ThreatReport {record_ref: $r})-[l:REPORTS_TECHNIQUE]->() SET l.cited_ids = ['T1086', 'T9301']", r=W
        ).consume()
    compile_(client, K12)
    assert own(raw_driver, K12)[PAIR].get("cited_ids") == named and check() == (1, judged, judged)
    if judged:
        with raw_driver.session() as session:
            session.run("MATCH ()-[r:USES_TECHNIQUE]->() REMOVE r.cited_ids").consume()
        assert check() == (1, 1, 0)


# --------------------------------------------------------------------------- #
# Conformance on a seeded fixture
# --------------------------------------------------------------------------- #

REFS = [f"alienvault_otx:{i:024x}" for i in range(0x71, 0x79)]
LEVELS = ["white", "clear", "green", "amber", "amber+strict", "red"]
TECHNIQUES = ["T9301", "T9302", "T9303", "T9304", "T1059.001"]


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    for i, tid in enumerate(TECHNIQUES):
        # A technique's own record that cites a report raises no level (the kind does not read it).
        edges = [Edge(MITRE, records=[record("21", "white", ["mitre_attck:X1"])])]
        if i == 0:
            edges.append(Edge("misp", records=[record("22", "red", [REFS[0]])]))
        _technique(world, f"t{i}", tid, edges=edges)
    for i in range(24):
        edges = []
        if rng.random() < 0.9:
            records = [
                record(
                    str(rng.randint(60, 80)),
                    rng.choice(["white"] * 4 + LEVELS),
                    rng.sample(REFS, rng.randint(0, 2)),
                    **({"x": True} if rng.random() < 0.1 else {}),
                )
                for _ in range(rng.randint(1, 2))
            ]
            edges.append(Edge(OTX, records=records))
        if (
            i == 3
        ):  # an entry a read skips reads its edge's refs red graph-wide: one report's, so the others keep theirs
            edges = [Edge(OTX, records=[record("61", "white", [REFS[6]])], corrupt=["{not an entry"])]
        if rng.random() < 0.2:
            edges.append(Edge("misp", records=[record("52", rng.choice(LEVELS), rng.sample(REFS, 1))]))
        world.add("Indicator", f"i{i}", f"d{i}.fuzz.example", edges=edges, props={"attack_ids": ["T9305", "T9301"]})
    for ref, level in zip(REFS, ["white", "white", "green", "clear", "amber", "red", "white"], strict=False):
        # REFS[7] has no report node
        named = rng.sample(range(len(TECHNIQUES)), rng.randint(1, 3))
        links = [f"i{i}" for i in rng.sample(range(24), rng.randint(2, 6))] + [f"t{i}" for i in named]
        report = world.report(ref, level, [str(rng.randint(500, 520))], links)
        for i in named:
            if rng.random() < 0.5:
                report.cited[f"t{i}"] = ["T1086", "T9400"][: rng.randint(1, 2)] + (
                    [TECHNIQUES[i]] if rng.random() < 0.5 else []
                )
    # Another feed's report states nothing (only OTX reports are joined).
    world.report("cisa_ics:ICSA-26-001-01", "white", ["530"], ["i0", "t0"])
    return world


@pytest.fixture
def conformance_world(client, raw_driver):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


def test_the_generators_equal_their_python_model(client, raw_driver, conformance_world):
    model = mdl.k12(conformance_world, levels(client))
    rows = debug(client, K12)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 30
    for pair in want:
        assert got[pair] == want[pair], pair
    stated = [x for xs in want.values() for x in xs]
    for g in ("report_join", "cited_report"):
        assert len({x[4] for x in stated if x[0] == g}) >= 4, ("several levels", g)
        assert {bool(x[8]) for x in stated if x[0] == g} == {True, False}, ("cited and not", g)
    assert {(x[0], x[1]) for x in stated} == {("report_join", "R"), ("cited_report", "R")}
    compile_(client, K12)
    stored = own(raw_driver, K12)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
        assert fields(stored[pair]) == fields(link_tlp.derive(model[pair], K12)), pair
    assert {x["match_type"] for x in stored.values()} == {"otx_attack_ids"}
    assert {x["confidence_score"] for x in stored.values()} == {0.6}
    assert compile_(client, K12).stats["written"] == 0, "a second compile writes nothing"


def test_the_batch_statement_s_plan_and_one_text_per_batch(client, raw_driver, conformance_world, monkeypatch):
    sent: List[Any] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    spec = lc.get_kind(K12)
    small = lc.LinkKind(
        *K12, spec.generators, 2, params=spec.params, read_params=spec.read_params, batch_params=spec.batch_params
    )
    result = lc.compile_kind(client, small, params(client))
    assert result.ok and result.stats["batches"] >= 3
    batches = [(q, p) for q, p in sent if "lc_close_lost" in p]
    assert len(batches) == result.stats["batches"] and len({q for q, _p in batches}) == 1
    statement, p = batches[0]
    with raw_driver.session() as session:
        for verb in ("EXPLAIN", "PROFILE"):
            plan = session.run(f"{verb} {statement}", p).consume()
            ops = _operators(plan.profile if verb == "PROFILE" else plan.plan)
            assert _shape_problems(ops) == [], [op for op, _d in ops]
