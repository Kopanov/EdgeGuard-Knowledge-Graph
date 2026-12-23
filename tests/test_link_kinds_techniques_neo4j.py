"""The technique kinds of actors and malware on a real Neo4j (2026-12-23, slice S3, S3-2): K13 ``EMPLOYS_TECHNIQUE``
ThreatActor -> Technique and K15 ``IMPLEMENTS_TECHNIQUE`` Malware -> Technique, three generators each (ATT&CK's list, the
OTX reports that link both ends, the node's facts).

* the golden cases of the two kinds at compile level, each world made from the case's own assertions;
* conformance: the generators equal their Python models (``link_kinds_model.techniques``) on a seeded fixture that holds
  every generator, level, closed and unreadable records, reports that name a technique by a revoked id, facts of the
  three kinds and a report no node of ours links; the compile stores the debug entry's derive, a second compile writes
  nothing, and the batch plan has no scan it must not have;
* what the generators match by: a technique by its id, never by its name; a report's own id of the technique is not cited;
* the settle finds a pair whose technique the run created, by each of the two inputs that can name it before it exists.

``tests/test_otx_technique_links_neo4j.py`` holds the links' life through the build, ``tests/test_link_kinds_attack_neo4j.py``
the forms of an ATT&CK record. Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through
``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import MITRE, OTX, Edge, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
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

import attack_revoked  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K13, K15 = KINDS = (link_kinds.K13, link_kinds.K15)
IDS = ["K13", "K15"]
SEED = 20261223
PAIR = ("n1", "e1")
REVOKED = {"T1086": "T1059.001", "T9400": "T9302"}


@pytest.fixture(autouse=True)
def revoked_map(monkeypatch):
    """The revoked ids these tests rest on, whatever the reference file holds."""
    real = attack_revoked.load_revoked_ids()
    fake = attack_revoked.RevokedAttackIds(loaded=True, version="test", path=real.path, techniques=dict(REVOKED))
    monkeypatch.setattr(link_kinds, "load_revoked_ids", lambda: fake)


def _cypher(driver, query: str, **p: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, p)]


def _technique(world: World, uuid: str, mitre_id: str, name: str = "", **props: Any) -> None:
    world.add("Technique", uuid, name or f"Fuzz {uuid}", props={"mitre_id": mitre_id, **props})


def _stated(kind: link_tlp.Kind, k: str, feed: str, level: str, e: str, r: List[str], q: str, **kw: Any) -> Dict:
    return fact(kind[0], "Technique", k, feed, level, e, r, q=q, **kw)


# --------------------------------------------------------------------------- #
# The golden cases
# --------------------------------------------------------------------------- #

GOLDEN = {cid: c for cid, c in CASES.items() if tuple(c["kind"]) in KINDS}


def golden_world(kind: link_tlp.Kind, assertions: List[Dict[str, Any]]) -> World:
    """The inputs that state *assertions* of the pair ``n1`` -> ``e1``: ATT&CK's as records of its edge, a report's as the
    report's links, a tag's and a claim's as facts."""
    world = World()
    listed = [a for a in assertions if a["g"] in ("g5", "g6")]
    refs = {a["g"]: a["key"] for a in assertions if a["g"] == "report_join"}
    n1 = world.add(kind[1], "n1", "fuzz-start", props={"uses_techniques": ["T9301"]} if listed else {})
    _technique(world, "e1", "T9301")
    by_edge: Dict[str, List[Dict[str, Any]]] = {}
    for a in assertions:
        ref = [a["key"]] if a["key"] != a["feed"] else []
        (event,) = a["events"]
        if a["g"] in ("g5", "g6"):
            by_edge.setdefault(MITRE, []).append(record(event, a["level"], ref))
        elif a["g"] == "report_join":
            world.report(refs["report_join"], a["level"], a["events"], ["n1", "e1"])
        else:
            assert a["g"] in ("facts", "curated"), a["g"]
            stated = _stated(kind, "T9301", a["feed"], a["level"], event, ref, a["kind"], m=a["label"], c=a["conf"])
            by_edge.setdefault(a["feed"], []).append(stated)
    for feed, entries in by_edge.items():
        n1.edges.append(Edge(feed, records=entries) if feed == MITRE else Edge(feed, facts=entries))
    return world


def test_the_golden_cases_cover_both_kinds_and_every_generator():
    assert {tuple(c["kind"]) for c in GOLDEN.values()} == set(KINDS)
    assert {a["g"] for c in GOLDEN.values() for a in c["assertions"]} == {"g5", "g6", "report_join", "facts", "curated"}


@pytest.mark.parametrize("case_id", sorted(GOLDEN))
def test_the_golden_case_at_compile_level(client, raw_driver, case_id):
    case = GOLDEN[case_id]
    kind, assertions = tuple(case["kind"]), case["assertions"]
    build(raw_driver, golden_world(kind, assertions))
    rows = debug(client, kind)
    compile_(client, kind)
    if not assertions:
        assert case["expected"] is None and rows == {} and own(raw_driver, kind) == {}
        return
    # The corpus names a claim's generator "curated"; the node's facts state it.
    want = [{**a, "g": "facts" if a["g"] == "curated" else a["g"]} for a in assertions]
    assert set(rows) == {PAIR} and mdl.bag(rows[PAIR]["assertions"]) == mdl.bag(want)
    assert_fields(own(raw_driver, kind)[PAIR], case["expected"], case_id)


# --------------------------------------------------------------------------- #
# Conformance on a seeded fixture
# --------------------------------------------------------------------------- #

REFS = [f"alienvault_otx:{i:024x}" for i in range(0x61, 0x69)]
LEVELS = ["white", "clear", "green", "amber", "amber+strict", "red"]
TECHNIQUES = ["T9301", "T9302", "T9303", "T9304", "T9305", "T1059.001"]


def _edges(rng: random.Random, kind: link_tlp.Kind) -> List[Edge]:
    """A start node's item edges: ATT&CK's, OTX's (the reports' refs among its records'), and its facts."""
    edges: List[Edge] = []

    def bad(share: float) -> List[str]:
        return ["{not an entry"] if rng.random() < share else []

    def closed() -> Dict[str, Any]:
        return {"x": True} if rng.random() < 0.15 else {}

    if rng.random() < 0.7:
        refs = [f"mitre_attck:X{rng.randint(1, 3)}"] if rng.random() < 0.7 else []
        records = [record(str(rng.randint(20, 40)), rng.choice(LEVELS), refs, **closed())]
        edges.append(Edge(MITRE, records=records, corrupt=bad(0.1)))
    if rng.random() < 0.8:
        records = [
            # Mostly open: a record raises the report it cites, and an unreadable entry reads its edge's refs red.
            record(str(rng.randint(60, 80)), rng.choice(["white"] * 9 + LEVELS), rng.sample(REFS, 1), **closed())
            for _ in range(rng.randint(1, 2))
        ]
        edges.append(Edge(OTX, records=records, corrupt=bad(0.06)))
    for feed, q in (("misp", "F"), (OTX, "R"), ("coreideas", "C")):
        if rng.random() < 0.6:
            edge = next((e for e in edges if e.feed == feed), None)
            if edge is None:
                edges.append(edge := Edge(feed))
            refs = {"F": [], "R": rng.sample(REFS, rng.randint(1, 2)), "C": [f"coreideas:c{rng.randint(1, 3)}"]}[q]
            edge.facts = [
                _stated(
                    kind,
                    rng.choice([*TECHNIQUES, "T9999"]),
                    feed,
                    rng.choice(LEVELS),
                    "52",
                    refs,
                    q,
                    m="coreideas_curated" if q == "C" else "misp_attribute_tag",
                    c=rng.choice([0.85, 0.3]),
                    ci=["T1086"] if rng.random() < 0.3 else [],
                )
                for _ in range(rng.randint(1, 2))
            ]
            edge.facts.append(fact("USES_MALWARE", "Malware", "T9301", feed, "white", "53", refs, q=q))  # another type
    return edges


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    for i, tid in enumerate(TECHNIQUES):
        # A technique named like another one's id: a fact and a report mean the id.
        _technique(world, f"t{i}", tid, name=TECHNIQUES[(i + 1) % len(TECHNIQUES)])
    for i in range(12):
        for prefix, kind in (("a", K13), ("m", K15)):
            uses = rng.sample([*TECHNIQUES, *REVOKED, "T9999"], rng.randint(0, 4))
            world.add(kind[1], f"{prefix}{i}", f"fuzz-{prefix}{i}", props={"uses_techniques": uses})
            world.nodes[f"{prefix}{i}"].edges = _edges(rng, kind)
    for ref, level in zip(REFS, ["white", "white", "green", "clear", "amber", "red", None], strict=False):
        # REFS[7] has no report node
        named = rng.sample(range(len(TECHNIQUES)), rng.randint(1, 3))
        links = [f"{p}{i}" for p in "am" for i in rng.sample(range(12), rng.randint(0, 3))] + [f"t{i}" for i in named]
        report = world.report(ref, level, [str(rng.randint(500, 520))], links)
        for i in named:
            if rng.random() < 0.5:
                old = [k for k, v in REVOKED.items() if v == TECHNIQUES[i]] or ["T9400"]
                report.cited[f"t{i}"] = old + ([TECHNIQUES[i]] if rng.random() < 0.5 else [])
    # Another feed's report states nothing (only OTX reports are joined).
    world.report("cisa_ics:ICSA-26-001-01", "white", ["530"], ["a0", "m0", "t0"])
    return world


@pytest.fixture
def conformance_world(client, raw_driver):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generators_equal_their_python_model(client, raw_driver, conformance_world, kind):
    model = mdl.techniques(conformance_world, kind, levels(client), REVOKED)
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 15
    for pair in want:
        assert got[pair] == want[pair], pair
    stated = [x for xs in want.values() for x in xs]
    own_gid = "g5" if kind == K13 else "g6"
    assert {(x[0], x[1]) for x in stated} == {
        (own_gid, "F"),
        ("report_join", "R"),
        ("facts", "F"),
        ("facts", "R"),
        ("facts", "C"),
    }, "every generator, and every kind of fact"
    for g in (own_gid, "report_join", "facts"):
        assert len({x[4] for x in stated if x[0] == g}) >= 3, ("several levels", g)
        assert {bool(x[8]) for x in stated if x[0] == g} == {True, False}, ("cited and not", g)
    assert any(len({x[0] for x in xs}) >= 2 for xs in want.values()), "a pair two generators state"
    compile_(client, kind)
    stored = own(raw_driver, kind)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
        assert fields(stored[pair]) == fields(link_tlp.derive(model[pair], kind)), pair
    assert compile_(client, kind).stats["written"] == 0, "a second compile writes nothing"


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_batch_statement_s_plan_and_one_text_per_batch(client, raw_driver, conformance_world, monkeypatch, kind):
    sent: List[Any] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    spec = lc.get_kind(kind)
    small = lc.LinkKind(*kind, spec.generators, 2, params=spec.params, read_params=spec.read_params)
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


# --------------------------------------------------------------------------- #
# The settle: a technique of this run
# --------------------------------------------------------------------------- #


def _settle(client, run_start: Any, kind: link_tlp.Kind) -> lc.SettleResult:
    return lc.settle_kinds(client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=[kind])


@pytest.mark.parametrize("by", ["list", "revoked id", "fact"])
@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_settle_links_a_pair_whose_technique_this_run_created(client, raw_driver, kind, by):
    """The start node came in an earlier run and this run does not touch it: it is found by what it names."""
    world = World()
    n1 = world.add(kind[1], "n1", "fuzz-start")
    if by == "fact":
        n1.edges = [Edge("coreideas", facts=[_stated(kind, "T1059.001", "coreideas", "white", "31", [], "C", c=0.85)])]
    else:
        n1.props = {"uses_techniques": ["T1086" if by == "revoked id" else "T1059.001"]}
        n1.edges = [Edge(MITRE, records=[record("21", "white", ["mitre_attck:X1"])])]
    build(raw_driver, world)
    compile_(client, kind)
    assert own(raw_driver, kind) == {}
    run_start = lc.read_run_start(client)
    ends = World()
    _technique(ends, "e1", "T1059.001")
    build(raw_driver, ends)
    assert _settle(client, run_start, kind).ok and own(raw_driver, kind) == {}, "not touched, so not visited"
    _cypher(raw_driver, f"MATCH (e:Technique:{LABEL} {{uuid: 'e1'}}) SET e.first_imported_at = datetime()")
    result = _settle(client, run_start, kind)
    assert result.ok and result.visited == 1 and set(own(raw_driver, kind)) == {PAIR}
    assert own(raw_driver, kind)[PAIR].get("cited_ids") == (["T1086"] if by == "revoked id" else None)
