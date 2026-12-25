"""The compiled kinds K5 and K7 on a real Neo4j (2026-12-19, build spec slice S2b: S2-3, S2-5, S2-16).

K5 ``ATTRIBUTED_TO`` Malware->ThreatActor (generators ``report_join``, ``g2d``, ``facts``) and K7 ``INDICATES``
Indicator->CVE (``report_join``; ``cited_report``, 2026-12-22, whose own cases are in
``test_expired_indicator_links_neo4j.py``), compiled with ``link_compiler.compile_kind`` directly (nothing else
calls it for them before slice S2c):

* S2-T1: the batch statement's plan (``EXPLAIN`` and ``PROFILE`` with the pass's parameters) binds the start nodes by
  element id, has no per-row ``record_ref`` seek, and is one text for every batch;
* S2-T3: the golden cases of K5 and K7 (``tests/fixtures/link_derive_golden.json``) at compile level: the debug
  entry's assertions and the stored link's derived fields;
* S2-T4: conformance: the Python model of each generator (``link_kinds_model``) equals the debug entry on a seeded
  fixture;
* S2-T14 (K5, K7): the sync's report caps do not apply (GC-P-REPORTCAPS);
* S2-T18 (a), (b); S2-T20 (b), (e), (f);
* S2-T7 (K5): the several-actor exclusion dropped fails an assertion;
* 2026-12-19 (S2c): a record entry a read skips reads as a closed red record on a node's own records (a pair without
  a pulse id, a report join's end node), in the compiler and in the Python model alike; 2026-12-20 (owner decision):
  on the carrying indicator's OTX edge it keeps each pair without a pulse id the edge's other records state red; a
  pair only another indicator's record still states reads at that record's level, an accepted residual.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import dataclasses
import json
import os
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
from link_kinds_model import A2, OTX, A, Edge, W, World, fact, pid, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
from canonical_threat_actors import ReferenceUnavailable, load_canonical_reference  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K5, K7 = link_kinds.K5, link_kinds.K7
GOLDEN = json.loads((TESTS / "fixtures" / "link_derive_golden.json").read_text(encoding="utf-8"))
CASES = {c["id"]: c for c in GOLDEN["cases"]}
SEED = 20261219
REF_INDEX = "lk_test_report_ref"
_ENVS = (
    "EDGEGUARD_LINK_REMOVAL_MAX_SHARE",
    "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
    "EDGEGUARD_LINK_REMOVAL_MIN_LINKS",
)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _wipe(driver) -> None:
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()


@pytest.fixture
def client(raw_driver, monkeypatch):
    for name in _ENVS:
        monkeypatch.delenv(name, raising=False)
    _wipe(raw_driver)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _wipe(raw_driver)
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def build(driver, world: World) -> None:
    mdl.write_world(driver, world, LABEL)


def params(client) -> Dict[str, Any]:
    return {"link_levels": client.read_link_levels()}


def levels(client) -> mdl.Levels:
    lv = client.read_link_levels()
    return mdl.Levels.of(lv)


def compile_(client, kind: link_tlp.Kind, **kw: Any) -> lc.CompileResult:
    result = lc.compile_kind(client, kind, params(client), **kw)
    assert result.ok, result
    return result


def own(driver, kind: link_tlp.Kind) -> Dict[Tuple[str, str], Dict[str, Any]]:
    rel, start, end = kind
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    with driver.session() as session:
        for r in session.run(
            f"MATCH (s:{start}:{LABEL})-[r:{rel}]->(e:{end}:{LABEL}) WHERE r.edgeguard_managed = true "
            "RETURN s.uuid AS s, e.uuid AS e, properties(r) AS p"
        ):
            assert (r["s"], r["e"]) not in out
            out[(r["s"], r["e"])] = dict(r["p"])
    return out


def debug(client, kind: link_tlp.Kind) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {(r["start_uuid"], r["end_uuid"]): r for r in lc.debug_kind(client, kind, params(client))}


def fields(stored: Dict[str, Any]) -> Dict[str, Any]:
    return {f: stored.get(f) for f in link_tlp.DERIVED_FIELDS}


def assert_fields(stored: Dict[str, Any], want: Dict[str, Any], where: Any = "") -> None:
    for f in link_tlp.DERIVED_FIELDS:
        got = stored.get(f)
        assert got == want[f] and type(got) is type(want[f]), f"{where} {f}: {got!r} != {want[f]!r}"


def pair_world(m_name: str = "kazuar", a_name: str = "turla") -> World:
    world = World()
    world.add("Malware", "m1", m_name)
    world.add("ThreatActor", "a1", a_name)
    return world


def otx(*records: Dict[str, Any]) -> Edge:
    return Edge(OTX, records=list(records))


# --------------------------------------------------------------------------- #
# The golden cases (S2-T3), one fixture graph per case
# --------------------------------------------------------------------------- #


def _gc_h5() -> World:
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("71", "amber")))
    world.nodes["a1"].edges.append(otx(record("501", "amber", [W])))
    world.add("Indicator", "i1", edges=[otx(record("72", "amber", pp=["kazuar::turla"]))])
    return world


def _gc_i2(level: str, reversed_: bool = False) -> World:
    world = pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(otx(record("71", "white")))
    world.report(W, level, ["501"])
    with_pid = record("72", "white", [W], pp=[f"kazuar::turla::{pid(W)}"])
    bare = record("72", "white", pp=["kazuar::turla"])
    first, second = (bare, with_pid) if reversed_ else (with_pid, bare)
    world.add("Indicator", "i1", edges=[otx(first)])
    world.add("Indicator", "i2", edges=[otx(second)])
    return world


def _gc_j1(with_bare: bool) -> World:
    world = pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(otx(record("e1", "white")))
    world.report(W, "amber", ["501"], ["m1", "a1"])
    recs = [record("72", "white", [W], pp=[f"kazuar::turla::{pid(W)}"])]
    if with_bare:
        recs.append(record("72", "white", pp=["kazuar::turla"]))
    world.add("Indicator", "i1", edges=[otx(*recs)])
    return world


def _misp_tag(level: str) -> Edge:
    return Edge(
        "misp",
        facts=[fact("ATTRIBUTED_TO", "ThreatActor", "turla", "misp", level, "52", m="misp_attribute_tag", c=0.5)],
    )


def _gc_t6_trim(misp_row: bool) -> World:
    world = pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(otx(record("501", "white", [W]), record("507", "white", [A2])))
    world.report(W, "white", ["501"])
    world.report(A2, "white", ["507"], ["m1", "a1"])
    marks = record("501", "white", [W], pp=[f"kazuar::turla::{pid(W)}"], sa=[pid(A2)])
    world.add("Indicator", "i1", edges=[otx(marks)])
    if misp_row:
        world.nodes["m1"].edges.append(_misp_tag("white"))
    return world


def _gc_t6_r6v() -> World:
    world = pair_world()
    world.nodes["m1"].edges.append(_misp_tag("white"))
    world.add("Indicator", "i1", edges=[otx(record("72", "white", pp=[f"kazuar::turla::{pid(A2)}"], sa=[pid(A2)]))])
    return world


def _gc_t6_9212() -> World:
    world = pair_world()
    for u in ("m1", "a1"):
        world.nodes[u].edges.append(otx(record("70", "amber")))
    recs = [record("72", "amber", pp=[f"kazuar::turla::{pid(ref)}"]) for ref in (A, W, A2)]
    world.add("Indicator", "i1", edges=[otx(*recs)])
    world.nodes["m1"].edges.append(_misp_tag("green"))  # #1 amber+strict, then #1' green
    return world


def _gc_t6_9108() -> World:
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", "amber+strict", [W])))
    world.nodes["a1"].edges.append(otx(record("507", "amber", [A2])))
    world.report(A2, "red", ["507"], ["m1", "a1"])
    carrying = record("72", "white", [A], pp=["kazuar::turla", f"kazuar::turla::{pid(A)}"])
    world.add("Indicator", "i1", edges=[otx(carrying)])
    return world


def _tag_citing(ref: str) -> Edge:
    """A hand-added MISP tag fact of the pair that cites the OTX pulse *ref* (an R fact)."""
    return Edge(
        "misp",
        facts=[fact("ATTRIBUTED_TO", "ThreatActor", "turla", "misp", "white", "52", [ref], m="misp_attribute_tag")],
    )


def _gc_k5_tag(several: bool) -> World:
    """GC-K5-SEVERAL-TAG (2026-12-19, S2c, owner decision): a pulse naming several actors gives no K5 attribution
    from any source, a hand-added tag fact included. Pulse A2 is several-actor (an indicator's ``sa`` mark); pulse W
    names one actor (its report node lists the pair, white). *several*: kazuar's tag fact cites A2, so no link, while
    another malware's tag fact cites W and links (the non-vacuous half). Otherwise kazuar's tag fact cites W and links
    as before, A2 being several-actor too."""
    world = pair_world()
    world.report(W, "white", ["501"])
    world.add("Indicator", "i1", edges=[otx(record("72", "white", sa=[pid(A2)]))])
    world.nodes["m1"].edges.append(_tag_citing(A2 if several else W))
    if several:
        world.add("Malware", "m2", "uroburos")
        world.nodes["m2"].edges.append(_tag_citing(W))
    return world


def _k7_world(report: str, level: str, events: List[str], record_level: Optional[str] = None, **kw: Any) -> World:
    world = World()
    edges = [otx(record(events[0], record_level, [report], **kw))] if record_level else []
    world.add("Indicator", "i1", "198.51.100.7", edges=edges)
    world.add("CVE", "c1", "CVE-2024-0001")
    world.report(report, level, events, ["i1", "c1"])
    return world


TWIN_VALUE = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"


def gc_id_twin() -> World:
    """GC-ID-TWIN (2026-12-19, S2c, follow-up i): three Indicators share one 40-hex value: ``hash`` (i1) with an OTX
    record whose ``pf`` names emotet and whose ref is W, which report W lists with emotet and CVE C; ``x509-fingerprint-sha1``
    (i2) with an SSLBL record; an alert-created ``unknown`` (i3) without a record. Only the hash node is linked."""
    world = World()
    world.add("Indicator", "i1", TWIN_VALUE, edges=[otx(record("501", "white", [W], pf=["emotet"]))])
    world.add("Indicator", "i2", TWIN_VALUE, edges=[Edge("sslbl", records=[record("502", "white")])])
    world.add("Indicator", "i3", TWIN_VALUE)
    world.add("Malware", "m1", "emotet")
    world.add("CVE", "c1", "CVE-2024-0001")
    world.report(W, "white", ["501"], ["i1", "m1", "c1"])
    return world


GOLDEN_WORLDS = {
    "GC-H5": (K5, _gc_h5),
    "GC-I2 W white": (K5, lambda: _gc_i2("white")),
    "GC-I2 W green": (K5, lambda: _gc_i2("green")),
    "GC-I2 W amber": (K5, lambda: _gc_i2("amber")),
    "GC-I2 W amber, pairs reversed": (K5, lambda: _gc_i2("amber", reversed_=True)),
    "GC-J1 W amber, with the bare pair": (K5, lambda: _gc_j1(True)),
    "GC-J1 after the bare pair left": (K5, lambda: _gc_j1(False)),
    "GC-T6 trim-relabelled-by-misp": (K5, lambda: _gc_t6_trim(True)),
    "GC-T6 trim-control-no-misp-row": (K5, lambda: _gc_t6_trim(False)),
    "GC-T6 r6v-trim misp first (fresh)": (K5, _gc_t6_r6v),
    "GC-T6 2d-9212": (K5, _gc_t6_9212),
    "GC-T6 2d-9108-pairs-edge": (K5, _gc_t6_9108),
    "GC-K5-SEVERAL-TAG several-actor pulse": (K5, lambda: _gc_k5_tag(True)),
    "GC-K5-SEVERAL-TAG one-actor pulse": (K5, lambda: _gc_k5_tag(False)),
    "GC-R4": (K7, lambda: _k7_world(A, "amber", ["506"])),
    "GC-RJ-RAISE": (K7, lambda: _k7_world(W, "white", ["501"], "amber")),
    "GC-ID-TWIN (K7)": (K7, gc_id_twin),
}
# The pairs a no-link case (expected null) must not hold, and the one its world links (non-vacuous).
NO_LINK_PAIRS = {
    "GC-ID-TWIN (K7)": ((("i2", "c1"), ("i3", "c1")), ("i1", "c1")),
    "GC-K5-SEVERAL-TAG several-actor pulse": ((("m1", "a1"),), ("m2", "a1")),
}


def test_every_golden_case_of_k5_and_k7_has_a_fixture():
    """S2-T3's list for K5 and K7: every case of the golden file with one of the two kinds is compiled here."""
    ours = {cid for cid, c in CASES.items() if tuple(c["kind"]) in (K5, K7)}
    assert ours == set(GOLDEN_WORLDS)


@pytest.mark.parametrize("case_id", sorted(GOLDEN_WORLDS))
def test_s2_t3_golden_case_at_compile_level(client, raw_driver, case_id):
    case = CASES[case_id]
    kind, make = GOLDEN_WORLDS[case_id]
    assert tuple(case["kind"]) == kind
    world = make()
    build(raw_driver, world)
    start, end = ("m1", "a1") if kind == K5 else ("i1", "c1")
    rows = debug(client, kind)
    if case["expected"] is None:
        absent, linked = NO_LINK_PAIRS[case_id]
        assert not set(absent) & set(rows), "no generator states the pair"
        compile_(client, kind)
        stored = own(raw_driver, kind)
        assert not set(absent) & set(stored) and linked in stored
        return
    assert set(rows) == {(start, end)}, "one stated pair"
    assert mdl.bag(rows[(start, end)]["assertions"]) == mdl.bag(case["assertions"]), "the generators' assertions"
    assert rows[(start, end)]["unjoined"] == case["expected"]["unjoined"]
    result = compile_(client, kind)
    assert result.stats["written"] == 1
    stored = own(raw_driver, kind)
    assert set(stored) == {(start, end)}
    assert_fields(stored[(start, end)], case["expected"], case_id)
    assert_fields(rows[(start, end)]["derived"], case["expected"], case_id)
    assert compile_(client, kind).stats["written"] == 0, "a second compile writes nothing"


def test_gc_del_syncrow_k7_a_deleted_report_takes_its_join_link(client, raw_driver):
    """GC-DEL-SYNCROW (the K7 half): an Indicator->CVE link rests on its report's node (the indicator's OTX record
    carries W, as the sync writes it, and W alone states no CVE); report W goes while another OTX report stays (else the feed has
    refs and no report node: the input-health refusal of GC-P-HEALTH), and the compile deletes the link (under the
    share guard; the floor keeps one lost link from refusing)."""
    world = _k7_world(W, "white", ["501"], "white")
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    compile_(client, K7)
    assert set(own(raw_driver, K7)) == {("i1", "c1")}
    with raw_driver.session() as session:
        session.run(f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}) DETACH DELETE r", w=W).consume()
    assert compile_(client, K7).stats["deleted"] == 1
    assert own(raw_driver, K7) == {}


# --------------------------------------------------------------------------- #
# S2-T1 plan shape and one statement text per batch, with the pass's parameters
# --------------------------------------------------------------------------- #


def _operators(plan: Any) -> List[Tuple[str, str]]:
    out = [(str(plan.get("operatorType", "")), str((plan.get("args") or {}).get("Details", "")))]
    for child in plan.get("children") or []:
        out.extend(_operators(child))
    return out


def _shape_problems(ops: List[Tuple[str, str]]) -> List[str]:
    out = []
    if not any(op.startswith("NodeByElementIdSeek") and "n WHERE elementId(n)" in d for op, d in ops):
        out.append("no element id seek")
    if any(op.startswith("NodeByLabelScan") and " n:" in f" {d}" for op, d in ops):
        out.append("label scan of the start nodes")
    if any("Index" in op and "record_ref" in d for op, d in ops):
        out.append("record_ref seek")
    if any(op.startswith(("AllNodesScan", "DirectedAllRelationshipsScan")) for op, _d in ops):
        out.append("all scan")
    return out


def _conformance_world(rng: random.Random) -> World:
    """A seeded fixture that exercises every generator of K5 and K7 and every input form: report refs at every
    level, a missing ref, a pulse that names several actors (by its report links and by an ``sa`` mark), records
    with and without refs, closed records, pre-S1 edges, pid and bare pairs, F, R and C facts, aliases."""
    world = World()
    refs = [f"alienvault_otx:{i:024x}" for i in range(1, 8)]
    pids = [pid(r) for r in refs]
    lvls = ["white", "clear", "green", "amber", "amber+strict", "red", None, "tlp:AMBER"]
    for i in range(6):
        world.add("Malware", f"m{i}", f"fam{i}", pulse_ids=rng.sample(pids, rng.randint(0, 2)))
        world.add("ThreatActor", f"a{i}", f"apt{i}", aliases=[f"apt-alias-{i}"], pulse_ids=rng.sample(pids, 1))
    for i in range(8):
        world.add("Indicator", f"i{i}", f"198.51.100.{i}")
    for i in range(4):
        world.add("CVE", f"c{i}", f"CVE-2024-{i:04d}")
    labels = {"Malware": 6, "ThreatActor": 6, "Indicator": 8, "CVE": 4}
    prefix = {"Malware": "m", "ThreatActor": "a", "Indicator": "i", "CVE": "c"}
    for ref in refs[:6]:  # refs[6] has no report node (missing)
        links = [f"{prefix[lb]}{j}" for lb, n in labels.items() for j in rng.sample(range(n), rng.randint(1, 2))]
        world.report(ref, rng.choice(lvls), [str(rng.randint(500, 520)) for _ in range(rng.randint(0, 2))], links)
    world.reports[refs[0]].links = [x for x in world.reports[refs[0]].links if not x.startswith("a")] + ["a0", "a1"]
    actor_refs = {f"a{i}": refs[j] for i, j in enumerate((0, 1, 2, 6, 6, 5))}
    for node in world.nodes.values():
        if rng.random() < 0.8:
            recs = []
            for _ in range(rng.randint(1, 3)):
                extra: Dict[str, Any] = {"x": True} if rng.random() < 0.15 else {}
                if node.label == "Indicator":
                    pairs = []
                    for _ in range(rng.randint(0, 3)):
                        m, a = rng.randrange(6), rng.randrange(6)
                        tail = f"::{rng.choice(pids)}" if rng.random() < 0.6 else ""
                        pairs.append(f"fam{m}::apt{a}{tail}")
                    if pairs:
                        extra["pp"] = pairs
                    if rng.random() < 0.15:
                        extra["sa"] = [pids[2]]
                rec_refs = rng.sample(refs, rng.randint(0, 2))
                if node.label == "ThreatActor" and rec_refs:
                    # The several-actor set reads the pulses an actor's OTX edge names (its folded source_refs): one
                    # pulse per actor, a3 and a4 sharing the missing one, so some pulses name one actor.
                    rec_refs = [actor_refs[node.uuid]]
                recs.append(record(str(rng.randint(60, 80)), rng.choice(lvls[:6] + ["tlp:green"]), rec_refs, **extra))
            node.edges.append(otx(*recs))
        elif rng.random() < 0.5:
            node.edges.append(
                Edge(
                    OTX,
                    tlp=rng.choice(["white", "amber", None]),
                    refs=rng.sample(refs, rng.randint(0, 2)),
                    events=["9"],
                )
            )
        if node.label == "Malware":
            fs = []
            for _ in range(rng.randint(0, 3)):
                q = rng.choice(["F", "F", "R", "C"])
                feed = {"F": "misp", "R": OTX, "C": "coreideas"}[q]
                r = rng.sample(refs, rng.randint(1, 2)) if q == "R" else (["coreideas:c1"] if q == "C" else [])
                k = rng.choice([f"apt{rng.randrange(6)}", f"apt-alias-{rng.randrange(6)}", "nobody"])
                extra = {"m": rng.choice(["misp_attribute_tag", None]), "c": rng.choice([0.5, 1, None])}
                if rng.random() < 0.3:
                    extra["ci"] = ["T1001"]
                fs.append(fact("ATTRIBUTED_TO", "ThreatActor", k, feed, rng.choice(lvls[:6]), "52", r, q=q, **extra))
            fs.append(fact("USES_MALWARE", "ThreatActor", "apt0", "misp", "white", "53"))  # another type: no link
            node.edges.append(Edge("misp", facts=fs))
    # Fixed parts, so every rule is exercised whatever the seed draws: report refs[3] (amber) states fam5 and apt5,
    # whose OTX records also carry it (one hand-tagged red, one closed); an indicator pairs them with pid refs[3] and
    # with pid refs[4] (white: never stated); a white report refs[5] is raised by apt5's red record.
    for ref, tlp in ((refs[3], "amber"), (refs[4], "white"), (refs[5], "white")):
        rp = world.reports[ref]
        rp.tlp = tlp
        rp.links = [x for x in rp.links if x not in ("m5", "a5") and not x.startswith("a")] + ["m5", "a5"]
    world.nodes["a5"].edges.append(otx(record("81", "red", [refs[5]]), record("82", "white", [refs[3]], x=True)))
    pairs = [f"fam5::apt5::{pids[3]}", f"fam5::apt5::{pids[4]}", "fam5::apt-alias-5"]
    world.add("Indicator", "i9", "198.51.100.99", edges=[otx(record("83", "white", pp=pairs))])
    return world


@pytest.fixture
def conformance_world(client, raw_driver):
    world = _conformance_world(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", [K5, K7], ids=["K5", "K7"])
def test_s2_t1_plan_shape_and_one_text_per_batch(client, raw_driver, conformance_world, monkeypatch, kind):
    sent: List[Tuple[str, Dict[str, Any]]] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    spec = lc.get_kind(kind)
    small = lc.LinkKind(
        spec.rel_type, spec.start, spec.end, spec.generators, 2, params=spec.params, read_params=spec.read_params
    )
    result = lc.compile_kind(client, small, params(client))
    assert result.ok and result.stats["batches"] >= 3
    # a compile batch carries the close flags (2026-12-19, S2c: no mode parameter)
    batches = [(q, p) for q, p in sent if "lc_close_lost" in p]
    assert len(batches) == result.stats["batches"] and len({q for q, _p in batches}) == 1
    statement, p = batches[0]
    for text in (statement, lc.plan_statement(spec), lc.debug_statement(spec), lc.outer_statement(spec)):
        assert "Indicator {value:" not in text and "i.value =" not in text, "start nodes by identity (S2-16)"
    with raw_driver.session() as session:
        session.run(f"CREATE INDEX {REF_INDEX} IF NOT EXISTS FOR (r:ThreatReport) ON (r.record_ref)").consume()
        session.run("CALL db.awaitIndexes(60)").consume()
        try:
            for verb in ("EXPLAIN", "PROFILE"):
                plan = session.run(f"{verb} {statement}", p).consume()
                ops = _operators(plan.profile if verb == "PROFILE" else plan.plan)
                assert _shape_problems(ops) == [], [op for op, _d in ops]
        finally:
            session.run(f"DROP INDEX {REF_INDEX} IF EXISTS").consume()


def test_a_k5_batch_is_sent_its_own_pair_rows_and_the_links_are_those_of_the_whole_table(
    client, raw_driver, conformance_world, monkeypatch
):
    """2026-12-21: the pair table is read once per pass and each batch (plan, compile, debug entry, check 18e) gets the
    rows of its start malware only (``k5_batch_params``). The links are the ones a compile that sends the whole table
    with every batch writes."""

    def links() -> Dict[Tuple[str, str], Dict[str, Any]]:
        stored = own(raw_driver, K5)
        return {pair: {k: v for k, v in p.items() if not k.endswith("_at")} for pair, p in stored.items()}

    spec = dataclasses.replace(lc.get_kind(K5), batch_size=2)
    monkeypatch.setitem(lc._REGISTRY, K5, dataclasses.replace(spec, batch_params=None))
    compile_(client, K5)
    want = links()
    with raw_driver.session() as session:
        session.run(f"MATCH (:Malware:{LABEL})-[r:ATTRIBUTED_TO]->() DELETE r").consume()
    monkeypatch.setitem(lc._REGISTRY, K5, spec)
    table = link_kinds.read_k5_params(client)["k5_pairs"]
    sent: List[Tuple[str, Dict[str, Any]]] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    debug(client, K5)
    compile_(client, K5)
    lc.check_kind(client, K5, params(client))
    batches: Dict[str, List[Dict[str, Any]]] = {}
    for query, p in sent:
        if "lc_ids" in p and "k5_pairs" in p:
            batches.setdefault(query, []).append(p)
    named = {lc.plan_statement(spec), lc.compile_statement(spec), lc.debug_statement(spec), lc.check_statement(spec)}
    assert set(batches) == named and len(table) > 2
    for ps in batches.values():
        assert all(p["k5_pairs"] == {i: table[i] for i in p["lc_ids"] if i in table} for p in ps)
        assert {i for p in ps for i in p["k5_pairs"]} == set(table), "every malware's rows reach its batch"
    assert links() == want and len(want) > 2


# --------------------------------------------------------------------------- #
# S2-T4 conformance: a Python model per generator equals the debug entry
# --------------------------------------------------------------------------- #


def test_s2_t4_k5_generators_equal_their_python_models(client, raw_driver, conformance_world):
    model = mdl.k5(conformance_world, levels(client), load_canonical_reference())
    rows = debug(client, K5)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want)
    for pair in want:
        assert got[pair] == want[pair], pair
    gens = {x[0] for xs in want.values() for x in xs}
    kinds = {(x[0], x[1]) for xs in want.values() for x in xs}
    assert gens == {"report_join", "g2d", "facts"}, "every generator is exercised"
    assert {("g2d", "R"), ("g2d", "F"), ("facts", "R"), ("facts", "F"), ("facts", "C")} <= kinds
    assert any(x[0] == "g2d" and x[9] for xs in want.values() for x in xs), "a stated g2d pair"
    assert any(x[0] == "g2d" and x[1] == "R" and x[4] == "white" and not x[9] for xs in want.values() for x in xs)
    assert len({x[4] for xs in want.values() for x in xs}) >= 4, "several levels"
    # every pair's derived fields are the derive of its assertions
    for pair, row in rows.items():
        derived = link_tlp.derive(row["assertions"], K5)
        assert fields(row["derived"]) == fields(derived), pair


def test_s2_t4_k7_generators_equal_their_python_model(client, raw_driver, conformance_world):
    model = mdl.k7(conformance_world, levels(client))
    rows = debug(client, K7)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 4
    for pair in want:
        assert got[pair] == want[pair], pair
    assert len({x[4] for xs in want.values() for x in xs}) >= 3, "several levels"
    assert {a["g"] for xs in model.values() for a in xs} == {"report_join", "cited_report"}, "both generators"


def test_the_compile_stores_the_debug_entry_s_derive(client, raw_driver, conformance_world):
    for kind in (K5, K7):
        rows = debug(client, kind)
        compile_(client, kind)
        stored = own(raw_driver, kind)
        assert set(stored) == set(rows)
        for pair, row in rows.items():
            assert fields(stored[pair]) == fields(row["derived"]), (kind, pair)
        assert compile_(client, kind).stats["written"] == 0


# --------------------------------------------------------------------------- #
# S2-T14 GC-P-REPORTCAPS: no report cap
# --------------------------------------------------------------------------- #


def test_s2_t14_k7_no_report_cap(client, raw_driver, monkeypatch):
    """A report listing 2,001 indicators gives each of them its ``INDICATES`` link to the report's CVE; a report
    naming 51 CVEs links each indicator it lists to all 51 (the sync's caps of 2,000 indicators and 50 CVEs go, Q5).
    The two caps are tested on two reports: one report of 2,001 indicators and 51 CVEs (102,051 links) exhausts the
    heap of a small test server."""
    with raw_driver.session() as session:
        session.run(f'UNWIND range(0, 2000) AS i CREATE (:Indicator:{LABEL} {{uuid: "i" + toString(i)}})').consume()
        session.run(f'UNWIND range(0, 51) AS i CREATE (:CVE:{LABEL} {{uuid: "c" + toString(i)}})').consume()
        session.run(
            f'CREATE (r:ThreatReport:{LABEL} {{record_ref: $a, tlp: "white", misp_event_ids: ["601"]}}) '
            f"WITH r MATCH (i:Indicator:{LABEL}) CREATE (r)-[:REPORTS_INDICATOR {{edgeguard_managed: true}}]->(i) "
            f'WITH DISTINCT r MATCH (c:CVE:{LABEL} {{uuid: "c0"}}) '
            "CREATE (r)-[:REPORTS_CVE {edgeguard_managed: true}]->(c)",
            a=W,
        ).consume()
        session.run(
            f'CREATE (r:ThreatReport:{LABEL} {{record_ref: $b, tlp: "white", misp_event_ids: ["602"]}}) '
            f'WITH r MATCH (i:Indicator:{LABEL}) WHERE i.uuid IN ["i0", "i1", "i2"] '
            "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true}]->(i) "
            f'WITH DISTINCT r MATCH (c:CVE:{LABEL}) WHERE c.uuid <> "c0" '
            "CREATE (r)-[:REPORTS_CVE {edgeguard_managed: true}]->(c)",
            b=A,
        ).consume()
    sent: List[str] = []
    real = client.run_strict

    def spy(query, p=None):
        if "lc_close_lost" in (p or {}):
            sent.append(query)
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    result = compile_(client, K7)
    stored = own(raw_driver, K7)
    assert {i for (i, c) in stored if c == "c0"} == {f"i{j}" for j in range(2001)}
    assert {c for (i, c) in stored if i == "i1"} == {f"c{j}" for j in range(52)}
    assert len(stored) == 2001 + 3 * 51 == result.stats["written"] == result.stats["created"]
    assert result.stats["batches"] == 5 and len(set(sent)) == 1, "five batches of 500, one statement text"


def test_s2_t14_k5_no_report_cap_and_no_link_from_a_pulse_of_eleven_actors(client, raw_driver):
    """A report naming 11 actors gives no ``ATTRIBUTED_TO`` (it names several actors); a report naming one actor and
    51 malware gives 51 (the sync's malware cap of 50 goes)."""
    world = World()
    for i in range(51):
        world.add("Malware", f"m{i:02d}", f"capfam{i:02d}")
    for i in range(11):
        world.add("ThreatActor", f"a{i:02d}", f"capactor{i:02d}")
    world.add("ThreatActor", "solo", "capactor-solo")
    world.report(A, "white", ["611"], ["m00"] + [f"a{i:02d}" for i in range(11)])
    world.report(W, "white", ["612"], [f"m{i:02d}" for i in range(51)] + ["solo"])
    build(raw_driver, world)
    compile_(client, K5)
    stored = own(raw_driver, K5)
    assert set(stored) == {(f"m{i:02d}", "solo") for i in range(51)}
    assert all(p["source_refs"] == [W] for p in stored.values())


# --------------------------------------------------------------------------- #
# S2-T18 (a), (b) and S2-T20 (b), (e), (f)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("with_pid", [False, True], ids=["bare", "pid-A"])
def test_s2_t18_a_an_amber_pulse_pair_stays_amber(client, raw_driver, with_pid):
    """An indicator known only from amber pulse A carries ``kazuar::turla`` while both nodes hold white OTX records
    from other pulses: without a pid ``sources []``, ``tlp`` amber; with pid A ``restricted_refs [amber|A]``."""
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", "white", [W])))
    world.nodes["a1"].edges.append(otx(record("503", "white", [A2])))
    world.report(W, "white", ["501"])
    world.report(A2, "white", ["503"])
    world.report(A, "amber", ["506"])
    pair = f"kazuar::turla::{pid(A)}" if with_pid else "kazuar::turla"
    world.add("Indicator", "i1", edges=[otx(record("506", "amber", [A], pp=[pair]))])
    build(raw_driver, world)
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link["sources"] == []
    if with_pid:
        assert link["restricted_refs"] == [f"amber|{A}"] and link["restricted_event_ids"] == ["506"]
    else:
        assert link["restricted_refs"] == ["amber|alienvault_otx"] and link["tlp"] == "amber"


def test_s2_t18_b_the_otx_pair_goes_and_the_amber_tag_fact_keeps_the_link(client, raw_driver):
    world = pair_world()
    carrying = record("72", "white", pp=["kazuar::turla"])
    world.nodes["m1"].edges.append(otx(record("72", "white")))
    world.nodes["a1"].edges.append(otx(record("72", "white")))
    world.add("Indicator", "i1", edges=[otx(carrying)])
    world.nodes["m1"].edges.append(_misp_tag("amber"))
    build(raw_driver, world)
    compile_(client, K5)
    before = own(raw_driver, K5)[("m1", "a1")]
    assert before["sources"] == ["alienvault_otx"] and before["restricted_refs"] == ["amber|misp"]
    with raw_driver.session() as session:  # the indicator's record no longer carries the pair
        session.run(
            f'MATCH (:Indicator:{LABEL} {{uuid: "i1"}})-[sf:SOURCED_FROM]->() SET sf.record_tlps = $r',
            r=[mdl._entry({**carrying, "pp": []})],
        ).consume()
    compile_(client, K5)
    after = own(raw_driver, K5)[("m1", "a1")]
    assert after["sources"] == [] and after["restricted_refs"] == ["amber|misp"]
    assert after["tlp"] == "amber" and after["match_type"] == "misp_attribute_tag"


def test_s2_t20_b_k7_report_join_raised_by_the_indicator_record(client, raw_driver):
    build(raw_driver, _k7_world(W, "white", ["501"], "amber"))
    compile_(client, K7)
    link = own(raw_driver, K7)[("i1", "c1")]
    assert link["sources"] == [] and link["restricted_refs"] == [f"amber|{W}"]
    assert link["restricted_event_ids"] == ["501"] and link["tlp"] == "amber"


def test_s2_t20_e_k5_g2d_the_pid_counts_among_the_carrying_record_s_refs(client, raw_driver):
    world = pair_world()
    world.report(W, "white", ["501"])
    world.add("Indicator", "i1", edges=[otx(record("72", "amber", pp=[f"kazuar::turla::{pid(W)}"]))])
    build(raw_driver, world)
    compile_(client, K5)
    assert own(raw_driver, K5)[("m1", "a1")]["restricted_refs"] == [f"amber|{W}"]


@pytest.mark.parametrize("kind", [K5, K7], ids=["K5", "K7"])
def test_s2_t20_f_a_closed_entry_raises_the_report_join_to_amber(client, raw_driver, kind):
    if kind == K7:
        world = _k7_world(W, "white", ["501"], "white", x=True)
        pair = ("i1", "c1")
    else:
        world = pair_world()
        world.report(W, "white", ["501"], ["m1", "a1"])
        world.nodes["a1"].edges.append(otx(record("501", "white", [W], x=True)))
        pair = ("m1", "a1")
    build(raw_driver, world)
    compile_(client, kind)
    assert own(raw_driver, kind)[pair]["restricted_refs"] == [f"amber|{W}"]


# --------------------------------------------------------------------------- #
# S2-T7 (K5): the several-actor exclusion dropped
# --------------------------------------------------------------------------- #


def _several_actor_world() -> World:
    world = pair_world()
    world.add("ThreatActor", "a2", "snake-two")
    world.report(A, "white", ["506"], ["m1", "a1", "a2"])  # names two actors
    world.report(W, "white", ["501"], ["m1", "a1"])
    world.add("Indicator", "i1", edges=[otx(record("72", "white", [W], sa=[pid(W)]))])  # W marked several
    world.add("Malware", "m2", "other")
    world.report(A2, "white", ["507"], ["m2", "a1"])  # one actor: a link
    return world


def _assert_no_several_actor_link(driver) -> None:
    stored = own(driver, K5)
    assert set(stored) == {("m2", "a1")}, sorted(stored)


@pytest.mark.parametrize("mutant", [False, True], ids=["as-built", "several-actor-exclusion-dropped-mutant"])
def test_s2_t7_the_several_actor_exclusion(client, raw_driver, monkeypatch, mutant):
    build(raw_driver, _several_actor_world())
    spec = lc.get_kind(K5)
    if mutant:
        gen = spec.generators[0]
        body = gen.body.replace("WHERE NOT _k5j_ref IN $k5_several_refs ", "")
        assert body != gen.body
        mutated = lc.Generator(gen.gid, body, gen.starts, gen.reads, gen.report_feeds, gen.report_join)
        mutated_spec = lc.LinkKind(
            spec.rel_type,
            spec.start,
            spec.end,
            (mutated,) + spec.generators[1:],
            spec.batch_size,
            spec.params,
            spec.read_params,
        )
        lc.validate(mutated_spec)
        monkeypatch.setitem(lc._REGISTRY, K5, mutated_spec)  # the registry's order is kept
    compile_(client, K5)
    if mutant:
        with pytest.raises(AssertionError):
            _assert_no_several_actor_link(raw_driver)
    else:
        _assert_no_several_actor_link(raw_driver)


def test_a_failed_per_run_read_fails_the_plan_and_compiles_nothing(client, raw_driver, monkeypatch):
    """0.5.5, 0.8: the pair table and the several-actor set are read once per pass; a failed read is a plan
    failure (the build compiles nothing)."""
    build(raw_driver, _gc_j1(True))

    def broken(_client):
        raise RuntimeError("the pair table read failed")

    spec = lc.get_kind(K5)
    failing = lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, spec.batch_size, spec.params, broken)
    result = lc.compile_kind(client, failing, params(client))
    assert not result.ok
    assert own(raw_driver, K5) == {}


def test_a_feed_without_report_nodes_keeps_the_record_level(client, raw_driver):
    """0.5.3 (O-7, GAP-15): with no OTX report node, a pid ref takes its carrying record's level, not amber."""
    world = pair_world()
    world.add("Indicator", "i1", edges=[otx(record("72", "white", pp=[f"kazuar::turla::{pid(W)}"]))])
    build(raw_driver, world)
    assert client.read_link_levels().feeds_without_nodes[0] == OTX
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link["source_refs"] == [W] and link["misp_event_ids"] == ["72"] and link.get("restricted_refs") is None


def test_a_pulse_id_without_a_report_node_is_amber(client, raw_driver):
    """0.5.3 (GAP-11): the OTX feed has report nodes, the pair's pid has none and no record carries it as a ref (so
    the levels map does not list it): the ref is missing, amber, with the carrying record's event."""
    world = pair_world()
    world.report(W, "white", ["501"])
    world.add("Indicator", "i1", edges=[otx(record("72", "white", pp=[f"kazuar::turla::{pid(A)}"]))])
    build(raw_driver, world)
    assert A not in client.read_link_levels().as_param()
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link["restricted_refs"] == [f"amber|{A}"] and link["restricted_event_ids"] == ["72"]


@pytest.mark.parametrize("shared_one_actor", [False, True], ids=["all-shared-several", "one-shared-one-actor"])
def test_a_bare_pair_is_dropped_only_when_every_shared_pulse_names_several_actors(client, raw_driver, shared_one_actor):
    """0.5.5 (today's rule of step 2d) with the owner's accepted follow-up e (2026-12-19, S2c): a pair without a pulse
    id is dropped when every pulse both nodes' OTX records cite names several actors; one shared pulse of one actor
    keeps it. The node lists ``pulse_ids`` say the opposite each time and are not read."""
    world = pair_world()
    shared = [A, W] if shared_one_actor else [A]
    world.nodes["m1"].edges.append(otx(record("501", "white", shared)))
    world.nodes["a1"].edges.append(otx(record("501", "white", shared)))
    stale_lists = [pid(A)] if shared_one_actor else [pid(A), pid(W)]
    world.nodes["m1"].pulse_ids = list(stale_lists)
    world.nodes["a1"].pulse_ids = list(stale_lists)
    world.add("Indicator", "i1", edges=[otx(record("72", "white", pp=["kazuar::turla"], sa=[pid(A)]))])
    build(raw_driver, world)
    compile_(client, K5)
    assert set(own(raw_driver, K5)) == ({("m1", "a1")} if shared_one_actor else set())


def test_an_affected_pulse_reaches_the_malware_whose_otx_records_cite_it(client, raw_driver):
    """0.5.10 with follow-up e (2026-12-19, S2c): the settle's lookup of an affected pid reaches the malware whose OTX
    edge cites it (``K5_PID_MALWARE_QUERY``), not one whose ``pulse_ids`` alone name it."""
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", "white", [A])))
    world.add("Malware", "m2", "carbon", pulse_ids=[pid(A)])
    build(raw_driver, world)
    with raw_driver.session() as session:
        ids = {
            r["u"]: r["id"] for r in session.run(f"MATCH (n:Malware:{LABEL}) RETURN n.uuid AS u, elementId(n) AS id")
        }
    found = set(link_kinds._ids(client, link_kinds.K5_PID_MALWARE_QUERY, {"refs": [A], "otx": OTX}))
    assert found == {ids["m1"]}


# --------------------------------------------------------------------------- #
# Review fixes of slice S2b (2026-12-19)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("closed", ["m1", "a1"], ids=["malware-record-closed", "actor-record-closed"])
def test_s2_t20_g_a_closed_node_record_makes_the_bare_pair_amber(client, raw_driver, closed):
    """0.5.5 (GAP-9), 0.5.3, 0.2.2: a pair without a pid takes the two nodes' OTX record levels, and a closed entry
    (``x``) is at least amber, on a node record as on the carrying record."""
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", "white", x=closed == "m1")))
    world.nodes["a1"].edges.append(otx(record("501", "white", x=closed == "a1")))
    world.add("Indicator", "i1", edges=[otx(record("501", "white", pp=["kazuar::turla"]))])
    build(raw_driver, world)
    (a,) = debug(client, K5)[("m1", "a1")]["assertions"]
    assert (a["g"], a["kind"], a["key"], a["level"]) == ("g2d", "F", OTX, "amber")
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link["sources"] == [] and link["restricted_refs"] == ["amber|alienvault_otx"]
    assert link["restricted_event_ids"] == ["501"] and link["tlp"] == "amber"


def test_a_malware_s_alias_that_is_an_actor_s_name_attributes_nothing(client, raw_driver):
    """Aliases come from MISP tags anyone may write, so one of them could forge an attribution."""
    world = World()
    world.add("ThreatActor", "a1", "turla")
    to = "ThreatActor"
    tag = fact("ATTRIBUTED_TO", to, "an actor the graph has not", "misp", "white", "52", [], q="F")
    world.add("Malware", "m1", "kazuar", aliases=["turla"], edges=[Edge("misp", facts=[tag])])
    named = fact("ATTRIBUTED_TO", to, "turla", "misp", "white", "52", [], q="F")
    world.add("Malware", "m2", "snake", edges=[Edge("misp", facts=[named])])
    build(raw_driver, world)
    compile_(client, K5)
    assert set(own(raw_driver, K5)) == {("m2", "a1")}, "only the tag that names the actor attributes"


def test_without_the_canonical_reference_k5_fails_its_plan_and_removes_nothing(client, raw_driver, monkeypatch):
    """0.5.5, 0.8: ``$canonical_actor_names`` and the several-actor set need the canonical threat-actor reference; a
    reference that cannot be read is a plan-pass failure of K5 (nothing compiled, nothing removed: without it the
    aliases of one actor would count as several), and check 18e's read of K5 raises (it fails closed)."""
    world = pair_world()
    world.add("ThreatActor", "a2", "snake")  # a synonym of turla in the reference: one actor
    world.report(W, "white", ["501"], ["m1", "a1", "a2"])
    build(raw_driver, world)
    compile_(client, K5)
    before = own(raw_driver, K5)
    assert set(before) == {("m1", "a1"), ("m1", "a2")}, "with the reference W names one actor"

    def unavailable():
        raise ReferenceUnavailable("the reference file is missing")

    monkeypatch.setattr(link_kinds, "load_canonical_reference", unavailable)
    result = lc.compile_kind(client, K5, params(client))
    assert not result.ok and result.failed == ["plan"]
    assert result.stats["deleted"] == 0 and result.stats["written"] == 0
    assert own(raw_driver, K5) == before
    with pytest.raises(ReferenceUnavailable):
        lc.check_kind(client, K5, params(client))


def _gc_p_2dtable(indicators: List[List[str]]) -> World:
    world = pair_world()
    world.add("Malware", "m2", "carbon")
    world.report(W, "white", ["501"])
    for i, pairs in enumerate(indicators):
        world.add("Indicator", f"i{i}", edges=[otx(record("72", "white", [W], pp=pairs))])
    return world


def test_gc_p_2dtable_one_link_per_pair_whatever_the_indicators_order(client, raw_driver, monkeypatch):
    """GC-P-2DTABLE (graft 5): two indicators list the same pairs in different orders and a third repeats one: one
    link per (malware, actor), equal to the one-indicator case; the pair table is read once per pass."""
    pairs = [f"kazuar::turla::{pid(W)}", "kazuar::turla", "carbon::turla"]
    build(raw_driver, _gc_p_2dtable([pairs]))
    compile_(client, K5)
    one = {pair: fields(p) for pair, p in own(raw_driver, K5).items()}
    assert set(one) == {("m1", "a1"), ("m2", "a1")}
    _wipe(raw_driver)
    build(raw_driver, _gc_p_2dtable([pairs, list(reversed(pairs)), pairs[1:2]]))
    sent: List[str] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append(query)
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    compile_(client, K5)
    assert sent.count(link_kinds.PAIR_TABLE_QUERY) == 1, "the table is read once per pass"
    assert {pair: fields(p) for pair, p in own(raw_driver, K5).items()} == one


def test_the_name_resolution_of_the_pair_table_and_of_g9b(client, raw_driver):
    """Step 2d's and step 9b's name rules in the generators (S2-3, S2-4.3): a family with an ATT&CK software id finds
    its node without the id, a family the twin merge folded (``merged_from``) finds the node it was folded into, an
    adversary name the alias merge folded away finds its canonical actor (the reference), and a placeholder name
    (a Malware or ThreatActor node named ``unknown``) is never linked, in the pair table (K5) and in g9b (K6)."""
    world = World()
    world.add("Malware", "m1", "kazuar")
    world.add("Malware", "m2", "agent tesla")
    world.add("Malware", "m3", "carbon")
    world.add("Malware", "m4", "unknown")
    world.add("ThreatActor", "a1", "turla")
    world.add("ThreatActor", "a2", "unknown")
    pairs = ["Kazuar - S0265::turla", "agenttesla::turla", "carbon::snake", "unknown::turla", "carbon::unknown"]
    pf = ["Kazuar - S0265", "agenttesla", "unknown"]
    world.add("Indicator", "i1", edges=[otx(record("72", "white", pp=pairs, pf=pf))])
    build(raw_driver, world)
    with raw_driver.session() as session:
        session.run(f'MATCH (m:Malware:{LABEL} {{uuid: "m2"}}) SET m.merged_from = ["agenttesla - s0331"]').consume()
    assert set(debug(client, K5)) == {("m1", "a1"), ("m2", "a1"), ("m3", "a1")}
    assert set(debug(client, link_kinds.K6)) == {("i1", "m1"), ("i1", "m2")}


# --------------------------------------------------------------------------- #
# A record entry a read skips, on a node's own records (2026-12-19, S2c)
# --------------------------------------------------------------------------- #

BAD_ENTRY = "{not json"


def _add_bad_entry(driver, uuid: str) -> None:
    with driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: $u}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = sf.record_tlps + [$x]",
            u=uuid,
            f=OTX,
            x=BAD_ENTRY,
        ).consume()


def _levels_by(rows: Dict[Tuple[str, str], Dict[str, Any]], pair: Tuple[str, str]) -> Dict[Tuple[str, str], str]:
    return {(a["g"], a["key"]): a["level"] for a in rows[pair]["assertions"]}


@pytest.mark.parametrize("where", ["m1", "a1"], ids=["malware", "actor"])
@pytest.mark.parametrize("level", ["white", "amber"])
def test_a_skipped_entry_on_a_node_s_own_otx_record_raises_a_bare_pair_to_red(client, raw_driver, where, level):
    """0.5.5 (GAP-9) with D3: a pair without a pid takes the malware's and the actor's own OTX record levels; an entry
    of *where*'s OTX edge the read skips (it cannot be parsed) reads as a closed red record, so the bare pair reads red
    whatever the lost record's level was (it read *level* before). A pair with a pid reads no node record and keeps
    its level. The Python model (``link_kinds_model.records_of``) gives the same assertions."""
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", level if where == "m1" else "white")))
    world.nodes["a1"].edges.append(otx(record("502", level if where == "a1" else "white")))
    world.add("Indicator", "i1", edges=[otx(record("503", "white", pp=["kazuar::turla"]))])
    world.add("Indicator", "i2", edges=[otx(record("504", "white", [W], pp=[f"kazuar::turla::{pid(W)}"]))])
    world.report(W, "white", ["504"])
    build(raw_driver, world)
    assert _levels_by(debug(client, K5), ("m1", "a1")) == {("g2d", OTX): level, ("g2d", W): "white"}
    _add_bad_entry(raw_driver, where)
    world.nodes[where].edges[0].corrupt = [BAD_ENTRY]
    rows = debug(client, K5)
    assert _levels_by(rows, ("m1", "a1")) == {("g2d", OTX): "red", ("g2d", W): "white"}
    model = mdl.model_bags(mdl.k5(world, levels(client), load_canonical_reference()))
    assert mdl.debug_bags(rows.values()) == model
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link["source_refs"] == [W] and link["restricted_refs"] == ["red|alienvault_otx"] and link.get("tlp") is None
    assert compile_(client, K5).stats["written"] == 0


@pytest.mark.parametrize("p2", ["white report node", "no node, found"])
def test_a_ref_forced_red_elsewhere_does_not_explain_a_record_s_level_away(client, raw_driver, p2):
    """D (2026-12-19, S2c), the model against the compiler: indicator i1's OTX record is red and carries W and A2;
    report W (white) links i1 and CVE c1, so K7's report join of W reads W's level raised by that record, unless
    another report ref the record carries explains red (0.5.3). A2 is forced red graph-wide by an entry the reads skip
    on another node's OTX edge (i2's), but a forced ref is read at its report's level there (*p2*: a white report
    node, or no node and found by the records, so amber): neither explains red, so the join reads red. The model
    (``link_kinds_model.Levels.raised``, ``unforced``) gives the same assertions; read at its forced red, A2 would
    explain the red record away and the join would read white, in the model or in the compiler."""
    world = World()
    world.add("Indicator", "i1", "198.51.100.7", edges=[otx(record("501", "red", [W, A2]))])
    world.add("Indicator", "i2", "198.51.100.8", edges=[otx(record("502", "white", [A2]))])
    world.add("CVE", "c1", "CVE-2026-0001")
    world.report(W, "white", ["501"], ["i1", "c1"])
    if p2 == "white report node":
        world.report(A2, "white", ["502"])
    world.nodes["i2"].edges[0].corrupt = [BAD_ENTRY]
    build(raw_driver, world)
    lv = client.read_link_levels()
    assert lv.forced == (A2,) and lv.as_param()[A2] == "red"
    assert lv.unforced_param() == {A2: "" if p2 == "white report node" else "amber"}
    rows = debug(client, K7)
    assert _levels_by(rows, ("i1", "c1")) == {("report_join", W): "red"}
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k7(world, levels(client)))
    compile_(client, K7)
    link = own(raw_driver, K7)[("i1", "c1")]
    assert (link["tlp"], link["restricted_refs"]) == ("red", [f"red|{W}"]), "restricted: no open assertion"


def test_a_skipped_entry_on_the_end_node_s_record_reads_its_report_join_red(client, raw_driver):
    """K7's report join, raised from the end node: the CVE's OTX edge holds an entry the read skips beside a white
    record of W; the skipped entry reads as a closed red record that carries the edge's refs (W), and W reads red in
    the levels map too (D3), so the join is red. The model gives the same assertion."""
    world = World()
    world.add("Indicator", "i1", "198.51.100.7", edges=[otx(record("501", "white", [W]))])
    world.add("CVE", "c1", "CVE-2026-0001", edges=[otx(record("502", "white", [W]))])
    world.report(W, "white", ["501"], ["i1", "c1"])
    build(raw_driver, world)
    assert _levels_by(debug(client, K7), ("i1", "c1")) == {("report_join", W): "white"}
    _add_bad_entry(raw_driver, "c1")
    world.nodes["c1"].edges[0].corrupt = [BAD_ENTRY]
    rows = debug(client, K7)
    assert _levels_by(rows, ("i1", "c1")) == {("report_join", W): "red"}
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k7(world, levels(client)))


# --------------------------------------------------------------------------- #
# A pair without a pulse id beside a skipped entry on its indicator's OTX edge (2026-12-20, owner decision)
# --------------------------------------------------------------------------- #

# The cases: the level of the record kept beside the lost red one, the pair each states (no pulse id), and the tlp of
# the attribution kazuar -> turla before and after the corruption.
BARE_PAIR_CASES = {
    "a red record lost": ("amber", "kazuar::turla", "kazuar::turla", "red", "red"),
    "an open record keeps the pair open": ("white", "kazuar::turla", "kazuar::turla", None, None),
    "another pair": ("amber", "kazuar::turla", "carbon::turla", "amber", "red"),
}


@pytest.mark.parametrize("case", sorted(BARE_PAIR_CASES))
def test_a_skipped_entry_keeps_a_pair_without_a_pulse_id_its_edge_states_red(client, raw_driver, case):
    """2026-12-20 (owner decision): a pair without a pulse id is a key without a ref (F ``alienvault_otx``), so D3
    forces nothing for it. Indicator i1's OTX edge holds a kept record and a red one stating a pair; the red one is then
    replaced by an entry not of the entry form. Each pair without a pulse id that a record of the entry form on that edge
    states is asserted once more, red. *case*: ``a red record
    lost`` (amber kept: the attribution stays red; before, it fell to amber); ``an open record keeps the pair open``
    (white kept: it still opens the key, 0.4.2.3); ``another pair`` (the lost record stated carbon::turla, no record of
    the form states it: that attribution goes, and kazuar::turla, which the kept record states, reads red). For a pair with a
    pulse id see the test below. The model gives the same assertions, 18e finds no defect and a second compile writes
    nothing."""
    first, kept_pair, lost_pair, before, after = BARE_PAIR_CASES[case]
    world = pair_world()
    world.add("Malware", "m2", "carbon")
    for node in ("m1", "m2", "a1"):
        world.nodes[node].edges.append(otx(record("501", "white")))
    kept = record("503", first, pp=[kept_pair])
    lost = record("504", "red", pp=[lost_pair])
    world.add("Indicator", "i1", edges=[otx(kept, lost)])
    world.report(W, "white", ["509"])
    build(raw_driver, world)
    compile_(client, K5)
    links = own(raw_driver, K5)
    assert links[("m1", "a1")].get("tlp") == before, links
    assert (("m2", "a1") in links) == (case == "another pair"), links
    entry = mdl._entry(lost)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = [x IN sf.record_tlps WHERE x <> $old] + [$bad]",
            f=OTX,
            old=entry,
            bad=BAD_ENTRY,
        ).consume()
    edge = world.nodes["i1"].edges[0]
    edge.records, edge.corrupt = [kept], [BAD_ENTRY]
    rows = debug(client, K5)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k5(world, levels(client), load_canonical_reference()))
    got = sorted((a["g"], a["key"], a["level"]) for a in rows[("m1", "a1")]["assertions"])
    assert got == sorted([("g2d", OTX, first), ("g2d", OTX, "red")]), got
    compile_(client, K5)
    links = own(raw_driver, K5)
    assert ("m2", "a1") not in links, "no record of the entry form states carbon::turla: the lost pair is unknown"
    link = links[("m1", "a1")]
    assert link.get("tlp") == after, link
    if first == "white":
        assert link["sources"] == [OTX] and link.get("restricted_refs") is None, link
    else:
        assert link["sources"] == [] and link["restricted_refs"] == ["red|alienvault_otx"], link
    assert compile_(client, K5).stats["written"] == 0
    check = lc.check_kind(client, K5, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("reports", [True, False], ids=["report nodes", "no report node"])
def test_a_skipped_entry_keeps_a_pair_of_a_pulse_outside_the_edge_s_refs_red(client, raw_driver, reports):
    """2026-12-21 (owner decision): the writer keeps a pair whose pulse it cuts from the record's ids, so the edge does
    not hold that pulse's ref and the levels map does not force it (D3). Indicator i1's white and red OTX record state
    kazuar::turla in pulse A, which neither cites: the attribution is red. The red one is then replaced by an entry not
    of the entry form: the pair is asserted once more, red, so the attribution stays red. While OTX has no report node
    (*reports*) its refs stay at the record's level (owner decision 2026-12-20): the white record's, as a fresh build of
    the kept record gives. The model gives the same assertions, and 18e finds no defect."""
    pair = f"kazuar::turla::{mdl.pid(A)}"
    kept, lost = record("503", "white", [W], pp=[pair]), record("504", "red", [W], pp=[pair])
    for corrupt in (False, True):
        world = pair_world()
        entries = {"corrupt": [BAD_ENTRY]} if corrupt else {}
        records = [kept] if corrupt else [kept, lost]
        world.add("Indicator", "i1", edges=[Edge(OTX, records=records, refs=[W], **entries)])
        if reports:
            world.report(W, "white", ["509"])
        _wipe(raw_driver)
        build(raw_driver, world)
        rows = debug(client, K5)
        model = mdl.k5(world, levels(client), load_canonical_reference())
        assert mdl.debug_bags(rows.values()) == mdl.model_bags(model)
        got = sorted((a["key"], a["level"]) for a in rows[("m1", "a1")]["assertions"])
        open_level = "amber" if reports else "white"
        assert got == sorted([(A, open_level)] + [(A, "red")] * (reports or not corrupt)), got
        compile_(client, K5)
        link = own(raw_driver, K5)[("m1", "a1")]
        stays = reports or not corrupt
        assert (link.get("tlp"), link.get("restricted_refs")) == (("red", [f"red|{A}"]) if stays else (None, None)), (
            link
        )
        check = lc.check_kind(client, K5, params(client))
        assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("sibling", [False, True], ids=["no other record", "a record without the pair"])
def test_a_pair_only_another_indicator_still_states_reads_at_its_level(client, raw_driver, sibling):
    """A residual the owner decision accepts (2026-12-20), pinned: the red assertion of the rule above comes only for a
    pair that a record of the entry form on the skipped entry's own edge states. Indicators i1 and i2 both state
    kazuar::turla without a pulse id (one key, F ``alienvault_otx``): i1 in an amber record, i2 in a red one, alone
    on its OTX edge or beside a white record that states no pair. i2's red record is then replaced by an entry not of
    the entry form. No record of the form on i2's edge states the pair, so no red one comes; the link stays, since
    i1's record still states the pair, and reads at that record's level: amber, where it read red. The model gives
    the same rows."""
    world = pair_world()
    for node in ("m1", "a1"):
        world.nodes[node].edges.append(otx(record("501", "white")))
    kept = record("503", "amber", pp=["kazuar::turla"])
    lost = record("504", "red", pp=["kazuar::turla"])
    world.add("Indicator", "i1", edges=[otx(kept)])
    i2_records = [lost] + ([record("505", "white")] if sibling else [])
    world.add("Indicator", "i2", edges=[otx(*i2_records)])
    world.report(W, "white", ["509"])
    build(raw_driver, world)
    compile_(client, K5)
    before = own(raw_driver, K5)[("m1", "a1")]
    assert before.get("tlp") == "red" and before.get("restricted_refs") == ["red|alienvault_otx"], before
    entry = mdl._entry(lost)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: 'i2'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = [x IN sf.record_tlps WHERE x <> $old] + [$bad]",
            f=OTX,
            old=entry,
            bad=BAD_ENTRY,
        ).consume()
    edge = world.nodes["i2"].edges[0]
    edge.records, edge.corrupt = [r for r in i2_records if r is not lost], [BAD_ENTRY]
    rows = debug(client, K5)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k5(world, levels(client), load_canonical_reference()))
    got = sorted((a["g"], a["key"], a["level"]) for a in rows[("m1", "a1")]["assertions"])
    assert got == [("g2d", OTX, "amber")], got
    compile_(client, K5)
    after = own(raw_driver, K5)[("m1", "a1")]
    assert after.get("tlp") == "amber" and after.get("restricted_refs") == ["amber|alienvault_otx"], after
    check = lc.check_kind(client, K5, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("where", ["m1", "m1, facts only", "i1"])
def test_a_skipped_fact_raises_a_pair_without_a_pulse_id_as_a_skipped_record_does(client, raw_driver, where):
    """2026-12-21 (owner decision): one rule for both lists. A pair without a pulse id (kazuar::turla in i1's amber OTX
    record, F ``alienvault_otx``) reads the OTX edges of the malware, the actor and the indicator. A red fact on the OTX
    edge of *where* (m1's states the same key, so the link was red) is replaced by an entry not of the entry form: the
    edge reads red, whether it holds records beside its facts or not, and the link stays or gets red. Before, a skipped
    fact changed nothing and the link read amber. The model gives the same assertions."""
    world = pair_world()
    world.nodes["m1"].edges.append(otx(record("501", "white")))
    world.nodes["a1"].edges.append(otx(record("502", "white")))
    world.add("Indicator", "i1", edges=[otx(record("503", "amber", pp=["kazuar::turla"]))])
    node = where.split(",")[0]
    edge = world.nodes[node].edges[0]
    if node == "m1":
        edge.facts = [fact("ATTRIBUTED_TO", "ThreatActor", "turla", OTX, "red", "52", m="misp_attribute_tag", c=0.5)]
        if "facts only" in where:
            edge.records = None
    build(raw_driver, world)
    compile_(client, K5)
    assert own(raw_driver, K5)[("m1", "a1")].get("tlp") == ("red" if node == "m1" else "amber")
    _wipe(raw_driver)
    edge.facts, edge.corrupt_facts = None, [BAD_ENTRY]
    build(raw_driver, world)
    rows = debug(client, K5)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k5(world, levels(client), load_canonical_reference()))
    assert "red" in {a["level"] for a in rows[("m1", "a1")]["assertions"]}
    compile_(client, K5)
    link = own(raw_driver, K5)[("m1", "a1")]
    assert link.get("tlp") == "red" and link.get("restricted_refs") == ["red|alienvault_otx"], link


# --------------------------------------------------------------------------- #
# A pulse that may name several actors: an indicator's OTX edge citing it holds a skipped entry (2026-12-21, owner
# decision)
# --------------------------------------------------------------------------- #

RED_BESIDE_W = ("red", [W], [f"red|{A2}"])
RED_ALONE = ("red", [], [f"red|{A2}"])
OPEN_W = (None, [W], None)
# Per case, how pulse A2 states kazuar -> turla ("+ W": white pulse W states it too, in i1's white record) and the link
# (tlp, source refs, restricted refs; None: no link) before and after i3's record of A2 is corrupted.
DOUBTFUL_CASES: Dict[str, Tuple[Any, Any]] = {
    "pair + W": (RED_BESIDE_W, RED_BESIDE_W),
    "fact + W": (RED_BESIDE_W, RED_BESIDE_W),
    "report join + W": (RED_BESIDE_W, RED_BESIDE_W),
    "pair + W, no report node": (RED_BESIDE_W, RED_BESIDE_W),
    "bare pair + W": ((None, [W], ["red|alienvault_otx"]), (None, [W], ["red|alienvault_otx"])),
    "pair": (RED_ALONE, None),
    "fact": (RED_ALONE, None),
    "report join": (RED_ALONE, None),
    "bare pair": (("red", [], ["red|alienvault_otx"]), None),
    "marked pair + W": (OPEN_W, RED_BESIDE_W),
    "marked pair + W, no report node": (OPEN_W, RED_BESIDE_W),
    "marked bare pair + W": (OPEN_W, (None, [W], ["red|alienvault_otx"])),
    "marked pair": (None, None),
    "marked bare pair": (None, None),
    "marked pair + W, a mark left": (OPEN_W, OPEN_W),
}


def _doubtful_world(case: str) -> World:
    how, *more = case.split(" + W")
    world = pair_world()
    marked, bare = how.startswith("marked"), "bare pair" in how
    level = "white" if marked else "red"
    if more:
        world.add("Indicator", "i1", edges=[otx(record("501", "white", [W], pp=[f"kazuar::turla::{pid(W)}"]))])
    if "no report node" not in case:
        world.report(W, "white", ["501"])
        world.report(A2, level, ["502"], ["m1", "a1"] if how == "report join" else [])
    if bare:
        for node in ("m1", "a1"):
            world.nodes[node].edges.append(otx(record("503", "white", [A2])))
        world.add("Indicator", "i2", edges=[otx(record("504", level, pp=["kazuar::turla"]))])
    elif how == "fact":
        tag = fact("ATTRIBUTED_TO", "ThreatActor", "turla", OTX, "red", "504", [A2], q="R", m="misp_attribute_tag")
        world.nodes["m1"].edges.append(Edge(OTX, facts=[tag]))
    elif how != "report join":
        world.add("Indicator", "i2", edges=[otx(record("504", level, [A2], pp=[f"kazuar::turla::{pid(A2)}"]))])
    mark = {"sa": [pid(A2)]} if marked else {}
    world.add("Indicator", "i3", edges=[otx(record("505", "red", [A2], **mark))])
    if "a mark left" in case:
        world.add("Indicator", "i4", edges=[otx(record("506", "white", [A2], **mark))])
    return world


@pytest.mark.parametrize("lost", ["record", "fact"])
@pytest.mark.parametrize("case", DOUBTFUL_CASES)
def test_a_pulse_that_may_name_several_actors_reads_red_and_attributes_nothing_alone(client, raw_driver, case, lost):
    """The one several-actor mark of pulse A2, if any, is in indicator i3's OTX record, which is then corrupted (or a
    corrupt fact joins it, and the record goes). Whether A2 names several actors is then unknown. Whatever states the
    pair by A2 (a pair of the pair table with or without a pulse id, a tag fact, the report join, with or without report
    nodes), the link that W states too never opens and keeps A2 red, and A2 alone gives no link: not one it gave before,
    nor one its mark kept away. A mark a readable record holds still drops A2's statement. The model gives the same
    assertions, 18e finds no defect and a second compile writes nothing."""
    before, after = DOUBTFUL_CASES[case]
    world = _doubtful_world(case)

    def link() -> Any:
        assert mdl.debug_bags(debug(client, K5).values()) == mdl.model_bags(
            mdl.k5(world, levels(client), load_canonical_reference())
        )
        compile_(client, K5)
        got = own(raw_driver, K5).get(("m1", "a1"))
        return got and (got.get("tlp"), got["source_refs"], got.get("restricted_refs"))

    build(raw_driver, world)
    assert link() == before
    _wipe(raw_driver)
    edge = world.nodes["i3"].edges[0]
    edge.refs, edge.records = mdl.edge_refs(edge), None
    edge.corrupt, edge.corrupt_facts = ([BAD_ENTRY], []) if lost == "record" else ([], [BAD_ENTRY])
    build(raw_driver, world)
    assert link() == after
    assert compile_(client, K5).stats["written"] == 0
    check = lc.check_kind(client, K5, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check
