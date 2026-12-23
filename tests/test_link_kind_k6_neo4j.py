"""The compiled kind K6 ``INDICATES`` Indicator->Malware on a real Neo4j (2026-12-19, build spec slice S2b: S2-4).

Generators ``report_join`` (``REPORTS_INDICATOR`` and ``REPORTS_MALWARE``), ``g9`` (per record with a family label
``mf``, through ``$family_targets``), ``g9b`` (per OTX record with pulse families ``pf``) and ``facts`` (``t`` =
``INDICATES``, ``to`` = ``Malware``), compiled with ``link_compiler.compile_kind`` directly (nothing else calls it
before slice S2c):

* S2-T3: every golden case of K6 (``tests/fixtures/link_derive_golden.json``) at compile level, and GC-EV6004 as
  re-based by the spec (its frozen value);
* S2-T1: the batch statement's plan with the pass's parameters, one text for every batch;
* S2-T4: conformance: the Python models of g9, g9b, the report join and the facts (``link_kinds_model``) equal the
  debug entry on a seeded fixture;
* S2-T14 (K6): no report cap; S2-T18 (c); S2-T20 (a), (c), (d), (f); GC-DEL-SYNCROW (the K6 half);
* S2-T7 (K6): g9b asserting a family with another record's refs fails an assertion;
* 2026-12-20, every key since 2026-12-21 (owner decision): an entry a read skips, a record or a fact, keeps red every key
  its edge's other records and facts state (g9, g9b, and the facts of K5 too), in the compiler and in the Python model
  alike.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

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
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import A2, OTX, A, Edge, W, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import (  # noqa: E402
    CASES,
    REF_INDEX,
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

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402
from family_resolution import resolve_feed_families  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K6 = link_kinds.K6
SEED = 20261219
TF = "threatfox"
TF1 = "threatfox:1"


def tf(*records: Dict[str, Any]) -> Edge:
    return Edge(TF, records=list(records))


def otx(*records: Dict[str, Any]) -> Edge:
    return Edge(OTX, records=list(records))


def misp_tag(level: str, e: str = "52", c: float = 0.5, k: str = "emotet") -> Dict[str, Any]:
    return fact("INDICATES", "Malware", k, "misp", level, e, m="misp_attribute_tag", c=c)


def k6_world(*ind_edges: Edge) -> World:
    world = World()
    world.add("Indicator", "i1", "198.51.100.7", edges=list(ind_edges))
    world.add("Malware", "m1", "emotet")
    return world


# --------------------------------------------------------------------------- #
# The golden cases (S2-T3), one fixture graph per case
# --------------------------------------------------------------------------- #


def _gc_s2_1(mf: bool, states: Tuple[str, ...]) -> World:
    extra = {"mf": "Emotet"} if mf else {}
    world = k6_world(otx(record("501", "white", [W], **extra), record("506", "amber", [A], **extra)))
    world.report(W, "white", ["501"], ["i1", "m1"] if W in states else [])
    world.report(A, "amber", ["506"], ["i1", "m1"] if A in states else [])
    return world


def _facts_edge(*facts: Dict[str, Any], records: Optional[List[Dict[str, Any]]] = None) -> Edge:
    return Edge("misp", records=records, facts=list(facts))


def _gc_g2() -> World:
    return k6_world(_facts_edge(misp_tag("white", "80")), tf(record("80", "amber", [TF1], mf="Emotet")))


def _gc_h1() -> World:
    world = k6_world(tf(record("80", "amber", [TF1], mf="Emotet")))
    world.report(W, "amber", ["501"], ["i1", "m1"])
    return world


def _gc_h4(level: str) -> World:
    return k6_world(_facts_edge(misp_tag(level)), tf(record("80", "amber", [TF1], mf="Emotet")))


def _gc_i1() -> World:
    records = [record("52", "amber", mf="Emotet"), record("53", "white", mf="Emotet")]
    return k6_world(_facts_edge(misp_tag("amber", "52"), misp_tag("white", "53"), records=records))


def _gc_i3() -> World:
    world = k6_world(
        otx(record("70", "white", pf=["emotet"]), record("506", "green", [A], pf=["emotet"])),
        tf(record("80", "green", [TF1], mf="Emotet")),
    )
    world.report(A, "green", ["506"], ["i1", "m1"])
    return world


def _gc_i6(level: str) -> World:
    return k6_world(
        _facts_edge(misp_tag(level), records=[record("52", "white")]),  # the misp record has no mf: g9 skips it
        tf(record("80", "amber", [TF1], mf="Emotet")),
    )


def _gc_q6() -> World:
    world = k6_world(_facts_edge(misp_tag("white")))
    world.report(W, "amber", ["501"], ["i1", "m1"])
    return world


def _gc_q8_report() -> World:
    world = k6_world(_facts_edge(misp_tag("white", c=0.6)))
    world.report(W, "white", ["501"], ["i1", "m1"])
    return world


def _gc_moved() -> World:
    world = k6_world(_facts_edge(misp_tag("white", k="qakbot")))
    world.add("Malware", "m2", "qakbot")
    return world


def _gc_del_syncrow_after() -> World:
    """GC-DEL-SYNCROW after W was deleted: the indicator's pulse families do not name the malware."""
    return k6_world(otx(record("501", "white", [W], pf=["qakbot"])))


def _gc_ev6004() -> World:
    tf_fact = fact(
        "INDICATES", "Malware", "emotet", TF, "amber+strict", "80", ["threatfox:2"], m="misp_attribute_tag", c=0.5
    )
    edge = Edge(TF, records=[record("80", "amber+strict", ["threatfox:2"], mf="Emotet")], facts=[tf_fact])
    return k6_world(edge, otx(record("71", "amber", pf=["emotet"])))


I1M1, I1M2 = ("i1", "m1"), ("i1", "m2")
GOLDEN_WORLDS = {
    "GC-S2-1 (a) no report states the pair": (lambda: _gc_s2_1(True, ()), I1M1),
    "GC-S2-1 (a) report A states it": (lambda: _gc_s2_1(True, (A,)), I1M1),
    "GC-S2-1 (a) reports W and A state it": (lambda: _gc_s2_1(True, (W, A)), I1M1),
    "GC-S2-1 (b) no record carries mf, no report states the pair": (lambda: _gc_s2_1(False, ()), I1M1),
    "GC-S2-1 (b) report A states it": (lambda: _gc_s2_1(False, (A,)), I1M1),
    "GC-S2-1 (b) reports W and A state it": (lambda: _gc_s2_1(False, (W, A)), I1M1),
    "GC-R5 (a)": (lambda: k6_world(_facts_edge(misp_tag("amber", c=0.9))), I1M1),
    "GC-R6": (lambda: k6_world(otx(record("501", "amber", [W], pf=["emotet"]))), I1M1),
    "GC-G2": (_gc_g2, I1M1),
    "GC-H1 9 and 9b": (_gc_h1, I1M1),
    "GC-H4 -40 misp green": (lambda: _gc_h4("green"), I1M1),
    "GC-H4 misp white": (lambda: _gc_h4("white"), I1M1),
    "GC-H6 -7 (g9)": (lambda: k6_world(Edge("misp", records=[record("52", "white", mf="Emotet")])), I1M1),
    "GC-I1": (_gc_i1, I1M1),
    "GC-I3 row kept": (_gc_i3, I1M1),
    "GC-I4 P4": (
        lambda: k6_world(tf(record("80", "white", [TF1], mf="Emotet")), otx(record("71", "amber", pf=["emotet"]))),
        I1M1,
    ),
    "GC-I4 h4-i3-9+9b": (
        lambda: k6_world(tf(record("80", "white", mf="Emotet")), otx(record("71", "amber", pf=["emotet"]))),
        I1M1,
    ),
    "GC-I5 late-threatfox-open-9": (lambda: k6_world(tf(record("80", "amber", [TF1], mf="Emotet"))), I1M1),
    "GC-I6 white-white-white": (lambda: _gc_i6("white"), I1M1),
    "GC-I6 green-green-green": (lambda: _gc_i6("green"), I1M1),
    "GC-I6 amber-white-green": (lambda: _gc_i6("white"), I1M1),
    "GC-OB-retag ob-retag-9": (
        lambda: k6_world(tf(record("80", "amber", [TF1], mf="Emotet")), _facts_edge(misp_tag("amber"))),
        I1M1,
    ),
    "GC-Q6": (_gc_q6, I1M1),
    "GC-Q8 family and a MISP tag at 0.9": (
        lambda: k6_world(tf(record("80", "white", [TF1], mf="Emotet")), _facts_edge(misp_tag("white", c=0.9))),
        I1M1,
    ),
    "GC-Q8 report and a MISP tag at one confidence": (_gc_q8_report, I1M1),
    "GC-DEL-SYNCROW": (_gc_del_syncrow_after, I1M1),
    "GC-DEL-ATTR fresh": (lambda: k6_world(_facts_edge(misp_tag("white", k="someone-else"))), I1M1),
    "GC-MOVED I to qakbot": (_gc_moved, I1M2),
    "GC-MOVED I to emotet": (_gc_moved, I1M1),
    # 2026-12-19 (S2c, the owner's accepted follow-up i): the re-based GC-EV6004 and GC-ID-TWIN join the golden file.
    "GC-EV6004": (_gc_ev6004, I1M1),
    "GC-ID-TWIN (K6)": (lkn.gc_id_twin, ((("i2", "m1"), ("i3", "m1")), I1M1)),
}


def test_every_golden_case_of_k6_has_a_fixture():
    """S2-T3's list for K6: every case of the golden file with this kind is compiled here."""
    assert {cid for cid, c in CASES.items() if tuple(c["kind"]) == K6} == set(GOLDEN_WORLDS)


@pytest.mark.parametrize("case_id", sorted(GOLDEN_WORLDS))
def test_s2_t3_golden_case_at_compile_level(client, raw_driver, case_id):
    """The debug entry's assertions (``stated`` of a broad R assertion at white is not compared: the lazy join of
    0.5.6 does not run there, and the derive does not read it) and the stored link's derived fields."""
    case = CASES[case_id]
    make, pair = GOLDEN_WORLDS[case_id]
    build(raw_driver, make())
    rows = debug(client, K6)
    want = case["expected"]
    if want is None:
        if isinstance(pair[0], tuple):  # the pairs that must stay unlinked, and the pair the world links
            absent, linked = pair
            assert not set(absent) & set(rows), "no generator states the pair"
            compile_(client, K6)
            stored = own(raw_driver, K6)
            assert not set(absent) & set(stored) and linked in stored
            return
        assert pair not in rows, "no generator states the pair"
        compile_(client, K6)
        assert pair not in own(raw_driver, K6)
        return
    assert set(rows) == {pair}, "one stated pair"
    assert mdl.bag(mdl.lazy(rows[pair]["assertions"])) == mdl.bag(mdl.lazy(case["assertions"]))
    assert rows[pair]["unjoined"] == want["unjoined"]
    assert compile_(client, K6).stats["written"] == 1
    stored = own(raw_driver, K6)
    assert set(stored) == {pair}
    assert_fields(stored[pair], want, case_id)
    assert_fields(rows[pair]["derived"], want, case_id)
    assert compile_(client, K6).stats["written"] == 0, "a second compile writes nothing"


def test_gc_ev6004_as_re_based_by_the_spec(client, raw_driver):
    """GC-EV6004 (S2, frozen here and, 2026-12-19, in the golden file): a ThreatFox record ``threatfox:2`` at
    amber+strict (80) with ``mf`` and its fact, the OTX record with no ref and ``pf``, amber (71). No node-level
    assertion (D6)."""
    build(raw_driver, _gc_ev6004())
    rows = debug(client, K6)
    gens = sorted((a["g"], a["kind"], a["key"], a["level"]) for a in rows[I1M1]["assertions"])
    assert gens == [
        ("facts", "F", "threatfox:2", "amber+strict"),
        ("g9", "F", "threatfox:2", "amber+strict"),
        ("g9b", "F", OTX, "amber"),
    ]
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    want = {
        "sources": [],
        "source_refs": [],
        "restricted_refs": ["amber+strict|threatfox:2", f"amber|{OTX}"],
        "misp_event_ids": [],
        "restricted_event_ids": ["80", "71"],
        "claim_tlps": None,
        "attribute_tlp": None,
        "tlp": "amber",
        "match_type": "malware_family",
        "confidence_score": 0.8,
        "cited_ids": None,
    }
    assert fields(link) == want


def _delete_report(driver, ref: str) -> None:
    with driver.session() as session:
        session.run(f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $ref}}) DETACH DELETE r", ref=ref).consume()


def test_gc_del_syncrow_k6_a_deleted_report_takes_its_join_link(client, raw_driver):
    """GC-DEL-SYNCROW (the K6 half): report W is the only input of an Indicator->Malware link (the indicator's pulse
    families name another malware); W goes while another OTX report stays, and the compile deletes the link."""
    world = _gc_del_syncrow_after()
    world.report(W, "white", ["501"], ["i1", "m1"])
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    compile_(client, K6)
    assert set(own(raw_driver, K6)) == {I1M1}
    _delete_report(raw_driver, W)
    assert compile_(client, K6).stats["deleted"] == 1
    assert own(raw_driver, K6) == {}


def test_gc_p_health_the_last_report_gone_refuses_the_deletion(client, raw_driver):
    """Input health (0.6.1): the indicator's OTX edge carries W (the sync's fold of its entries) and the last OTX
    report node goes: the feed has refs and no report node, so the compile closes the lost link and deletes none."""
    world = _gc_del_syncrow_after()
    world.report(W, "white", ["501"], ["i1", "m1"])
    build(raw_driver, world)
    compile_(client, K6)
    _delete_report(raw_driver, W)
    result = lc.compile_kind(client, K6, params(client))
    assert not result.ok and result.failed == ["refused"] and result.stats["deleted"] == 0
    link = own(raw_driver, K6)[I1M1]
    assert link["sources"] == [] and link["restricted_refs"] == [f"amber|{W}"] and link["tlp"] == "amber"


def test_gc_del_report_a_g9b_record_still_citing_w_gives_an_amber_only_link(client, raw_driver):
    """GC-DEL-REPORT: report W (white) states (I, M) and I's OTX record carries W with ``pf`` naming M; W's report
    is deleted (another OTX report stays): the report join goes, g9b still cites W, now missing, so the link is
    amber-only (``restricted_refs [amber|W]``, ``sources []``, ``tlp`` amber), as in a fresh build."""
    world = k6_world(otx(record("501", "white", [W], pf=["emotet"])))
    world.report(W, "white", ["501"], ["i1", "m1"])
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    compile_(client, K6)
    assert own(raw_driver, K6)[I1M1]["source_refs"] == [W]
    _delete_report(raw_driver, W)
    assert [(a["g"], a["kind"], a["key"], a["level"]) for a in debug(client, K6)[I1M1]["assertions"]] == [
        ("g9b", "R", W, "amber")
    ]
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link["sources"] == [] and link["source_refs"] == [] and link["restricted_refs"] == [f"amber|{W}"]
    assert link["restricted_event_ids"] == ["501"] and link["tlp"] == "amber"


def test_g9b_reads_otx_records_only(client, raw_driver):
    """S2-4.3: g9b reads the indicator's OTX records only: its OTX record with ``pf`` names qakbot (so the indicator
    is a start node of g9b); its ThreatFox record with ``pf`` naming emotet asserts nothing."""
    world = k6_world(
        tf(record("80", "white", ["threatfox:1"], pf=["emotet"])), otx(record("71", "white", pf=["qakbot"]))
    )
    world.add("Malware", "m2", "qakbot")
    build(raw_driver, world)
    assert set(debug(client, K6)) == {I1M2}


# --------------------------------------------------------------------------- #
# S2-T4 conformance and S2-T1 plan shape on a seeded fixture
# --------------------------------------------------------------------------- #


def _conformance_world(rng: random.Random) -> World:
    """A seeded fixture that exercises every generator of K6 and every input form: records of OTX, ThreatFox and
    MISP with and without refs, family labels in other spellings (a separator-free match, an alias, a placeholder,
    an unknown family), pulse families in other cases and with blanks, report refs at every level, a missing ref,
    closed records, pre-S1 edges, records on the malware that raise a report join, F, R and C facts by name and
    alias, and a fact of another type."""
    world = World()
    refs = [f"alienvault_otx:{i:024x}" for i in range(1, 8)]
    lvls = ["white", "clear", "green", "amber", "amber+strict", "red", None, "tlp:AMBER"]
    names = ["emotet", "qakbot", "salat stealer", "agent tesla", "cobalt strike", "lockbit"]
    for i, name in enumerate(names):
        world.add("Malware", f"m{i}", name, aliases=[f"fam-alias-{i}"])
    for i in range(10):
        world.add("Indicator", f"i{i}", f"198.51.100.{i}")
    labels = ["Emotet", "SalatStealer", "fam-alias-1", "Unknown malware", "nobody-family", " Lockbit "]
    pfs = ["EMOTET", " qakbot ", "salat stealer", "unknown", "", "nobody", "Agent Tesla"]
    for ref in refs[:6]:  # refs[6] has no report node (missing)
        links = [f"i{j}" for j in rng.sample(range(10), rng.randint(1, 4))]
        links += [f"m{j}" for j in rng.sample(range(6), rng.randint(1, 2))]
        world.report(ref, rng.choice(lvls), [str(rng.randint(500, 520)) for _ in range(rng.randint(0, 2))], links)
    for node in world.of("Indicator"):
        for feed in (OTX, TF, "misp"):
            if rng.random() < 0.3:
                continue
            if rng.random() < 0.15:
                node.edges.append(
                    Edge(feed, tlp=rng.choice(["white", "amber", None]), refs=rng.sample(refs, 1), events=["9"])
                )
                continue
            recs = []
            for _ in range(rng.randint(1, 3)):
                extra: Dict[str, Any] = {"x": True} if rng.random() < 0.15 else {}
                if feed == OTX:
                    rec_refs = rng.sample(refs, rng.randint(0, 2))
                    if rng.random() < 0.7:
                        extra["pf"] = rng.sample(pfs, rng.randint(1, 3))
                    if rng.random() < 0.2:
                        extra["mf"] = rng.choice(labels)
                else:
                    rec_refs = rng.sample([f"{feed}:{k}" for k in range(1, 4)], rng.randint(0, 1))
                    if rng.random() < 0.8:
                        extra["mf"] = rng.choice(labels)
                recs.append(record(str(rng.randint(60, 80)), rng.choice(lvls[:6] + ["tlp:green"]), rec_refs, **extra))
            node.edges.append(Edge(feed, records=recs))
        fs = []
        for _ in range(rng.randint(0, 3)):
            q = rng.choice(["F", "F", "R", "C"])
            feed = {"F": "misp", "R": OTX, "C": "coreideas"}[q]
            r = rng.sample(refs, rng.randint(1, 2)) if q == "R" else (["coreideas:c1"] if q == "C" else [])
            k = rng.choice(names + [f"fam-alias-{rng.randrange(6)}", "nobody"])
            extra = {"m": rng.choice(["misp_attribute_tag", None]), "c": rng.choice([0.5, 1, None])}
            fs.append(fact("INDICATES", "Malware", k, feed, rng.choice(lvls[:6]), "52", r, q=q, **extra))
        fs.append(fact("USES_MALWARE", "Malware", "emotet", "misp", "white", "53"))  # another type: no link
        node.edges.append(Edge("coreideas" if rng.random() < 0.2 else "misp", facts=fs))
    for node in world.of("Malware"):
        if rng.random() < 0.6:
            node.edges.append(
                otx(
                    *[
                        record(
                            str(rng.randint(60, 80)), rng.choice(lvls[:6]), rng.sample(refs, 1), x=rng.random() < 0.2
                        )
                        for _ in range(2)
                    ]
                )
            )
    # Fixed parts, so every rule is exercised whatever the seed draws: report refs[3] (amber) and refs[4] (white)
    # link i9 and m0; i9's OTX record carries both with pf naming m0 (left to the reports), another names m0 by the
    # label "Emotet" with both (stated above white, never at white), its ThreatFox record too; m0 carries refs[4] at red
    # (the raise from the end node). i8's OTX record cites refs[3], which does not list it, and a pulse without a report
    # node, both with pf naming m0.
    for ref, tlp in ((refs[3], "amber"), (refs[4], "white")):
        world.reports[ref].tlp = tlp
        world.reports[ref].links = sorted((set(world.reports[ref].links) | {"i9", "m0"}) - {"i8"})
    world.nodes["i9"].edges = [
        otx(
            record("83", "white", [refs[3], refs[4]], pf=["Emotet"]),
            record("86", "white", [refs[3], refs[4]], mf="Emotet"),
        ),
        tf(record("84", "white", [TF1], mf="Emotet")),
    ]
    world.nodes["i8"].edges = [otx(record("87", "white", [refs[3], OTX + ":no-report"], pf=["Emotet"]))]
    world.nodes["m0"].edges.append(Edge("misp", records=[record("85", "red", [refs[4]])]))
    return world


def _targets(world: World) -> Dict[str, List[str]]:
    """``$family_targets`` from the fixture alone: the record labels resolved as step 9 resolves them."""
    labels = {rec.get("mf") for n in world.of("Indicator") for e in n.edges for rec in e.records or [] if rec.get("mf")}
    nodes = [{"name": n.name, "aliases": n.aliases, "source": None, "mitre_id": None} for n in world.of("Malware")]
    return resolve_feed_families(sorted(labels), nodes).targets


@pytest.fixture
def conformance_world(client, raw_driver):
    world = _conformance_world(random.Random(SEED))
    build(raw_driver, world)
    return world


def test_s2_t4_k6_generators_equal_their_python_models(client, raw_driver, conformance_world):
    targets = _targets(conformance_world)
    assert {"Emotet", "SalatStealer", "fam-alias-1", " Lockbit "} <= set(targets), "exact, separator-free, alias"
    model = mdl.k6(conformance_world, levels(client), targets)
    rows = debug(client, K6)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want)
    for pair in want:
        assert got[pair] == want[pair], pair
    flat = [x for xs in want.values() for x in xs]
    kinds = {(x[0], x[1]) for x in flat}
    assert {("report_join", "R"), ("g9", "R"), ("g9", "F"), ("g9b", "R"), ("g9b", "F")} <= kinds
    assert ("cited_report", "R") in kinds
    assert {("facts", "R"), ("facts", "F"), ("facts", "C")} <= kinds
    assert any(x[0] == "g9" and x[9] for x in flat), "a stated broad R assertion"
    assert any(x[0] == "g9" and x[1] == "R" and x[4] == "white" and not x[9] for x in flat), "white: not joined"
    assert {x[3] for x in flat if x[0] == "g9b" and x[1] == "R"} == {OTX + ":no-report"}, "a report says it itself"
    assert len({x[4] for x in flat}) >= 4, "several levels"
    for pair, row in rows.items():
        assert fields(row["derived"]) == fields(link_tlp.derive(row["assertions"], K6)), pair


def test_the_compile_stores_the_debug_entry_s_derive(client, raw_driver, conformance_world):
    rows = debug(client, K6)
    compile_(client, K6)
    stored = own(raw_driver, K6)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
    assert compile_(client, K6).stats["written"] == 0


def test_s2_t1_plan_shape_and_one_text_per_batch(client, raw_driver, conformance_world, monkeypatch):
    sent: List[Tuple[str, Dict[str, Any]]] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    spec = lc.get_kind(K6)
    small = lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, 3, spec.params, spec.read_params)
    result = lc.compile_kind(client, small, params(client))
    assert result.ok and result.stats["batches"] >= 3
    # a compile batch carries the close flags (2026-12-19, S2c: no mode parameter)
    batches = [(q, p) for q, p in sent if "lc_close_lost" in p]
    assert len(batches) == result.stats["batches"] and len({q for q, _p in batches}) == 1
    statement, p = batches[0]
    assert "Indicator {value:" not in statement and "i.value =" not in statement, "start nodes by identity (S2-16)"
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


# --------------------------------------------------------------------------- #
# S2-T14 (K6), S2-T18 (c), S2-T20 (a), (c), (d), (f)
# --------------------------------------------------------------------------- #


def test_s2_t14_k6_no_report_cap(client, raw_driver, monkeypatch):
    """A report listing 2,001 indicators and naming one malware links all 2,001; a report naming 51 malware links
    each indicator it lists to all 51 (the sync's caps of 2,000 indicators and 50 malware go, Q5)."""
    with raw_driver.session() as session:
        session.run(f'UNWIND range(0, 2000) AS i CREATE (:Indicator:{LABEL} {{uuid: "i" + toString(i)}})').consume()
        session.run(
            f'UNWIND range(0, 51) AS i CREATE (:Malware:{LABEL} {{uuid: "m" + toString(i), name: "capfam" + toString(i)}})'
        ).consume()
        session.run(
            f'CREATE (r:ThreatReport:{LABEL} {{record_ref: $a, tlp: "white", misp_event_ids: ["601"]}}) '
            f"WITH r MATCH (i:Indicator:{LABEL}) CREATE (r)-[:REPORTS_INDICATOR {{edgeguard_managed: true}}]->(i) "
            f'WITH DISTINCT r MATCH (m:Malware:{LABEL} {{uuid: "m0"}}) '
            "CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m)",
            a=W,
        ).consume()
        session.run(
            f'CREATE (r:ThreatReport:{LABEL} {{record_ref: $b, tlp: "white", misp_event_ids: ["602"]}}) '
            f'WITH r MATCH (i:Indicator:{LABEL}) WHERE i.uuid IN ["i0", "i1", "i2"] '
            "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true}]->(i) "
            f'WITH DISTINCT r MATCH (m:Malware:{LABEL}) WHERE m.uuid <> "m0" '
            "CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m)",
            b=A,
        ).consume()
    sent: List[str] = []
    real = client.run_strict

    def spy(query, p=None):
        if "lc_close_lost" in (p or {}):
            sent.append(query)
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    result = compile_(client, K6)
    stored = own(raw_driver, K6)
    assert {i for (i, m) in stored if m == "m0"} == {f"i{j}" for j in range(2001)}
    assert {m for (i, m) in stored if i == "i1"} == {f"m{j}" for j in range(52)}
    assert len(stored) == 2001 + 3 * 51 == result.stats["written"] == result.stats["created"]
    assert result.stats["batches"] == 5 and len(set(sent)) == 1, "five batches of 500, one statement text"


def test_s2_t18_c_a_white_threatfox_family_and_an_amber_pulse(client, raw_driver):
    """A white ThreatFox record with ``mf`` and an amber pulse R ref on one pair: ``sources [threatfox]``,
    ``attribute_tlp`` white, ``tlp`` null."""
    world = k6_world(tf(record("80", "white", [TF1], mf="Emotet")))
    world.report(A, "amber", ["506"], ["i1", "m1"])
    build(raw_driver, world)
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link["sources"] == [TF] and link["source_refs"] == [TF1] and link["restricted_refs"] == [f"amber|{A}"]
    assert link["attribute_tlp"] == "white" and link.get("tlp") is None


def test_s2_t20_a_k6_g9_a_hand_tagged_record_in_a_white_pulse(client, raw_driver):
    """g9: an indicator record with ``mf``, ``r`` = [W], ``l`` amber (hand tag); W's report white: ``amber|W``."""
    world = k6_world(otx(record("501", "amber", [W], mf="Emotet")))
    world.report(W, "white", ["501"])
    build(raw_driver, world)
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link["sources"] == [] and link["restricted_refs"] == [f"amber|{W}"]
    assert link["match_type"] == "malware_family"


def test_s2_t20_c_k6_report_join_raised_from_the_end_node(client, raw_driver):
    """The report join, the raise from the end node: the malware's OTX record carries W at amber (hand tag); the
    indicator's record is white."""
    world = k6_world(otx(record("501", "white", [W])))
    world.nodes["m1"].edges.append(otx(record("501", "amber", [W])))
    world.report(W, "white", ["501"], ["i1", "m1"])
    build(raw_driver, world)
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link["restricted_refs"] == [f"amber|{W}"] and link["sources"] == [] and link["tlp"] == "amber"


def test_s2_t20_d_k6_g9_a_folded_attribute_keeps_each_ref_s_level(client, raw_driver):
    """g9: an attribute folded from white W and amber A (``l`` amber: the strictest of its refs' map levels) keeps W
    open and A restricted; the report join keeps W open."""
    world = k6_world(otx(record("501", "amber", [W, A], mf="Emotet")))
    world.report(W, "white", ["501"], ["i1", "m1"])
    world.report(A, "amber", ["506"], ["i1", "m1"])
    build(raw_driver, world)
    rows = debug(client, K6)
    levels_by = {(a["g"], a["key"]): a["level"] for a in rows[I1M1]["assertions"]}
    assert levels_by == {
        ("g9", W): "white",
        ("g9", A): "amber",
        ("report_join", W): "white",
        ("report_join", A): "amber",
    }
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link["source_refs"] == [W] and link["restricted_refs"] == [f"amber|{A}"] and link.get("tlp") is None


@pytest.mark.parametrize("generator", ["g9", "report_join"])
def test_s2_t20_f_a_closed_entry_raises_every_ref_to_amber(client, raw_driver, generator):
    if generator == "g9":
        world = k6_world(otx(record("501", "white", [W], mf="Emotet", x=True)))
        world.report(W, "white", ["501"])
    else:
        world = k6_world(otx(record("501", "white", [W], x=True)))
        world.report(W, "white", ["501"], ["i1", "m1"])
    build(raw_driver, world)
    rows = debug(client, K6)
    assert [a["g"] for a in rows[I1M1]["assertions"]] == [generator]
    compile_(client, K6)
    assert own(raw_driver, K6)[I1M1]["restricted_refs"] == [f"amber|{W}"]


# --------------------------------------------------------------------------- #
# S2-T7 (K6): g9b asserting a family with another record's refs
# --------------------------------------------------------------------------- #


def _assert_the_family_carries_its_record_s_ref_only(driver) -> None:
    link = own(driver, K6)[I1M1]
    assert link["sources"] == [OTX] and link.get("restricted_refs") is None, link


@pytest.mark.parametrize("mutant", [False, True], ids=["as-built", "another-record-s-refs-mutant"])
def test_s2_t7_g9b_asserts_a_family_with_its_record_s_refs_only(client, raw_driver, monkeypatch, mutant):
    """The indicator's OTX record without a ref names the family; its record A (amber, no report node) names none.
    g9b asserts the feed only; the mutant takes the refs of every OTX record of the indicator and asserts A instead."""
    world = k6_world(otx(record("501", "white", pf=["emotet"]), record("506", "amber", [A])))
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    spec = lc.get_kind(K6)
    if mutant:
        gen = spec.generators[3]
        assert gen.gid == "g9b"
        union = f"apoc.coll.toSet(reduce(_k6b_u = [], _k6b_z IN {link_kinds._records('n', '_k6z', OTX)} | _k6b_u + _k6b_z.r))"
        body = gen.body.replace(
            "UNWIND CASE WHEN size(_k6b_rec.r) = 0 THEN [null] ELSE _k6b_rec.r END AS _k6b_ref",
            f"UNWIND {union} AS _k6b_ref",
        )
        assert body != gen.body
        mutated = lc.Generator(gen.gid, body, gen.starts, gen.reads, gen.report_feeds, gen.report_join)
        gens = spec.generators[:3] + (mutated,) + spec.generators[4:]
        mutated_spec = lc.LinkKind(
            spec.rel_type, spec.start, spec.end, gens, spec.batch_size, spec.params, spec.read_params
        )
        lc.validate(mutated_spec)
        monkeypatch.setitem(lc._REGISTRY, K6, mutated_spec)  # the registry's order is kept
    compile_(client, K6)
    if mutant:
        with pytest.raises(AssertionError):
            _assert_the_family_carries_its_record_s_ref_only(raw_driver)
    else:
        _assert_the_family_carries_its_record_s_ref_only(raw_driver)


# --------------------------------------------------------------------------- #
# A record entry a read skips (2026-12-19, S2c)
# --------------------------------------------------------------------------- #


def _add_bad_entry(driver, uuid: str, feed: str) -> None:
    with driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: $u}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = sf.record_tlps + [$x]",
            u=uuid,
            f=feed,
            x=lkn.BAD_ENTRY,
        ).consume()


def _levels_of(row: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    return sorted((a["g"], a["key"], a["level"]) for a in row["assertions"])


def test_a_skipped_entry_reads_k6_s_report_join_red_and_keeps_a_feed_s_family_red(client, raw_driver):
    """K6's two reads of records beside a skipped entry (an entry that cannot be parsed). The report join raised from
    the end node: the malware's OTX edge holds one beside a white record of W, so W reads red (the skipped entry is a
    closed red record that carries the edge's refs; D3 reads W red in the levels map too). g9: the indicator's
    ThreatFox edge holds one beside an amber record naming Emotet, whose key ``threatfox`` (F, which D3 does not force) is
    asserted once more, red (2026-12-20, owner decision), so it reads red (0.4.2.3: no assertion of it is open). Before,
    the skipped entry asserted nothing there and the key read amber. The model gives the same assertions."""
    world = k6_world(otx(record("501", "white", [W])), tf(record("80", "amber", mf="Emotet")))
    world.nodes["m1"].edges.append(otx(record("502", "white", [W])))
    world.report(W, "white", ["501"], ["i1", "m1"])
    build(raw_driver, world)
    assert _levels_of(debug(client, K6)[I1M1]) == [("g9", TF, "amber"), ("report_join", W, "white")]
    _add_bad_entry(raw_driver, "m1", OTX)
    _add_bad_entry(raw_driver, "i1", TF)
    world.nodes["m1"].edges[0].corrupt = [lkn.BAD_ENTRY]
    world.nodes["i1"].edges[1].corrupt = [lkn.BAD_ENTRY]
    rows = debug(client, K6)
    assert _levels_of(rows[I1M1]) == [("g9", TF, "amber"), ("g9", TF, "red"), ("report_join", W, "red")]
    targets = _targets(world)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k6(world, levels(client), targets))
    assert rows[I1M1]["derived"]["restricted_refs"] == sorted([f"red|{TF}", f"red|{W}"]), rows[I1M1]["derived"]


# The cases of the rule below: the level of the record kept beside the corrupted one, the refs of the kept and of the
# corrupted one, the family the corrupted one names, and the K6 link's tlp to emotet before and after the corruption.
TF2 = "threatfox:2"
SKIPPED_FAMILY_CASES: Dict[str, Tuple[str, List[str], List[str], str, Optional[str], Optional[str]]] = {
    "a red record lost": ("amber", [], [], "Emotet", "red", "red"),
    "an open record keeps the key open": ("white", [], [], "Emotet", None, None),
    "a shared id": ("amber", [TF1], [TF1], "Emotet", "red", "red"),
    "a shared id, an open record": ("white", [TF1], [TF1], "Emotet", "red", "red"),
    "an id of its own": ("amber", [TF1], [TF2], "Emotet", "amber", "red"),
    "another family": ("amber", [], [], "Qakbot", "amber", "red"),
    "a report feed": ("amber", [W], [W], "Emotet", "red", "red"),
    "a repeated level": ("amber", [], [], "Emotet", "red", "red"),
}


@pytest.mark.parametrize("case", sorted(SKIPPED_FAMILY_CASES))
def test_a_skipped_entry_keeps_the_families_its_edge_s_records_name_red(client, raw_driver, case):
    """2026-12-20 (owner decision), every key since 2026-12-21: an entry a read skips on an edge makes g9 assert the
    keys of the edge's records of the entry form once more, red. Indicator i1's ThreatFox edge holds a kept record naming
    Emotet and a red record (the lost one), which is then replaced by an entry not of the entry form. *case*: ``a red
    record lost`` (amber kept, red lost, both Emotet: the key ``threatfox`` stays red); ``an open record keeps the key
    open`` (white kept: it opens the feed's key, 0.4.2.3, as before the corruption); ``a shared id`` and ``a shared id, an
    open record`` (both records carry the ThreatFox id 1, which no levels map forces: a ref reads at the strictest of its
    assertions, so the link was red and stays red; before, it fell to the kept record's level, and opened when that is
    white); ``an id of its own`` (the lost record carried another id: unknown once corrupt, so the kept record's id
    reads red, where the link was amber); ``another family`` (the lost record named Qakbot: its family is unknown once
    corrupt, so Qakbot's link goes, and Emotet, which the kept record names, reads red); ``a report feed`` (an OTX edge
    whose records carry a report ref: D3 forces it red; for OTX records without one see
    ``test_a_skipped_entry_on_an_otx_edge_keeps_a_family_without_a_pulse_ref_red``); ``a repeated level`` (the lost
    entry with ``"l":"white"`` appended, which APOC would read white: corrupt too). Stored equals fresh, 18e finds no
    defect, and the model gives the same assertions."""
    first, kept_refs, lost_refs, lost_family, before, after = SKIPPED_FAMILY_CASES[case]
    world = World()
    world.add("Malware", "m1", "emotet")
    world.add("Malware", "m2", "qakbot")
    feed = OTX if case == "a report feed" else TF
    kept = record("80", first, kept_refs, mf="Emotet")
    lost = record("82", "red", lost_refs, mf=lost_family)
    world.add("Indicator", "i1", "198.51.100.7", edges=[Edge(feed, records=[kept, lost])])
    if feed == OTX:
        world.report(W, "white", ["501"], [])
    build(raw_driver, world)
    compile_(client, K6)
    assert own(raw_driver, K6)[I1M1].get("tlp") == before
    entry = mdl._entry(lost)
    bad = entry[:-1] + ',"l":"white"}' if case == "a repeated level" else lkn.BAD_ENTRY
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = [x IN sf.record_tlps WHERE x <> $old] + [$bad]",
            f=feed,
            old=entry,
            bad=bad,
        ).consume()
    edge = world.nodes["i1"].edges[0]
    edge.refs = sorted(set(kept["r"]) | set(lost["r"]))  # the edge keeps the refs the corrupted record carried
    edge.records, edge.corrupt = [kept], [bad]
    compile_(client, K6)
    rows = debug(client, K6)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k6(world, levels(client), _targets(world)))
    links = own(raw_driver, K6)
    assert links[I1M1].get("tlp") == after, links
    assert I1M2 not in links, "no record of the entry form names Qakbot: the lost record's family is unknown"
    got = {(a["g"], a["key"], a["level"]) for a in rows[I1M1]["assertions"]}
    if feed == OTX:
        assert links[I1M1].get("restricted_refs") == [f"red|{W}"], links
        assert not any(g == "g9" and key == OTX for g, key, _lvl in got), "on a report feed D3 forces its refs"
    else:
        key = kept_refs[0] if kept_refs else TF
        assert got == {("g9", key, first), ("g9", key, "red")}, got
        if after is None:
            assert links[I1M1].get("sources") == [TF] and links[I1M1].get("attribute_tlp") == "white", links
        else:
            assert links[I1M1].get("restricted_refs") == [f"red|{key}"] and not links[I1M1].get("sources"), links
    check = lc.check_kind(client, K6, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


# The cases of a family an OTX record names beside an entry the reads skip on the same edge (2026-12-20, owner
# decision; OTX is a report feed): the generator (g9 reads the record's mf, g9b its pf), the kept record's level,
# the refs both records carry (none, or the report ref W), and the K6 link's tlp before and after the corruption.
OTX_FAMILY_CASES: Dict[str, Tuple[str, str, Tuple[str, ...], Optional[str], Optional[str]]] = {
    "g9, a red record lost": ("g9", "amber", (), "red", "red"),
    "g9, an open record keeps the key open": ("g9", "white", (), None, None),
    "g9b, a red record lost": ("g9b", "amber", (), "red", "red"),
    "g9b, an open record keeps the key open": ("g9b", "white", (), None, None),
    "g9b, records with a report ref": ("g9b", "amber", (W,), "red", "red"),
}


@pytest.mark.parametrize("case", sorted(OTX_FAMILY_CASES))
def test_a_skipped_entry_on_an_otx_edge_keeps_a_family_without_a_pulse_ref_red(client, raw_driver, case):
    """2026-12-20 (owner decision): an OTX record that names a family without a pulse ref asserts F ``alienvault_otx``,
    a key without a ref that D3 does not force. Indicator i1's OTX edge holds a kept record and a red one naming
    Emotet (*case*: as ``mf``, read by g9, or as ``pf``, read by g9b); the red one is then replaced by an entry not of
    the entry form. The skipped entry adds one red F ``alienvault_otx`` for the family the kept record names, so the
    link stays red (``a red record lost``; before, it fell to amber); a white kept record still opens the key
    (0.4.2.3). ``records with a report ref``: the records carry W, whose report names Emotet and does not list i1: the
    report states the pair itself (``cited_report``), D3 forces W red, and no red F is added. The model gives the same assertions and 18e finds no defect."""
    gen, first, refs_of, before, after = OTX_FAMILY_CASES[case]
    with_ref = W in refs_of
    world = World()
    world.add("Malware", "m1", "emotet")
    family: Dict[str, Any] = {"mf": "Emotet"} if gen == "g9" else {"pf": ["emotet"]}
    refs = list(refs_of)
    kept = record("80", first, refs, **family)
    lost = record("82", "red", refs, **family)
    world.add("Indicator", "i1", "198.51.100.7", edges=[otx(kept, lost)])
    world.report(W, "white", ["501"], ["m1"] if with_ref else [])
    build(raw_driver, world)
    compile_(client, K6)
    assert own(raw_driver, K6)[I1M1].get("tlp") == before
    entry = mdl._entry(lost)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
            "SET sf.record_tlps = [x IN sf.record_tlps WHERE x <> $old] + [$bad]",
            f=OTX,
            old=entry,
            bad=lkn.BAD_ENTRY,
        ).consume()
    edge = world.nodes["i1"].edges[0]
    edge.refs = sorted(set(kept["r"]) | set(lost["r"]))  # the edge keeps the refs the corrupted record carried
    edge.records, edge.corrupt = [kept], [lkn.BAD_ENTRY]
    rows = debug(client, K6)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(mdl.k6(world, levels(client), _targets(world)))
    got = sorted((a["g"], a["key"], a["level"]) for a in rows[I1M1]["assertions"])
    compile_(client, K6)
    link = own(raw_driver, K6)[I1M1]
    assert link.get("tlp") == after, link
    if with_ref:
        assert got == [("cited_report", W, "red")], got
        assert link.get("restricted_refs") == [f"red|{W}"], link
    else:
        assert got == sorted([(gen, OTX, first), (gen, OTX, "red")]), got
        if first == "white":
            assert link.get("sources") == [OTX] and link.get("attribute_tlp") == "white", link
            assert not link.get("restricted_refs"), link
        else:
            assert link.get("restricted_refs") == [f"red|{OTX}"], link
    assert compile_(client, K6).stats["written"] == 0
    check = lc.check_kind(client, K6, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


def _stated(kind: Any, level: str, feed: str = "misp", r: Tuple[str, ...] = (), q: str = "F") -> Dict[str, Any]:
    """A tag fact of *kind* that states the pair of the test below (Emotet, or Emotet and Turla), without an ``ls``."""
    end = ("Malware", "emotet") if kind == K6 else ("ThreatActor", "turla")
    return fact(kind[0], *end, feed, level, "52", r, q=q, m="misp_attribute_tag", c=0.5)


CURATED = "coreideas"
CLAIM = f"{CURATED}:c1"
FAMILY_RECORD = record("53", "amber", mf="Emotet")
LOST_FAMILY_RECORD = record("52", "red", mf="Emotet")
# A key two entries of one edge state, one kept and one red and lost: the edge's feed, the kept entry (a fact, or a
# record of K6), the lost one, the key and the link's tlp after the corruption (it was red before, or open).
FACT_CASES: Dict[str, Any] = {
    "a fact lost beside a fact": lambda k: ("misp", _stated(k, "amber"), _stated(k, "red"), "misp", "red"),
    "a fact lost beside an open fact": lambda k: ("misp", _stated(k, "white"), _stated(k, "red"), "misp", None),
    "a claim lost beside an open claim": lambda k: (
        CURATED,
        _stated(k, "white", CURATED, (CLAIM,), "C"),
        _stated(k, "red", CURATED, (CLAIM,), "C"),
        CLAIM,
        "red",
    ),
    "a fact lost beside an open fact of its id": lambda k: (
        TF,
        _stated(k, "white", TF, (TF1,)),
        _stated(k, "red", TF, (TF1,)),
        TF1,
        "red",
    ),
    "a fact lost beside a fact of its pulse on another feed's edge": lambda k: (
        "misp",
        _stated(k, "amber", OTX, (W,), "R"),
        _stated(k, "red", OTX, (W,), "R"),
        W,
        "red",
    ),
    "a fact lost beside a fact of its pulse (D3)": lambda k: (
        OTX,
        _stated(k, "amber", OTX, (W,), "R"),
        _stated(k, "red", OTX, (W,), "R"),
        W,
        "red",
    ),
    "a fact lost beside a fact of its pulse (no report node)": lambda k: (
        OTX,
        _stated(k, "amber", OTX, (W,), "R"),
        _stated(k, "red", OTX, (W,), "R"),
        W,
        "amber",
    ),
}
RECORD_CASES: Dict[str, Any] = {
    "a record lost beside a fact": lambda k: ("misp", _stated(k, "amber"), LOST_FAMILY_RECORD, "misp", "red"),
    "a fact lost beside a record": lambda k: ("misp", FAMILY_RECORD, _stated(k, "red"), "misp", "red"),
}


@pytest.mark.parametrize(
    "kind, case", [(k, c) for k in (lkn.K5, K6) for c in FACT_CASES] + [(K6, c) for c in RECORD_CASES], ids=str
)
def test_a_skipped_entry_keeps_every_key_a_sibling_states_red(client, raw_driver, kind, case):
    """2026-12-21 (owner decision): whichever list holds the entry a read skips, every key a record or a fact of the
    entry form on its edge states is asserted once more, red. The start node's edge holds two entries that state one key
    of one pair; the red one is replaced by an entry not of the entry form (*case*; ``D3``: the levels map forces the key
    red too; ``no report node``: the feed's refs stay at the record's level, owner decision 2026-12-20). Before, a skipped fact added nothing and a skipped record nothing for a fact's key, so the link fell to the
    kept entry's level: amber, or open for a claim or a ThreatFox id at white. The feed's key a white fact states stays
    open, as it was (0.4.2.3). The model gives the same assertions, and 18e finds no defect."""
    feed, kept, lost, key, after = {**FACT_CASES, **RECORD_CASES}[case](kind)
    lists = ("facts", "corrupt_facts"), ("records", "corrupt")

    def edge_of(*entries: Dict[str, Any], **kw: Any) -> Edge:
        facts = [x for x in entries if "t" in x]
        records = [x for x in entries if "t" not in x]
        return Edge(feed, records=records or None, facts=facts or None, refs=[key] if ":" in key else [], **kw)

    start = "i1" if kind == K6 else "m1"
    world = k6_world(edge_of(kept, lost)) if kind == K6 else lkn.pair_world("emotet", "turla")
    if kind != K6:
        world.nodes["m1"].edges.append(edge_of(kept, lost))
    bare = "no report node" in case
    if not bare:
        world.report(W, "white", ["501"], [])
    build(raw_driver, world)
    compile_(client, kind)
    pair = (start, "m1" if kind == K6 else "a1")
    before = own(raw_driver, kind)[pair]
    assert before.get("tlp") == ("red" if after else None), before
    lkn._wipe(raw_driver)
    corrupt = lists["t" not in lost][1]
    world.nodes[start].edges = [edge_of(kept, **{corrupt: [lkn.BAD_ENTRY]})]
    build(raw_driver, world)
    rows = debug(client, kind)
    model = mdl.k6(world, levels(client), _targets(world)) if kind == K6 else mdl.k5(world, levels(client), None)
    assert mdl.debug_bags(rows.values()) == mdl.model_bags(model)
    asserted = sorted(a["level"] for a in rows[pair]["assertions"] if a["key"] == key)
    assert len(rows[pair]["assertions"]) == len(asserted) == (1 if bare else 2) and ("red" in asserted) is not bare
    compile_(client, kind)
    link = own(raw_driver, kind)[pair]
    assert link.get("tlp") == after, link
    assert link.get("restricted_refs") == ([f"{after}|{key}"] if after else None), link
    check = lc.check_kind(client, kind, params(client))
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


# --------------------------------------------------------------------------- #
# A report that has a node says itself which malware it names (2026-12-23)
# --------------------------------------------------------------------------- #


def _two_reports(**links: List[str]) -> World:
    """One OTX record of i1 cites W and A2 and holds the families of both (emotet, qakbot), as the collector folds the
    pulses of one indicator; W names m1, A2 names m2, and each lists i1 unless *links* says otherwise."""
    world = k6_world(otx(record("501", "white", [W, A2], pf=["emotet", "qakbot"])))
    world.add("Malware", "m2", "qakbot")
    world.report(W, "white", ["501"], links.get("w", ["i1", "m1"]))
    world.report(A2, "white", ["507"], links.get("a2", ["i1", "m2"]))
    world.report(A, "amber", ["506"])
    return world


def _settled(client, start: Any, refs: Tuple[str, ...]) -> None:
    result = lc.settle_kinds(
        client,
        client.read_link_levels(),
        run_start=start,
        refs=refs,
        report_refs=refs,
        report_phase_failed={},
        kinds=[K6],
    )
    assert result.ok and result.results[0].ok


def _refs(driver) -> Dict[Tuple[str, str], Tuple[Any, Any]]:
    return {pair: (x["source_refs"], x.get("restricted_refs")) for pair, x in own(driver, K6).items()}


@pytest.mark.parametrize("listed", [True, False], ids=["listed", "no longer listed"])
def test_a_link_cites_only_the_reports_that_name_the_malware(client, raw_driver, listed):
    """The record's families are those of W and A2 together: the link to emotet cites W, the one to qakbot A2, whether
    the reports still list the indicator or its record alone cites them."""
    lists = ["i1"] if listed else []
    build(raw_driver, _two_reports(w=[*lists, "m1"], a2=[*lists, "m2"]))
    compile_(client, K6)
    assert _refs(raw_driver) == {I1M1: ([W], None), I1M2: ([A2], None)}
    gen = "report_join" if listed else "cited_report"
    rows = debug(client, K6)
    assert {pair: [(a["g"], a["key"]) for a in row["assertions"]] for pair, row in rows.items()} == {
        I1M1: [(gen, W)],
        I1M2: [(gen, A2)],
    }


def test_a_family_no_report_of_the_record_names_has_no_link(client, raw_driver):
    """W and A2 have report nodes and neither names qakbot: the record's family list alone states nothing."""
    build(raw_driver, _two_reports(a2=["i1"]))
    compile_(client, K6)
    assert _refs(raw_driver) == {I1M1: ([W], None)}


def test_a_partner_s_report_node_does_not_take_the_ref_from_the_record(client, raw_driver):
    """A2's node is a partner's (no ``edgeguard_managed``), so no link of it counts: the record states its families
    with A2, as with no node."""
    build(raw_driver, _two_reports())
    with raw_driver.session() as session:
        session.run(f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $r}}) REMOVE r.edgeguard_managed", r=A2).consume()
        session.run(f"MATCH (:ThreatReport:{LABEL} {{record_ref: $r}})-[l]->() DELETE l", r=A2).consume()
    assert set(link_kinds.read_k6_params(client)["k6_report_events"]) == {W, A}
    compile_(client, K6)
    gens = {pair: sorted((a["g"], a["key"]) for a in row["assertions"]) for pair, row in debug(client, K6).items()}
    assert gens == {I1M1: [("g9b", A2), ("report_join", W)], I1M2: [("g9b", A2)]}


def test_the_settle_after_a_report_went_gives_the_build_s_graph(client, raw_driver):
    """A2's node goes: its ref is the record's to state again, for both families, also for emotet, whose link never
    cited A2 (only the lookup of the changed refs without a node finds i1). i2, which cites W only, is not visited."""
    world = _two_reports(a2=["m2"])
    world.add("Indicator", "i2", "198.51.100.8", edges=[otx(record("502", "white", [W], pf=["emotet"]))])
    world.reports[W].links.append("i2")
    world.reports[A2].links = []  # it names nothing: no link cites it
    build(raw_driver, world)
    compile_(client, K6)
    assert _refs(raw_driver) == {I1M1: ([W], None), ("i2", "m1"): ([W], None)}
    start = lc.read_run_start(client)
    _delete_report(raw_driver, A2)
    _settled(client, start, (A2,))
    assert _refs(raw_driver) == {
        I1M1: ([W], [f"amber|{A2}"]),
        I1M2: ([], [f"amber|{A2}"]),
        ("i2", "m1"): ([W], None),
    }
    assert compile_(client, K6).stats["written"] == 0, "the settle's graph is the build's"


def test_the_settle_after_a_report_node_appears_gives_the_build_s_graph(client, raw_driver):
    """A2 had no report node and i1's record stated both families with it; its node comes with a link to qakbot: the
    link to emotet no longer cites A2."""
    world = _two_reports()
    del world.reports[A2]
    build(raw_driver, world)
    compile_(client, K6)
    assert _refs(raw_driver) == {I1M1: ([W], [f"amber|{A2}"]), I1M2: ([], [f"amber|{A2}"])}
    start = lc.read_run_start(client)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL} {{uuid: 'i1'}}), (m:Malware:{LABEL} {{uuid: 'm2'}}) "
            f"CREATE (r:ThreatReport:{LABEL} {{record_ref: $r, tlp: 'white', misp_event_ids: ['507'], "
            "edgeguard_managed: true}) CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true}]->(i) "
            "CREATE (r)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m)",
            r=A2,
        ).consume()
    _settled(client, start, (A2,))
    assert _refs(raw_driver) == {I1M1: ([W], None), I1M2: ([A2], None)}
    assert compile_(client, K6).stats["written"] == 0, "the settle's graph is the build's"


def test_a_batch_whose_reports_let_go_of_its_nodes_gets_their_rows_only(client, raw_driver):
    """``k6_batch_params`` narrows ``$cited_reports`` as well, and gives it when the pass has no report event."""
    world = _two_reports(w=["m1"], a2=["m2"])
    world.add("Indicator", "i2", "198.51.100.8", edges=[otx(record("502", "white", [W]))])
    build(raw_driver, world)
    given = link_kinds.read_k6_params(client)
    with raw_driver.session() as session:
        rows = session.run(f"MATCH (n:Indicator:{LABEL}) RETURN n.uuid AS u, elementId(n) AS id")
        ids = {r["u"]: r["id"] for r in rows}
    assert {i: [x["ref"] for x in rows] for i, rows in given["cited_reports"].items()} == {
        ids["i1"]: sorted([W, A2]),
        ids["i2"]: [W],
    }
    got = link_kinds.k6_batch_params(client, [ids["i2"]], given)
    assert got == {"k6_report_events": {W: ["501"]}, "cited_reports": {ids["i2"]: given["cited_reports"][ids["i2"]]}}
    bare = link_kinds.k6_batch_params(client, [ids["i2"]], {**given, "k6_report_events": {}})
    assert bare == {"k6_report_events": {}, "cited_reports": got["cited_reports"]}
