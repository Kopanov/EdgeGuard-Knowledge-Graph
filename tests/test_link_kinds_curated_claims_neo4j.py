"""The kinds of an actor's software and of the CVEs a curated package claims, on a real Neo4j (2026-12-23, slice S3): K3
``USES_MALWARE`` ThreatActor -> Malware and K4 ``USES_TOOL`` ThreatActor -> Tool (ATT&CK's lists of the actor and its
facts), K10 ``EXPLOITS`` ThreatActor -> CVE and K11 ``EXPLOITS`` Malware -> CVE (the facts alone).

* the golden case of K3 at compile level;
* conformance: the generators equal their Python models (``link_kinds_model.claimed``) on a seeded fixture that holds
  every generator, every level, closed and unreadable records, facts of the four kinds and of another type, malware
  whose alias is another one's name, and a name the twin merge folded; the compile stores the debug entry's derive, a
  second compile writes nothing, and the batch plan has no scan it must not have;
* the settle finds a pair whose end the run created, by each input that can name it before it exists;
* the count of the claims with and without their link (``link_kinds.read_curated_claims``);
* a claim's life from the MISP attribute to the link: the subject must exist when the attribute is read, the object may
  come later; a claim withdrawn in MISP takes its link along and leaves ATT&CK's;
* a claim after a re-import of its package, after a real merge of its subject or of the malware it names, and after its
  attribute was edited to another subject.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import json
import logging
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

import enrichment_jobs  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from relationship_provenance import CURATED_CLAIMS_PREFIX  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K3, K4, K10, K11 = KINDS = (link_kinds.K3, link_kinds.K4, link_kinds.K10, link_kinds.K11)
IDS = ["K3", "K4", "K10", "K11"]
SEED = 20261224
PAIR = ("n1", "e1")
FOLDED = {"fuzz-old": "fuzz-m0"}  # the twin merge folded the first name into the second
END_KEY = {K3: "fuzz-m1", K4: "S9301", K10: "CVE-2026-7001", K11: "CVE-2026-7001"}
LISTS = {K3: "uses_malware", K4: "uses_tools"}


def _cypher(driver, query: str, **p: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, p)]


def _end(world: World, kind: link_tlp.Kind, uuid: str, key: str, **kw: Any) -> None:
    if kind[2] == "Malware":
        world.add("Malware", uuid, key, **kw)
    else:
        world.add(kind[2], uuid, f"Fuzz {uuid}", props={{"Tool": "mitre_id", "CVE": "cve_id"}[kind[2]]: key})


def _claim(kind: link_tlp.Kind, k: str, level: str, ref: str, feed: str = "coreideas", e: str = "52") -> Dict[str, Any]:
    return fact(kind[0], kind[2], k, feed, level, e, [ref], q="C", m="coreideas_curated", c=0.85)


@pytest.fixture
def folded(monkeypatch):
    """The names the twin merge folded, whatever the graph's malware say (the merge's own test writes real ones)."""
    monkeypatch.setattr(link_kinds, "_read_folded_families", lambda _client: dict(FOLDED))


# --------------------------------------------------------------------------- #
# The golden case
# --------------------------------------------------------------------------- #

GOLDEN = {cid: c for cid, c in CASES.items() if tuple(c["kind"]) in KINDS}


@pytest.mark.parametrize("case_id", sorted(GOLDEN))
def test_the_golden_case_at_compile_level(client, raw_driver, case_id):
    case = GOLDEN[case_id]
    kind, assertions = tuple(case["kind"]), case["assertions"]
    world = World()
    n1 = world.add(kind[1], "n1", "fuzz-start", props={"uses_malware": [END_KEY[kind]]})
    _end(world, kind, "e1", END_KEY[kind])
    for a in assertions:
        ref, (event,) = [a["key"]] if a["key"] != a["feed"] else [], a["events"]
        if a["g"] == "g2b":
            n1.edges.append(Edge(MITRE, records=[record(event, a["level"], ref)]))
        else:
            stated = fact(kind[0], kind[2], END_KEY[kind], a["feed"], a["level"], event, ref, q="C")
            n1.edges.append(Edge(a["feed"], facts=[{**stated, "m": a["label"], "c": a["conf"]}]))
    build(raw_driver, world)
    # The corpus names a claim's generator "curated"; the node's facts state it.
    want = [{**a, "g": "facts" if a["g"] == "curated" else a["g"]} for a in assertions]
    rows = debug(client, kind)
    assert set(rows) == {PAIR} and mdl.bag(rows[PAIR]["assertions"]) == mdl.bag(want)
    compile_(client, kind)
    assert_fields(own(raw_driver, kind)[PAIR], case["expected"], case_id)


def test_the_corpus_has_a_case_with_a_claim_beside_attack_s_list():
    assert {a["g"] for c in GOLDEN.values() for a in c["assertions"]} == {"g2b", "curated"}


# --------------------------------------------------------------------------- #
# Conformance on a seeded fixture
# --------------------------------------------------------------------------- #

LEVELS = ["white", "clear", "green", "amber", "amber+strict", "red"]
ENDS = {
    "Malware": [f"fuzz-m{i}" for i in range(5)],
    "Tool": [f"S930{i}" for i in range(1, 6)],
    "CVE": [f"CVE-2026-700{i}" for i in range(1, 6)],
}


def _facts(rng: random.Random, start: str) -> List[Dict[str, Any]]:
    """Claims of every kind of *start*, and a fact of another type to the same end."""
    out = []
    for kind in (k for k in KINDS if k[1] == start):
        named = rng.sample([*ENDS[kind[2]], *(FOLDED if kind == K3 else []), "none"], rng.randint(0, 3))
        out += [_claim(kind, k, rng.choice(LEVELS), f"coreideas:c{rng.randint(1, 3)}") for k in named]
    return out + [fact("ATTRIBUTED_TO", "Malware", "fuzz-m1", "coreideas", "white", "53", ["coreideas:c9"], q="C")]


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    for label, keys in ENDS.items():
        for i, key in enumerate(keys):
            # An alias that is another malware's name, as a MISP tag can give one: it finds nothing here.
            kw = {"aliases": [keys[(i + 1) % len(keys)]]} if label == "Malware" else {}
            _end(world, {"Malware": K3, "Tool": K4, "CVE": K10}[label], f"{label.lower()}{i}", key, **kw)
    for i in range(16):
        lists = {
            "uses_malware": [
                x.upper() if rng.random() < 0.3 else x
                for x in rng.sample([*ENDS["Malware"], "none"], rng.randint(0, 3))
            ],
            "uses_tools": rng.sample([*ENDS["Tool"], "S9999"], rng.randint(0, 3)),
        }
        actor = world.add("ThreatActor", f"a{i}", f"fuzz-a{i}", props=lists)
        if rng.random() < 0.8:
            refs = [f"mitre_attck:G{rng.randint(1, 3)}"] if rng.random() < 0.7 else []
            closed = {"x": True} if rng.random() < 0.15 else {}
            bad = ["{not an entry"] if rng.random() < 0.1 else []
            records = [record(str(rng.randint(20, 40)), rng.choice(LEVELS), refs, **closed)]
            actor.edges.append(Edge(MITRE, records=records, corrupt=bad))
        if rng.random() < 0.3:
            actor.edges.append(Edge(OTX, records=[record("60", "white", ["alienvault_otx:" + "a" * 24])]))
    for node in [*world.of("ThreatActor"), *world.of("Malware")]:
        if rng.random() < 0.8:
            bad = ["{not an entry"] if rng.random() < 0.1 else []
            node.edges.append(Edge("coreideas", facts=_facts(rng, node.label), corrupt_facts=bad))
    return world


@pytest.fixture
def conformance_world(client, raw_driver, folded):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generators_equal_their_python_model(client, raw_driver, conformance_world, kind):
    model = mdl.claimed(conformance_world, kind, levels(client), FOLDED)
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 5
    for pair in want:
        assert got[pair] == want[pair], pair
    stated = {(x[0], x[1]) for xs in want.values() for x in xs}
    listed = {K3: {("g2b", "F")}, K4: {("g2c", "F")}}.get(kind, set())
    assert stated == {("facts", "C")} | listed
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
    assert result.ok and result.stats["batches"] >= 2
    batches = [(q, p) for q, p in sent if "lc_close_lost" in p]
    assert len(batches) == result.stats["batches"] and len({q for q, _p in batches}) == 1
    statement, p = batches[0]
    with raw_driver.session() as session:
        for verb in ("EXPLAIN", "PROFILE"):
            plan = session.run(f"{verb} {statement}", p).consume()
            ops = _operators(plan.profile if verb == "PROFILE" else plan.plan)
            assert _shape_problems(ops) == [], [op for op, _d in ops]


def test_an_alias_equal_to_a_claimed_name_gives_no_link(client, raw_driver, folded):
    """Aliases come from MISP tags anyone may write: neither a claim nor ATT&CK's list finds a malware by one."""
    world = World()
    n1 = world.add("ThreatActor", "n1", "fuzz-start", props={"uses_malware": ["fuzz-x"]})
    n1.edges = [
        Edge(MITRE, records=[record("21", "white", ["mitre_attck:G1"])]),
        Edge("coreideas", facts=[_claim(K3, "fuzz-x", "white", "coreideas:c1")]),
    ]
    world.add("Malware", "e1", "fuzz-m1", aliases=["fuzz-x"])
    world.add("Malware", "e2", "fuzz-m0")
    build(raw_driver, world)
    compile_(client, K3)
    assert own(raw_driver, K3) == {}
    n1.edges[1].facts = [_claim(K3, "fuzz-old", "white", "coreideas:c1")]
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    build(raw_driver, world)
    compile_(client, K3)
    assert set(own(raw_driver, K3)) == {("n1", "e2")}, "a name the merge folded finds the node that took it in"


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
@pytest.mark.parametrize("level", ["white", "amber", "red"])
def test_a_claim_alone_gives_its_level(client, raw_driver, folded, kind, level):
    world = World()
    n1 = world.add(kind[1], "n1", "fuzz-start")
    n1.edges = [Edge("coreideas", facts=[_claim(kind, END_KEY[kind], level, "coreideas:c1")])]
    _end(world, kind, "e1", END_KEY[kind])
    build(raw_driver, world)
    compile_(client, kind)
    link = own(raw_driver, kind)[PAIR]
    is_open = level == "white"
    assert (link["match_type"], link["confidence_score"]) == ("coreideas_curated", 0.85)
    assert link.get("tlp") == (None if is_open else level)
    assert list(link.get("sources") or []) == (["coreideas"] if is_open else [])
    assert list(link.get("restricted_refs") or []) == ([] if is_open else [f"{level}|coreideas:c1"])


def _with_claims(raw_driver, client, kind: link_tlp.Kind, facts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The compiled link of a pair that *facts* alone state."""
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    world = World()
    by_feed: Dict[str, List[Dict[str, Any]]] = {}
    for f in facts:
        by_feed.setdefault(f["f"], []).append(f)
    world.add(kind[1], "n1", "fuzz-start").edges = [Edge(feed, facts=fs) for feed, fs in by_feed.items()]
    _end(world, kind, "e1", END_KEY[kind])
    build(raw_driver, world)
    compile_(client, kind)
    return own(raw_driver, kind)[PAIR]


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_a_white_galaxy_claim_beside_an_amber_curated_claim_gives_an_open_link(client, raw_driver, folded, kind):
    galaxy = _claim(kind, END_KEY[kind], "white", "misp_galaxy:g1", "misp_galaxy")
    r = _with_claims(raw_driver, client, kind, [galaxy, _claim(kind, END_KEY[kind], "amber", "coreideas:c1")])
    assert r["claim_tlps"] == sorted(["white|misp_galaxy:g1", "amber|coreideas:c1"])
    assert (r["source_refs"], r["restricted_refs"]) == (["misp_galaxy:g1"], ["amber|coreideas:c1"])
    assert r["sources"] == ["misp_galaxy"] and r.get("tlp") is None
    assert (r["match_type"], r["confidence_score"]) == ("coreideas_curated", 0.85)


def test_a_claim_without_a_ref_is_keyed_by_its_source(client, raw_driver, folded):
    """No ref tells such claims apart, so an open one opens the link (``link_tlp.derive``); amber alone is restricted."""
    amber, white = ({**_claim(K3, END_KEY[K3], level, "x"), "r": []} for level in ("amber", "white"))
    r = _with_claims(raw_driver, client, K3, [amber])
    assert r["claim_tlps"] == r["restricted_refs"] == ["amber|coreideas"]
    assert (list(r.get("sources") or []), r["tlp"]) == ([], "amber")
    r = _with_claims(raw_driver, client, K3, [amber, white])
    assert (r["claim_tlps"], r["sources"], r.get("restricted_refs"), r.get("tlp")) == (
        ["white|coreideas"],
        ["coreideas"],
        None,
        None,
    )


# --------------------------------------------------------------------------- #
# The settle: an end of this run
# --------------------------------------------------------------------------- #


def _settle(client, run_start: Any, kind: link_tlp.Kind) -> lc.SettleResult:
    return lc.settle_kinds(client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=[kind])


@pytest.mark.parametrize(
    "kind, by",
    [(K3, "list"), (K3, "claim"), (K3, "folded claim"), (K4, "list"), (K4, "claim"), (K10, "claim"), (K11, "claim")],
    ids=lambda x: IDS[KINDS.index(x)] if isinstance(x, tuple) else x,
)
def test_the_settle_links_a_pair_whose_end_this_run_created(client, raw_driver, folded, kind, by):
    """The start node came in an earlier run and this run does not touch it: it is found by what it names."""
    key = "fuzz-m0" if by == "folded claim" else END_KEY[kind]
    world = World()
    n1 = world.add(kind[1], "n1", "fuzz-start")
    if by == "list":
        n1.props = {LISTS[kind]: [key.title() if kind == K3 else key]}
        n1.edges = [Edge(MITRE, records=[record("21", "white", ["mitre_attck:X1"])])]
    else:
        named = "fuzz-old" if by == "folded claim" else key
        n1.edges = [Edge("coreideas", facts=[_claim(kind, named, "white", "coreideas:c1")])]
    world.add(kind[1], "n2", "fuzz-other").edges = [
        Edge("coreideas", facts=[_claim(kind, "another", "white", "coreideas:c2")])
    ]
    build(raw_driver, world)
    compile_(client, kind)
    assert own(raw_driver, kind) == {}
    run_start = lc.read_run_start(client)
    ends = World()
    _end(ends, kind, "e1", key)
    build(raw_driver, ends)
    assert _settle(client, run_start, kind).ok and own(raw_driver, kind) == {}, "not touched, so not visited"
    _cypher(raw_driver, f"MATCH (e:{kind[2]}:{LABEL} {{uuid: 'e1'}}) SET e.first_imported_at = datetime()")
    result = _settle(client, run_start, kind)
    assert result.ok and result.visited == 1 and set(own(raw_driver, kind)) == {PAIR}


# --------------------------------------------------------------------------- #
# The count of the claims
# --------------------------------------------------------------------------- #


def test_the_claims_with_and_without_their_link_are_counted(client, raw_driver, folded):
    """Every predicate a package can state; a fact that is no claim is not counted, whatever its source, and a link a claim only shares with
    ATT&CK's list counts too."""
    world = World()
    actor = world.add("ThreatActor", "a1", "fuzz-actor", props={"uses_malware": ["fuzz-m1"]})
    actor.edges = [
        Edge(MITRE, records=[record("21", "white", ["mitre_attck:G1"])]),
        Edge(
            "coreideas",
            facts=[
                _claim(K3, "fuzz-m1", "white", "coreideas:c1"),
                _claim(K3, "fuzz-old", "amber", "coreideas:c2"),  # folded into fuzz-m0
                _claim(K3, "fuzz-none", "white", "coreideas:c3"),
                _claim(K4, "S9301", "white", "coreideas:c4"),
                _claim(K4, "S9999", "white", "coreideas:c5"),
                _claim(K10, "CVE-2026-7001", "white", "coreideas:c6"),
                _claim(link_kinds.K13, "T9999", "white", "coreideas:c7"),
                # a technique tag on the package's own attribute: a fact of its source, but no claim
                fact("EMPLOYS_TECHNIQUE", "Technique", "T8887", "coreideas", "white", "52", [], q="F"),
            ],
        ),
        Edge("misp", facts=[fact("EMPLOYS_TECHNIQUE", "Technique", "T8888", "misp", "white", "9", [], q="F")]),
    ]
    malware = world.add("Malware", "m1", "fuzz-m1")
    malware.edges = [
        Edge("misp_galaxy", facts=[_claim(K11, "CVE-2026-7999", "white", "misp_galaxy:c8", "misp_galaxy")])
    ]
    world.add("Malware", "m0", "fuzz-m0")
    _end(world, K4, "t1", "S9301")
    _end(world, K10, "c1", "CVE-2026-7001")
    build(raw_driver, world)
    found = link_kinds.read_curated_claims(client, 20)
    assert (found["claims"], found["linked"]) == (8, 0), "nothing is compiled yet"
    for kind in (*KINDS, link_kinds.K13):
        compile_(client, kind)
    found = link_kinds.read_curated_claims(client, 20)
    assert (found["claims"], found["linked"]) == (8, 4)
    assert sorted(found["ends"]) == [
        ("CVE", "CVE-2026-7999"),
        ("Malware", "fuzz-none"),
        ("Technique", "T9999"),
        ("Tool", "S9999"),
    ]
    assert len(link_kinds.read_curated_claims(client, 1)["ends"]) == 1, "the sample is over every predicate"


def test_an_end_only_a_restricted_claim_names_is_counted_not_named(client, raw_driver, folded):
    """The ends reach a log line (2026-12-27). An end is named when an open claim names it, whatever else does; a level
    nobody knows gates as amber. A restricted claim with its link is not among the withheld ones."""
    world = World()
    world.add("ThreatActor", "a1", "fuzz-actor").edges = [
        Edge(
            "coreideas",
            facts=[
                _claim(K10, "CVE-2026-7001", "amber", "coreideas:c1"),  # has its link
                _claim(K10, "CVE-2026-7002", "amber", "coreideas:c2"),
                _claim(K10, "CVE-2026-7003", "red", "coreideas:c3"),
                _claim(K10, "CVE-2026-7004", "no-such-level", "coreideas:c4"),
                _claim(K10, "CVE-2026-7005", "amber", "coreideas:c5"),
                _claim(K10, "CVE-2026-7005", "green", "coreideas:c6"),
                _claim(K10, "CVE-2026-7006", "clear", "coreideas:c7"),
            ],
        )
    ]
    _end(world, K10, "c1", "CVE-2026-7001")
    build(raw_driver, world)
    compile_(client, K10)
    found = link_kinds.read_curated_claims(client, 20)
    assert (found["claims"], found["linked"], found["withheld"]) == (7, 1, 4)
    assert sorted(found["ends"]) == [("CVE", "CVE-2026-7005"), ("CVE", "CVE-2026-7006")]


# --------------------------------------------------------------------------- #
# From the MISP attribute to the link
# --------------------------------------------------------------------------- #

CLAIMS = [
    {"p": "uses_malware", "o": "fuzz-m1", "id": "c1"},
    {"p": "uses_tool", "o": "S9301", "id": "c2"},
    {"p": "exploits", "o": "CVE-2026-7001", "id": "c3"},
]


def _sync(client) -> rm.MISPToNeo4jSync:
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    sync.neo4j = client
    sync._run_start = sync._read_run_start()
    return sync


def _attribute(value: str, claims: List[Dict[str, str]], level: str = "white") -> Dict[str, Any]:
    return {
        "type": "threat-actor",
        "value": value,
        "uuid": "88888888-8888-4888-8888-000000000001",
        "id": "1",
        "category": "Attribution",
        "comment": CURATED_CLAIMS_PREFIX + json.dumps({"c": claims}, sort_keys=True),
        "Tag": [{"name": "source:CoreIdeas-Curated"}, {"name": f"tlp:{level}"}],
    }


def _read(sync, attribute: Dict[str, Any]) -> None:
    item = sync.parse_attribute(attribute, {"id": "178", "info": "EdgeGuard-package", "Tag": []})
    assert item is not None
    sync.sync_to_neo4j([item])


def test_a_claim_from_its_attribute_to_its_link(client, raw_driver, monkeypatch, caplog):
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    tag = next(k for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == "coreideas")
    world = World()
    world.add("ThreatActor", "a1", "turla", props={"uses_malware": ["fuzz-m1"]}).edges = [
        Edge(MITRE, records=[record("21", "white", ["mitre_attck:G1"])])
    ]
    world.add("Malware", "m1", "fuzz-m1")
    _end(world, K4, "t1", "S9301")
    build(raw_driver, world)
    _cypher(raw_driver, f"CREATE (:Source:{LABEL} {{source_id: 'coreideas'}})")
    kinds = (K3, K4, K10)

    def run(claims: List[Dict[str, str]]) -> Dict[link_tlp.Kind, Dict[Any, Dict[str, Any]]]:
        sync = _sync(client)
        attribute = _attribute("turla", claims)
        attribute["Tag"][0]["name"] = f"source:{tag}"
        _read(sync, attribute)
        for kind in kinds:
            assert _settle(client, sync._run_start, kind).ok
        sync.stats["curated_claims_read"] = len(claims)
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._count_curated_claims()
        run.stats = (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"])
        return {kind: own(raw_driver, kind) for kind in kinds}

    links = run(CLAIMS)
    assert set(links[K3]) == {("a1", "m1")} and set(links[K4]) == {("a1", "t1")} and links[K10] == {}
    both = links[K3][("a1", "m1")]
    assert (both["match_type"], both["confidence_score"]) == ("mitre_explicit", 0.95), "ATT&CK's label is the stronger"
    assert list(both["sources"]) == ["coreideas", "mitre_attck"]
    assert "coreideas:c1" in both["source_refs"]
    assert (links[K4][("a1", "t1")]["match_type"], links[K4][("a1", "t1")]["confidence_score"]) == (
        "coreideas_curated",
        0.85,
    )
    assert run.stats == (2, 1)
    assert "[CURATED] 2 of 3 curated claim(s) have their link; 1 do not" in caplog.text
    assert "CVE 'CVE-2026-7001'" in caplog.text

    # The CVE comes later: the next run links it. The other claims are withdrawn: the tool's link goes, ATT&CK's stays.
    cve = World()
    _end(cve, K10, "c1", "CVE-2026-7001")
    build(raw_driver, cve)
    links = run(CLAIMS[2:])
    assert set(links[K10]) == {("a1", "c1")} and links[K4] == {}
    assert list(links[K3][("a1", "m1")]["sources"]) == ["mitre_attck"]
    assert run.stats == (1, 0)


# --------------------------------------------------------------------------- #
# A claim after its package or its nodes changed (2026-12-24)
# --------------------------------------------------------------------------- #

CURATED_TAG = next(tag for tag, source in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if source == "coreideas")
MALWARE_CLAIM = {"p": "uses_malware", "o": "fuzz-m1", "id": "c1"}
CVE_CLAIM = {"p": "exploits", "o": "CVE-2026-7001", "id": "c2"}


@pytest.fixture
def package(client, raw_driver, monkeypatch):
    """A graph with a malware and a CVE the claims name, and ``read(value, claims, level, ...)``: one sync run that
    reads the package attribute *value* and settles. It returns the run's stats."""
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)
    world = World()
    world.add("Malware", "m1", "fuzz-m1")
    _end(world, K10, "c1", "CVE-2026-7001")
    build(raw_driver, world)
    _cypher(raw_driver, f"CREATE (:Source:{LABEL} {{source_id: 'coreideas'}})")

    def read(
        value: str, claims: List[Dict[str, str]], level: str = "white", type_: str = "threat-actor", **fields: str
    ) -> Dict[str, Any]:
        sync = _sync(client)
        attribute = {**_attribute(value, claims, level), "type": type_, **fields}
        attribute["Tag"][0]["name"] = f"source:{CURATED_TAG}"
        _read(sync, attribute)
        for kind in KINDS:
            assert _settle(client, sync._run_start, kind).ok
        sync._count_curated_claims()
        return sync.stats

    return read


def _add(raw_driver, label: str, uuid: str, name: str, **props: Any) -> None:
    world = World()
    ref = [f"alienvault_otx:{uuid:0<24}"]
    props = {"edgeguard_managed": True, **props}
    world.add(label, uuid, name, props=props).edges = [Edge(OTX, records=[record("60", "white", ref)])]
    build(raw_driver, world)


def _same_after_a_build(client, raw_driver, *kinds: link_tlp.Kind) -> Dict[link_tlp.Kind, Dict[Any, Dict[str, Any]]]:
    """The links of *kinds*, which a build leaves as they are."""
    settled = {kind: own(raw_driver, kind) for kind in kinds}
    for kind in kinds:
        assert compile_(client, kind).stats["written"] == 0, kind
    return settled


@pytest.mark.parametrize("ref", [True, False], ids=["with a record id", "without"])
@pytest.mark.parametrize("first, second", [("white", "amber"), ("amber", "white")])
def test_a_package_imported_again_replaces_its_claims(client, raw_driver, package, ref, first, second):
    """The importer gives an entity's attribute the same uuid at every import, so the second level replaces the first."""
    _add(raw_driver, "ThreatActor", "a1", "turla")
    claims = [c if ref else {k: v for k, v in c.items() if k != "id"} for c in (MALWARE_CLAIM, CVE_CLAIM)]
    package("turla", claims, first)
    package("turla", claims[1:], second)
    links = _same_after_a_build(client, raw_driver, K3, K10)
    assert links[K3] == {}, "a claim the package dropped"
    assert links[K10][("a1", "c1")].get("tlp") == (None if second == "white" else "amber")


@pytest.mark.parametrize("label, kind", [("ThreatActor", K10), ("Malware", K11)], ids=["actor", "malware"])
def test_a_claim_follows_its_subject_through_a_merge(client, raw_driver, package, label, kind):
    """The attribute goes on naming the merged node: a tightened or withdrawn claim still reaches the graph, and the
    count holds each claim once."""
    if label == "ThreatActor":
        old, aliases, type_, merge = "snake", [], "threat-actor", enrichment_jobs.merge_alias_duplicate_actors
        _add(raw_driver, label, "n1", "turla")
    else:
        old, aliases = "famone", ["famone - s9331"]
        type_, merge = "malware-type", enrichment_jobs.merge_malware_attack_twins
        _add(raw_driver, label, "n1", "fam one", mitre_id="S9331", source=["mitre_attck"])
    _add(raw_driver, label, "n2", old, source=["alienvault_otx"], aliases=aliases)
    package(old, [CVE_CLAIM], "white", type_)
    assert set(own(raw_driver, kind)) == {("n2", "c1")}
    assert merge(client)["merged"] == 1
    assert set(own(raw_driver, kind)) == {("n1", "c1")}

    stats = package(old, [CVE_CLAIM], "amber", type_)
    link = _same_after_a_build(client, raw_driver, kind)[kind][("n1", "c1")]
    assert (link["tlp"], link["restricted_refs"]) == ("amber", ["amber|coreideas:c2"])
    assert (stats["curated_claims_attached"], stats["curated_claims_unattached"]) == (1, 0)

    package(old, [{**CVE_CLAIM, "o": "CVE-2026-7999"}], "amber", type_)
    assert _same_after_a_build(client, raw_driver, kind)[kind] == {}, "the claim was withdrawn"


def test_a_name_two_merged_nodes_hold_is_no_subject(client, raw_driver, package):
    for uuid, name in (("a1", "turla"), ("a2", "gamma")):
        _add(raw_driver, "ThreatActor", uuid, name, merged_from=["snake"])
    stats = package("snake", [CVE_CLAIM])
    assert own(raw_driver, K10) == {} and stats["curated_claims_subject_missing"] == 1


def test_an_edited_subject_leaves_no_claim_behind(client, raw_driver, package):
    """MISP keeps the uuid of an attribute whose value is edited. The link of the first subject goes, also when the
    second one is not in the graph, and a claim of another attribute on it stays."""
    _add(raw_driver, "ThreatActor", "a1", "turla")
    _add(raw_driver, "ThreatActor", "a2", "gamma")
    package("turla", [MALWARE_CLAIM], uuid="99999999-8888-4888-8888-000000000009")
    package("turla", [CVE_CLAIM])
    package("gamma", [CVE_CLAIM], "amber")
    links = _same_after_a_build(client, raw_driver, K10)[K10]
    assert set(links) == {("a2", "c1")} and links[("a2", "c1")]["tlp"] == "amber"
    package("nobody", [CVE_CLAIM], "amber")
    assert _same_after_a_build(client, raw_driver, K10)[K10] == {}
    links = _same_after_a_build(client, raw_driver, K3)[K3]
    assert set(links) == {("a1", "m1")} and links[("a1", "m1")].get("tlp") is None, "the other attribute's claim"


def test_a_claimed_malware_through_a_twin_merge(client, raw_driver, package):
    """A claim on the twin moves to the ATT&CK node with the merge. The twin's base name finds that node as well, until
    a feed writes a node of that very name: the claim then names that one, and no claim links to both."""
    _add(raw_driver, "ThreatActor", "a1", "turla")
    _add(raw_driver, "Malware", "mitre", "fam one", mitre_id="S9331", source=["mitre_attck"])
    _add(raw_driver, "Malware", "twin", "famone - s9331", source=["alienvault_otx"])
    claims = [{**MALWARE_CLAIM, "o": "famone - s9331"}, {**MALWARE_CLAIM, "o": "famone", "id": "c3"}]
    package("turla", claims)
    assert set(own(raw_driver, K3)) == {("a1", "twin")}
    assert enrichment_jobs.merge_malware_attack_twins(client)["merged"] == 1
    package("turla", claims)
    links = _same_after_a_build(client, raw_driver, K3)[K3]
    assert set(links) == {("a1", "mitre")}
    assert links[("a1", "mitre")]["source_refs"] == ["coreideas:c1", "coreideas:c3"]

    _add(raw_driver, "Malware", "live", "famone", source=["alienvault_otx"])
    stats = package("turla", claims)
    links = _same_after_a_build(client, raw_driver, K3)[K3]
    assert {pair[1]: link["source_refs"] for pair, link in links.items()} == {
        "mitre": ["coreideas:c1"],
        "live": ["coreideas:c3"],
    }
    assert (stats["curated_claims_attached"], stats["curated_claims_unattached"]) == (2, 0)
