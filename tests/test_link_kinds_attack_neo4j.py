"""The compiled kinds of ATT&CK's own records on a real Neo4j (2026-12-23, slice S3): K1 ``IN_TACTIC`` (generator g1),
K2 ``SUBTECHNIQUE_OF`` (g1b) and K16 ``IMPLEMENTS_TECHNIQUE`` from a Tool (g10).

* the golden cases of the three kinds at compile level;
* conformance: the generators equal their Python models (``link_kinds_model``) on a seeded fixture, the compile stores
  the debug entry's derive, a second compile writes nothing, and the batch plan has no scan it must not have;
* one pair of each kind under every form of the node's records: open, amber, both, closed, an entry the compiler
  cannot read, no ATT&CK record, a partner's link;
* what each kind matches by: phase, case and domain (K1), the parent's id and domain (K2), revoked ids (K16);
* the settle finds the pairs of an end node the run created;
* an unreadable revoked-id map: nothing is written or deleted by the build, and the settle closes the visited links.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import logging
import random
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import MITRE, OTX, Edge, World, record  # noqa: E402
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

K1, K2, K16 = KINDS = (link_kinds.K1, link_kinds.K2, link_kinds.K16)
IDS = ["K1", "K2", "K16"]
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


def _technique(world: World, uuid: str, mitre_id: str, *edges: Edge, **props: Any) -> None:
    world.add("Technique", uuid, mitre_id, edges=list(edges), props={"mitre_id": mitre_id, **props})


def _tactic(world: World, uuid: str, mitre_id: str, **props: Any) -> None:
    world.add("Tactic", uuid, mitre_id, props={"mitre_id": mitre_id, **props})


def _tool(world: World, uuid: str, mitre_id: str, *edges: Edge, **props: Any) -> None:
    world.add("Tool", uuid, mitre_id, edges=list(edges), props={"mitre_id": mitre_id, **props})


def _start(world: World, kind: link_tlp.Kind, *edges: Edge, **props: Any) -> None:
    """The start node ``n1`` of the pair."""
    if kind == K1:
        _technique(world, "n1", "T9001", *edges, **{"tactic_phases": ["fuzz-impact"], **props})
    elif kind == K2:
        _technique(world, "n1", "T9201.001", *edges, **props)
    else:
        _tool(world, "n1", "S9001", *edges, **{"uses_techniques": ["T9301"], **props})


def _end(world: World, kind: link_tlp.Kind, **props: Any) -> None:
    """The end node ``e1`` of the pair."""
    if kind == K1:
        _tactic(world, "e1", "TA9001", **{"shortname": "fuzz-impact", **props})
    else:
        _technique(world, "e1", "T9201" if kind == K2 else "T9301", **props)


def pair_world(kind: link_tlp.Kind, *edges: Edge) -> World:
    world = World()
    _start(world, kind, *edges)
    _end(world, kind)
    return world


def mitre(*records: Dict[str, Any], **kw: Any) -> Edge:
    return Edge(MITRE, records=list(records), **kw)


# --------------------------------------------------------------------------- #
# The golden cases
# --------------------------------------------------------------------------- #

GOLDEN: Dict[str, Any] = {
    "GC-H6 -3 (g1)": (K1, [record("21", "white")]),
    "GC-K2 open (g1b)": (K2, [record("21", "white")]),
    "GC-K2 amber (g1b)": (K2, [record("21", "amber")]),
    "GC-OB-retag -30 (g10, Tool)": (K16, [record("21", "amber", ["mitre_attck:X1"])]),
}


def test_every_golden_case_of_the_three_kinds_has_a_fixture():
    assert {cid for cid, c in CASES.items() if tuple(c["kind"]) in KINDS} == set(GOLDEN)


@pytest.mark.parametrize("case_id", sorted(GOLDEN))
def test_the_golden_case_at_compile_level(client, raw_driver, case_id):
    case, (kind, records) = CASES[case_id], GOLDEN[case_id]
    build(raw_driver, pair_world(kind, mitre(*records)))
    (generator,) = lc.get_kind(kind).generators
    # No record states a Tool's technique by a tag, so the case's tag fact has no generator: ATT&CK's half alone.
    stated = [a for a in case["assertions"] if a["g"] == generator.gid]
    expected = dict(case["expected"])
    if len(stated) < len(case["assertions"]):
        assert kind == K16 and expected["restricted_refs"] == ["amber|misp", "amber|mitre_attck:X1"]
        expected.update(restricted_refs=["amber|mitre_attck:X1"], restricted_event_ids=["21"])
    rows = debug(client, kind)
    assert set(rows) == {PAIR} and mdl.bag(rows[PAIR]["assertions"]) == mdl.bag(stated)
    assert compile_(client, kind).stats["written"] == 1
    assert_fields(own(raw_driver, kind)[PAIR], expected, case_id)


# --------------------------------------------------------------------------- #
# Conformance on a seeded fixture
# --------------------------------------------------------------------------- #


def _records(rng: random.Random) -> List[Edge]:
    """A node's item edges: mostly ATT&CK's, of any level and form; some nodes have none."""
    lvls = ["white", "clear", "green", "amber", "amber+strict", "red"]
    edges: List[Edge] = []
    if rng.random() < 0.85:
        records = [
            record(
                str(rng.randint(20, 40)),
                rng.choice(lvls),
                [f"mitre_attck:X{rng.randint(1, 3)}"] if rng.random() < 0.7 else [],
                **({"x": True} if rng.random() < 0.15 else {}),
            )
            for _ in range(rng.randint(1, 3))
        ]
        edges.append(mitre(*records, corrupt=["{not an entry"] if rng.random() < 0.15 else []))
    if rng.random() < 0.3:
        edges.append(Edge(OTX, records=[record("50", "white")]))
    return edges


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    phases = ["fuzz-impact", "fuzz-discovery", "Fuzz-Execution"]
    domains = ["enterprise", "enterprise", "ics", None]
    for i, phase in enumerate([*phases, *phases, None]):
        _tactic(world, f"ta{i}", f"TA90{i:02d}", shortname=phase, attack_domain="ics" if i % 2 else "enterprise")
    parents = [f"T92{i:02d}" for i in range(6)]
    flat = [f"T93{i:02d}" for i in range(8)]
    ids = [*parents[:5], *flat, "T1059.001", *(f"{p}.{j:03d}" for p in parents for j in (1, 2))]
    for i, mitre_id in enumerate(ids):
        named = [p.upper() if rng.random() < 0.2 else p for p in rng.sample(phases, rng.randint(0, 2))]
        _technique(world, f"t{i}", mitre_id, *_records(rng), tactic_phases=named, attack_domain=rng.choice(domains))
    for i in range(12):
        uses = rng.sample([*flat, *REVOKED, "T1059.001", "T9999"], rng.randint(0, 5))
        _tool(world, f"s{i}", f"S90{i:02d}", *_records(rng), uses_techniques=uses)
    return world


MODELS: Dict[link_tlp.Kind, Callable[[World, mdl.Levels], Mapping[mdl.Pair, List[Dict[str, Any]]]]] = {
    K1: mdl.k1,
    K2: mdl.k2,
    K16: lambda world, lv: mdl.k16(world, lv, REVOKED),
}


@pytest.fixture
def conformance_world(client, raw_driver):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generator_equals_its_python_model(client, raw_driver, conformance_world, kind):
    model = MODELS[kind](conformance_world, levels(client))
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 5
    for pair in want:
        assert got[pair] == want[pair], pair
    assert len({x[4] for xs in want.values() for x in xs}) >= 4, "several levels"
    assert any(x[8] for xs in want.values() for x in xs) is (kind == K16), "cited ids where an id is translated"
    compile_(client, kind)
    stored = own(raw_driver, kind)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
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
# One pair under every form of the node's records
# --------------------------------------------------------------------------- #

X1, X2 = "mitre_attck:X1", "mitre_attck:X2"


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
class TestRecords:
    def _link(self, client, driver, kind, *edges: Edge) -> Optional[Dict[str, Any]]:
        build(driver, pair_world(kind, *edges))
        compile_(client, kind)
        return own(driver, kind).get(PAIR)

    def test_an_open_record_gives_an_open_link(self, client, raw_driver, kind):
        link = self._link(client, raw_driver, kind, mitre(record("21", "green", [X1])))
        assert link["sources"] == [MITRE] and link["source_refs"] == [X1] and link["misp_event_ids"] == ["21"]
        assert link.get("restricted_refs") is None and link["attribute_tlp"] == "green"

    def test_an_amber_record_gives_a_restricted_link(self, client, raw_driver, kind):
        link = self._link(client, raw_driver, kind, mitre(record("21", "amber", [X1])))
        assert link["sources"] == [] and link["source_refs"] == [] and link["misp_event_ids"] == []
        assert link["tlp"] == "amber" and link["restricted_refs"] == [f"amber|{X1}"]

    def test_an_open_and_an_amber_record_give_an_open_link_that_names_the_open_one(self, client, raw_driver, kind):
        records = record("21", "white", [X1]), record("22", "amber", [X2])
        link = self._link(client, raw_driver, kind, mitre(*records))
        assert link["source_refs"] == [X1] and link["misp_event_ids"] == ["21"] and link.get("tlp") is None
        assert link["restricted_refs"] == [f"amber|{X2}"] and link["restricted_event_ids"] == ["22"]

    def test_a_closed_record_gives_an_amber_link(self, client, raw_driver, kind):
        link = self._link(client, raw_driver, kind, mitre(record("21", "white", [X1], x=True)))
        assert link["tlp"] == "amber" and link["source_refs"] == []

    def test_an_entry_that_cannot_be_read_closes_the_link(self, client, raw_driver, kind):
        """It may have been a restricted record of the same ref."""
        link = self._link(client, raw_driver, kind, mitre(record("21", "white", [X1]), corrupt=["{not an entry"]))
        assert link["tlp"] == "red" and link["source_refs"] == [] and link["sources"] == []

    def test_a_node_without_an_attack_record_states_nothing(self, client, raw_driver, kind):
        assert self._link(client, raw_driver, kind, Edge(OTX, records=[record("50", "white")])) is None

    def test_a_partner_link_keeps_the_pair(self, client, raw_driver, kind):
        rel, start, end = kind
        build(raw_driver, pair_world(kind, mitre(record("21", "white", [X1]))))
        _cypher(
            raw_driver,
            f"MATCH (n:{start}:{LABEL} {{uuid: 'n1'}}), (e:{end}:{LABEL} {{uuid: 'e1'}}) "
            f"CREATE (n)-[:{rel} {{source: 'partner', note: 'kept as written'}}]->(e)",
        )
        compile_(client, kind)
        rows = _cypher(raw_driver, f"MATCH (:{start}:{LABEL})-[r:{rel}]->(:{end}:{LABEL}) RETURN properties(r) AS p")
        assert [r["p"] for r in rows] == [{"source": "partner", "note": "kept as written"}]

    def test_a_withdrawn_attack_record_takes_its_link(self, client, raw_driver, kind):
        assert self._link(client, raw_driver, kind, mitre(record("21", "white", [X1])))
        _cypher(raw_driver, f"MATCH (:{kind[1]}:{LABEL} {{uuid: 'n1'}})-[r:SOURCED_FROM]->() DELETE r")
        assert compile_(client, kind).stats["deleted"] == 1 and own(raw_driver, kind) == {}


# --------------------------------------------------------------------------- #
# What each kind matches by
# --------------------------------------------------------------------------- #


def _pairs(client, driver, kind: link_tlp.Kind, world: World) -> set:
    build(driver, world)
    compile_(client, kind)
    return set(own(driver, kind))


def test_k1_matches_a_phase_in_any_case_within_one_domain(client, raw_driver):
    world, edge = World(), lambda: mitre(record("21", "white"))
    _technique(world, "ent", "T9001", edge(), tactic_phases=["Fuzz-Impact", "fuzz-unknown"], attack_domain="enterprise")
    _technique(world, "none", "T9002", edge(), tactic_phases=["fuzz-impact"])
    _technique(world, "ics", "T9003", edge(), tactic_phases=["fuzz-impact"], attack_domain="ics")
    _technique(world, "bare", "T9004", edge(), tactic_phases=[])
    _tactic(world, "ta-ent", "TA9001", shortname="fuzz-impact", attack_domain="enterprise")
    _tactic(world, "ta-ics", "TA9002", shortname="FUZZ-IMPACT", attack_domain="ics")
    _tactic(world, "ta-bare", "TA9003")
    assert _pairs(client, raw_driver, K1, world) == {("ent", "ta-ent"), ("none", "ta-ent"), ("ics", "ta-ics")}


def test_k2_links_a_sub_technique_to_its_own_parent_within_one_domain(client, raw_driver):
    world, edge = World(), lambda: mitre(record("21", "white"))
    for uuid, mitre_id, props in (
        ("p", "T9201", {}),
        ("p-ics", "T9202", {"attack_domain": "ics"}),
        ("longer", "T92011", {}),
        ("sub", "T9201.001", {"attack_domain": "enterprise"}),
        ("other-domain", "T9202.001", {"attack_domain": "enterprise"}),
        ("orphan", "T9203.001", {}),
        ("replacement", "T1059.001", {}),
        ("revoked", "T1086", {}),
    ):
        _technique(world, uuid, mitre_id, edge(), **props)
    assert _pairs(client, raw_driver, K2, world) == {("sub", "p")}


def test_k16_reads_a_revoked_id_as_its_successor_and_says_which_it_was(client, raw_driver):
    world, edge = World(), lambda: mitre(record("21", "white"))
    _technique(world, "new", "T1059.001")
    _technique(world, "other", "T9301")
    _tool(world, "by-old", "S9001", edge(), uses_techniques=["T1086", "T9999"])
    _tool(world, "by-both", "S9002", edge(), uses_techniques=["T1059.001", "T1086"])
    _tool(world, "by-new", "S9003", edge(), uses_techniques=["T1059.001", "T9301"])
    assert _pairs(client, raw_driver, K16, world) == {
        ("by-old", "new"),
        ("by-both", "new"),
        ("by-new", "new"),
        ("by-new", "other"),
    }
    stored = own(raw_driver, K16)
    cited = {pair[0]: link.get("cited_ids") for pair, link in stored.items() if pair[1] == "new"}
    assert cited == {"by-old": ["T1086"], "by-both": ["T1086"], "by-new": None}


# --------------------------------------------------------------------------- #
# The settle: an end node of this run, and an unreadable map
# --------------------------------------------------------------------------- #


def _settle(client, run_start: Any, kind: link_tlp.Kind) -> lc.SettleResult:
    return lc.settle_kinds(client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=[kind])


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_settle_links_a_pair_whose_end_this_run_created(client, raw_driver, kind):
    """The start node came in an earlier run and this run does not touch it."""
    world = World()
    _start(world, kind, mitre(record("21", "white", [X1])))
    build(raw_driver, world)
    compile_(client, kind)
    assert own(raw_driver, kind) == {}
    run_start = lc.read_run_start(client)
    ends = World()
    _end(ends, kind)
    build(raw_driver, ends)
    assert _settle(client, run_start, kind).ok and own(raw_driver, kind) == {}, "not touched, so not visited"
    _cypher(raw_driver, f"MATCH (e:{kind[2]}:{LABEL} {{uuid: 'e1'}}) SET e.first_imported_at = datetime()")
    result = _settle(client, run_start, kind)
    assert result.ok and result.visited == 1 and set(own(raw_driver, kind)) == {PAIR}


def test_another_source_s_attribute_moves_no_technique_and_no_tactic(client, raw_driver):
    """An attribute without ATT&CK's source tag names the same technique and tactic, with no domain tag (read as
    Enterprise) and another short name. It is a record of the nodes, and says nothing of where ATT&CK puts them."""
    world = World()
    _technique(
        world, "n1", "T9001", mitre(record("21", "white", [X1])), tactic_phases=["fuzz-impact"], attack_domain="ics"
    )
    _tactic(world, "e1", "TA9001", shortname="fuzz-impact", attack_domain="ics")
    _tactic(world, "e2", "TA9002", shortname="fuzz-impact", attack_domain="enterprise")
    build(raw_driver, world)
    compile_(client, K1)
    before = own(raw_driver, K1)
    assert set(before) == {PAIR}
    _cypher(raw_driver, f"MERGE (:Source:{LABEL} {{source_id: 'misp'}})")

    run_start = lc.read_run_start(client)
    common = {"tag": "misp", "attack_domain": "enterprise", "tlp": "white", "misp_event_id": "77"}
    technique = {**common, "mitre_id": "T9001", "name": "Fuzz", "tactic_phases": [], "misp_attribute_id": "a-77"}
    tactic = {**common, "mitre_id": "TA9001", "name": "Fuzz", "shortname": "other", "misp_attribute_id": "a-78"}
    assert client.merge_technique(technique, source_id="misp") and client.merge_tactic(tactic, source_id="misp")
    (n1,) = _cypher(raw_driver, f"MATCH (n:Technique:{LABEL} {{uuid: 'n1'}}) RETURN n.attack_domain AS domain")
    (e1,) = _cypher(
        raw_driver, f"MATCH (e:Tactic:{LABEL} {{uuid: 'e1'}}) RETURN e.attack_domain AS domain, e.shortname AS short"
    )
    assert n1 == {"domain": "ics"} and e1 == {"domain": "ics", "short": "fuzz-impact"}
    assert len(_cypher(raw_driver, f"MATCH (:{LABEL})-[r:SOURCED_FROM]->(:Source {{source_id: 'misp'}}) RETURN r")) == 2
    settled = _settle(client, run_start, K1)
    assert settled.ok and settled.visited == 1, "the technique is visited"
    assert set(own(raw_driver, K1)) == {PAIR} and fields(own(raw_driver, K1)[PAIR]) == fields(before[PAIR])

    # ATT&CK itself moves them: its record replaces the values.
    moved = {**technique, "tag": "mitre_attck", "tactic_phases": ["fuzz-impact"]}
    assert client.merge_technique(moved, source_id="mitre_attck")
    compile_(client, K1)
    assert set(own(raw_driver, K1)) == {("n1", "e2")}


def test_the_settle_links_a_tool_that_names_a_new_technique_by_a_revoked_id(client, raw_driver):
    world = World()
    _tool(world, "n1", "S9001", mitre(record("21", "white")), uses_techniques=["T1086"])
    build(raw_driver, world)
    run_start = lc.read_run_start(client)
    ends = World()
    _technique(ends, "e1", "T1059.001")
    build(raw_driver, ends)
    _cypher(raw_driver, f"MATCH (e:Technique:{LABEL} {{uuid: 'e1'}}) SET e.first_imported_at = datetime()")
    assert _settle(client, run_start, K16).ok
    assert own(raw_driver, K16)[PAIR]["cited_ids"] == ["T1086"]


@pytest.fixture
def unreadable_map(monkeypatch):
    broken = attack_revoked.RevokedAttackIds(path="reference/attack_revoked_ids.json", problem="file not found")
    return lambda: monkeypatch.setattr(link_kinds, "load_revoked_ids", lambda: broken)


def _k16_two_links(client, driver) -> Dict[Any, Dict[str, Any]]:
    """Two tools and their links, one resting on a revoked id."""
    world = World()
    _technique(world, "e1", "T1059.001")
    _tool(world, "n1", "S9001", mitre(record("21", "white", [X1])), uses_techniques=["T1086"])
    _tool(world, "n2", "S9002", mitre(record("22", "white", [X2])), uses_techniques=["T1059.001"])
    build(driver, world)
    compile_(client, K16)
    stored = own(driver, K16)
    assert set(stored) == {("n1", "e1"), ("n2", "e1")}
    return stored


def test_an_unreadable_map_fails_the_build_s_step_and_changes_no_link(client, raw_driver, unreadable_map, caplog):
    before = _k16_two_links(client, raw_driver)
    unreadable_map()
    with caplog.at_level(logging.ERROR):
        result = lc.compile_kind(client, K16, params(client))
    assert not result.ok and result.failed == ["plan"]
    assert any("[ATTACK-REVOKED-MAP]" in r.getMessage() for r in caplog.records)
    assert own(raw_driver, K16) == before, "nothing written, closed or deleted"


def test_an_unreadable_map_closes_the_links_the_settle_visits_and_deletes_none(client, raw_driver, unreadable_map):
    before = _k16_two_links(client, raw_driver)
    unreadable_map()
    run_start = lc.read_run_start(client)
    _cypher(raw_driver, f"MATCH (:Tool:{LABEL} {{uuid: 'n1'}})-[r:SOURCED_FROM]->() SET r.updated_at = datetime()")
    assert not _settle(client, run_start, K16).ok
    after = own(raw_driver, K16)
    assert set(after) == set(before) and after[("n2", "e1")] == before[("n2", "e1")]
    assert fields(after[PAIR]) == fields({**before[PAIR], **link_tlp.closed_form(before[PAIR])})
    assert after[PAIR]["source_refs"] == [] and link_tlp.TLP_RANK[after[PAIR]["tlp"]] > 1, "closed"
