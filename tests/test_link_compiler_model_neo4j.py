"""The model test of the compiled kinds on a real Neo4j (2026-12-19, build spec slice S2c: S2-T5, graft 7; adapted from
the prototype's ``design/proto/model_test.py``).

Each scenario draws a random world of three compiled kinds, by name (``KINDS``: K5 ``ATTRIBUTED_TO``
Malware->ThreatActor, K6 ``INDICATES`` Indicator->Malware, K7 ``INDICATES`` Indicator->CVE): items with OTX, ThreatFox
and MISP record entries (refs, pulse pairs, pulse families, several-actor marks, ``mf``, an ``x`` of any value: one
present and not ``false`` reads as closed, 2026-12-20) and tag facts, records and facts not of the entry form on some
edges (2026-12-20: ``CORRUPT``; 2026-12-21: ``CORRUPT_FACTS``; planted and removed by the history too; such an entry
keeps red every key its edge's other entries state, owner decision, so some indicators get two or
three OTX records without a ref stating the same keys, half of them beside a planted entry, and two ThreatFox records
that may share an id), OTX report
nodes at every level with their report links, and a ref without a report node. It writes the world, builds it once, then
runs a random history. Every step is a sync (records re-tagged or re-referenced, entries added or dropped, facts
changed, report levels and report links changed, reports deleted and written back; the changed item edges stamped
``updated_at``, and a node that lost its edge to a feed stamped ``sourced_removed_at``, as the sync's writers stamp
them), its settle (``link_compiler.settle_kinds`` with the run start read before the writes, the changed and missing
refs and the report refs the run touched) and, at random, a build (``compile_kind`` per kind), with partner links added
before a build at random.

Faults (``link_compiler_history.Fault``) are injected at random: a failed batch, a refused deletion, a raising
generator, a failed settle (the levels map unreadable), a failed per-run read and a failed settle lookup (2026-12-19,
S2c review). The snapshots of every pass hold I-snap-1 (a link is its pre-pass value, the fresh value or the closed
form of its pre-pass value), I-snap-2 after a failure (no link more open than fresh) and I-snap-3 in the sync window (a
link more open than fresh starts at a node of the settle's visit set, and the visit set holds every start node whose
item edge the run wrote: golden case GC-OB-window). After a clean settle the links of the visited nodes are the fresh
value, and no link anywhere is more open than fresh (the pairs a partner link holds left out). 2026-12-22: while no pass
has failed since the last build, every K7 link is fresh after a clean settle, visited or not, unless a ref stopped being
forced red since that build (its skipped entry went: the settle visits the written node, and the ref's other links stay
red until the next build). Most scenarios draw an indicator that cites a report which names a CVE and does not list it
(``cited_report``).
The scenario ends with a clean build (share 1, no fault). Then: every own link equals the fresh value (hard, every
field but times); the fresh value equals the Python model (``link_kinds_model`` and ``link_tlp.derive``: Cypher equals
Python); a second build writes nothing; and a fresh graph of the final world, built once, equals the incremental one
(incremental equals fresh).

A second test corrupts entries of a dense world (2026-12-21) and judges the owner's rule itself: no new link, and none
more open than before the corruption or than a fresh build of the entries that remain.

This is the one history test with an oracle independent of the generators (``link_kinds_model`` and
``link_tlp.derive``); the fuzz and the slice goal's check 18e compare the graph with the compiler's own debug entry
(self-consistency). ``EDGEGUARD_LINK_MODEL_SCENARIOS`` sets the number of scenarios (per PR: 6; the nightly job:
600). Same guards as
``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import copy
import json
import os
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
import link_kinds_model as mdl  # noqa: E402
from link_kinds_model import OTX, Edge, Report, World, fact, pid, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler as lc  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
from canonical_threat_actors import ReferenceUnavailable, load_canonical_reference  # noqa: E402
from family_resolution import resolve_feed_families  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SEED = 20261219
SCENARIOS = hist.scenarios("EDGEGUARD_LINK_MODEL_SCENARIOS", 6)
KINDS = hist.named("K5", "K6", "K7")  # the kinds of the model's world
K5, K6, K7 = KINDS
REFS = [f"alienvault_otx:{i:024x}" for i in range(0x51, 0x56)]  # REFS[4] never has a report node (a missing ref)
LEVELS = ["white", "white", "green", "amber", "amber+strict", "red", "tlp:AMBER"]
REPORT_LEVELS = ["white", "white", "green", "amber", "red", None]
FAMILIES = ["fam-q0", "fam-q1", "fam-q2"]
ACTORS = ["actor-q0", "actor-q1", "actor-q2"]
TF = "threatfox"
# Entries not of the entry form an OTX or a ThreatFox edge may hold beside its records (2026-12-20, S2c follow-up): one
# APOC fails on, one with a repeated level (APOC would read white) and a family, one with a nested object and a bare
# pulse pair, and one whose event is a list (2026-12-21). Every read skips them: the edge gives a closed red record with
# its refs, those refs read red graph-wide (``link_kinds_model.records_of``, ``several_refs``; the levels map the model
# reads from the graph), and every other key its records and facts state is asserted red too (owner decision
# 2026-12-21; ``link_kinds_model.asserted``).
CORRUPT = [
    "{not json",
    '{"a":"9/zz1","e":"61","l":"red","mf":"fam-q0","r":[],"l":"white"}',
    '{"a":"9/zz2","e":"62","l":"white","pp":["fam-q1::actor-q1"],"r":[],"zz":{"q":1}}',
    '{"a":"9/zz3","e":["63"],"l":"white","mf":"fam-q2","r":[]}',
]
# Facts not of the entry form (2026-12-21): one that is no JSON and one whose feed is a number.
CORRUPT_FACTS = [
    "{not json",
    '{"a":"9/zz4","c":0.5,"e":"52","f":7,"k":"fam-q0","l":"red","m":"t","q":"F","r":[],"t":"INDICATES","to":"Malware"}',
]
assert not any(link_records.has_entry_form(x, link_records.RECORD_TLPS) for x in CORRUPT)
assert not any(link_records.has_entry_form(x, link_records.LINK_FACTS) for x in CORRUPT_FACTS)
# The values of a record's ``x`` (2026-12-20, owner decision): ``true`` as a guard writes it, the others as a hand edit
# leaves them; every one but ``false`` reads as closed (``link_records.is_closed_entry``).
X_VALUES = [True, True, "true", 1, "false", False, None]


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _wipe(driver) -> None:
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()


@pytest.fixture
def client(raw_driver, monkeypatch):
    hist.default_settings(monkeypatch)
    _wipe(raw_driver)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _wipe(raw_driver)


# --------------------------------------------------------------------------- #
# The world and its history
# --------------------------------------------------------------------------- #


def _record(rng: random.Random, label: str) -> Dict[str, Any]:
    extra: Dict[str, Any] = {"x": rng.choice(X_VALUES)} if rng.random() < 0.1 else {}
    refs = rng.sample(REFS, rng.randint(0, 2))
    if label == "ThreatActor":
        refs = refs[:1]
    if label == "Indicator":
        pairs = []
        for _ in range(rng.randint(0, 2)):
            tail = f"::{pid(rng.choice(REFS))}" if rng.random() < 0.6 else ""
            pairs.append(f"{rng.choice(FAMILIES)}::{rng.choice(ACTORS)}{tail}")
        if pairs:
            extra["pp"] = pairs
        if rng.random() < 0.4:
            extra["pf"] = rng.sample(FAMILIES, rng.randint(1, 2))
        if rng.random() < 0.2:
            extra["mf"] = rng.choice(FAMILIES)
        if rng.random() < 0.1:
            extra["sa"] = [pid(rng.choice(REFS))]
    return record(str(rng.randint(60, 80)), rng.choice(LEVELS), refs, **extra)


def _keyless_records(rng: random.Random) -> List[Dict[str, Any]]:
    """Two or three OTX records of an indicator without a ref that state the same keys without a ref (2026-12-20,
    owner decision): a pair without a pulse id (``pp``), a pulse family (``pf``) and a family label (``mf``), each
    record at its own level; with an entry the reads skip beside them, those keys stay red."""
    pair = f"{rng.choice(FAMILIES)}::{rng.choice(ACTORS)}"
    family = rng.choice(FAMILIES)
    out = []
    for _ in range(rng.randint(2, 3)):
        extra: Dict[str, Any] = {"x": rng.choice(X_VALUES)} if rng.random() < 0.1 else {}
        out.append(record(str(rng.randint(60, 80)), rng.choice(LEVELS), [], pp=[pair], pf=[family], mf=family, **extra))
    return out


def _tf_record(rng: random.Random) -> Dict[str, Any]:
    return record(
        str(rng.randint(80, 90)),
        rng.choice(LEVELS),
        rng.sample(["threatfox:1", "threatfox:2"], 1),
        mf=rng.choice(FAMILIES + ["Fam-Q1"]),
    )


def _facts(rng: random.Random, kind: link_tlp.Kind) -> List[Dict[str, Any]]:
    out = []
    for _ in range(rng.randint(1, 2)):
        k = rng.choice(ACTORS if kind == K5 else FAMILIES)
        q = rng.choice(["F", "F", "R"])
        feed, r = ("misp", []) if q == "F" else (OTX, rng.sample(REFS, 1))
        out.append(fact(kind[0], kind[2], k, feed, rng.choice(LEVELS[:6]), "52", r, q=q, m="misp_attribute_tag", c=0.5))
    return out


def _node_edges(rng: random.Random, label: str) -> List[Edge]:
    edges: List[Edge] = []
    if rng.random() < 0.85:
        keyless = label == "Indicator" and rng.random() < 0.3
        records = _keyless_records(rng) if keyless else [_record(rng, label) for _ in range(rng.randint(1, 2))]
        edges.append(Edge(OTX, records=records))
        if rng.random() < (0.5 if keyless else 0.12):
            edges[-1].corrupt = [rng.choice(CORRUPT)]
    if label == "Indicator" and rng.random() < 0.4:
        edges.append(Edge(TF, records=[_tf_record(rng) for _ in range(rng.randint(1, 2))]))
        if rng.random() < 0.2:
            edges[-1].corrupt = [rng.choice(CORRUPT)]
    if label in ("Malware", "Indicator") and rng.random() < 0.4:
        edges.append(Edge("misp", facts=_facts(rng, K5 if label == "Malware" else K6)))
    for edge in edges:
        if rng.random() < (0.25 if edge.facts else 0.05):
            edge.corrupt_facts = [rng.choice(CORRUPT_FACTS)]
    return edges


def _named_world(indicators: int = 4) -> World:
    """The nodes of a scenario, without an edge or a report."""
    world = World()
    for i, name in enumerate(FAMILIES):
        world.add("Malware", f"qm{i}", name)
    for i, name in enumerate(ACTORS):
        world.add("ThreatActor", f"qa{i}", name)
    for i in range(indicators):
        world.add("Indicator", f"qi{i}", f"198.51.100.{60 + i}")
    for i in range(2):
        world.add("CVE", f"qc{i}", f"CVE-2026-{6000 + i}")
    return world


def _world(rng: random.Random) -> World:
    world = _named_world()
    for node in world.nodes.values():
        node.edges = _node_edges(rng, node.label)
    for ref in REFS[:4]:
        _report(rng, world, ref)
    return world


def _report(rng: random.Random, world: World, ref: str) -> Report:
    uuids = sorted(world.nodes)
    links = rng.sample(uuids, rng.randint(1, 5))
    return world.report(ref, rng.choice(REPORT_LEVELS), [str(rng.randint(500, 520))], links)


class Step:
    """What one sync changed: the nodes whose edges it rewrote, the refs whose report level changed or whose report
    went (the settle's ``refs``), and the reports whose links it rewrote."""

    def __init__(self) -> None:
        self.nodes: Set[str] = set()
        self.levels: Set[str] = set()
        self.links: Set[str] = set()
        self.deleted: Set[str] = set()


def _mutate(rng: random.Random, world: World, step: Step) -> None:
    ops = ["retag", "retag", "refs", "inputs", "facts", "edges", "report_level", "report_links", "report", "corrupt"]
    op = rng.choice(ops)
    if op.startswith("report"):
        ref = rng.choice(REFS[:4])
        if op == "report":
            if ref in world.reports:
                del world.reports[ref]
                step.deleted.add(ref)
            else:
                _report(rng, world, ref)
                step.levels.add(ref)
                step.links.add(ref)
        elif ref in world.reports and op == "report_level":
            world.reports[ref].tlp = rng.choice(REPORT_LEVELS)
            step.levels.add(ref)
        elif ref in world.reports:
            world.reports[ref].links = rng.sample(sorted(world.nodes), rng.randint(0, 5))
            step.links.add(ref)
        return
    node = world.nodes[rng.choice(sorted(world.nodes))]
    step.nodes.add(node.uuid)
    if op == "edges" or not node.edges:
        node.edges = _node_edges(rng, node.label)
        return
    edge = rng.choice(node.edges)
    if op == "corrupt" and (edge.records is None or rng.random() < 0.3):
        edge.corrupt_facts = [] if edge.corrupt_facts else [rng.choice(CORRUPT_FACTS)]
        return
    if op == "facts" or edge.records is None:
        edge.facts = _facts(rng, K5 if node.label == "Malware" else K6) if rng.random() < 0.8 else []
        return
    if op == "corrupt":
        # an entry not of the entry form written beside the records, or the next write of its record replacing it
        edge.corrupt = [] if edge.corrupt or edge.feed not in (OTX, TF) else [rng.choice(CORRUPT)]
        return
    rec = rng.choice(edge.records)
    if op == "retag":
        rec["l"] = rng.choice(LEVELS)
        if rng.random() < 0.7:
            rec.pop("x", None)
        else:
            rec["x"] = rng.choice(X_VALUES)
    elif op == "refs":
        rec["r"] = rng.sample(["threatfox:1"] if edge.feed == TF else REFS, rng.randint(0, 1 if edge.feed == TF else 2))
    else:
        fresh = _tf_record(rng) if edge.feed == TF else _record(rng, node.label)
        fresh["a"] = rec["a"]
        edge.records[edge.records.index(rec)] = fresh


def _edge_props(e: Edge) -> Dict[str, Any]:
    """The properties ``link_kinds_model.write_world`` gives an item edge (its entries not of the form included)."""
    props = mdl.entry_props(e)
    if "record_tlps" in props:
        props.update({k: v for k, v in mdl.folded(e).items() if v is not None}, source_refs=mdl.edge_refs(e))
    return props


def _write_step(driver, world: World, step: Step) -> None:
    """The sync's writes of *step*: the changed nodes' item edges replaced and stamped, the changed reports written,
    the deleted reports removed (their report links with them). A node that loses its edge to a feed is stamped
    ``link_records.SOURCED_REMOVED_AT``, as the sync's writers stamp a node whose ``SOURCED_FROM`` edge they delete
    (a deleted edge leaves no ``updated_at``; the settle reads the stamp)."""
    with driver.session() as session:
        for uuid in sorted(step.nodes):
            node = world.nodes[uuid]
            session.run(
                f"MATCH (n:{LABEL} {{uuid: $u}})-[r:SOURCED_FROM]->(s:Source) WITH n, r, s.source_id IN $feeds AS kept "
                f"DELETE r WITH n, collect(kept) AS kept WHERE NOT all(k IN kept WHERE k) "
                f"SET n.{link_records.SOURCED_REMOVED_AT} = datetime()",
                u=uuid,
                feeds=sorted({e.feed for e in node.edges}),
            ).consume()
            for e in node.edges:
                session.run(
                    f"MATCH (n:{node.label}:{LABEL} {{uuid: $u}}) MERGE (s:Source:{LABEL} {{source_id: $f}}) "
                    "CREATE (n)-[r:SOURCED_FROM]->(s) SET r = $p, r.updated_at = datetime()",
                    u=uuid,
                    f=e.feed,
                    p=_edge_props(e),
                ).consume()
        for ref in sorted(step.deleted):
            session.run(f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $ref}}) DETACH DELETE r", ref=ref).consume()
        for ref in sorted(step.levels | step.links):
            rp = world.reports.get(ref)
            if rp is None:
                continue
            session.run(
                f"MERGE (r:ThreatReport:{LABEL} {{record_ref: $ref}}) SET r.tlp = $tlp, r.misp_event_ids = $ev, "
                'r.edgeguard_managed = true WITH r OPTIONAL MATCH (r)-[x]->() WHERE type(x) STARTS WITH "REPORTS_" DELETE x',
                ref=ref,
                tlp=rp.tlp,
                ev=rp.events,
            ).consume()
            for uuid in rp.links:
                node = world.nodes[uuid]
                session.run(
                    f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $ref}}), (n:{node.label}:{LABEL} {{uuid: $u}}) "
                    f"CREATE (r)-[:{mdl.REPORT_LINK[node.label]} {{edgeguard_managed: true}}]->(n)",
                    ref=ref,
                    u=uuid,
                ).consume()


def _partner(driver, rng: random.Random, world: World, partners: List[Tuple[link_tlp.Kind, str, str]]) -> None:
    kind = rng.choice(KINDS)
    starts, ends = world.of(kind[1]), world.of(kind[2])
    pair = (kind, rng.choice(starts).uuid, rng.choice(ends).uuid)
    if pair not in partners:
        partners.append(pair)
        _write_partner(driver, pair)


def _write_partner(driver, pair: Tuple[link_tlp.Kind, str, str]) -> None:
    (rel, start, end), s, e = pair
    with driver.session() as session:
        session.run(
            f"MATCH (s:{start}:{LABEL} {{uuid: $s}}), (e:{end}:{LABEL} {{uuid: $e}}) "
            f'CREATE (s)-[:{rel} {{source: "partner"}}]->(e)',
            s=s,
            e=e,
        ).consume()


def python_expected(client, world: World, partners: List[Tuple[link_tlp.Kind, str, str]]) -> hist.Links:
    """The Python model's links: each generator's model (``link_kinds_model``), then ``link_tlp.derive``; the pairs a
    partner link holds left out."""
    lv = client.read_link_levels()
    levels = mdl.Levels.of(lv)
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable:  # pragma: no cover - the repository ships the reference
        reference = None
    labels = {rec.get("mf") for n in world.of("Indicator") for e in n.edges for rec in e.records or [] if rec.get("mf")}
    nodes = [{"name": n.name, "aliases": n.aliases, "source": None, "mitre_id": None} for n in world.of("Malware")]
    targets = resolve_feed_families(sorted(labels), nodes).targets
    models = {K5: mdl.k5(world, levels, reference), K6: mdl.k6(world, levels, targets), K7: mdl.k7(world, levels)}
    held = {(k, s, e) for k, s, e in partners}
    out: hist.Links = {}
    for kind, model in models.items():
        out[kind] = {
            pair: hist.fields(link_tlp.derive(xs, kind))
            for pair, xs in model.items()
            if xs and (kind, *pair) not in held
        }
    return out


def _settle(client, run_start: Any, step: Step, fault: Optional[hist.Fault], monkeypatch) -> lc.SettleResult:
    levels = client.read_link_levels()
    missing = {ref for refs in levels.missing.values() for ref in refs}
    refs = sorted(step.levels | step.deleted | missing)
    with fault.active(client, monkeypatch) if fault else _nothing():
        return lc.settle_kinds(
            client,
            None if fault and fault.name == "settle" else client.read_link_levels(),
            run_start=run_start,
            refs=refs,
            report_refs=sorted(set(refs) | step.links),
            report_phase_failed={},
            kinds=KINDS,
        )


def _refused_without_reports(world: World, results: Sequence[lc.CompileResult]) -> bool:
    """Whether the passes failed as they must (2026-12-21) once the history deleted the last OTX report: the feed has
    refs and no report node (``no_report_nodes``, build spec 0.6.1), so its lost links are closed, not deleted, and
    each such kind fails as ``refused``. Any other stage, or a report node left, is a defect."""
    failed = [r.failed for r in results if not r.ok]
    return not world.reports and bool(failed) and all(stages == ["refused"] for stages in failed)


class _nothing:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *a: Any) -> None:
        return None


def _fault(rng: random.Random, names: Tuple[str, ...], counts: Dict[str, int]) -> Optional[hist.Fault]:
    if rng.random() >= 0.35:
        return None
    kind = rng.choice(KINDS)
    possible = hist.faults_for(kind, names)
    if not possible:
        return None
    name = rng.choice(possible)
    counts[name] = counts.get(name, 0) + 1
    return hist.Fault(name, kind)


# --------------------------------------------------------------------------- #
# S2-T5
# --------------------------------------------------------------------------- #

# Per scenario, the levels the pairs of an indicator its report let go of read at (``cited_report``, 2026-12-22).
LET_GO: Dict[int, Set[str]] = {}


def _note_let_go(n: int, world: World, client) -> None:
    levels = mdl.Levels.of(client.read_link_levels())
    held = {x["level"] for xs in mdl.k7(world, levels).values() for x in xs if x["g"] == "cited_report"}
    LET_GO.setdefault(n, set()).update(held)


@pytest.mark.parametrize("n", range(SCENARIOS))
def test_s2_t5_model(client, raw_driver, monkeypatch, n):
    rng = random.Random(SEED * 1000 + n)
    world = _world(rng)
    partners: List[Tuple[link_tlp.Kind, str, str]] = []
    mdl.write_world(raw_driver, world, LABEL)
    assert all(r.ok for r in hist.build(client, KINDS)), "the first build"
    counts: Dict[str, int] = {}
    # Every pass since the last whole build succeeded, no partner link waits for a build, and no ref stopped being
    # forced red.
    exact = True
    for _ in range(rng.randint(3, 6)):
        step = Step()
        run_start = lc.read_run_start(client)
        before = hist.own_links(raw_driver, KINDS)
        forced = set(client.read_link_levels().forced)
        for _ in range(rng.randint(1, 3)):
            _mutate(rng, world, step)
        _write_step(raw_driver, world, step)
        # The sync window: the sync wrote no link; a link more open than fresh starts at a visited node (I-snap-3).
        fresh = hist.fresh_links(client, KINDS)
        window = hist.own_links(raw_driver, KINDS)
        assert hist.differing(window, before) == {}, "the sync writes no link of a compiled kind"
        levels = client.read_link_levels()
        exact = exact and forced <= set(levels.forced)
        missing = {ref for refs in levels.missing.values() for ref in refs}
        refs = step.levels | step.deleted | missing
        visit = hist.visit_uuids(client, raw_driver, run_start, sorted(refs), sorted(refs | step.links), KINDS)
        assert hist.snap3(window, fresh, visit, KINDS) == [], "I-snap-3"
        written = hist.written_starts(raw_driver, run_start, KINDS)
        assert all(written[k] <= visit[k] for k in KINDS), "I-snap-3: every start node written is visited"
        # The settle (I-snap-1; I-snap-2 after a failure).
        fault = _fault(rng, hist.FAULTS, counts)
        result = _settle(client, run_start, step, fault, monkeypatch)
        after = hist.own_links(raw_driver, KINDS)
        assert hist.snap1(window, after, fresh, KINDS) == [], ("I-snap-1 settle", fault)
        held = hist.partner_pairs(raw_driver, KINDS)
        if fault is not None and hist.fired(fault, result.results):
            assert not result.ok, ("a fault that fired fails the settle", fault)
        if not result.ok:
            expected = fault is not None or _refused_without_reports(world, result.results)
            assert expected, "only an injected fault or a feed without a report node fails the settle"
            assert hist.snap2(after, fresh, KINDS, held) == [], ("I-snap-2 settle", fault)
        else:
            starts = {k: visit[k] | written[k] for k in KINDS}
            assert hist.settled(after, fresh, starts, KINDS) == [], "the settle gives the build's values"
            # Anywhere, not only on the visit set (2026-12-19, S2c review): a start node the visit set misses fails.
            assert hist.snap2(after, fresh, KINDS, held) == [], "no link more open than fresh after a clean settle"
            if exact:
                # 2026-12-22: K7 has no other change the settle misses: every link of the kind is fresh, visited or not.
                assert hist.differing({K7: after[K7]}, {K7: fresh[K7]}) == {}, "the settle gives the build's K7"
        exact = exact and result.ok
        _note_let_go(n, world, client)
        if rng.random() < 0.5:
            continue
        # A build, with a partner link added before it at random. A raising generator only after a clean settle with
        # no new partner link: a build that cannot plan keeps the settle's values (0.8).
        added = False
        if rng.random() < 0.25:
            _partner(raw_driver, rng, world, partners)
            added = True
        clean = result.ok and not added
        names = tuple(f for f in ("batch", "refused", "generator", "params") if f in ("batch", "refused") or clean)
        fault = _fault(rng, names, counts)
        pre, fresh = hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)
        with fault.active(client, monkeypatch) if fault else _nothing():
            results = hist.build(client, KINDS)
        post = hist.own_links(raw_driver, KINDS)
        assert hist.snap1(pre, post, fresh, KINDS) == [], ("I-snap-1 build", fault)
        if not all(r.ok for r in results):
            expected = fault is not None or _refused_without_reports(world, results)
            assert expected, "only an injected fault or a feed without a report node fails the build"
            assert hist.snap2(post, fresh, KINDS, hist.partner_pairs(raw_driver, KINDS)) == [], (
                "I-snap-2 build",
                fault,
            )
        exact = all(r.ok for r in results)
    # The clean pass: share 1, no fault. Hard equality with fresh; Cypher equals Python; a second build writes 0. A
    # history that ends without a report node gets one back first: until then the build keeps the lost links, closed.
    if not world.reports:
        step = Step()
        _report(rng, world, REFS[0])
        step.levels.add(REFS[0])
        step.links.add(REFS[0])
        _write_step(raw_driver, world, step)
    hist.clean_settings(monkeypatch)
    assert all(r.ok for r in hist.build(client, KINDS)), "the clean build"
    incremental = hist.own_links(raw_driver, KINDS)
    fresh = hist.fresh_links(client, KINDS)
    assert hist.differing(incremental, fresh) == {}, "incremental equals the fresh value"
    assert hist.differing(fresh, python_expected(client, world, partners)) == {}, "Cypher equals Python"
    assert hist.written(hist.build(client, KINDS)) == 0, "a second build writes nothing"
    held = hist.partner_pairs(raw_driver, KINDS)
    for kind, s, e in partners:
        assert (s, e) in held[kind] and (s, e) not in incremental[kind], "the pair holds the partner link only"
    # Incremental equals fresh: the final world written once and built once.
    _wipe(raw_driver)
    mdl.write_world(raw_driver, world, LABEL)
    for pair in partners:
        _write_partner(raw_driver, pair)
    assert all(r.ok for r in hist.build(client, KINDS)), "the fresh build"
    assert hist.differing(hist.own_links(raw_driver, KINDS), incremental) == {}, "incremental equals fresh"
    assert sum(len(v) for v in incremental.values()) > 0, "the scenario links something"


def test_the_model_scenarios_drew_indicators_their_report_let_go_of():
    """After the scenarios (file order): the K7 rule of 2026-12-22 was exercised in at least half of them; in enough
    scenarios (the random entries not of the form close most of these links) both open and closed."""
    if not LET_GO:
        pytest.skip("no scenario ran")
    assert sum(1 for levels in LET_GO.values() if levels) * 2 >= len(LET_GO), LET_GO
    drawn = set().union(*LET_GO.values())
    print(f"K7: {len(LET_GO)} scenarios, levels of the links of an indicator its report let go of: {sorted(drawn)}")
    assert len(LET_GO) < 40 or (drawn & link_tlp.PUBLIC_TLP and drawn - link_tlp.PUBLIC_TLP), drawn


# --------------------------------------------------------------------------- #
# No corrupt entry opens a link (2026-12-21, owner decision)
# --------------------------------------------------------------------------- #

State = Tuple[link_tlp.Kind, str, str, str]  # the kind, the start and end names, the key
# Chosen so that the six scenarios of a PR fail on each part of the rule taken back alone (about one scenario in four, ten
# and four): a doubtful pulse dropped as a marked one, a doubtful pulse read as any other, and a pair's pulse outside
# the edge's refs not asserted red.
DENSE_SEED = SEED * 47
CURATED = "coreideas"
# The feeds of an item's edges in the dense world, beside a malware's curated claims.
DENSE_FEEDS = {"Indicator": [OTX, "misp", TF, "malwarebazaar"]}
CUT_PIDS = [f"{i:024x}" for i in (0x61, 0x62)]  # pulses only pairs name: the MISP writer cut them from the records' ids


def _dense_level(rng: random.Random) -> str:
    return rng.choices(["white", "green", "amber", "red"], [6, 1, 1, 3])[0]


def _dense_record(rng: random.Random, label: str, feed: str) -> Dict[str, Any]:
    """A record of the dense world, as the sync writes it: its several-actor marks (``sa``) are among its pulses, and
    so are the pulses of its pairs (``pp``), but for those of ``CUT_PIDS``. An actor seldom cites a pulse: most pulses
    name one actor at most."""
    extra: Dict[str, Any] = {"x": True} if rng.random() < 0.05 else {}
    refs: List[str] = []
    if feed == OTX:
        refs = rng.sample(REFS, rng.choice([0, 0, 0, 1] if label == "ThreatActor" else [0, 1, 1, 2]))
        if label == "Indicator":
            tails = ["", *[f"::{p}" for p in [*map(pid, refs), *map(pid, refs), *CUT_PIDS]]]
            pairs = [f"{rng.choice(FAMILIES)}::{rng.choice(ACTORS)}{rng.choice(tails)}" for _ in range(2)]
            extra.update(pp=sorted(set(pairs[: rng.randint(1, 2)])), pf=rng.sample(FAMILIES, rng.randint(0, 2)))
            if refs and rng.random() < 0.3:
                extra["sa"] = [pid(refs[0])]
    if feed == TF:
        refs = sorted(rng.sample(["threatfox:1", "threatfox:2"], rng.randint(0, 2)))
    if feed in (TF, "malwarebazaar"):
        extra["mf"] = rng.choice(FAMILIES[:2])
    return record(str(rng.randint(60, 90)), _dense_level(rng), refs, **extra)


def _dense_edge(rng: random.Random, label: str, feed: str) -> Edge:
    """One to three records and the tag facts of some of them (a fact has its record's key, level, event and refs). Two
    records in three repeat the first one at a level of their own: the feed's record in another MISP event."""
    records = [_dense_record(rng, label, feed)]
    for _ in range(rng.randint(0, 2)):
        other = _dense_record(rng, label, feed)
        if rng.random() < 2 / 3:
            other = {**records[0], **{key: other[key] for key in ("a", "e", "l")}}
        records.append(other)
    facts = []
    if label in ("Indicator", "Malware"):
        kind, ends = (K6, FAMILIES) if label == "Indicator" else (K5, ACTORS)
        for r in records:
            if rng.random() < 0.3:
                q = "R" if r["r"] and feed == OTX else "F"
                k = rng.choice(ends[:2])
                facts.append(fact(kind[0], kind[2], k, feed, r["l"], r["e"], r["r"], a=r["a"], q=q, m="t", c=0.5))
    return Edge(feed, records=records, facts=facts or None)


def _claims(rng: random.Random) -> Edge:
    """A malware's curated claims: one to three ``C`` facts, each with a claim's ref or none."""
    out = []
    for _ in range(rng.randint(1, 3)):
        refs = rng.choice([[], [f"{CURATED}:c1"], [f"{CURATED}:c2"]])
        k = rng.choice(ACTORS[:2])
        out.append(fact(K5[0], K5[2], k, CURATED, _dense_level(rng), "91", refs, q="C", m="curated", c=0.9))
    return Edge(CURATED, facts=out)


def _dense_world(rng: random.Random) -> World:
    """A world whose links rest on several statements each, most of them white and some red: records of every feed that
    repeat one another in part, their tag facts, curated claims and the reports' links. One world in six has no report
    node (``$link_bare_feeds``)."""
    world = _named_world(indicators=8)
    for node in world.nodes.values():
        for feed in DENSE_FEEDS.get(node.label, [OTX, "misp"]):
            if rng.random() < (0.85 if feed == OTX else 0.3):
                node.edges.append(_dense_edge(rng, node.label, feed))
        if node.label == "Malware" and rng.random() < 0.2:
            node.edges.append(_claims(rng))
    if rng.random() < 5 / 6:
        for ref in REFS[:4]:
            links = rng.sample(sorted(world.nodes), rng.randint(1, 3))
            world.report(ref, rng.choice(REPORT_LEVELS), [str(rng.randint(500, 520))], links)
    return world


def _drawn(rng: random.Random, world: World) -> Tuple[Any, Edge, Dict[str, Any]]:
    """An entry to corrupt, with its node and edge: the strictest of three (losing an open one opens nothing), a record
    of an indicator's OTX edge more often than another."""
    held = [(node, e, x) for node in world.nodes.values() for e in node.edges for x in _entries_of(e)]
    if rng.random() < 0.6:
        otx = [h for h in held if h[0].label == "Indicator" and h[1].feed == OTX and "t" not in h[2]]
        held = otx if len(otx) >= 3 else held
    return max(rng.sample(held, 3), key=lambda h: link_tlp.TLP_RANK[link_tlp.level_of(h[2]["l"])])


def _corrupted(rng: random.Random, entry: Dict[str, Any]) -> str:
    """The text of the record or fact *entry* made not of the entry form, one way in six: cut, a text added, a level
    repeated (APOC would read white), an unknown key, a value of another type, the required ``r`` gone."""
    name = link_records.LINK_FACTS if "t" in entry else link_records.RECORD_TLPS
    text = link_records.fact_entry(entry) if "t" in entry else mdl._entry(entry)
    held = json.loads(text)
    bad = rng.choice(
        [
            text[: rng.randint(1, len(text) - 1)],
            text + "}",
            text[:-1] + ',"l":"white"}',
            link_records.encode({**held, "zz": 1}),
            link_records.encode({**held, rng.choice(sorted(held)): {"q": 1}}),
            link_records.encode({k: v for k, v in held.items() if k != "r"}),
        ]
    )
    assert not link_records.has_entry_form(bad, name), bad
    return bad


def _states(node: Any, feed: str, entry: Dict[str, Any]) -> Set[State]:
    """The keys the record or fact *entry* of *node*'s edge to *feed* states, per pair (names as the kinds read them)."""
    if "t" in entry:
        kind = K5 if entry["t"] == K5[0] else K6
        return {(kind, node.name, entry["k"], ref) for ref in entry["r"] or [entry["f"]]}
    out: Set[State] = set()
    families = [entry["mf"]] if entry.get("mf") else []
    if feed == OTX:
        families += entry.get("pf") or []
        for pair in entry.get("pp") or []:
            family, actor, *p = pair.split("::")
            out.add((K5, family, actor, f"{OTX}:{p[0]}" if p else OTX))
    return out | {(K6, node.name, f.lower(), ref) for f in families for ref in entry.get("r") or [feed]}


def _entries_of(edge: Edge) -> List[Dict[str, Any]]:
    """The records and facts of the entry form of *edge*."""
    return [*(edge.records or []), *(edge.facts or [])]


def _stated(world: World) -> Set[State]:
    """The keys the readable statements of *world* give, per pair: every record and fact, and a report's two ends."""
    out = {s for n in world.nodes.values() for e in n.edges for x in _entries_of(e) for s in _states(n, e.feed, x)}
    for ref, report in world.reports.items():
        ends = [world.nodes[u] for u in report.links]
        out |= {
            (k, a.name, b.name, ref) for k in (K5, K6, K7) for a in ends for b in ends if k[1:] == (a.label, b.label)
        }
    return out


def _alone(world: World, node: Any, edge: Edge, lost: Dict[str, Any]) -> Set[State]:
    """What only the *lost* entry of *edge* stated: the keys no other entry of the edge states, unless its loss reads
    them red (a ref the edge holds of a feed with report nodes, D3) and a readable statement still gives them. On an OTX
    edge of a world without a report node the refs its other entries state count too: they stay at the record's level
    (owner decision 2026-12-20)."""
    bare = edge.feed == OTX and not world.reports
    kept = {s for x in _entries_of(edge) for s in _states(node, edge.feed, x)}
    own = {s for s in _states(node, edge.feed, lost) if s not in kept or (bare and s[3].startswith(f"{OTX}:"))}
    red = set(edge.refs) if edge.feed == OTX and not bare else set()
    stated = _stated(world)
    return {s for s in own if s[3] not in red or s not in stated}


@pytest.mark.parametrize("n", range(SCENARIOS))
def test_a_corrupted_entry_opens_no_link_but_by_a_key_it_alone_stated(client, raw_driver, monkeypatch, n):
    """2026-12-21 (owner decision), the rule judged by what it is for and not by the model: in a dense random world,
    built once, three records or facts are replaced by entries not of the entry form (their edges keep their refs), six
    times over, each time from the first world. After the build there is no link the first world has not, no link reads
    at a lower level than there or shows a ref, feed or event it does not show there, and none is more open than in a
    fresh build of the entries that remain. Left out of the comparison with the first world: a pair with a key only a
    lost entry stated (``_alone``: the residual the owner accepted, since what it stated is unknown). The links equal the
    Python model's too."""
    hist.clean_settings(monkeypatch)
    rng = random.Random(DENSE_SEED + n)
    world = _dense_world(rng)
    mdl.write_world(raw_driver, world, LABEL)
    assert all(r.ok for r in hist.build(client, KINDS))
    before = hist.own_links(raw_driver, KINDS)
    names = {node.name: uuid for uuid, node in world.nodes.items()}
    intact = {uuid: node.edges for uuid, node in world.nodes.items()}
    step = Step()
    for _ in range(6):
        for uuid, node in world.nodes.items():
            node.edges = copy.deepcopy(intact[uuid])
        lost, texts = [], []
        for _ in range(3):
            node, edge, entry = _drawn(rng, world)
            edge.refs = mdl.edge_refs(edge)
            is_fact = "t" in entry
            kept = edge.facts if is_fact else edge.records
            assert kept is not None
            kept[:] = [x for x in kept if x is not entry]
            texts.append((edge.corrupt_facts if is_fact else edge.corrupt, _corrupted(rng, entry)))
            lost.append((node, edge, entry))
            step.nodes.add(node.uuid)
        _write_step(raw_driver, world, step)
        remaining = hist.fresh_links(client, KINDS)
        for corrupt, text in texts:
            corrupt.append(text)
        _write_step(raw_driver, world, step)
        # Without a report node a build closes the lost links that cite a pulse and does not delete them (refused).
        failed = [r.failed for r in hist.build(client, KINDS) if not r.ok]
        assert not failed or (not world.reports and all(f == ["refused"] for f in failed)), failed
        after = hist.own_links(raw_driver, KINDS)
        alone = {(k, names[s], names[e]) for x in lost for k, s, e, _key in _alone(world, *x)}
        for kind, links in after.items():
            for pair, link in links.items():
                was, rest = before[kind].get(pair), remaining[kind].get(pair)
                assert was is not None, ("a new link", kind, pair, link, lost)
                assert not hist.more_open(link, rest), (kind, pair, rest, link, lost)
                if (kind, *pair) in alone:
                    continue
                rank = [link_tlp.TLP_RANK[link_tlp.level_of(x.get("tlp") or "white")] for x in (was, link)]
                assert not hist.more_open(link, was) and rank[0] <= rank[1], (kind, pair, was, link, lost)
        model = python_expected(client, world, [])
        assert hist.differing(hist.fresh_links(client, KINDS), model) == {}, "Cypher equals Python"
