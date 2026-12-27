"""The link compiler's framework on a real Neo4j (2026-12-19, build spec slice S2a: S2-2 with the framework clauses of
S2-T1, S2-T7, S2-T9, S2-T10, S2-T11, S2-T12 and S2-T16, and the closed form of 0.6.3).

S2a registers no real kind: every test registers the synthetic kind of ``link_compiler_synthetic`` (``INDICATES``
from ``LcStart`` to ``LcEnd``; its generators read fixture assertions from the start node) and removes it after.

* S2-T1 plan shape: ``EXPLAIN`` and ``PROFILE`` of the batch statement the compiler sends: it binds the start nodes
  by element id and expands from them; no index seek on ``record_ref``; one statement text for every batch;
* compile = derive: every own link equals ``link_tlp.derive`` of its pair's assertions, every field and value type;
  the debug entry gives the same without writing; the framework mutants of S2-T7 (least and most swapped, a non-open
  ref kept in ``source_refs``, a deletion skipped, the partner guard dropped) fail an assertion;
* the per-run parameters: ``$link_levels`` reaches the generators, ``$stating_join`` follows ``STATING_JOIN``;
* S2-T10 change-only write, S2-T11 graft 1, S2-T12 the partner guard in three orders, S2-T9 the share guard and
  input health, the closed form (a refused deletion and a compile batch that fails twice) and its differential
  against ``link_tlp.closed_form``, a plan batch that fails twice (the plan pass fails), the ``Sector`` end, S2-T16
  the log lines.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label (a ``Sector`` the compile creates is deleted by its test), and it deletes them.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import random
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_synthetic as syn  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KIND_LABEL = link_tlp.kind_label(syn.KIND)
SEED = 20261219
INDEX = "lc_test_end_uuid"
_ENVS = (
    "EDGEGUARD_LINK_REMOVAL_MAX_SHARE",
    "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE",
    "EDGEGUARD_LINK_REMOVAL_MIN_LINKS",
)


def _no_place(record: logging.LogRecord) -> str:
    """The line without what ``error_for_log`` adds to the class: the place in the code, or the server's code."""
    return re.sub(r" at \w+\.py:\d+| \[Neo\.[\w.]+\]", "", record.getMessage())


@pytest.fixture(scope="module")
def raw_driver():
    gen = open_test_database()
    driver = next(gen)
    with driver.session() as session:
        session.run(f"CREATE INDEX {INDEX} IF NOT EXISTS FOR (e:{syn.END}) ON (e.uuid)").consume()
    yield driver
    with driver.session() as session:
        session.run(f"DROP INDEX {INDEX} IF EXISTS").consume()
    yield from gen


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
    spec = lc.register(syn.synthetic_kind())
    yield c
    lc.unregister(spec)
    c.close()
    _wipe(raw_driver)
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


# --------------------------------------------------------------------------- #
# Fixture helpers
# --------------------------------------------------------------------------- #

Pairs = Dict[str, Dict[str, List[Dict[str, Any]]]]  # start uuid -> {"lc_in": [...], "lc_in2": [...]}


def put(driver, starts: Pairs, ends: Iterable[str], extra: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
    rows = []
    for uuid, inputs in starts.items():
        row: Dict[str, Any] = {"uuid": uuid, "name": f"name-{uuid}"}
        for prop in ("lc_in", "lc_in2"):
            encoded = syn.encode(inputs.get(prop, []))
            if encoded:
                row[prop] = encoded
        row.update((extra or {}).get(uuid, {}))
        rows.append(row)
    with driver.session() as session:
        session.run(f"UNWIND $u AS u CREATE (:{syn.END}:{LABEL} {{uuid: u}})", u=sorted(set(ends))).consume()
        session.run(f"UNWIND $rows AS row CREATE (n:{syn.START}:{LABEL}) SET n = row", rows=rows).consume()


def set_inputs(driver, uuid: str, lc_in: Iterable[Dict[str, Any]] = (), lc_in2: Iterable[Dict[str, Any]] = ()) -> None:
    with driver.session() as session:
        session.run(
            f"MATCH (n:{syn.START} {{uuid: $u}}) SET n.lc_in = $a, n.lc_in2 = $b",
            u=uuid,
            a=syn.encode(lc_in),
            b=syn.encode(lc_in2),
        ).consume()


def add_partner(driver, pairs: Iterable[Tuple[str, str]]) -> None:
    with driver.session() as session:
        session.run(
            f"UNWIND $p AS p MATCH (s:{syn.START} {{uuid: p[0]}}), (e:{syn.END} {{uuid: p[1]}}) "
            'CREATE (s)-[:INDICATES {sources: ["partner_feed"], note: "partner"}]->(e)',
            p=[list(x) for x in pairs],
        ).consume()


def links(driver) -> Dict[Tuple[str, str, bool], Dict[str, Any]]:
    """Every link of the kind: (start uuid, end uuid, own) -> properties plus ``_id``."""
    out: Dict[Tuple[str, str, bool], Dict[str, Any]] = {}
    with driver.session() as session:
        for r in session.run(
            f"MATCH (s:{syn.START})-[r:INDICATES]->(e:{syn.END}) "
            "RETURN s.uuid AS s, e.uuid AS e, coalesce(r.edgeguard_managed, false) = true AS own, "
            "properties(r) AS p, elementId(r) AS id"
        ):
            key = (r["s"], r["e"], r["own"])
            assert key not in out, f"two links on {key}"
            out[key] = {**r["p"], "_id": r["id"]}
    return out


def own(driver) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {(s, e): p for (s, e, o), p in links(driver).items() if o}


def partner(driver) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {(s, e): p for (s, e, o), p in links(driver).items() if not o}


def compile_(client, visit=None, **kw) -> lc.CompileResult:
    return lc.compile_kind(client, syn.KIND, {"link_levels": client.read_link_levels()}, visit, **kw)


def a(to: str, key: str, level: Any = "white", **kw: Any) -> Dict[str, Any]:
    return syn.assertion(to, key, level, **kw)


def expected(assertions: Iterable[Dict[str, Any]], link_levels: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    stated = [syn.level_in_map(x, link_levels or {}) for x in assertions]
    out = link_tlp.derive([{k: v for k, v in x.items() if k != "to"} for x in stated], syn.KIND)
    out.pop("unjoined")
    return out


def assert_equals_derive(
    stored: Dict[str, Any],
    assertions: Iterable[Dict[str, Any]],
    where: Any = "",
    link_levels: Optional[Dict[str, str]] = None,
) -> None:
    want = expected(assertions, link_levels)
    for f in link_tlp.DERIVED_FIELDS:
        got = stored.get(f)
        assert got == want[f] and type(got) is type(want[f]), f"{where} {f}: {got!r} != {want[f]!r}"


def refused_count() -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("edgeguard_link_removal_refused_total", {"kind": KIND_LABEL}) or 0.0


def many(driver, n: int, prefix: str = "s") -> List[str]:
    """*n* start nodes, each with one open F assertion to its own end node."""
    starts = {f"{prefix}{i:04d}": {"lc_in": [a(f"e{prefix}{i:04d}", "threatfox:1")]} for i in range(n)}
    put(driver, starts, [f"e{u}" for u in starts])
    return sorted(starts)


# --------------------------------------------------------------------------- #
# S2-T1 plan shape, and one statement text per batch
# --------------------------------------------------------------------------- #


def _operators(plan: Any) -> List[Tuple[str, str]]:
    out = [(str(plan.get("operatorType", "")), str((plan.get("args") or {}).get("Details", "")))]
    for child in plan.get("children") or []:
        out.extend(_operators(child))
    return out


def _plan_shape_problems(ops: List[Tuple[str, str]]) -> List[str]:
    """The S2-T1 plan-shape clauses (0.6.2.4) a plan breaks: the start nodes bound by element id, no label scan of
    them, no per-row index seek on ``record_ref`` (an index operator that names it; reading ``record_ref`` off a
    node reached by expanding from ``n`` is fine), no scan of every node or relationship."""
    names = [op for op, _d in ops]
    out = []
    if not any(op.startswith("NodeByElementIdSeek") and "n WHERE elementId(n)" in d for op, d in ops):
        out.append("no element id seek")
    if any(op.startswith("NodeByLabelScan") and " n:" in f" {d}" for op, d in ops):
        out.append("label scan of the start nodes")
    if any("Index" in op and "record_ref" in d for op, d in ops):
        out.append("record_ref seek")
    if any(op.startswith(("AllNodesScan", "DirectedAllRelationshipsScan")) for op in names):
        out.append("all scan")
    return out


def _explain(driver, spec: lc.LinkKind) -> List[Tuple[str, str]]:
    """The plan of *spec*'s batch statement as the compiler sends it, every parameter present (null where a per-run
    value has no fixture: ``EXPLAIN`` plans without running)."""
    statement = lc.compile_statement(spec)
    params: Dict[str, Any] = dict.fromkeys(re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", statement))
    params.update(lc_ids=["x"], lc_close_lost=False, lc_close_yielded=False, lc_close_prefixes=[])
    params.update(link_levels={}, stating_join=spec.kind in link_tlp.STATING_JOIN)
    with driver.session() as session:
        return _operators(session.run(f"EXPLAIN {statement}", params).consume().plan)


def test_s2_t1_every_registered_kind_s_batch_statement_has_the_plan_shape(client, raw_driver):
    """S2-T1 for each kind in the registry (the synthetic kind here; S2b's kinds join it when they are registered)."""
    kinds = lc.registered_kinds()
    assert syn.KIND in [k.kind for k in kinds]
    for spec in kinds:
        assert _plan_shape_problems(_explain(raw_driver, spec)) == [], spec.label


def test_s2_t1_the_plan_shape_check_catches_a_per_row_record_ref_seek(client, raw_driver):
    """The record_ref clause can fail: a generator that looks a report up by ``record_ref`` per row (the 396 s
    regression of step 6b) breaks it; the same lookup reached by expanding from ``n`` does not."""
    spec = lc.get_kind(syn.KIND)
    fields = ", ".join(f"{f}: _t3_m.{f}" for f in syn.FIELDS)
    head = "UNWIND coalesce(n.lc_in2, []) AS _t3_s WITH n, apoc.convert.fromJsonMap(_t3_s) AS _t3_m "
    tail = f'MATCH (e:{syn.END} {{uuid: _t3_m.to}}) RETURN e, {{g: "t3", {fields}}} AS a'
    seek = head + "MATCH (rep:LcReport {record_ref: _t3_m.key}) " + tail
    expand = (
        head + "WITH n, _t3_m WHERE _t3_m.key IN [(n)<-[:REPORTS_INDICATOR]-(rep:LcReport) | rep.record_ref] " + tail
    )

    def variant(body: str) -> lc.LinkKind:
        gen = lc.Generator("t3", body, spec.generators[1].starts, spec.generators[1].reads, ("alienvault_otx",), True)
        return lc.LinkKind(spec.rel_type, spec.start, spec.end, (spec.generators[0], gen))

    with raw_driver.session() as session:
        session.run("CREATE INDEX lc_test_report_ref IF NOT EXISTS FOR (r:LcReport) ON (r.record_ref)").consume()
        session.run("CALL db.awaitIndexes(60)").consume()
    try:
        assert "record_ref seek" in _plan_shape_problems(_explain(raw_driver, variant(seek)))
        assert _plan_shape_problems(_explain(raw_driver, variant(expand))) == []
    finally:
        with raw_driver.session() as session:
            session.run("DROP INDEX lc_test_report_ref IF EXISTS").consume()


def test_the_batch_statement_binds_start_nodes_by_id_and_never_seeks_a_record_ref(client, raw_driver, monkeypatch):
    starts = {f"s{i}": {"lc_in": [a("e1", "threatfox:1")], "lc_in2": [a("e2", "alienvault_otx:p1")]} for i in range(5)}
    put(raw_driver, starts, ["e1", "e2"])
    sent: List[Tuple[str, Dict[str, Any]]] = []
    real = client.run_strict

    def spy(query, params=None):
        sent.append((query, dict(params or {})))
        return real(query, params)

    monkeypatch.setattr(client, "run_strict", spy)
    spec = lc.get_kind(syn.KIND)
    small = lc.LinkKind(spec.rel_type, spec.start, spec.end, spec.generators, batch_size=2)
    result = lc.compile_kind(client, small, {"link_levels": client.read_link_levels()})
    assert result.ok and result.stats["batches"] == 3
    # a compile batch carries the close flags (2026-12-19, S2c: no mode parameter)
    batches = [(q, p) for q, p in sent if "lc_close_lost" in p]
    assert len(batches) == 3 and len({q for q, _p in batches}) == 1, "one statement text for every batch"
    statement, params = batches[0]
    with raw_driver.session() as session:
        for verb in ("EXPLAIN", "PROFILE"):
            plan = session.run(f"{verb} {statement}", params).consume()
            ops = _operators(plan.profile if verb == "PROFILE" else plan.plan)
            assert _plan_shape_problems(ops) == [], [op for op, _d in ops]


# --------------------------------------------------------------------------- #
# Compile = derive; the debug entry; the derive mutants at compile level (S2-T7)
# --------------------------------------------------------------------------- #

R_KEYS = ["alienvault_otx:p1", "alienvault_otx:p2", "cisa_ics:a1"]
F_KEYS = ["threatfox:1", "threatfox:2", "misp", "nvd"]
C_KEYS = ["coreideas:c1", "coreideas"]
LEVELS = list(link_tlp.TLP_LEVELS) + ["AMBER", " Green ", None, "bogus", "tlp:red"]
LABELS = list(link_tlp.PRECEDENCE[:5]) + ["coreideas_curated", None]
CONFS = [None, 0.5, 0.6, 0.8, 1.0, 1]


def _random_fixture(
    rng: random.Random, n_starts: int = 60, n_ends: int = 8
) -> Tuple[Pairs, Dict[Tuple[str, str], list]]:
    starts: Pairs = {}
    by_pair: Dict[Tuple[str, str], list] = {}
    for i in range(n_starts):
        uuid = f"r{i:03d}"
        inputs: Dict[str, List[Dict[str, Any]]] = {"lc_in": [], "lc_in2": []}
        for _ in range(rng.randint(0, 6)):
            kind = rng.choice(["R", "F", "F", "C"])
            key = rng.choice({"R": R_KEYS, "F": F_KEYS, "C": C_KEYS}[kind])
            x = a(
                f"e{rng.randrange(n_ends)}",
                key,
                rng.choice(LEVELS),
                kind=kind,
                events=[str(rng.choice([1, 7, 52, 501, 506])) for _ in range(rng.randint(0, 2))],
                label=rng.choice(LABELS),
                conf=rng.choice(CONFS),
                cited=rng.sample(["T1001", "T1002"], rng.randint(0, 2)),
                stated=rng.choice([None, True, False]) if kind == "R" else None,
            )
            inputs["lc_in2" if kind == "R" else "lc_in"].append(x)
            by_pair.setdefault((uuid, x["to"]), []).append(x)
        starts[uuid] = inputs
    return starts, by_pair


def _assert_compiled(driver, by_pair: Dict[Tuple[str, str], list]) -> None:
    stored = own(driver)
    assert set(stored) == set(by_pair), "one own link per stated pair, none else"
    for pair, assertions in by_pair.items():
        assert_equals_derive(stored[pair], assertions, pair)


@pytest.fixture
def random_graph(client, raw_driver):
    starts, by_pair = _random_fixture(random.Random(SEED))
    put(raw_driver, starts, [f"e{i}" for i in range(8)])
    assert len(by_pair) > 100
    return by_pair


def test_every_own_link_equals_the_derive_of_its_assertions(client, raw_driver, random_graph):
    result = compile_(client)
    assert result.ok
    _assert_compiled(raw_driver, random_graph)
    assert result.stats["pairs"] == result.stats["written"] == result.stats["created"] == len(random_graph)
    restricted = sum(1 for x in random_graph.values() if expected(x)["restricted_refs"] is not None)
    assert result.stats["restricted"] == restricted > 0


def test_the_debug_entry_gives_the_assertions_and_the_derive_without_writing(client, raw_driver, random_graph):
    before = links(raw_driver)
    rows = lc.debug_kind(client, syn.KIND, {"link_levels": client.read_link_levels()})
    assert links(raw_driver) == before == {}, "the debug entry writes nothing"
    got = {(r["start_uuid"], r["end_uuid"]): r for r in rows}
    assert set(got) == set(random_graph)
    for pair, assertions in random_graph.items():
        row = got[pair]
        assert not row["partner"]
        assert sorted(x["g"] for x in row["assertions"]) == sorted(
            "t2" if x["kind"] == "R" else "t1" for x in assertions
        )
        assert_equals_derive(row["derived"], assertions, pair)


def _derive_text_mutant(edit):
    """A mutant of the compiler's derive text: *edit* applied to ``derive_with``'s fragment."""

    def apply(monkeypatch) -> None:
        real = rp.derive_with
        assert edit(real("_m")) != real("_m"), "the mutant changes the text"
        monkeypatch.setattr(lc, "derive_with", lambda var: edit(real(var)))

    return apply


def _without_key_open_rule(text: str) -> str:
    """The key level without its open rule: a key without a ref takes its strictest record, so one non-open record
    closes it."""
    i = text.index("WHEN any(_dw_o IN _dw_k.os WHERE")
    return text[:i] + text[text.index("ELSE", i) :]


def _set(**names: Any):
    def apply(monkeypatch) -> None:
        for name, value in names.items():
            monkeypatch.setattr(rp, name, value)

    return apply


def _cap_reversed(monkeypatch) -> None:
    real = rp.capped_event_ids
    monkeypatch.setattr(
        rp,
        "capped_event_ids",
        lambda ids, max_events=rp.MAX_EVENT_IDS_PER_EDGE: real(ids, max_events).replace(
            "[_en IN reverse(", "[_en IN (", 1
        ),
    )


@pytest.mark.parametrize(
    "mutant",
    [
        pytest.param(_set(_dw_least=rp._dw_strictest, _dw_strictest=rp._dw_least), id="least-and-most-swapped"),
        pytest.param(
            _set(
                _dw_source_refs=lambda keys: (
                    f'apoc.coll.sort([_dw_y IN {keys} WHERE _dw_y.key CONTAINS ":" | _dw_y.key])'
                )
            ),
            id="non-open-ref-kept-in-source_refs",
        ),
        pytest.param(_derive_text_mutant(_without_key_open_rule), id="key-without-ref-closed-by-one-non-open-record"),
        pytest.param(
            _derive_text_mutant(
                lambda text: re.sub(
                    r"CASE WHEN size\(_dw_c\) > 0 THEN _dw_c ELSE (\S+) END AS _dw_p", r"\1 AS _dw_p", text
                )
            ),
            id="label-pool-not-limited-to-open-assertions",
        ),
        pytest.param(_cap_reversed, id="event-cap-order-reversed"),
    ],
)
def test_s2_t7_a_derive_mutant_fails_the_compile_check(client, raw_driver, random_graph, monkeypatch, mutant):
    mutant(monkeypatch)
    assert compile_(client).ok
    with pytest.raises(AssertionError):
        _assert_compiled(raw_driver, random_graph)


# --------------------------------------------------------------------------- #
# The per-run parameters: $stating_join and $link_levels
# --------------------------------------------------------------------------- #


def _unjoined(by_pair: Dict[Tuple[str, str], list]) -> int:
    return sum(
        link_tlp.derive([{k: v for k, v in x.items() if k != "to"} for x in xs], syn.KIND)["unjoined"]
        for xs in by_pair.values()
    )


def test_a_stating_join_kind_compiles_with_stating_join_and_counts_unjoined(client, raw_driver, monkeypatch):
    """K5-K7 are stating-join kinds: the compile passes ``$stating_join`` true for a kind in ``STATING_JOIN``, so an
    unstated R ref above white makes the R part the strictest (0.4.4.2), and ``unjoined`` counts those pairs. The
    synthetic kind joins the map here; the fixture is chosen so the flag changes stored values."""
    rng = random.Random(SEED + 7)
    starts: Pairs = {}
    by_pair: Dict[Tuple[str, str], list] = {}
    for i in range(40):  # R refs above white and at white, stated or not, beside an F record
        uuid, end = f"j{i:02d}", f"e{i % 8}"
        xs = [
            a(end, key, rng.choice(["white", "green", "amber", "red"]), stated=rng.choice([True, False, None]))
            for key in rng.sample(R_KEYS, rng.randint(1, 3))
        ]
        f = [a(end, rng.choice(F_KEYS), rng.choice(["white", "amber"]))] if rng.random() < 0.5 else []
        starts[uuid] = {"lc_in": f, "lc_in2": xs}
        by_pair[(uuid, end)] = xs + f
    plain = {pair: expected(xs) for pair, xs in by_pair.items()}
    monkeypatch.setitem(link_tlp.STATING_JOIN, syn.KIND, ("REPORTS_INDICATOR", "REPORTS_MALWARE"))
    joined = {pair: expected(xs) for pair, xs in by_pair.items()}
    assert sum(plain[p] != joined[p] for p in by_pair) > 5, "the flag changes some links"
    unjoined = _unjoined(by_pair)
    assert unjoined > 5
    put(raw_driver, starts, [f"e{i}" for i in range(8)])
    result = compile_(client)
    assert result.ok
    _assert_compiled(raw_driver, by_pair)
    assert result.stats["unjoined"] == unjoined


def _report_levels_graph(driver) -> None:
    """``alienvault_otx:p1`` has a report node at amber, ``p3`` one at white, ``p2`` none although an item edge
    carries it (a missing ref, amber in the map)."""
    with driver.session() as session:
        session.run(
            f'CREATE (:ThreatReport:{LABEL} {{record_ref: "alienvault_otx:p1", tlp: "amber"}}), '
            f'(:ThreatReport:{LABEL} {{record_ref: "alienvault_otx:p3", tlp: "white"}}), '
            f'(:{syn.START}:{LABEL} {{uuid: "item"}})-[:SOURCED_FROM {{source_refs: ["alienvault_otx:p2"]}}]->'
            f'(:Source:{LABEL} {{source_id: "alienvault_otx"}})'
        ).consume()


@pytest.mark.parametrize("dropped", [False, True], ids=["map-passed", "map-dropped-mutant"])
def test_the_levels_map_reaches_the_generators(client, raw_driver, monkeypatch, dropped):
    """``$link_levels`` is the pass's levels map: a ref whose report node is above white, or that has no node, is
    restricted. With the map dropped (the mutant), the refs read as their write level and the check fails."""
    xs = [
        a("e1", "threatfox:1"),
        a("e1", "alienvault_otx:p1", stated=True),
        a("e1", "alienvault_otx:p2", stated=True),
        a("e1", "alienvault_otx:p3", stated=True),
    ]
    put(raw_driver, {"s1": {"lc_in": xs[:1], "lc_in2": xs[1:]}}, ["e1"])
    _report_levels_graph(raw_driver)
    levels = client.read_link_levels()
    param = levels.as_param()
    assert param == {"alienvault_otx:p1": "amber", "alienvault_otx:p2": "amber"}
    if dropped:
        monkeypatch.setattr(link_tlp.LinkLevels, "as_param", lambda self: {})
    assert lc.compile_kind(client, syn.KIND, {"link_levels": levels}).ok
    stored = own(raw_driver)[("s1", "e1")]

    def check() -> None:
        assert_equals_derive(stored, xs, "s1", link_levels=param)
        assert stored["restricted_refs"] == ["amber|alienvault_otx:p1", "amber|alienvault_otx:p2"]
        assert stored["source_refs"] == ["alienvault_otx:p3", "threatfox:1"]

    if dropped:
        with pytest.raises(AssertionError):
            check()
    else:
        check()


# --------------------------------------------------------------------------- #
# S2-T10 change-only write (GC-P-CHANGE)
# --------------------------------------------------------------------------- #


def test_s2_t10_updated_at_moves_only_on_a_changed_link_and_a_second_compile_writes_nothing(client, raw_driver):
    starts = {
        "s1": {"lc_in": [a("e1", "threatfox:1", conf=1.0)]},
        "s2": {"lc_in": [a("e2", "misp", "amber")]},
        "s3": {"lc_in2": [a("e3", "alienvault_otx:p1", stated=True)]},
    }
    put(raw_driver, starts, ["e1", "e2", "e3"])
    assert compile_(client).stats["written"] == 3
    first = own(raw_driver)
    for p in first.values():
        assert p["created_at"] == p["imported_at"] == p["updated_at"]
    second = compile_(client)
    assert second.stats["written"] == 0 and second.stats["unchanged"] == 3
    assert own(raw_driver) == first, "nothing written, no time moved"

    set_inputs(raw_driver, "s2", [a("e2", "misp", "amber"), a("e2", "threatfox:2")])
    third = compile_(client)
    assert third.stats["written"] == 1 and third.stats["unchanged"] == 2
    now = own(raw_driver)
    for pair in first:
        moved = now[pair]["updated_at"] != first[pair]["updated_at"]
        assert moved == (pair == ("s2", "e2")), pair
        assert (now[pair]["created_at"] != first[pair]["created_at"]) == moved
    assert now[("s2", "e2")]["sources"] == ["threatfox"]
    reopened = now[("s2", "e2")]
    assert reopened["created_at"] == reopened["imported_at"] == reopened["updated_at"], (
        "the stored link had no open assertion and now has one: both times reset (0.4.8)"
    )
    set_inputs(raw_driver, "s2", [a("e2", "misp", "amber"), a("e2", "threatfox:2", conf=0.9)])
    assert compile_(client).stats["written"] == 1
    changed = own(raw_driver)[("s2", "e2")]
    assert changed["updated_at"] > reopened["updated_at"]
    assert changed["created_at"] == reopened["created_at"] and changed["imported_at"] == reopened["imported_at"]


def _set_link(driver, s: str, e: str, cypher: str) -> None:
    with driver.session() as session:
        session.run(
            f"MATCH (:{syn.START} {{uuid: $s}})-[r:INDICATES {{edgeguard_managed: true}}]->(:{syn.END} {{uuid: $e}}) "
            + cypher,
            s=s,
            e=e,
        ).consume()


def test_s2_t10_a_value_of_another_type_and_a_null_value_are_rewritten(client, raw_driver):
    put(raw_driver, {"s1": {"lc_in": [a("e1", "threatfox:1", conf=1.0)]}}, ["e1"])
    compile_(client)
    stored = own(raw_driver)[("s1", "e1")]
    assert stored["confidence_score"] == 1.0 and isinstance(stored["confidence_score"], float)
    cases = [
        ('SET r.sources = "[threatfox]"', "a list stored as a string"),
        ("SET r.confidence_score = 1", "1 where the derive gives 1.0"),
        ('SET r.tlp = "amber"', "a value the derive gives as null"),
        ("SET r.restricted_refs = []", "[] where the derive gives null"),
        ("SET r.misp_event_ids = [1]", "a number where the derive gives text"),
        ("SET r.sources = 5", "a number where the derive gives a list (read as a list by the time rule)"),
        ("SET r.sources = true", "a boolean where the derive gives a list"),
    ]
    for cypher, why in cases:
        _set_link(raw_driver, "s1", "e1", cypher)
        result = compile_(client)
        assert result.ok and result.stats["written"] == 1, why
        now = own(raw_driver)[("s1", "e1")]
        assert_equals_derive(now, [a("e1", "threatfox:1", conf=1.0)], why)
        assert "tlp" not in now and "restricted_refs" not in now, f"{why}: a null value removes the property"
        assert now["updated_at"] > stored["updated_at"], why
        stored = now


def test_s2_t10_a_missing_time_is_filled_without_moving_updated_at(client, raw_driver):
    put(raw_driver, {"s1": {"lc_in": [a("e1", "threatfox:1")]}}, ["e1"])
    compile_(client)
    before = own(raw_driver)[("s1", "e1")]
    _set_link(raw_driver, "s1", "e1", "REMOVE r.imported_at")
    assert compile_(client).stats["written"] == 1
    after = own(raw_driver)[("s1", "e1")]
    assert after["imported_at"] is not None and after["updated_at"] == before["updated_at"]
    assert compile_(client).stats["written"] == 0


# --------------------------------------------------------------------------- #
# S2-T11 graft 1 (GC-P-ONLYINPUT)
# --------------------------------------------------------------------------- #


def test_s2_t11_a_node_that_loses_its_only_input_loses_its_link(client, raw_driver):
    put(raw_driver, {"s1": {"lc_in": [a("e1", "threatfox:1")]}, "s2": {"lc_in": [a("e2", "misp")]}}, ["e1", "e2"])
    compile_(client)
    assert set(own(raw_driver)) == {("s1", "e1"), ("s2", "e2")}
    set_inputs(raw_driver, "s1")  # no input left: the node is an outer row through its own link only
    result = compile_(client)
    assert result.ok and result.stats["deleted"] == 1 and result.stats["nodes"] == 2
    assert set(own(raw_driver)) == {("s2", "e2")}


def test_s2_t7_a_generator_reading_r_sources_fails_the_only_input_check(client, raw_driver):
    """A generator that reads the kind's own links (``r.sources``) keeps a link alive on its own output: the node
    that loses its only input keeps its link. ``validate`` refuses such a body (it names the link type), so the
    mutant is put in the registry directly."""
    body = (
        f"MATCH (n)-[_t9_r:INDICATES]->(e:{syn.END}) UNWIND coalesce(_t9_r.sources, []) AS _t9_f "
        'RETURN e, {g: "t9", kind: "F", feed: _t9_f, key: _t9_f, level: "white", events: [], label: null, '
        'conf: null, cited: [], stated: null, rec: ""} AS a'
    )
    reader = lc.Generator(
        gid="t9",
        body=body,
        starts=f"MATCH (n:{syn.START})-[:INDICATES]->() RETURN n",
        reads=(lc.Reads(syn.START, "the own links' sources"),),
    )
    spec = lc.get_kind(syn.KIND)
    with pytest.raises(ValueError):
        lc.validate(dataclasses.replace(spec, generators=spec.generators + (reader,)))
    # Restored by hand: the client fixture unregisters the kind before monkeypatch's teardown would run.
    lc._REGISTRY[syn.KIND] = dataclasses.replace(spec, generators=spec.generators + (reader,))
    try:
        with pytest.raises(AssertionError):
            test_s2_t11_a_node_that_loses_its_only_input_loses_its_link(client, raw_driver)
    finally:
        lc._REGISTRY[syn.KIND] = spec


def test_s2_t11_an_own_link_on_a_pair_a_partner_holds_yields(client, raw_driver):
    put(raw_driver, {"s1": {"lc_in": [a("e1", "threatfox:1")]}}, ["e1"])
    compile_(client)
    add_partner(raw_driver, [("s1", "e1")])
    held = partner(raw_driver)
    result = compile_(client)
    assert result.ok and result.stats["yielded"] == 1 and result.stats["deleted"] == 1
    assert result.stats["partner"] == 1 and result.stats["pairs"] == 1 and result.stats["written"] == 0
    assert own(raw_driver) == {} and partner(raw_driver) == held


# --------------------------------------------------------------------------- #
# S2-T12 the partner guard in three orders (GC-R3, GC-F1 as changed by O-C8)
# --------------------------------------------------------------------------- #


def _partner_orders(client, driver) -> None:
    """The three orders; raises AssertionError when an order does not end with the partner link only, or when a
    partner link is written, marked or deleted."""
    starts = {u: {"lc_in": [a(f"e{u}", "threatfox:1")]} for u in ("rf", "pf", "rb")}
    put(driver, starts, [f"e{u}" for u in starts])
    # record first, then the partner link
    compile_(client)
    add_partner(driver, [("rf", "erf")])
    # partner first, then the record
    set_inputs(driver, "pf")
    with driver.session() as session:
        session.run(f'MATCH (:{syn.START} {{uuid: "pf"}})-[r:INDICATES]->() DELETE r').consume()
    add_partner(driver, [("pf", "epf")])
    held = partner(driver)
    compile_(client)
    set_inputs(driver, "pf", [a("epf", "threatfox:1")])
    compile_(client)
    # record, record gone, partner link, record back
    set_inputs(driver, "rb")
    compile_(client)
    add_partner(driver, [("rb", "erb")])
    held = partner(driver)
    set_inputs(driver, "rb", [a("erb", "threatfox:1")])
    compile_(client)
    compile_(client)
    assert own(driver) == {}, "every pair ends with the partner link only"
    assert partner(driver) == held, "a partner link is never written, marked or deleted"
    assert set(held) == {("rf", "erf"), ("pf", "epf"), ("rb", "erb")}
    for p in held.values():
        assert set(p) == {"sources", "note", "_id"}


def test_s2_t12_a_pair_with_a_partner_link_ends_with_the_partner_link_only(client, raw_driver):
    _partner_orders(client, raw_driver)


def test_s2_t7_the_partner_guard_dropped_fails_the_partner_check(client, raw_driver, monkeypatch):
    monkeypatch.setattr(lc, "_partner_held", lambda spec, start, end: "false")
    with pytest.raises(AssertionError):
        _partner_orders(client, raw_driver)


# --------------------------------------------------------------------------- #
# S2-T9 the share guard and input health (GC-P-REFUSED, GC-P-HEALTH)
# --------------------------------------------------------------------------- #


def _lose(driver, uuids: Iterable[str]) -> None:
    with driver.session() as session:
        session.run(
            f"UNWIND $u AS u MATCH (n:{syn.START} {{uuid: u}}) REMOVE n.lc_in, n.lc_in2", u=list(uuids)
        ).consume()


def _closed_as(stored: Dict[str, Any], now: Dict[str, Any]) -> None:
    want = link_tlp.closed_form(stored)
    for f in link_tlp.CLOSED_FORM_FIELDS:
        assert now.get(f) == want[f], f
    for f in ("match_type", "confidence_score", "cited_ids", "created_at", "imported_at"):
        assert now.get(f) == stored.get(f), f
    assert now["updated_at"] > stored["updated_at"]


def test_s2_t9_gc_p_refused_closes_the_lost_links_fails_and_counts(client, raw_driver, monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    uuids = many(raw_driver, 100)
    compile_(client)
    before = own(raw_driver)
    _lose(raw_driver, uuids[:10])
    count = refused_count()
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert not result.ok and result.failed == ["refused"]
    assert result.stats["lost"] == 10 and result.stats["closed"] == 10 and result.stats["deleted"] == 0
    assert refused_count() == count + 1
    now = own(raw_driver)
    assert set(now) == set(before), "closed, not deleted"
    for u in uuids[:10]:
        _closed_as(before[(u, f"e{u}")], now[(u, f"e{u}")])
        assert now[(u, f"e{u}")]["restricted_refs"] == ["amber|threatfox:1"] and now[(u, f"e{u}")]["tlp"] == "amber"
    for u in uuids[10:]:
        assert now[(u, f"e{u}")] == before[(u, f"e{u}")]
    lines = [r for r in caplog.records if r.getMessage().startswith("[LINK-COMPILE-REFUSED]")]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (
            logging.ERROR,
            f"[LINK-COMPILE-REFUSED] {KIND_LABEL}: 10 of 100 links lost every record "
            "(above max(0.05 × own, 0)): closed, not deleted",
        )
    ]


def test_s2_t7_the_share_guard_off_fails_the_refusal_check(client, raw_driver, monkeypatch, caplog):
    real = lc.decide_stale
    monkeypatch.setattr(
        lc,
        "decide_stale",
        lambda own, lost, y, cites, unhealthy, share, floor: real(own, lost, y, cites, unhealthy, 1.0, floor),
    )
    with pytest.raises(AssertionError):
        test_s2_t9_gc_p_refused_closes_the_lost_links_fails_and_counts(client, raw_driver, monkeypatch, caplog)


def test_s2_t9_the_floor_lets_a_small_kind_delete(client, raw_driver):
    uuids = many(raw_driver, 145)
    compile_(client)
    _lose(raw_driver, uuids[:8])
    result = compile_(client)
    assert result.ok and result.stats["deleted"] == 8 and result.stats["closed"] == 0
    assert len(own(raw_driver)) == 137


def test_s2_t9_yields_are_deleted_with_a_warning_and_never_refuse(client, raw_driver, caplog):
    uuids = many(raw_driver, 1000)
    compile_(client)
    add_partner(raw_driver, [(u, f"e{u}") for u in uuids[:60]])
    count = refused_count()
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert result.ok and result.stats["yielded"] == 60 and result.stats["deleted"] == 60
    assert result.stats["plan_yielded"] == 60 and result.stats["lost"] == 0
    assert refused_count() == count and len(own(raw_driver)) == 940 and len(partner(raw_driver)) == 60
    assert [r.getMessage() for r in caplog.records if "[LINK-COMPILE-YIELD]" in r.getMessage()] == [
        f"[LINK-COMPILE-YIELD] {KIND_LABEL}: 60 of 1000 links yielded to partner links"
    ]


def test_s2_t9_an_own_link_beside_a_partner_link_whose_records_are_gone_yields(client, raw_driver, monkeypatch, caplog):
    """0.6.1.2, 0.6.2.2.6: an own link on a pair a partner link joins yields whether or not a generator still states
    the pair. It is not lost (no refusal from it, the share guard's floor at 0 here), it is deleted, and the pair ends
    with the partner link only (0.6.2.3)."""
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    uuids = many(raw_driver, 100)
    compile_(client)
    _lose(raw_driver, uuids[:10])
    add_partner(raw_driver, [(u, f"e{u}") for u in uuids[:10]])
    held = partner(raw_driver)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert result.ok and result.failed == []
    assert result.stats["lost"] == 0 and result.stats["plan_yielded"] == 10
    assert result.stats["yielded"] == 10 and result.stats["deleted"] == 10 and result.stats["closed"] == 0
    assert set(own(raw_driver)) == {(u, f"e{u}") for u in uuids[10:]} and partner(raw_driver) == held
    assert not [r for r in caplog.records if "[LINK-COMPILE-REFUSED]" in r.getMessage()]
    assert [r.getMessage() for r in caplog.records if "[LINK-COMPILE-YIELD]" in r.getMessage()] == [
        f"[LINK-COMPILE-YIELD] {KIND_LABEL}: 10 of 100 links yielded to partner links"
    ]


@pytest.mark.parametrize(
    "env, deleted, closed",
    [
        ({"EDGEGUARD_LINK_REMOVAL_MAX_SHARE": "1"}, 10, 0),
        ({"EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE": "1"}, 10, 0),  # the old name, read while the new one is unset
        ({"EDGEGUARD_LINK_REMOVAL_MAX_SHARE": "0"}, 0, 12),
    ],
    ids=["share-1-deletes", "old-name-read", "share-0-closes"],
)
def test_s2_t9_share_one_deletes_and_share_zero_holds(client, raw_driver, monkeypatch, caplog, env, deleted, closed):
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    uuids = many(raw_driver, 100)
    compile_(client)
    _lose(raw_driver, uuids[:10])
    add_partner(raw_driver, [(u, f"e{u}") for u in uuids[50:52]])
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert result.ok, "share 0 is a hold, not a failure"
    assert result.stats["deleted"] == deleted + (2 if not closed else 0) and result.stats["closed"] == closed
    hold = [r for r in caplog.records if "[LINK-COMPILE-HOLD]" in r.getMessage()]
    assert len(hold) == (1 if closed else 0)
    if closed:
        assert hold[0].levelno == logging.WARNING
        assert len(own(raw_driver)) == 100 and all(own(raw_driver)[(u, f"e{u}")]["sources"] == [] for u in uuids[50:52])


def _health_graph(driver) -> List[str]:
    """Seven start nodes: three with an open OTX ref, one (``o3``) whose only OTX ref is amber (its link cites the feed
    through ``restricted_refs`` only), three with a ThreatFox record only; the OTX feed's Source node."""
    starts = {
        **{f"o{i}": {"lc_in2": [a(f"eo{i}", f"alienvault_otx:p{i}", stated=True)]} for i in range(3)},
        "o3": {"lc_in2": [a("eo3", "alienvault_otx:p3", "amber", stated=True)]},
        **{f"t{i}": {"lc_in": [a(f"et{i}", "threatfox:1")]} for i in range(3)},
    }
    put(driver, starts, [f"e{u}" for u in starts])
    with driver.session() as session:
        session.run(f"CREATE (:Source:{LABEL} {{source_id: 'alienvault_otx'}})").consume()
    return sorted(starts)


def _input_lines(caplog) -> List[Tuple[int, str]]:
    return [(r.levelno, r.getMessage()) for r in caplog.records if r.getMessage().startswith("[LINK-COMPILE-INPUT]")]


@pytest.mark.parametrize("pass_name", ["build", "settle"])
def test_s2_t9_gc_p_health_a_failed_report_phase_closes_the_lost_links_that_cite_it(
    client, raw_driver, caplog, pass_name
):
    _health_graph(raw_driver)
    compile_(client)
    restricted_only = own(raw_driver)[("o3", "eo3")]
    assert restricted_only["restricted_refs"] == ["amber|alienvault_otx:p3"] and not restricted_only["source_refs"]
    _lose(raw_driver, ["o0", "o1", "o3", "t0"])
    client.write_report_phase_result(["alienvault_otx"])
    count = refused_count()
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        if pass_name == "build":  # the build reads the stored result
            result = compile_(client)
        else:  # the settle takes the run's own result
            with raw_driver.session() as session:
                ids = [r["id"] for r in session.run(f"MATCH (n:{syn.START}) RETURN elementId(n) AS id")]
            client.write_report_phase_result([])
            result = compile_(client, ids, report_phase_failed={"alienvault_otx": True, "cisa_ics": False})
    assert not result.ok and result.failed == ["refused"] and refused_count() == count + 1
    assert result.stats["closed"] == 3 and result.stats["deleted"] == 1
    now = own(raw_driver)
    assert ("t0", "et0") not in now and now[("o0", "eo0")]["sources"] == [] and now[("o1", "eo1")]["tlp"] == "amber"
    assert ("o3", "eo3") in now, "a lost link citing the feed through restricted_refs only is closed, not deleted"
    assert _input_lines(caplog) == [
        (
            logging.ERROR,
            f"[LINK-COMPILE-INPUT] {KIND_LABEL}: alienvault_otx report_phase_failed: 3 stale link(s) closed, not deleted",
        )
    ]


def test_s2_t9_gc_p_health_refs_and_no_report_node_close_and_fail(client, raw_driver, caplog):
    _health_graph(raw_driver)
    compile_(client)
    with raw_driver.session() as session:  # an item edge with an OTX ref, and no report node in the graph
        session.run(
            f"MATCH (s:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
            f"CREATE (:{syn.START}:{LABEL} {{uuid: 'item'}})-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p0']}}]->(s)"
        ).consume()
    assert "alienvault_otx" in client.read_link_levels().feeds_without_nodes
    _lose(raw_driver, ["o2", "o3"])
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert not result.ok and result.stats["closed"] == 2 and result.stats["deleted"] == 0
    assert ("o3", "eo3") in own(raw_driver)
    assert _input_lines(caplog) == [
        (
            logging.ERROR,
            f"[LINK-COMPILE-INPUT] {KIND_LABEL}: alienvault_otx no_report_nodes: 2 stale link(s) closed, not deleted",
        )
    ]


def test_s2_t9_an_unhealthy_feed_no_lost_link_cites_only_warns(client, raw_driver, caplog):
    """A yield that cites the feed is no lost link (0.6.1.5): it neither refuses nor is closed."""
    _health_graph(raw_driver)
    compile_(client)
    _lose(raw_driver, ["t1"])
    add_partner(raw_driver, [("o0", "eo0")])  # a yield on a pair stated by an OTX ref
    client.write_report_phase_result(["alienvault_otx"])
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert result.ok and result.stats["deleted"] == 2 and result.stats["closed"] == 0
    assert result.stats["yielded"] == 1 and ("o0", "eo0") not in own(raw_driver)
    assert _input_lines(caplog) == [
        (
            logging.WARNING,
            f"[LINK-COMPILE-INPUT] {KIND_LABEL}: alienvault_otx report_phase_failed: 0 stale link(s) closed, not deleted",
        )
    ]


def test_s2_t9_an_empty_cisa_ics_feed_is_healthy(client, raw_driver, caplog):
    """A deployment with the CISA ICS feed empty (no advisories, no refs) passes a kind that reads it."""
    lc.unregister(syn.KIND)
    lc.register(syn.synthetic_kind(report_feeds=("cisa_ics",)))
    uuids = many(raw_driver, 4)
    compile_(client)
    _lose(raw_driver, uuids[:1])
    assert "cisa_ics" in client.read_link_levels().feeds_without_nodes
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert result.ok and result.stats["deleted"] == 1 and not _input_lines(caplog)


def test_s2_t7_a_skipped_deletion_fails_the_deletion_check(client, raw_driver, monkeypatch):
    def check() -> None:
        uuids = many(raw_driver, 145, prefix=f"d{random.random():.6f}"[2:6])
        compile_(client)
        _lose(raw_driver, uuids[:8])
        compile_(client)
        assert {s for s, _e in own(raw_driver)} == set(uuids[8:]), "the lost links are deleted"

    check()
    _wipe(raw_driver)
    monkeypatch.setattr(lc, "_DELETE_STALE", "")
    with pytest.raises(AssertionError):
        check()


# --------------------------------------------------------------------------- #
# The settle's scope (0.6.1.4)
# --------------------------------------------------------------------------- #


def test_a_settle_compiles_its_visit_set_only_and_counts_every_own_link(client, raw_driver):
    uuids = many(raw_driver, 6)
    compile_(client)
    _lose(raw_driver, uuids[:2])
    with raw_driver.session() as session:
        visit = [
            session.run(f"MATCH (n:{syn.START} {{uuid: $u}}) RETURN elementId(n) AS id", u=uuids[0]).single()["id"]
        ]
    result = compile_(client, visit, report_phase_failed={})
    assert result.pass_name == "settle" and result.ok
    assert result.stats["own"] == 6 and result.stats["lost"] == 1 and result.stats["deleted"] == 1
    assert {s for s, _e in own(raw_driver)} == set(uuids[1:]), "a node outside the visit set is not compiled"


def _settle_after_an_item_write(client, driver) -> None:
    """A run that writes only a start node's item edge (no report changed): the settle visits that node and gives it
    the build's value."""
    put(driver, {"s1": {"lc_in": [a("e1", "threatfox:1")]}, "s2": {"lc_in": [a("e2", "threatfox:1")]}}, ["e1", "e2"])
    compile_(client)
    run_start = lc.read_run_start(client)
    set_inputs(driver, "s1", [a("e1", "threatfox:1", "amber")])
    with driver.session() as session:
        session.run(
            f"MATCH (n:{syn.START} {{uuid: $u}}) MERGE (s:Source:{LABEL} {{source_id: $f}}) "
            "CREATE (n)-[:SOURCED_FROM {updated_at: datetime()}]->(s)",
            u="s1",
            f="threatfox",
        ).consume()
    result = lc.settle_kinds(
        client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=[syn.KIND]
    )
    assert result.ok and result.visited == 1
    assert own(driver)[("s1", "e1")]["tlp"] == "amber", "the settle compiles a node whose item edge the run wrote"


def test_a_settle_visits_a_node_whose_item_edge_the_run_wrote(client, raw_driver):
    _settle_after_an_item_write(client, raw_driver)


def test_s2_t7_a_settle_visiting_report_changes_only_fails_the_item_write_check(client, raw_driver, monkeypatch):
    real = lc.touched_statements

    def reports_only(labels, created):
        out = dict(real(labels, created))
        out["written"] = "MATCH (n) WHERE false RETURN [] AS labels, elementId(n) AS id"
        return out

    monkeypatch.setattr(lc, "touched_statements", reports_only)
    with pytest.raises(AssertionError):
        _settle_after_an_item_write(client, raw_driver)


# --------------------------------------------------------------------------- #
# The closed form (0.6.3)
# --------------------------------------------------------------------------- #

_STORED_POOL = {
    "sources": [["threatfox"], ["misp", "alienvault_otx"], [], "misp", None],
    "source_refs": [["threatfox:1"], ["alienvault_otx:p1", "threatfox:2"], [], None, "cisa_ics:a1"],
    "misp_event_ids": [["52", "7"], [], None, ["0362", "x1"], 9, ["1e19", "52"], [str(i) for i in range(150)]],
    "restricted_refs": [
        ["amber|alienvault_otx:p1"],
        ["red|threatfox:1", "green|misp"],
        ["nopipe", "TLP:RED|nvd", "bogus|cisa_ics:a1"],
        None,
        "amber|misp",
    ],
    "restricted_event_ids": [["501"], None, ["52", "e1"], [], ["9e18", "1E400"], [f"x{i}" for i in range(120)]],
    "claim_tlps": [["white|coreideas:c1"], ["red|coreideas", "green|coreideas:c1"], None, ["x"]],
    "tlp": [None, "green", "amber", "red", "AMBER+STRICT", "bogus"],
    "match_type": ["otx_pulse", None],
    "confidence_score": [0.6, None],
}


def test_the_closed_form_in_cypher_equals_its_python_model(client, raw_driver):
    rng = random.Random(SEED)
    rows = []
    for _ in range(300):
        props = {k: rng.choice(v) for k, v in _STORED_POOL.items()}
        rows.append({k: v for k, v in props.items() if v is not None})
    with raw_driver.session() as session:
        got = [
            r["c"]
            for r in session.run(
                f"UNWIND range(0, size($rows) - 1) AS i CREATE (s:{syn.START}:{LABEL})-[r:INDICATES]->(e:{syn.END}:{LABEL}) "
                f"SET r = $rows[i] WITH i, r RETURN i, {rp.closed_form('r')} AS c ORDER BY i",
                rows=rows,
            )
        ]
    for stored, cypher in zip(rows, got, strict=True):
        assert cypher == link_tlp.closed_form(stored), stored


def _ids_by_element_id(driver) -> List[Tuple[str, str]]:
    with driver.session() as session:
        return sorted(
            (r["id"], r["u"]) for r in session.run(f"MATCH (n:{syn.START}) RETURN elementId(n) AS id, n.uuid AS u")
        )


def test_a_compile_batch_that_fails_twice_closes_its_nodes_links(client, raw_driver, caplog, monkeypatch):
    """0.8: a compile batch (its plan read succeeded) that fails twice: retried once whole, then its nodes' own links
    take the closed form through the close statement with the pass's parameters; the other batches compile."""
    many(raw_driver, 6)
    lc.unregister(syn.KIND)
    lc.register(syn.synthetic_kind(batch_size=2))
    compile_(client)
    before = own(raw_driver)
    ids = _ids_by_element_id(raw_driver)
    batch = [u for _id, u in ids[2:4]]
    set_inputs(raw_driver, batch[0], [a(f"e{batch[0]}", "threatfox:1"), a(f"e{batch[0]}", "misp")])
    set_inputs(raw_driver, ids[0][1], [a(f"e{ids[0][1]}", "threatfox:2")])
    sent: List[str] = []
    real = client.run_strict

    def spy(query, params=None):
        # 2026-12-19 (S2c): the statements carry no mode parameter; a compile batch has the close flags, the close
        # statement is its own text.
        values = params or {}
        spec = lc.get_kind(syn.KIND)
        if "lc_close_lost" in values:
            mode = "compile"
        elif query == lc.close_statement(spec):
            mode = "close"
        else:
            mode = "plan" if "lc_ids" in values else "other"
        sent.append(mode)
        if mode == "compile" and ids[2][0] in params["lc_ids"]:
            raise RuntimeError("injected compile failure")
        return real(query, params)

    monkeypatch.setattr(client, "run_strict", spy)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = compile_(client)
    assert not result.ok and result.failed == ["batch"]
    assert sent.count("compile") == 4 and sent.count("close") == 1, sent
    assert result.stats["batches_retried"] == 1 and result.stats["batches_failed"] == 1
    assert result.stats["closed"] == 2 and result.stats["written"] == 1
    now = own(raw_driver)
    for u in batch:
        _closed_as(before[(u, f"e{u}")], now[(u, f"e{u}")])
    assert now[(ids[0][1], f"e{ids[0][1]}")]["source_refs"] == ["threatfox:2"], "the other batches compile"
    msgs = [(r.levelno, _no_place(r)) for r in caplog.records if r.name == "link_compiler"]
    assert (
        logging.WARNING,
        f"[LINK-COMPILE-RETRY] {KIND_LABEL} build: 2 nodes, RuntimeError; retrying the batch once",
    ) in msgs
    assert (logging.ERROR, f"[LINK-COMPILE-FAILED] {KIND_LABEL} stage=batch 2 nodes: RuntimeError") in msgs


@pytest.mark.parametrize("pass_name", ["build", "settle"])
def test_a_plan_batch_that_fails_twice_fails_the_plan_and_deletes_nothing(
    client, raw_driver, caplog, monkeypatch, pass_name
):
    """0.8, the share guard: lost links spread over a plan batch that fails (a generator raises) and one that
    passes. The partial count (5 of 100) is under the guard (share 0.05, floor 0) but the true one (10) is above:
    the plan pass fails, the build compiles nothing (no link deleted or written), the settle closes its visit set."""
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    many(raw_driver, 100)
    lc.unregister(syn.KIND)
    lc.register(syn.synthetic_kind(batch_size=10))
    compile_(client)
    ids = _ids_by_element_id(raw_driver)
    _lose(raw_driver, [u for _id, u in ids[0:5] + ids[10:15]])
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{syn.START} {{uuid: $u}}) SET n.lc_fault = true", u=ids[9][1]).consume()
    before = own(raw_driver)
    assert len(before) == 100
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        if pass_name == "build":
            result = compile_(client)
        else:
            result = compile_(client, [i for i, _u in ids], report_phase_failed={})
    assert not result.ok and result.failed == ["plan"]
    assert result.stats["deleted"] == 0 and result.stats["written"] == 0
    now = own(raw_driver)
    assert set(now) == set(before), "no link is deleted on a partial count"
    if pass_name == "build":
        assert now == before and result.stats["closed"] == 0
    else:
        assert result.stats["closed"] == 100
        for pair, stored in before.items():
            _closed_as(stored, now[pair])
    msgs = [(r.levelno, _no_place(r)) for r in caplog.records if r.name == "link_compiler"]
    assert (logging.ERROR, f"[LINK-COMPILE-FAILED] {KIND_LABEL} stage=plan 100 nodes: ClientError") in msgs
    assert not [m for _l, m in msgs if "stage=batch" in m]


def test_a_scientific_notation_event_id_compiles_and_closes(client, raw_driver, monkeypatch):
    """An event id such as ``"1e19"`` is text (0.4.6), in an assertion and in a stored link's event lists: the compile
    and the closed form run (``toInteger`` of the whole id raised above 64 bits before S2a)."""
    put(raw_driver, {"s1": {"lc_in": [a("e1", "threatfox:1", events=["1e19", "52"])]}}, ["e1"])
    result = compile_(client)
    assert result.ok
    assert own(raw_driver)[("s1", "e1")]["misp_event_ids"] == ["52", "1e19"]
    _set_link(raw_driver, "s1", "e1", 'SET r.restricted_event_ids = ["9e18", "1E400"]')
    stored = own(raw_driver)[("s1", "e1")]
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    _lose(raw_driver, ["s1"])
    result = compile_(client)
    assert result.ok and result.stats["closed"] == 1
    now = own(raw_driver)[("s1", "e1")]
    _closed_as(stored, now)
    assert now["restricted_event_ids"] == ["52", "1E400", "1e19", "9e18"]


# --------------------------------------------------------------------------- #
# The Sector end (0.6.2.2.4)
# --------------------------------------------------------------------------- #


def test_a_sector_end_is_merged_first_and_global_is_never_linked(client, raw_driver):
    from node_identity import compute_node_uuid

    body = (
        "UNWIND coalesce(n.lc_zones, []) AS _z "
        'RETURN _z AS e, {g: "z1", kind: "F", feed: "misp", key: "misp", level: "white", events: ["3"], '
        'label: "zone_classification", conf: 0.5} AS a'
    )
    spec = lc.LinkKind(
        "TARGETS",
        syn.START,
        "Sector",
        (
            lc.Generator(
                gid="z1",
                body=body,
                starts=f"MATCH (n:{syn.START}) WHERE n.lc_zones IS NOT NULL RETURN n",
                reads=(lc.Reads(syn.START, "lc_zones"),),
            ),
        ),
    )
    with raw_driver.session() as session:
        session.run(f"CREATE (:Sector:{LABEL} {{name: 'energy'}})").consume()
        session.run(
            f"CREATE (:{syn.START}:{LABEL} {{uuid: 'z', lc_zones: ['energy', 'finance', 'global', 'nowhere']}})"
        ).consume()
    try:
        result = lc.compile_kind(client, spec, {"link_levels": client.read_link_levels()})
        assert result.ok and result.stats["pairs"] == 2 and result.stats["written"] == 2
        with raw_driver.session() as session:
            got = {
                r["name"]: r
                for r in session.run(
                    f"MATCH (:{syn.START} {{uuid: 'z'}})-[r:TARGETS {{edgeguard_managed: true}}]->(s:Sector) "
                    "RETURN s.name AS name, s.uuid AS uuid, s.edgeguard_managed AS managed, "
                    "s.edgeguard_enriched AS enriched, r.trg_uuid AS trg, r.sources AS sources"
                )
            }
        assert set(got) == {"energy", "finance"}, "global and an unknown zone are never linked"
        assert got["finance"]["managed"] is True and got["finance"]["uuid"] == compute_node_uuid(
            "Sector", {"name": "finance"}
        )
        assert got["energy"]["enriched"] is True and got["energy"]["managed"] is None, "a partner's sector is enriched"
        assert got["finance"]["trg"] == got["finance"]["uuid"] and got["energy"]["sources"] == ["misp"]
        assert lc.compile_kind(client, spec, {"link_levels": client.read_link_levels()}).stats["written"] == 0
    finally:
        with raw_driver.session() as session:
            session.run(f"MATCH (s:Sector) WHERE NOT s:{LABEL} DETACH DELETE s").consume()


# --------------------------------------------------------------------------- #
# S2-T16 the log lines
# --------------------------------------------------------------------------- #

SENTINELS = ("SENTINEL-NAME", "SENTINEL-KEY", "sentinel_label", "SENTINEL-TITLE", "sentinel-feed")


def test_s2_t16_one_line_per_kind_and_pass_with_its_seconds_and_no_entry_text(client, raw_driver, caplog):
    starts = {
        "s1": {
            "lc_in": [a("e1", "threatfox:SENTINEL-KEY", "amber", label="sentinel_label", feed="sentinel-feed")],
            "lc_in2": [a("e1", "alienvault_otx:SENTINEL-KEY", "red")],
        },
        "s2": {"lc_in": [a("e2", "misp", "amber+strict")]},
    }
    put(raw_driver, starts, ["e1", "e2"], extra={"s1": {"name": "SENTINEL-NAME", "title": "SENTINEL-TITLE"}})
    with raw_driver.session() as session:
        ids = [r["id"] for r in session.run(f"MATCH (n:{syn.START}) RETURN elementId(n) AS id")]
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        settle = compile_(client, ids, report_phase_failed={})
        set_inputs(raw_driver, "s2")
        build = compile_(client)
    assert settle.ok and build.ok and build.stats["deleted"] == 1
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[LINK-COMPILE]")]
    assert len(lines) == 2
    for line, pass_name in zip(lines, ("settle", "build"), strict=True):
        assert line.startswith(f"[LINK-COMPILE] {KIND_LABEL} {pass_name}: ")
        assert re.search(r"; \d+\.\d s \(plan \d+\.\d s\)$", line), line
    assert " 2 with restricted refs;" in lines[0]
    for record in caplog.records:
        message = record.getMessage()
        assert not any(s in message for s in SENTINELS), message
        assert "|" not in message, "no entry text"
