"""The framework clauses of the link compiler on the real compiled kinds, through the build and the settle
(2026-12-19, build spec slice S2c). S2a proved them on its synthetic kind only; here they run on K5 ``ATTRIBUTED_TO``
Malware->ThreatActor, K6 ``INDICATES`` Indicator->Malware and K7 ``INDICATES`` Indicator->CVE:

* S2-T9: the default floor lets 8 lost links of 145 go (GC-P-REFUSED's floor); with the floor 0, 10 lost of 100 at
  the settle close, fail and count (GC-P-REFUSED); the build reads the stored ``Source.report_phase_failed_at`` and
  closes the lost links that cite that feed, failing the kind (GC-P-HEALTH);
* S2-T10 (GC-P-CHANGE): a second build writes nothing; a list stored as a string, a ``confidence_score`` stored as
  ``1`` where the derive gives ``1.0`` and a ``restricted_refs`` stored as ``[]`` are rewritten (``restricted_refs``
  becomes null, never ``[]``), and only the touched link moves its ``updated_at``;
* S2-T11 (GC-P-ONLYINPUT): a node that loses its only input loses its link;
* S2-T12 (GC-R3, GC-F1 as changed by O-C8): in three orders (record first, partner first, record gone and back) the
  pair ends with the partner link only, and the partner link is never written, marked or deleted.

K5 and K6 read tag facts (an OTX fact citing report W, the ``facts`` generators), K7 the report join (report W lists
the indicator and the CVE); its lost input is the report's link and the ref of the indicator's own record, since a
record that still cites W keeps the link (2026-12-22, ``cited_report``). The build is the build's step
(``build_relationships._compile_kinds_step``, the three kinds in order, pass ``build``); the settle is
``link_compiler.settle_kinds`` with the run start read before the writes.
Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
import link_kinds_model as mdl  # noqa: E402
from link_kinds_model import OTX, Edge, W, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import build_relationships as br  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KIND_IDS = list(hist.REAL_KINDS)
KINDS = hist.named(*KIND_IDS)
K5, K6, K7 = KINDS
Pair = Tuple[str, str]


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


def _run(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


# --------------------------------------------------------------------------- #
# Fixtures: n start nodes, one pair each, all ending at one end node
# --------------------------------------------------------------------------- #

END = {K5: ("ThreatActor", "a0", "actor-rk"), K6: ("Malware", "m0", "fam-rk"), K7: ("CVE", "c0", "CVE-2026-8000")}


def _input(kind: link_tlp.Kind, conf: float = 0.5) -> Edge:
    """The start node's OTX item edge: a tag fact citing W (K5, K6), or a record citing W (K7: the report join reads
    the report's links; the record keeps the feed's ``Source``)."""
    if kind == K7:
        return Edge(OTX, records=[record("501", "white", [W])])
    return Edge(
        OTX,
        facts=[fact(kind[0], kind[2], END[kind][2], OTX, "white", "501", [W], q="R", m="misp_attribute_tag", c=conf)],
    )


def _world(kind: link_tlp.Kind, n: int, conf: float = 0.5) -> Tuple[World, List[str]]:
    world = World()
    label, end_uuid, end_name = END[kind]
    world.add(label, end_uuid, end_name)
    starts = [f"s{i:04d}" for i in range(n)]
    for i, uuid in enumerate(starts):
        name = f"203.0.{i // 250}.{i % 250 + 1}" if kind[1] == "Indicator" else f"rk-start-{i}"
        world.add(kind[1], uuid, name, edges=[_input(kind, conf)])
    world.report(W, "white", ["501"], starts + [end_uuid] if kind == K7 else [])
    return world, starts


def _lose(driver, kind: link_tlp.Kind, uuids: List[str]) -> None:
    """The run takes the inputs of *uuids*: K5, K6 their facts (the edge rewritten and stamped, as the sync's writer
    stamps it); K7 their report links (the report's links rewritten) and the refs their records carry (the edge
    rewritten and stamped: a record that still cites W states the link, 2026-12-22)."""
    if kind == K7:
        _set_k7_record(driver, uuids, [])
        _run(
            driver,
            f"MATCH (:ThreatReport:{LABEL} {{record_ref: $w}})-[x:REPORTS_INDICATOR]->(n:{LABEL}) "
            "WHERE n.uuid IN $u DELETE x",
            w=W,
            u=uuids,
        )
    else:
        _run(
            driver,
            f"MATCH (n:{kind[1]}:{LABEL})-[r:SOURCED_FROM]->() WHERE n.uuid IN $u "
            "SET r.link_facts = [], r.updated_at = datetime()",
            u=uuids,
        )


def _set_k7_record(driver, uuids: List[str], refs: List[str]) -> None:
    """The OTX record of the indicators *uuids* carries *refs*, on an edge the run wrote."""
    _run(
        driver,
        f"MATCH (n:{LABEL})-[r:SOURCED_FROM]->() WHERE n.uuid IN $u "
        "SET r.record_tlps = $t, r.source_refs = $refs, r.updated_at = datetime()",
        u=uuids,
        t=[link_records.record_entry(record("501", "white", refs))],
        refs=refs,
    )


def _give_back(driver, kind: link_tlp.Kind, uuid: str) -> None:
    if kind == K7:
        _set_k7_record(driver, [uuid], [W])
        _run(
            driver,
            f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $w}}), (n:{kind[1]}:{LABEL} {{uuid: $u}}) "
            "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true}]->(n)",
            w=W,
            u=uuid,
        )
    else:
        entry = [link_records.fact_entry(x) for x in _input(kind).facts or []]
        _run(
            driver,
            f"MATCH (n:{kind[1]}:{LABEL} {{uuid: $u}})-[r:SOURCED_FROM]->() SET r.link_facts = $f, "
            "r.updated_at = datetime()",
            u=uuid,
            f=entry,
        )


def own(driver, kind: link_tlp.Kind) -> Dict[Pair, Dict[str, Any]]:
    rel, start, end = kind
    return {
        (r["s"], r["e"]): r["p"]
        for r in _run(
            driver,
            f"MATCH (s:{start}:{LABEL})-[r:{rel}]->(e:{end}:{LABEL}) WHERE r.edgeguard_managed = true "
            "RETURN s.uuid AS s, e.uuid AS e, properties(r) AS p",
        )
    }


def partner(driver, kind: link_tlp.Kind) -> Dict[Pair, Dict[str, Any]]:
    rel, start, end = kind
    return {
        (r["s"], r["e"]): r["p"]
        for r in _run(
            driver,
            f"MATCH (s:{start}:{LABEL})-[r:{rel}]->(e:{end}:{LABEL}) WHERE coalesce(r.edgeguard_managed, false) <> true "
            "RETURN s.uuid AS s, e.uuid AS e, properties(r) AS p",
        )
    }


def add_partner(driver, kind: link_tlp.Kind, start: str) -> None:
    rel, s, e = kind
    _run(
        driver,
        f"MATCH (s:{s}:{LABEL} {{uuid: $s}}), (e:{e}:{LABEL} {{uuid: $e}}) "
        f'CREATE (s)-[:{rel} {{source: "partner", note: "kept as written"}}]->(e)',
        s=start,
        e=END[kind][1],
    )


def build(client, kind: link_tlp.Kind, stats: Dict[str, Any] = None) -> int:
    """The build's compile step over the first three kinds and *kind*, whatever else the compiler takes (2026-12-22):
    the kinds that failed. The others have nothing here, so they never fail."""
    with pytest.MonkeyPatch.context() as m:
        m.setattr(link_tlp, "COMPILED_KINDS", tuple(dict.fromkeys((K5, K6, K7, kind))))
        return br._compile_kinds_step(client, client.read_link_levels(), stats if stats is not None else {})


def settle(client, run_start: Any, kind: link_tlp.Kind, report_refs: List[str] = ()) -> lc.SettleResult:
    return lc.settle_kinds(
        client,
        client.read_link_levels(),
        run_start=run_start,
        refs=[],
        report_refs=list(report_refs),
        report_phase_failed={},
        kinds=[kind],
    )


def refused_count(kind: link_tlp.Kind) -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("edgeguard_link_removal_refused_total", {"kind": link_tlp.kind_label(kind)}) or 0.0


# --------------------------------------------------------------------------- #
# S2-T9
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t9_the_default_floor_lets_8_lost_links_of_145_go_at_the_build(client, raw_driver, kind):
    world, starts = _world(kind, 145)
    mdl.write_world(raw_driver, world, LABEL)
    assert build(client, kind) == 0
    assert len(own(raw_driver, kind)) == 145
    _lose(raw_driver, kind, starts[:8])
    assert build(client, kind) == 0, "8 of 145 is above 0.05 x 145 but within the floor of 50: no refusal"
    assert {s for s, _e in own(raw_driver, kind)} == set(starts[8:]), "the lost links are deleted"


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t9_gc_p_refused_at_the_settle_closes_10_lost_of_100_fails_and_counts(
    client, raw_driver, monkeypatch, caplog, kind
):
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    world, starts = _world(kind, 100)
    mdl.write_world(raw_driver, world, LABEL)
    assert build(client, kind) == 0
    before = own(raw_driver, kind)
    run_start = lc.read_run_start(client)
    _lose(raw_driver, kind, starts[:10])
    count = refused_count(kind)
    with caplog.at_level(logging.INFO, logger="link_compiler"):
        result = settle(client, run_start, kind, [W] if kind == K7 else [])
    assert not result.ok
    (one,) = result.results
    assert one.failed == ["refused"] and one.stats["lost"] == 10 and one.stats["closed"] == 10
    assert one.stats["deleted"] == 0
    assert refused_count(kind) == count + 1
    now = own(raw_driver, kind)
    assert set(now) == set(before), "closed, not deleted"
    for uuid in starts[:10]:
        pair = (uuid, END[kind][1])
        assert hist.fields(now[pair]) == hist.closed(before[pair]), "the closed form of the pre-pass value"
    for uuid in starts[10:]:
        pair = (uuid, END[kind][1])
        assert now[pair] == before[pair]
    lines = [r for r in caplog.records if r.getMessage().startswith("[LINK-COMPILE-REFUSED]")]
    assert [r.levelno for r in lines] == [logging.ERROR]
    assert "10 of 100 links lost every record" in lines[0].getMessage()


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t9_gc_p_health_the_build_reads_the_stored_failed_report_phase(client, raw_driver, kind):
    world, starts = _world(kind, 20)
    mdl.write_world(raw_driver, world, LABEL)
    assert build(client, kind) == 0
    before = own(raw_driver, kind)
    _run(raw_driver, f"MATCH (s:Source:{LABEL} {{source_id: $f}}) SET s.report_phase_failed_at = datetime()", f=OTX)
    _lose(raw_driver, kind, starts[:1])
    stats: Dict[str, Any] = {}
    assert build(client, kind, stats) == 1, "the kind whose lost link cites the failed feed fails"
    pair = (starts[0], END[kind][1])
    now = own(raw_driver, kind)
    assert set(now) == set(before), "the lost link is closed, not deleted"
    assert hist.fields(now[pair]) == hist.closed(before[pair])
    # The feed's next report phase succeeds: the build deletes the lost link.
    _run(raw_driver, f"MATCH (s:Source:{LABEL} {{source_id: $f}}) SET s.report_phase_failed_at = null", f=OTX)
    assert build(client, kind) == 0
    assert set(own(raw_driver, kind)) == set(before) - {pair}


# --------------------------------------------------------------------------- #
# S2-T10 (GC-P-CHANGE)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t10_gc_p_change_on_a_real_kind(client, raw_driver, kind):
    world, starts = _world(kind, 3, conf=1.0)
    mdl.write_world(raw_driver, world, LABEL)
    stats: Dict[str, Any] = {}
    assert build(client, kind, stats) == 0
    first = own(raw_driver, kind)
    assert len(first) == 3
    assert build(client, kind) == 0 and own(raw_driver, kind) == first, "a second build writes nothing, no time moves"
    pair = (starts[0], END[kind][1])
    fresh = hist.fields(first[pair])
    if kind != K7:
        assert first[pair]["confidence_score"] == 1.0 and isinstance(first[pair]["confidence_score"], float)
    cases = [
        ('SET r.sources = "[alienvault_otx]"', "a list stored as a string"),
        ("SET r.restricted_refs = []", "[] where the derive gives null"),
        ("SET r.misp_event_ids = [501]", "a number where the derive gives text"),
    ]
    if kind != K7:
        cases.append(("SET r.confidence_score = 1", "1 where the derive gives 1.0"))
    stored = first[pair]
    for cypher, why in cases:
        _run(
            raw_driver,
            f"MATCH (s:{kind[1]}:{LABEL} {{uuid: $s}})-[r:{kind[0]} {{edgeguard_managed: true}}]->"
            f"(e:{kind[2]}:{LABEL} {{uuid: $e}}) {cypher}",
            s=pair[0],
            e=pair[1],
        )
        assert build(client, kind) == 0, why
        now = own(raw_driver, kind)
        assert hist.same(hist.fields(now[pair]), fresh), why
        assert "restricted_refs" not in now[pair], f"{why}: restricted_refs is null, never []"
        assert now[pair]["updated_at"] > stored["updated_at"], why
        for other in set(first) - {pair}:
            assert now[other] == first[other], f"{why}: only the touched link is written"
        stored = now[pair]


# --------------------------------------------------------------------------- #
# S2-T11 (GC-P-ONLYINPUT) and S2-T12 (GC-R3, GC-F1)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t11_gc_p_onlyinput_a_node_that_loses_its_only_input_loses_its_link(client, raw_driver, kind):
    world, starts = _world(kind, 2)
    mdl.write_world(raw_driver, world, LABEL)
    assert build(client, kind) == 0
    _lose(raw_driver, kind, starts[:1])
    assert build(client, kind) == 0
    assert set(own(raw_driver, kind)) == {(starts[1], END[kind][1])}


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
def test_s2_t12_gc_r3_gc_f1_the_pair_ends_with_the_partner_link_only_in_three_orders(client, raw_driver, kind):
    world, starts = _world(kind, 3)
    rf, pf, rb = starts
    mdl.write_world(raw_driver, world, LABEL)
    end = END[kind][1]
    # partner first, then the record
    _lose(raw_driver, kind, [pf])
    add_partner(raw_driver, kind, pf)
    # record first, then the partner link
    assert build(client, kind) == 0
    assert set(own(raw_driver, kind)) == {(rf, end), (rb, end)}
    add_partner(raw_driver, kind, rf)
    _give_back(raw_driver, kind, pf)
    assert build(client, kind) == 0
    # record, record gone, partner link, record back
    _lose(raw_driver, kind, [rb])
    assert build(client, kind) == 0
    add_partner(raw_driver, kind, rb)
    held = partner(raw_driver, kind)
    _give_back(raw_driver, kind, rb)
    assert build(client, kind) == 0
    assert build(client, kind) == 0
    assert own(raw_driver, kind) == {}, "every pair ends with the partner link only"
    assert partner(raw_driver, kind) == held, "a partner link is never written, marked or deleted"
    assert set(held) == {(rf, end), (pf, end), (rb, end)}
    for p in held.values():
        assert p == {"source": "partner", "note": "kept as written"}
