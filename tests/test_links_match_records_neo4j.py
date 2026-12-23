"""Check 18e ``links_match_their_records`` and S2-16 on a real Neo4j (2026-12-19, build spec S2-10, S2-16, S2-T21).

A graph compiled by ``link_compiler.compile_kind`` holds no defect; each defect class appears when a link is edited by
hand afterwards: ``differs`` (a value, and a value type alone), ``missing``, ``stale``, ``beside_partner``. The
acceptance script's check (``verify_fresh_baseline._links_match_records_check``) is run with its read routed through
the test driver. S2-T21: three Indicators share one 40-hex value; the K6 and K7 links exist on the ``hash`` node only,
and a generator that finds the indicator by its value fails.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import importlib.util
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kind_k6_neo4j as k6t  # noqa: E402
import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import OTX, Edge, W, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build, compile_, own, params  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K5, K6, K7 = link_kinds.K5, link_kinds.K6, link_kinds.K7
DEFECTS = lc.LINK_CHECK_DEFECTS


@pytest.fixture(scope="module")
def vfb():
    spec = importlib.util.spec_from_file_location("vfb_links_match_live", ROOT / "scripts" / "verify_fresh_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def check(client, kind) -> Dict[str, Any]:
    return lc.check_kind(client, kind, params(client))


def defects(row: Dict[str, Any]) -> Dict[str, int]:
    return {d: row[d] for d in DEFECTS if row[d]}


def run_18e(vfb, monkeypatch, driver) -> Dict[str, Any]:
    """The acceptance script's 18e, its reads through the test driver in a read session."""

    def post(statement: str, p: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    levels = vfb.link_tlp.load_link_levels(lambda statement, p: post(statement, p))
    vfb._links_match_records_check(rep, levels)
    (out,) = [c for c in rep.checks if c["check"] == "links_match_their_records"]
    return out


# --------------------------------------------------------------------------- #
# 0 defects after a compile
# --------------------------------------------------------------------------- #


def test_no_defect_right_after_a_compile_of_every_kind(client, raw_driver, vfb, monkeypatch):
    """Part 1's conformance fixture (K5, K6 through its reports, K7) and K6's: after a compile of each kind, 18e
    finds nothing, and the acceptance script's check passes."""
    world = k57t._conformance_world(random.Random(k57t.SEED))
    extra = k6t._conformance_world(random.Random(k6t.SEED))
    for uuid, node in extra.nodes.items():
        node.uuid = f"k6-{uuid}"
        world.nodes[node.uuid] = node
    for ref, rp in extra.reports.items():
        if ref in world.reports:
            world.reports[ref].links += [f"k6-{u}" for u in rp.links]
        else:
            rp.links = [f"k6-{u}" for u in rp.links]
            world.reports[ref] = rp
    build(raw_driver, world)
    for kind in (K5, K6, K7):
        compile_(client, kind)
    for kind in (K5, K6, K7):
        row = check(client, kind)
        assert row["nodes"] > 0 and row["own"] > 0 and row["own"] == row["own_links"], kind
        assert defects(row) == {}, (kind, row)
    result = run_18e(vfb, monkeypatch, raw_driver)
    assert result["ok"] is True, result["detail"]
    assert all(result["detail"][d] == 0 for d in DEFECTS)


def test_before_a_compile_every_stated_pair_is_missing(client, raw_driver, vfb, monkeypatch):
    """A graph whose kinds were never compiled (as today's writers leave K5-K7 until slice S2c wires them): 18e
    reports the stated pairs as missing and fails."""
    world = k6t._gc_s2_1(True, (W,))
    build(raw_driver, world)
    row = check(client, K6)
    assert defects(row) == {"missing": 1} and row["missing_examples"] == ["i1 -> m1"]
    result = run_18e(vfb, monkeypatch, raw_driver)
    assert result["ok"] is False and result["detail"]["missing"] == 1


# --------------------------------------------------------------------------- #
# One test per defect class, on a compiled graph edited by hand
# --------------------------------------------------------------------------- #


def _compiled(client, raw_driver) -> None:
    """i1 -> emotet (m1) from a white ThreatFox family label and an amber report; i2 -> emotet from a MISP tag at
    confidence 1 (an integer); qakbot (m2) stated by no record."""
    world = k6t.k6_world(k6t.tf(record("80", "white", [k6t.TF1], mf="Emotet")))
    world.add("Indicator", "i2", "198.51.100.8")
    world.nodes["i2"].edges.append(
        Edge("misp", facts=[fact("INDICATES", "Malware", "emotet", "misp", "white", "52", m="misp_attribute_tag", c=1)])
    )
    world.add("Malware", "m2", "qakbot")
    world.report(k6t.A, "amber", ["506"], ["i1", "m1"])
    build(raw_driver, world)
    compile_(client, K6)
    assert set(own(raw_driver, K6)) == {("i1", "m1"), ("i2", "m1")}
    assert defects(check(client, K6)) == {}


def _run(driver, statement: str) -> None:
    with driver.session() as session:
        session.run(statement).consume()


def _rel(start: str, end: str, managed: bool = True) -> str:
    marker = "r.edgeguard_managed = true" if managed else "r.edgeguard_managed IS NULL"
    return (
        f'MATCH (:Indicator:{LABEL} {{uuid: "{start}"}})-[r:INDICATES]->(:Malware:{LABEL} {{uuid: "{end}"}}) '
        f"WHERE {marker} "
    )


def test_differs_on_a_value(client, raw_driver):
    _compiled(client, raw_driver)
    _run(raw_driver, _rel("i1", "m1") + 'SET r.tlp = "red", r.sources = []')
    row = check(client, K6)
    assert defects(row) == {"differs": 1} and row["differs_examples"] == ["i1 -> m1"]
    assert row["differs_fields"] == {"sources": 1, "tlp": 1}


def test_differs_on_a_value_type_alone(client, raw_driver):
    """The confidence ``1`` stored as the other number type (equal in Cypher, another value type), and a list stored
    as a string: both differ."""
    _compiled(client, raw_driver)
    stored = own(raw_driver, K6)[("i2", "m1")]["confidence_score"]
    assert stored == 1
    other = "toInteger" if isinstance(stored, float) else "toFloat"
    _run(raw_driver, _rel("i2", "m1") + f"SET r.confidence_score = {other}(r.confidence_score)")
    assert type(own(raw_driver, K6)[("i2", "m1")]["confidence_score"]) is not type(stored)
    row = check(client, K6)
    assert defects(row) == {"differs": 1} and row["differs_fields"] == {"confidence_score": 1}
    _run(raw_driver, _rel("i1", "m1") + 'SET r.sources = "threatfox"')
    row = check(client, K6)
    assert defects(row) == {"differs": 2} and row["differs_fields"] == {"confidence_score": 1, "sources": 1}


def test_missing(client, raw_driver):
    _compiled(client, raw_driver)
    _run(raw_driver, _rel("i2", "m1") + "DELETE r")
    row = check(client, K6)
    assert defects(row) == {"missing": 1} and row["missing_examples"] == ["i2 -> m1"]


def test_stale_and_a_closed_link_is_stale(client, raw_driver, monkeypatch):
    _compiled(client, raw_driver)
    _run(
        raw_driver,
        f'MATCH (i:Indicator:{LABEL} {{uuid: "i1"}}), (m:Malware:{LABEL} {{uuid: "m2"}}) '
        'CREATE (i)-[:INDICATES {edgeguard_managed: true, sources: ["misp"], tlp: null}]->(m)',
    )
    row = check(client, K6)
    assert defects(row) == {"stale": 1} and row["stale_examples"] == ["i1 -> m2"]
    # a hold (share 0) closes the stale link instead of deleting it: still stale, so 18e still fails (0.8)
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    result = lc.compile_kind(client, K6, params(client))
    assert result.ok and result.stats["closed"] == 1
    assert own(raw_driver, K6)[("i1", "m2")]["restricted_refs"] == ["amber|misp"]
    assert defects(check(client, K6)) == {"stale": 1}


def test_beside_partner(client, raw_driver):
    """A partner's link on a stated pair that holds an own link (the own link should have yielded), and on an
    unstated pair beside a hand-made own link; a partner's link alone on a stated pair is no defect."""
    _compiled(client, raw_driver)
    _run(
        raw_driver,
        f'MATCH (i:Indicator:{LABEL} {{uuid: "i1"}}), (m:Malware:{LABEL} {{uuid: "m1"}}) '
        'CREATE (i)-[:INDICATES {source: "partner"}]->(m)',
    )
    row = check(client, K6)
    assert defects(row) == {"beside_partner": 1} and row["beside_partner_examples"] == ["i1 -> m1"]
    _run(
        raw_driver,
        f'MATCH (i:Indicator:{LABEL} {{uuid: "i2"}}), (m:Malware:{LABEL} {{uuid: "m2"}}) '
        'CREATE (i)-[:INDICATES {source: "partner"}]->(m), (i)-[:INDICATES {edgeguard_managed: true}]->(m)',
    )
    row = check(client, K6)
    assert defects(row) == {"beside_partner": 2}
    compile_(client, K6)  # the own links yield
    assert defects(check(client, K6)) == {}
    _run(raw_driver, _rel("i2", "m1") + "DELETE r")
    _run(
        raw_driver,
        f'MATCH (i:Indicator:{LABEL} {{uuid: "i2"}}), (m:Malware:{LABEL} {{uuid: "m1"}}) '
        'CREATE (i)-[:INDICATES {source: "partner"}]->(m)',
    )
    assert defects(check(client, K6)) == {}, "a stated pair a partner holds needs no own link"


# --------------------------------------------------------------------------- #
# GC-R3, GC-F1 (O-C8 (a)) on the real kinds: the partner's link is left alone, the own link yields
# --------------------------------------------------------------------------- #

PARTNER_PROPS = {
    "tlp": "amber",
    "confidence_score": 0.95,
    "match_type": "partner_label",
    "sources": ["partner_x"],
    "created_at": "2020-01-01T00:00:00Z",
}


def _stated_pair_world(kind):
    """One pair of *kind* a white OTX report states (the report join), the pair's uuids."""
    if kind == K7:
        return k57t._k7_world(W, "white", ["501"], "white"), ("i1", "c1")
    if kind == K6:
        world = k6t.k6_world(k6t.otx(record("501", "white", [W])))
        world.report(W, "white", ["501"], ["i1", "m1"])
        return world, ("i1", "m1")
    world = k57t.pair_world()
    world.report(W, "white", ["501"], ["m1", "a1"])
    return world, ("m1", "a1")


def _partner_links(driver, kind) -> List[Dict[str, Any]]:
    rel, start, end = kind
    with driver.session() as session:
        return [
            dict(r["p"])
            for r in session.run(
                f"MATCH (:{start}:{LABEL})-[r:{rel}]->(:{end}:{LABEL}) "
                "WHERE coalesce(r.edgeguard_managed, false) <> true RETURN properties(r) AS p"
            )
        ]


def _add_partner_link(driver, kind, pair) -> None:
    rel, start, end = kind
    with driver.session() as session:
        session.run(
            f"MATCH (s:{start}:{LABEL} {{uuid: $s}}), (e:{end}:{LABEL} {{uuid: $e}}) CREATE (s)-[r:{rel}]->(e) SET r = $p",
            s=pair[0],
            e=pair[1],
            p=PARTNER_PROPS,
        ).consume()


@pytest.mark.parametrize("kind", [K5, K6, K7], ids=["K5", "K6", "K7"])
@pytest.mark.parametrize("order", ["partner-first", "own-first"], ids=["GC-R3", "GC-F1"])
def test_a_partner_link_is_left_to_the_partner(client, raw_driver, kind, order):
    """GC-R3: a partner's link (no ``edgeguard_managed``) on a pair EdgeGuard's records state: no own link is
    written, the partner's link keeps every property. GC-F1 (O-C8 (a)): an own link compiled before the partner's
    link came yields at the next compile (deleted, not counted as lost). 18e then finds no defect."""
    world, pair = _stated_pair_world(kind)
    build(raw_driver, world)
    if order == "own-first":
        compile_(client, kind)
        assert set(own(raw_driver, kind)) == {pair}
    _add_partner_link(raw_driver, kind, pair)
    result = compile_(client, kind)
    assert result.stats["lost"] == 0
    assert own(raw_driver, kind) == {}
    assert _partner_links(raw_driver, kind) == [PARTNER_PROPS]
    row = check(client, kind)
    assert row["pairs"] == 1 and defects(row) == {}


# --------------------------------------------------------------------------- #
# S2-T21: start nodes by identity (S2-16)
# --------------------------------------------------------------------------- #

VALUE = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
TWINS = (("ind-hash", "hash"), ("ind-x509", "x509-fingerprint-sha1"), ("ind-unknown", "unknown"))


def _twin_world(driver) -> None:
    """Three Indicators with one 40-hex value: ``hash`` with an OTX record whose ``pf`` names emotet and whose ref
    is W, which report W lists with CVE C; ``x509-fingerprint-sha1`` with an SSLBL record; an alert-created
    ``unknown`` without any record."""
    otx_entry = link_records.record_entry({"a": "9/9001", "e": "501", "l": "white", "r": [W], "pf": ["emotet"]})
    sslbl_entry = link_records.record_entry({"a": "9/9002", "e": "502", "l": "white", "r": []})
    statements = [
        f'CREATE (:Source:{LABEL} {{source_id: "{OTX}"}}), (:Source:{LABEL} {{source_id: "sslbl"}})',
        f'CREATE (:Malware:{LABEL} {{uuid: "mal-f", name: "emotet"}}), (:CVE:{LABEL} {{uuid: "cve-c", cve_id: "CVE-2024-0001"}})',
        *(f'CREATE (:Indicator:{LABEL} {{uuid: "{u}", indicator_type: "{t}", value: "{VALUE}"}})' for u, t in TWINS),
    ]
    with driver.session() as session:
        for st in statements:
            session.run(st).consume()
        session.run(
            f'MATCH (i:Indicator:{LABEL} {{uuid: "ind-hash"}}), (s:Source:{LABEL} {{source_id: "{OTX}"}}) '
            "CREATE (i)-[:SOURCED_FROM {record_tlps: [$e]}]->(s)",
            e=otx_entry,
        ).consume()
        session.run(
            f'MATCH (i:Indicator:{LABEL} {{uuid: "ind-x509"}}), (s:Source:{LABEL} {{source_id: "sslbl"}}) '
            "CREATE (i)-[:SOURCED_FROM {record_tlps: [$e]}]->(s)",
            e=sslbl_entry,
        ).consume()
        session.run(
            f'CREATE (r:ThreatReport:{LABEL} {{record_ref: $w, tlp: "white", misp_event_ids: ["501"]}}) '
            f'WITH r MATCH (i:Indicator:{LABEL} {{uuid: "ind-hash"}}), (c:CVE:{LABEL} {{uuid: "cve-c"}}) '
            "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true}]->(i), "
            "(r)-[:REPORTS_CVE {edgeguard_managed: true}]->(c)",
            w=W,
        ).consume()


def _links_on_the_hash_node_only(driver) -> None:
    assert set(own(driver, K6)) == {("ind-hash", "mal-f")}
    assert set(own(driver, K7)) == {("ind-hash", "cve-c")}


@pytest.mark.parametrize("mutant", [False, True], ids=["as-built", "match-by-value-mutant"])
def test_s2_t21_three_indicators_share_one_value(client, raw_driver, monkeypatch, mutant):
    _twin_world(raw_driver)
    if mutant:
        spec = lc.get_kind(K6)
        gen = spec.generators[3]
        assert gen.gid == "g9b"
        body = "MATCH (_k6v:Indicator) WHERE _k6v.value = n.value " + gen.body.replace(
            "(n)-[_k6b_nr:SOURCED_FROM]", "(_k6v)-[_k6b_nr:SOURCED_FROM]"
        )
        body = body.replace(" AS _k6b_rec ", " AS _k6b_rec WITH DISTINCT n, _k6b_rec ", 1)
        assert "_k6v)-[_k6b_nr" in body
        starts = "MATCH (n:Indicator) RETURN n"
        mutated = lc.Generator(gen.gid, body, starts, gen.reads, gen.report_feeds, gen.report_join)
        gens = spec.generators[:3] + (mutated,) + spec.generators[4:]
        mutated_spec = lc.LinkKind(
            spec.rel_type, spec.start, spec.end, gens, spec.batch_size, spec.params, spec.read_params
        )
        lc.validate(mutated_spec)
        monkeypatch.setitem(lc._REGISTRY, K6, mutated_spec)  # the registry's order is kept
    for kind in (K6, K7):
        compile_(client, kind)
    if mutant:
        with pytest.raises(AssertionError):
            _links_on_the_hash_node_only(raw_driver)
        return
    _links_on_the_hash_node_only(raw_driver)
    for kind in (K6, K7):
        assert defects(check(client, kind)) == {}, kind
