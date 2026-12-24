"""The kinds of the CVE an indicator's own tag names, on a real Neo4j (2026-12-23, slice S3): K8 ``EXPLOITS`` Indicator ->
Vulnerability (a scanner's finding) and K9 ``EXPLOITS`` Indicator -> CVE. One fact of the indicator states both.

* conformance: the generators equal their Python model (``link_kinds_model.tagged``) on a seeded fixture that holds every
  level, closed and unreadable entries, a CVE that is no node, one with two findings, and facts another kind reads; the
  compile stores the debug entry's derive, a second compile writes nothing, and the batch plan has no scan it must not
  have;
* two findings of one CVE each get their link, one without a ``uuid`` too (another system writes the label);
* the settle links a CVE this run created; a finding carries no time stamp of ours, so its link waits for the build;
* a tag's life from the MISP attribute to both links: the attribute's confidence, at least 0.7, and its level; a tag
  taken off takes the links along; ``Indicator.cve_id`` states nothing.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import Edge, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import (  # noqa: E402
    _operators,
    _shape_problems,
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
import run_misp_to_neo4j as rm  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K8, K9 = KINDS = (link_kinds.K8, link_kinds.K9)
IDS = ["K8", "K9"]
SEED = 20261225
LEVELS = ["white", "clear", "green", "amber", "amber+strict", "red"]
CVES = [f"CVE-2026-700{i}" for i in range(1, 6)]
CVE = CVES[0]


def _cypher(driver, query: str, **p: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, p)]


def _tag(cve: str, level: str, conf: float = 0.8, event: str = "52", **kw: Any) -> Dict[str, Any]:
    """The fact of one CVE tag, as the sync stores it: the end is ``Vulnerability``, without a ref."""
    return fact("EXPLOITS", "Vulnerability", cve, "misp", level, event, [], q="F", m="cve_tag", c=conf, **kw)


def _add_end(world: World, kind: link_tlp.Kind, uuid: str, cve: str) -> None:
    world.add(kind[2], uuid, f"Fuzz {uuid}", props={"cve_id": cve})


# --------------------------------------------------------------------------- #
# Conformance on a seeded fixture
# --------------------------------------------------------------------------- #


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    for i, cve in enumerate(CVES):
        _add_end(world, K9, f"c{i}", cve)
        if i != 1:
            _add_end(world, K8, f"v{i}", cve)
    _add_end(world, K8, "v9", CVE)  # a second finding of the first CVE
    for i in range(18):
        node = world.add("Indicator", f"i{i}", f"fuzz-{i}.example")
        for feed in ("misp", "threatfox"):
            if rng.random() < 0.3:
                continue
            named = rng.sample([*CVES, "CVE-2026-7999"], rng.randint(0, 3))
            facts = [
                {**_tag(c, rng.choice(LEVELS), rng.choice((0.7, 0.8, 0.95)), str(rng.randint(50, 60))), "f": feed}
                for c in named
            ]
            if rng.random() < 0.15 and facts:
                facts[0]["x"] = True
            # Facts other kinds read, to the same ids.
            facts.append(fact("INDICATES", "Malware", "fuzz-m1", feed, "white", "53", [], q="F"))
            bad = ["{not an entry"] if rng.random() < 0.1 else []
            node.edges.append(
                Edge(feed, records=[record("60", rng.choice(LEVELS), [])], facts=facts, corrupt_facts=bad)
            )
    return world


@pytest.fixture
def conformance_world(client, raw_driver):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generator_equals_its_python_model(client, raw_driver, conformance_world, kind):
    model = mdl.tagged(conformance_world, kind, levels(client))
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 15
    for pair in want:
        assert got[pair] == want[pair], pair
    assert {(x[0], x[1]) for xs in want.values() for x in xs} == {("facts", "F")}
    compile_(client, kind)
    stored = own(raw_driver, kind)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
        assert fields(stored[pair]) == fields(link_tlp.derive(model[pair], kind)), pair
    assert {stored[pair].get("tlp") is None for pair in stored} == {True, False}, "open links and restricted ones"
    assert compile_(client, kind).stats["written"] == 0, "a second compile writes nothing"


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_batch_statement_s_plan_and_one_text_per_batch(client, raw_driver, conformance_world, monkeypatch, kind):
    sent: List[Any] = []
    real = client.run_strict

    def spy(query, p=None):
        sent.append((query, dict(p or {})))
        return real(query, p)

    monkeypatch.setattr(client, "run_strict", spy)
    small = lc.LinkKind(*kind, lc.get_kind(kind).generators, 2)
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


def _links(driver, end: str) -> List[Dict[str, Any]]:
    """Every link of the kind, whatever its end node carries."""
    return _cypher(
        driver,
        f"MATCH (i:Indicator)-[r:EXPLOITS]->(e:{end}) "
        "RETURN i.uuid AS i, e.uuid AS e, e.cve_id AS cve, e.host AS host, properties(r) AS r ORDER BY host",
    )


def test_two_findings_of_one_cve_each_get_their_link(client, raw_driver):
    """A scanner reports one CVE on several hosts; its nodes carry no property of EdgeGuard, not even a ``uuid``."""
    world = World()
    world.add("Indicator", "n1", "fuzz.example").edges = [Edge("misp", facts=[_tag(CVE, "white")])]
    build(raw_driver, world)
    _cypher(
        raw_driver,
        f"UNWIND ['a', 'b'] AS h CREATE (:Vulnerability:{LABEL} {{cve_id: $cve, host: h, status: ['confirmed']}})",
        cve=CVE,
    )
    assert compile_(client, K8).stats["written"] == 2
    rows = _links(raw_driver, "Vulnerability")
    assert [(x["i"], x["host"]) for x in rows] == [("n1", "a"), ("n1", "b")]
    for x in rows:
        assert (x["r"]["match_type"], x["r"]["confidence_score"], x["r"]["edgeguard_managed"]) == ("cve_tag", 0.8, True)
    assert compile_(client, K8).stats["written"] == 0
    levels_now = {"link_levels": client.read_link_levels()}
    check = lc.check_kind(client, K8, levels_now)
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check
    nodes = _cypher(raw_driver, "MATCH (v:Vulnerability) RETURN keys(v) AS k")
    assert all(sorted(n["k"]) == ["cve_id", "host", "status"] for n in nodes), "the finding itself is not written"


# --------------------------------------------------------------------------- #
# The settle: an end of this run
# --------------------------------------------------------------------------- #


def _settle(client, run_start: Any, kind: link_tlp.Kind) -> lc.SettleResult:
    return lc.settle_kinds(client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=[kind])


def test_the_settle_links_a_cve_this_run_created(client, raw_driver):
    world = World()
    world.add("Indicator", "n1", "fuzz.example").edges = [Edge("misp", facts=[_tag(CVE, "white")])]
    world.add("Indicator", "n2", "other.example").edges = [Edge("misp", facts=[_tag(CVES[1], "white")])]
    build(raw_driver, world)
    run_start = lc.read_run_start(client)
    ends = World()
    _add_end(ends, K9, "c1", CVE)
    build(raw_driver, ends)
    _cypher(raw_driver, f"MATCH (e:CVE:{LABEL}) SET e.first_imported_at = datetime()")
    result = _settle(client, run_start, K9)
    assert result.ok and result.visited == 1 and set(own(raw_driver, K9)) == {("n1", "c1")}


def test_a_finding_written_after_the_sync_waits_for_the_build(client, raw_driver):
    world = World()
    world.add("Indicator", "n1", "fuzz.example").edges = [Edge("misp", facts=[_tag(CVE, "white")])]
    build(raw_driver, world)
    run_start = lc.read_run_start(client)
    ends = World()
    _add_end(ends, K8, "v1", CVE)
    build(raw_driver, ends)
    assert _settle(client, run_start, K8).ok and own(raw_driver, K8) == {}
    compile_(client, K8)
    assert set(own(raw_driver, K8)) == {("n1", "v1")}


# --------------------------------------------------------------------------- #
# From the MISP attribute to the links
# --------------------------------------------------------------------------- #


def _read(client, tags: List[str], level: str = "white") -> rm.MISPToNeo4jSync:
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    sync.neo4j = client
    sync._run_start = sync._read_run_start()
    attribute = {
        "type": "domain",
        "value": "fuzz.example",
        "uuid": "99999999-9999-4999-8999-000000000001",
        "id": "1",
        "category": "Network activity",
        "comment": "",
        "Tag": [{"name": t} for t in (f"tlp:{level}", *tags)],
    }
    item, _rows = sync.parse_attribute(attribute, {"id": "178", "info": "EdgeGuard-event", "Tag": []})
    assert item is not None
    sync.sync_to_neo4j([item])
    return sync


def _run(client, raw_driver, tags: List[str], level: str = "white") -> Dict[str, Optional[Dict[str, Any]]]:
    """One sync run over the attribute with *tags*: each kind's link after the settle, or None."""
    sync = _read(client, tags, level)
    _cypher(raw_driver, f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}")  # the indicator the sync created
    out: Dict[str, Optional[Dict[str, Any]]] = {}
    for kind in KINDS:
        result = _settle(client, sync._run_start, kind)
        assert result.ok
        rows = _links(raw_driver, kind[2])
        assert len(rows) <= 1
        out[kind[2]] = rows[0]["r"] if rows else None
    return out


def test_a_cve_tag_from_its_attribute_to_both_links(client, raw_driver, monkeypatch):
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    world = World()
    _add_end(world, K8, "v1", CVE)
    _add_end(world, K9, "c1", CVE)
    build(raw_driver, world)
    _cypher(raw_driver, f"CREATE (:Source:{LABEL} {{source_id: 'misp'}})")

    links = _run(client, raw_driver, [f"exploits:{CVE.lower()}", "confidence:high"])
    stored = _cypher(raw_driver, "MATCH (i:Indicator)-[sf:SOURCED_FROM]->() RETURN i.cve_id AS cve, sf.link_facts AS f")
    assert len(stored) == 1 and stored[0]["cve"] is None and len(stored[0]["f"]) == 1, "one fact, no property"
    for end, r in links.items():
        assert r is not None, end
        assert r["match_type"] == "cve_tag" and 0.7 <= r["confidence_score"] <= 1.0, end
        assert r.get("tlp") is None and r["misp_event_ids"] == ["178"] and r["sources"] == ["misp"], end
        assert not r.get("cve_id"), end
    assert links["CVE"]["confidence_score"] == links["Vulnerability"]["confidence_score"]

    # The attribute is restricted now: so are the links.
    for end, r in _run(client, raw_driver, [f"exploits:{CVE}"], level="amber").items():
        assert r is not None and r["tlp"] == "amber" and not r.get("sources"), end

    # The tag names another CVE, and a person sets the property the old build steps read: no link.
    _cypher(raw_driver, "MATCH (i:Indicator) SET i.cve_id = $cve", cve=CVE)
    assert _run(client, raw_driver, [f"exploits:{CVES[1]}"]) == {"Vulnerability": None, "CVE": None}
    for kind in KINDS:
        compile_(client, kind)
        assert own(raw_driver, kind) == {}
