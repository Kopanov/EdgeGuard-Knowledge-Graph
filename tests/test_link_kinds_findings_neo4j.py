"""The links between a scanner's finding and its CVE, on a real Neo4j (2026-12-23, slice S3): K23 ``REFERS_TO``
Vulnerability -> CVE and K24 ``REFERS_TO`` CVE -> Vulnerability, by the CVE id both nodes hold.

* conformance: the generators equal their Python model (``link_kinds_model.findings``) on a seeded fixture with a CVE of
  several findings, one of none, a finding of a CVE that is no node and one without a CVE id;
* the link is EdgeGuard's own statement (owner decision, 22 December 2026): it names ``edgeguard`` as its source, is open
  whatever the level of the CVE's records, and carries no label, confidence, record or event;
* the finding itself is never written; a link the scanner wrote stays as it is, and only the other direction is added;
* the settle: a CVE written in the run reaches its findings, and the finding that left it (both directions move); a
  finding that came later, or left a CVE the run did not write, waits for the build;
* any number of findings may change their CVE at once: the removal share does not guard these kinds (2026-12-24);
* a finding that gets its uuid later gives it to its links; a CVE of thousands of findings compiles in small batches;
* the acceptance checks that read these links pass.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import importlib.util
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import Edge, World, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build, compile_, debug, fields, own  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K23, K24 = KINDS = (link_kinds.K23, link_kinds.K24)
IDS = ["K23", "K24"]
CVE, OTHER = "CVE-2026-7001", "CVE-2026-7002"


def _cypher(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _cve(world: World, uuid: str, cve: str, level: str = "white", **sectors: Any) -> None:
    records = [record("40", level, [], **sectors)]
    world.add("CVE", uuid, cve, props={"cve_id": cve}, edges=[Edge("nvd", records=records)])


def _finding(world: World, uuid: str, cve: str) -> None:
    world.add("Vulnerability", uuid, uuid, props={"cve_id": cve})


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    levels = ["white", "green", "amber", "red"]
    for i in range(20):
        cve = f"CVE-2026-71{i:02d}"
        _cve(world, f"c{i}", cve, rng.choice(levels))
        for n in range(rng.choice((0, 1, 1, 3))):
            _finding(world, f"v{i}-{n}", cve)
    _finding(world, "v-none", "CVE-2026-7999")
    world.add("Vulnerability", "v-no-id", "a finding without a CVE id")
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generator_equals_its_python_model(client, raw_driver, kind):
    world = conformance_fixture(random.Random(20261227))
    build(raw_driver, world)
    model = mdl.findings(world, kind)
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert got == want and len(want) >= 12
    assert compile_(client, kind).stats["written"] == len(want)
    stored = own(raw_driver, kind)
    assert set(stored) == set(model)
    for pair, assertions in model.items():
        assert fields(stored[pair]) == fields(rows[pair]["derived"]) == fields(link_tlp.derive(assertions, kind)), pair
    assert compile_(client, kind).stats["written"] == 0, "a second compile writes nothing"
    check = lc.check_kind(client, kind, {"link_levels": client.read_link_levels()})
    assert check["pairs"] == len(want) and all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


def test_two_findings_of_a_restricted_cve_are_linked_openly_by_edgeguard(client, raw_driver):
    """The scanner's nodes carry no property of EdgeGuard, not even a ``uuid``, and get none."""
    world = World()
    _cve(world, "c1", CVE, "amber")
    build(raw_driver, world)
    _cypher(raw_driver, f"UNWIND ['a', 'b'] AS h CREATE (:Vulnerability:{LABEL} {{cve_id: $cve, host: h}})", cve=CVE)
    for kind in KINDS:
        assert compile_(client, kind).stats["written"] == 2
    rows = _cypher(
        raw_driver,
        "MATCH (v:Vulnerability)-[r:REFERS_TO]-(c:CVE) "
        "RETURN v.host AS host, startNode(r) = v AS out, properties(r) AS r, keys(v) AS k ORDER BY host, out",
    )
    assert [(x["host"], x["out"]) for x in rows] == [("a", False), ("a", True), ("b", False), ("b", True)]
    for x in rows:
        r = x["r"]
        assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["edgeguard"], [], [])
        assert r["edgeguard_managed"] is True and r["created_at"] is not None
        assert not {"tlp", "restricted_refs", "match_type", "confidence_score"} & {k for k, v in r.items() if v}, r
        assert sorted(x["k"]) == ["cve_id", "host"], "the finding itself is not written"


def test_a_link_the_scanner_wrote_stays_the_scanner_s(client, raw_driver):
    world = World()
    _cve(world, "c1", CVE)
    _finding(world, "v1", CVE)
    build(raw_driver, world)
    _cypher(raw_driver, "MATCH (v:Vulnerability), (c:CVE) CREATE (v)-[:REFERS_TO {scan: 'nightly'}]->(c)")
    for kind in KINDS:
        compile_(client, kind)
    read = "MATCH (v:Vulnerability)-[r:REFERS_TO]->(:CVE) RETURN properties(r) AS r"
    assert _cypher(raw_driver, read) == [{"r": {"scan": "nightly"}}]
    assert own(raw_driver, K23) == {} and set(own(raw_driver, K24)) == {("c1", "v1")}


def _settle(client, run_start: Any, kinds=KINDS) -> lc.SettleResult:
    return lc.settle_kinds(
        client, client.read_link_levels(), run_start=run_start, report_phase_failed={}, kinds=list(kinds)
    )


def test_the_settle_reaches_the_findings_of_a_cve_the_run_created(client, raw_driver):
    world = World()
    _finding(world, "v1", CVE)
    _finding(world, "v2", CVE)
    _finding(world, "v3", OTHER)
    build(raw_driver, world)
    run_start = lc.read_run_start(client)
    came = World()
    _cve(came, "c1", CVE)
    build(raw_driver, came)
    _cypher(  # as the sync leaves a CVE it wrote: the node new, its edge to its feed written in the run
        raw_driver,
        f"MATCH (e:CVE:{LABEL})-[sf:SOURCED_FROM]->() SET e.first_imported_at = datetime(), sf.updated_at = datetime()",
    )
    assert _settle(client, run_start).ok
    assert set(own(raw_driver, K23)) == {("v1", "c1"), ("v2", "c1")}
    assert set(own(raw_driver, K24)) == {("c1", "v1"), ("c1", "v2")}


def test_a_finding_that_came_later_or_names_another_cve_waits_for_the_build(client, raw_driver):
    world = World()
    _cve(world, "c1", CVE)
    _cve(world, "c2", OTHER)
    _finding(world, "v1", CVE)
    build(raw_driver, world)
    for kind in KINDS:
        compile_(client, kind)
    run_start = lc.read_run_start(client)
    later = World()
    _finding(later, "v2", CVE)
    build(raw_driver, later)
    _cypher(raw_driver, "MATCH (v:Vulnerability {uuid: 'v1'}) SET v.cve_id = $cve", cve=OTHER)
    assert _settle(client, run_start).ok and set(own(raw_driver, K23)) == {("v1", "c1")}
    for kind in KINDS:
        assert compile_(client, kind).ok
    assert set(own(raw_driver, K23)) == {("v1", "c2"), ("v2", "c1")}
    assert set(own(raw_driver, K24)) == {("c2", "v1"), ("c1", "v2")}


def test_a_finding_that_left_a_cve_the_run_wrote_moves_both_ways_in_the_settle(client, raw_driver):
    """v1 now names another CVE, v3 none; v2 stays. The run writes the CVE they left, not the one v1 names. The sectors of
    a finding are those of the CVE it names."""
    world = World()
    _cve(world, "c1", CVE, z=["energy"])
    _cve(world, "c2", OTHER, z=["finance"])
    for name in ("energy", "finance"):
        world.add("Sector", f"sector-{name}", name)
    for uuid in ("v1", "v2", "v3"):
        _finding(world, uuid, CVE)
    build(raw_driver, world)
    kinds = (link_kinds.K21, *KINDS)
    for kind in kinds:
        compile_(client, kind)
    run_start = lc.read_run_start(client)
    _cypher(raw_driver, "MATCH (v:Vulnerability {uuid: 'v1'}) SET v.cve_id = $cve", cve=OTHER)
    _cypher(raw_driver, "MATCH (v:Vulnerability {uuid: 'v3'}) REMOVE v.cve_id")
    _cypher(raw_driver, "MATCH (:CVE {uuid: 'c1'})-[sf:SOURCED_FROM]->() SET sf.updated_at = datetime()")
    assert _settle(client, run_start, kinds).ok
    assert set(own(raw_driver, link_kinds.K21)) == {("v1", "sector-finance"), ("v2", "sector-energy")}
    assert set(own(raw_driver, K23)) == {("v1", "c2"), ("v2", "c1")}
    assert set(own(raw_driver, K24)) == {("c2", "v1"), ("c1", "v2")}


def test_a_moved_finding_moves_both_ways_when_a_pass_left_it_one_link_only(client, raw_driver):
    """The pass from the CVE failed before (no link from c1): the settle finds the pair by the finding's own link, which
    the other kind's compile of the same settle moves (2026-12-25)."""
    world = World()
    _cve(world, "c1", CVE)
    _cve(world, "c2", OTHER)
    _finding(world, "v1", CVE)
    build(raw_driver, world)
    assert compile_(client, K23).ok
    assert set(own(raw_driver, K23)) == {("v1", "c1")} and own(raw_driver, K24) == {}
    run_start = lc.read_run_start(client)
    _cypher(raw_driver, "MATCH (v:Vulnerability {uuid: 'v1'}) SET v.cve_id = $cve", cve=OTHER)
    _cypher(raw_driver, "MATCH (:CVE {uuid: 'c1'})-[sf:SOURCED_FROM]->() SET sf.updated_at = datetime()")
    assert _settle(client, run_start).ok
    assert set(own(raw_driver, K23)) == {("v1", "c2")}
    assert set(own(raw_driver, K24)) == {("c2", "v1")}


def test_more_findings_than_the_removal_guard_allows_may_change_their_cve(client, raw_driver, monkeypatch):
    world = World()
    _cve(world, "c1", CVE)
    _cve(world, "c2", OTHER)
    for i in range(60):
        _finding(world, f"v{i}", CVE)
    build(raw_driver, world)
    kinds = (*KINDS, link_kinds.K21)
    for kind in kinds:
        assert compile_(client, kind).ok
    _cypher(raw_driver, "MATCH (v:Vulnerability) SET v.cve_id = $cve", cve=OTHER)
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    held = compile_(client, K23)
    assert held.ok and (held.stats["closed"], held.stats["deleted"]) == (60, 0), "a share of 0 still holds"
    monkeypatch.delenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE")
    for kind in kinds:
        assert compile_(client, kind).ok, kind
    assert set(own(raw_driver, K23)) == {(f"v{i}", "c2") for i in range(60)}
    assert set(own(raw_driver, K24)) == {("c2", f"v{i}") for i in range(60)}
    unguarded = {k for k in link_tlp.COMPILED_KINDS if not lc.get_kind(k).share_guard}
    assert unguarded == {k for k in link_tlp.COMPILED_KINDS if "Vulnerability" in k[1:]}


def test_a_finding_that_gets_its_uuid_later_gives_it_to_its_links(client, raw_driver):
    world = World()
    _cve(world, "c1", CVE)
    build(raw_driver, world)
    _cypher(raw_driver, f"CREATE (:Vulnerability:{LABEL} {{cve_id: $cve}})", cve=CVE)
    ends = (
        "MATCH ()-[r:REFERS_TO]->() RETURN r.src_uuid AS s, r.trg_uuid AS t, r.updated_at AS at, r.created_at AS c "
        "ORDER BY s IS NULL"
    )
    for kind in KINDS:
        compile_(client, kind)
    before = _cypher(raw_driver, ends)
    assert [(r["s"], r["t"]) for r in before] == [("c1", None), (None, "c1")]
    _cypher(raw_driver, "MATCH (v:Vulnerability) SET v.uuid = 'v1'")
    for kind in KINDS:
        assert compile_(client, kind).stats["written"] == 1
        assert compile_(client, kind).stats["written"] == 0
    after = _cypher(raw_driver, ends.replace("s IS NULL", "s"))
    assert [(r["s"], r["t"]) for r in after] == [("c1", "v1"), ("v1", "c1")]
    assert min(r["at"] for r in after) > max(r["at"] for r in before), "the delta export selects by updated_at"
    assert {r["c"] for r in after} == {r["c"] for r in before}


def test_a_cve_of_thousands_of_findings_compiles_in_small_batches(client, raw_driver):
    """A batch is one transaction, and the findings of a CVE have no bound: the kinds from a CVE (and from an indicator to
    the findings) take few start nodes per batch. An unchanged pass over one such CVE stays quick."""
    assert {lc.get_kind(k).batch for k in (K24, link_kinds.K8)} == {link_kinds.FINDINGS_BATCH_SIZE}
    assert link_kinds.FINDINGS_BATCH_SIZE <= 50 < lc.get_kind(K23).batch
    world = World()
    _cve(world, "c1", CVE)
    build(raw_driver, world)
    _cypher(
        raw_driver,
        f"UNWIND range(1, 4000) AS i CREATE (:Vulnerability:{LABEL} {{cve_id: $cve, uuid: 'v' + toString(i)}})",
        cve=CVE,
    )
    assert compile_(client, K24).stats["written"] == 4000
    started = time.monotonic()
    again = compile_(client, K24)
    assert (again.stats["unchanged"], again.stats["written"]) == (4000, 0)
    print(f"unchanged pass over 4000 findings: {time.monotonic() - started:.2f} s")


def test_the_acceptance_checks_accept_edgeguard_as_the_source(client, raw_driver, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "vfb_findings_live", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    vfb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vfb)
    world = World()
    _cve(world, "c1", CVE, "amber")
    _finding(world, "v1", CVE)
    build(raw_driver, world)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok  # the settle: the nodes' public fields
    for kind in KINDS:
        compile_(client, kind)
    unsourced = _cypher(raw_driver, vfb.UNSOURCED_RELATIONSHIPS_QUERY, types=list(vfb.PROVENANCE_REL_TYPES))
    assert unsourced == []
    (scan,) = [r for r in _cypher(raw_driver, vfb._REL_PROVENANCE_SCAN) if r["type"] == "REFERS_TO"]
    assert scan["managed"] == 2
    for prop in vfb.REL_PROVENANCE_CONTRACT["REFERS_TO"]:
        assert scan[f"with_{prop}"] == 2, prop

    def post(statement, p=None, timeout=180):
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    assert [c for c in rep.checks if c["ok"] is False] == []
