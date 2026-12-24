"""The sector kinds on a real Neo4j (2026-12-23, slice S3): K17, K18, K19 ``TARGETS`` Indicator, ThreatActor, Malware ->
Sector, K22 ``AFFECTS`` CVE -> Sector and K21 ``AFFECTS`` Vulnerability -> Sector (a finding has the sectors of its CVE).

* the sector nodes: created when absent, and a second pass writes nothing at all, on them neither;
* a guessed sector of a record that cites several reports reads at the strictest one's level, until another open record
  gives it (owner decision, 22 December 2026); a stated one rests on the refs that stated it;
* the settle: a CVE written in the run reaches its findings; a finding that came later waits for the build;
* conformance: the generators equal their Python model (``link_kinds_model.sectors``) on a seeded fixture with stated and
  guessed sectors, records that cite one report, several or none, closed and unreadable entries, edges without entries,
  sector tags and a tag for a sector EdgeGuard does not track; the compile stores the debug entry's derive and a second
  compile writes nothing;
* the acceptance checks of the sector links (10d to 10o): they pass on compiled links of records as the feeds
  give them, restricted, closed and unreadable ones among them, and each fails for its own defect.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import importlib.util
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
from link_kinds_model import Edge, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build, compile_, debug, fields, levels, own  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KINDS = (link_kinds.K17, link_kinds.K18, link_kinds.K19, link_kinds.K22, link_kinds.K21)
IDS = ["K17", "K18", "K19", "K22", "K21"]
SEED = 20261226
SECTORS = ["energy", "finance", "healthcare"]
LEVELS = ["white", "clear", "green", "amber", "amber+strict", "red"]
OTX = "alienvault_otx"
TAG_LABEL = "zone_classification"  # the label of a sector tag's fact
PULSES = [f"{OTX}:{i:024x}" for i in range(1, 7)]
PULSE_AMBER, PULSE_GREEN = f"{OTX}:{90:024x}", f"{OTX}:{91:024x}"
ADVISORIES = [f"cisa_ics:ICSA-26-00{i}-01" for i in range(1, 4)]


def add_sectors(world: World) -> None:
    for name in SECTORS:
        world.add("Sector", f"sector-{name}", name)


def _zoned(rng: random.Random, feed: str) -> Dict[str, Any]:
    """One record of *feed* with drawn zones, some of them stated, with or without the refs that stated them."""
    refs = {OTX: PULSES, "cisa_ics": ADVISORIES}.get(feed, [])
    r = rng.sample(refs, rng.randint(0, 3)) if refs else rng.choice(([], [f"{feed}:7"]))
    z = rng.sample(SECTORS, rng.randint(0, 2)) or ["global"]
    sz = [x for x in z if x != "global" and feed in (OTX, "cisa_ics") and rng.random() < 0.5]
    sr = [f"{x}|{ref}" for x in sz for ref in r if rng.random() < 0.6]
    out = record(str(rng.randint(40, 60)), rng.choice(LEVELS), r, z=z, sz=sz, sr=sr)
    if rng.random() < 0.1:
        out["x"] = True
    return out


def _edges(rng: random.Random, rel_type: str, tagged: bool) -> List[Edge]:
    out = []
    for feed in (OTX, "cisa_ics", "threatfox"):
        if rng.random() < 0.35:
            continue
        if rng.random() < 0.15:  # an edge without entries
            z = rng.sample(SECTORS, rng.randint(0, 2)) or ["global"]
            out.append(Edge(feed, tlp=rng.choice([*LEVELS, None]), events=["70"], zones=rng.choice([z, None])))
            continue
        facts = []
        if tagged and rng.random() < 0.4:
            named = rng.sample([*SECTORS, "government"], 2)
            facts = [
                fact(rel_type, "Sector", s, feed, rng.choice(LEVELS), "61", [], m="misp_tag", c=0.7) for s in named
            ]
        bad = ["{not an entry"] if rng.random() < 0.12 else []
        out.append(
            Edge(feed, records=[_zoned(rng, feed) for _ in range(rng.randint(1, 3))], facts=facts or None, corrupt=bad)
        )
    return out


def conformance_fixture(rng: random.Random) -> World:
    world = World()
    add_sectors(world)
    for i in range(14):
        world.add("Indicator", f"i{i}", f"fuzz-{i}.example", edges=_edges(rng, "TARGETS", True))
        world.add("ThreatActor", f"a{i}", f"fuzz actor {i}", edges=_edges(rng, "TARGETS", False))
        world.add("Malware", f"m{i}", f"fuzz malware {i}", edges=_edges(rng, "TARGETS", False))
        cve = f"CVE-2026-71{i:02d}"
        world.add("CVE", f"c{i}", cve, props={"cve_id": cve}, edges=_edges(rng, "AFFECTS", True))
        for n in range(rng.randint(0, 2)):
            world.add("Vulnerability", f"v{i}-{n}", cve, props={"cve_id": cve})
    world.add("Vulnerability", "v-none", "a finding without a CVE id")
    for ref in [*PULSES[:5], *ADVISORIES[:2]]:  # the others have no report node
        world.report(ref, rng.choice(LEVELS), [str(rng.randint(80, 99))])
    return world


@pytest.fixture
def conformance_world(client, raw_driver):
    world = conformance_fixture(random.Random(SEED))
    build(raw_driver, world)
    return world


@pytest.mark.parametrize("kind", KINDS, ids=IDS)
def test_the_generators_equal_their_python_model(client, raw_driver, conformance_world, kind):
    model = mdl.sectors(conformance_world, kind, levels(client))
    rows = debug(client, kind)
    want, got = mdl.model_bags(model), mdl.debug_bags(rows.values())
    assert set(got) == set(want) and len(want) >= 12
    for pair in want:
        assert got[pair] == want[pair], pair
    drawn = {(x[0], x[1]) for xs in want.values() for x in xs}
    tags = {("facts", "F")} if kind in (link_kinds.K17, link_kinds.K21, link_kinds.K22) else set()
    assert drawn == {("zones", "R"), ("zones", "F")} | tags
    compile_(client, kind)
    stored = own(raw_driver, kind)
    assert set(stored) == set(rows)
    for pair, row in rows.items():
        assert fields(stored[pair]) == fields(row["derived"]), pair
        assert fields(stored[pair]) == fields(link_tlp.derive(model[pair], kind)), pair
    assert {stored[pair].get("tlp") is None for pair in stored} == {True, False}, "open links and restricted ones"
    assert compile_(client, kind).stats["written"] == 0, "a second compile writes nothing"


# --------------------------------------------------------------------------- #
# The rules, one by one
# --------------------------------------------------------------------------- #


def _links(raw_driver, kind: link_tlp.Kind) -> Dict[str, Any]:
    """By ``"<start> <sector>"``: the link's label, open refs and restricted refs."""
    out = {}
    for (start, end), p in own(raw_driver, kind).items():
        out[f"{start} {end.split('-')[-1]}"] = (p["match_type"], p["source_refs"], p.get("restricted_refs") or [])
    return out


def _otx(level: str, refs: List[str], zone: str = "energy", stated: List[str] = ()) -> Edge:
    sz = [zone] if stated else []
    return Edge(OTX, records=[record("41", level, refs, z=[zone], sz=sz, sr=[f"{zone}|{r}" for r in stated])])


def test_a_guessed_sector_of_several_reports_reads_at_the_strictest_level(client, raw_driver):
    """i0's record folds an amber pulse A and a white one B; the sector came from the text, which the record does not
    say whose: it rests on A, the stricter one, and the link is restricted. i1's states the sector by B: open, by B alone.
    i2 has i0's record and one of another feed that gives the sector openly: open by that record. i3 has i0's record and
    an open one that cites B alone: open by B."""
    a, b = PULSES[0], PULSES[1]
    world = World()
    add_sectors(world)
    world.report(a, "amber", ["81"])
    world.report(b, "white", ["82"])
    world.add("Indicator", "i0", "fuzz-0.example", edges=[_otx("amber", [a, b])])
    world.add("Indicator", "i1", "fuzz-1.example", edges=[_otx("amber", [a, b], stated=[b])])
    other = Edge("threatfox", records=[record("43", "white", ["threatfox:9"], z=["energy"])])
    world.add("Indicator", "i2", "fuzz-2.example", edges=[_otx("amber", [a, b]), other])
    of_b = record("44", "white", [b], z=["energy"])
    mixed = Edge(link_tlp.OTX_FEED, records=[*_otx("amber", [a, b]).records, of_b])
    world.add("Indicator", "i3", "fuzz-3.example", edges=[mixed])
    build(raw_driver, world)
    compile_(client, link_kinds.K17)
    assert _links(raw_driver, link_kinds.K17) == {
        "i0 energy": ("zone_classification", [], [f"amber|{a}"]),
        "i1 energy": ("otx_industries", [b], []),
        "i2 energy": ("zone_classification", ["threatfox:9"], [f"amber|{a}"]),
        "i3 energy": ("zone_classification", [b], [f"amber|{a}"]),
    }


def test_a_sector_node_is_created_when_absent_and_a_second_pass_writes_nothing(client, raw_driver):
    world = World()
    world.add("Malware", "m0", "fuzz malware", edges=[_otx("white", [])])
    build(raw_driver, world)
    kind = link_kinds.K19
    try:
        compile_(client, kind)
        with raw_driver.session() as session:
            read = "MATCH (:Malware {uuid: 'm0'})-[:TARGETS]->(s:Sector) RETURN s.name AS name, properties(s) AS p"
            (first,) = [dict(r) for r in session.run(read)]
            assert first["name"] == "energy" and first["p"]["edgeguard_managed"] is True
            assert compile_(client, kind).stats["written"] == 0
            assert [dict(r) for r in session.run(read)] == [first], "no property of the sector moved"
    finally:
        with raw_driver.session() as session:
            session.run(f"MATCH (s:Sector) WHERE NOT s:{LABEL} DETACH DELETE s").consume()


def test_a_partner_s_sector_node_is_marked_as_enriched_once_and_keeps_its_own_values(client, raw_driver):
    """2026-12-23: a ``Sector`` ResilMesh made gets EdgeGuard's enriched marker, never the managed one, and keeps its uuid;
    a second pass does not write it again."""
    world = World()
    world.add("Malware", "m0", "fuzz malware", edges=[_otx("white", [])])
    build(raw_driver, world)
    with raw_driver.session() as session:
        session.run(f"CREATE (:Sector:{LABEL} {{name: 'energy', uuid: 'partner-uuid', note: 'partner'}})").consume()
        compile_(client, link_kinds.K19)
        read = "MATCH (:Malware {uuid: 'm0'})-[:TARGETS]->(s:Sector) RETURN properties(s) AS p"
        (first,) = [r["p"] for r in session.run(read)]
        assert (first["uuid"], first["note"], first["edgeguard_enriched"]) == ("partner-uuid", "partner", True)
        assert "edgeguard_managed" not in first
        assert compile_(client, link_kinds.K19).stats["written"] == 0
        assert [r["p"] for r in session.run(read)] == [first], "no property of the sector moved"


def test_the_settle_reaches_the_findings_of_a_touched_cve(client, raw_driver):
    """A finding has no record: the settle finds it by its CVE's id, whether the CVE's records or a report they cite
    changed (``Touched.nodes`` holds the CVE either way)."""
    cve = "CVE-2026-7200"
    world = World()
    add_sectors(world)
    edge = Edge("cisa_ics", records=[record("44", "white", [ADVISORIES[0]], z=["energy"], sz=["energy"])])
    world.add("CVE", "c0", cve, props={"cve_id": cve}, edges=[edge])
    for uuid in ("v0", "v1"):
        world.add("Vulnerability", uuid, cve, props={"cve_id": cve})
    world.add("Vulnerability", "v2", "another", props={"cve_id": "CVE-2026-7201"})
    build(raw_driver, world)
    with raw_driver.session() as session:
        ids = {r["u"]: r["id"] for r in session.run(f"MATCH (n:{LABEL}) RETURN n.uuid AS u, elementId(n) AS id")}
    touched = lc.Touched(nodes={"CVE": frozenset({ids["c0"]})})
    assert set(lc.visit_set(client, link_kinds.K21, touched, {})) == {ids["v0"], ids["v1"]}
    assert set(lc.visit_set(client, link_kinds.K21, touched, None)) == {ids["v0"], ids["v1"]}
    created = lc.Touched(created={"CVE": frozenset({ids["c0"]})})
    assert set(lc.visit_set(client, link_kinds.K21, created, {})) == {ids["v0"], ids["v1"]}
    compile_(client, link_kinds.K21)
    label = ("advisory_sector", [ADVISORIES[0]], [])
    assert _links(raw_driver, link_kinds.K21) == {"v0 energy": label, "v1 energy": label}


# --------------------------------------------------------------------------- #
# The acceptance checks
# --------------------------------------------------------------------------- #

CHECKS = (
    "sector_links_name_only_feeds_that_gave_the_sector",  # 10d
    "advisory_sector_only_where_cisa_stated",  # 10e
    "cisa_stated_sectors_linked_as_advisory_sector",  # 10f
    "sector_links_cite_only_records_that_gave_the_sector",  # 10k
    "otx_industries_only_where_otx_stated",  # 10l
    "otx_stated_sectors_linked_as_otx_industries",  # 10m
    "sector_confidence_follows_label",  # 10g
    "sector_links_complete",  # 10o
)


def _run(driver, query: str, **p: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, p)]


def _checks(driver, monkeypatch) -> Dict[str, Any]:
    """Every check of ``scripts/verify_fresh_baseline.py`` by name, its statements sent to this database."""
    path = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_sectors", path)
    assert spec is not None and spec.loader is not None
    vfb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vfb)
    monkeypatch.setattr(
        vfb, "_post", lambda statement, params=None, timeout=180: _run(driver, statement, **params or {})
    )
    return {c["check"]: c for c in vfb.run_checks(False, False, False, False).checks}


# One open link CISA's record gives, of a CVE whose CISA edge the checks judge (no entry the compiler skips).
JUDGED_ADVISORY_LINK = (
    "MATCH (:Source {source_id: 'cisa_ics'})<-[sf:SOURCED_FROM]-(:CVE)-[r:AFFECTS {match_type: 'advisory_sector'}]->(:Sector) "
    "WHERE r.tlp IS NULL AND r.restricted_refs IS NULL AND all(x IN sf.record_tlps WHERE x STARTS WITH '{\"a\"') "
    "WITH r ORDER BY r.src_uuid, r.trg_uuid LIMIT 1 "
)
# One defect of the compiled fixture and the check that must see it: (check, statement).
DEFECTS = (
    (
        CHECKS[
            0
        ],  # NVD gives no record of the fixture healthcare; the finding's CVE may have no NVD edge, so all of them
        "MATCH (:Vulnerability)-[r:AFFECTS]->(:Sector {name: 'healthcare'}) SET r.sources = ['nvd']",
    ),
    (
        CHECKS[1],
        "MATCH (:Vulnerability)-[r:AFFECTS {match_type: 'zone_classification'}]->(:Sector) "
        "WHERE none(x IN r.sources WHERE x = 'cisa_ics') WITH r LIMIT 1 SET r.match_type = 'advisory_sector'",
    ),
    (
        CHECKS[2],
        JUDGED_ADVISORY_LINK + "SET r.match_type = 'zone_classification'",
    ),
    (
        CHECKS[3],
        JUDGED_ADVISORY_LINK + "SET r.source_refs = r.source_refs + 'cisa_ics:ICSA-26-999-01'",
    ),
    (
        CHECKS[4],
        "MATCH (:Malware)-[r:TARGETS {match_type: 'otx_industries'}]->(:Sector) WITH r LIMIT 1 "
        "SET r.source_refs = [], r.restricted_refs = null",
    ),
    (
        CHECKS[5],
        "MATCH (:Indicator)-[r:TARGETS {match_type: 'otx_industries'}]->(:Sector) WHERE r.tlp IS NOT NULL "
        "WITH r LIMIT 1 SET r.match_type = 'zone_classification'",
    ),
    (CHECKS[6], "MATCH ()-[r:TARGETS]->(:Sector) WITH r LIMIT 1 SET r.confidence_score = 0.99"),
    (CHECKS[7], "MATCH (:Vulnerability)-[r:AFFECTS]->(:Sector) DELETE r"),
)


BAD = ["{not an entry"]


def feeds_fixture(rng: random.Random) -> World:
    """Records as the feeds give them: a report has one level and states the same sectors wherever it is cited. An OTX
    record takes its pulses' strictest level, the sectors of their industries (stated) and those of their text; a CISA
    record is open and states every sector it gives; NVD guesses."""
    world = World()
    add_sectors(world)
    pulses = {
        ref: (rng.choice(LEVELS), rng.sample(SECTORS, rng.randint(0, 2)), rng.sample(SECTORS, 1)) for ref in PULSES
    }
    advisories = {ref: rng.sample(SECTORS, rng.randint(0, 2)) for ref in ADVISORIES}

    def closed(rec: Dict[str, Any]) -> Dict[str, Any]:
        return {**rec, "x": True} if rng.random() < 0.1 else rec

    def otx() -> Dict[str, Any]:
        refs = rng.sample(PULSES, rng.randint(1, 3))
        level = link_tlp.strictest_total(pulses[r][0] for r in refs)
        sz = sorted({z for r in refs for z in pulses[r][1]})
        z = sorted({*sz, *(z for r in refs for z in pulses[r][2] if rng.random() < 0.5)}) or ["global"]
        return closed(record("41", level, refs, z=z, sz=sz, sr=[f"{x}|{r}" for r in refs for x in pulses[r][1]]))

    def cisa() -> Dict[str, Any]:
        refs = rng.sample(ADVISORIES, rng.randint(1, 2))
        sz = sorted({z for r in refs for z in advisories[r]})
        sr = [f"{x}|{r}" for r in refs for x in advisories[r]]
        return closed(record("42", "white", refs, z=sz or ["global"], sz=sz, sr=sr))

    def edges(own_feed: Any, feed: str, rel_type: str, tagged: bool) -> List[Edge]:
        out = []
        for f, make in (
            (feed, own_feed),
            ("nvd", lambda: record("43", "white", [], z=rng.choice((["energy"], ["global"])))),
        ):
            if rng.random() < 0.8:
                facts = None
                if tagged and rng.random() < 0.15:
                    facts = [fact(rel_type, "Sector", rng.choice(SECTORS), f, "white", "61", [], m=TAG_LABEL, c=0.5)]
                bad = ["{not an entry"] if rng.random() < 0.1 else []
                out.append(Edge(f, records=[make() for _ in range(rng.randint(1, 2))], facts=facts, corrupt=bad))
        return out

    for i in range(20):
        world.add("Indicator", f"i{i}", f"fuzz-{i}.example", edges=edges(otx, OTX, "TARGETS", True))
        world.add("ThreatActor", f"a{i}", f"fuzz actor {i}", edges=edges(otx, OTX, "TARGETS", False))
        world.add("Malware", f"m{i}", f"fuzz malware {i}", edges=edges(otx, OTX, "TARGETS", False))
        cve = f"CVE-2026-72{i:02d}"
        world.add("CVE", f"c{i}", cve, props={"cve_id": cve}, edges=edges(cisa, "cisa_ics", "AFFECTS", True))
        world.add("Vulnerability", f"v{i}", cve, props={"cve_id": cve})
    # A restricted record states the sector and a green one of the same node guesses it: a link open at green, labelled by
    # its open record. And a sector that only an entry the compiler skips gave: no link, reported by check 18f alone.
    stating = {"z": ["energy"], "sz": ["energy"]}
    amber, green = PULSE_AMBER, PULSE_GREEN
    world.report(amber, "amber", ["81"])
    world.report(green, "green", ["81"])
    otx_pair = [
        record("41", "amber", [amber], sr=[f"energy|{amber}"], **stating),
        record("45", "green", [green], z=["energy"]),
    ]
    cisa_ref = "cisa_ics:ICSA-26-090-01"
    world.report(cisa_ref, "amber", ["82"])
    for uuid, label, name in (("i90", "Indicator", "fuzz-90.example"), ("m90", "Malware", "fuzz malware 90")):
        world.add(label, uuid, name, edges=[Edge(OTX, records=otx_pair)])
    states = Edge("cisa_ics", records=[record("42", "amber", [cisa_ref], sr=[f"energy|{cisa_ref}"], **stating)])
    guesses = Edge("nvd", records=[record("43", "green", [], z=["energy"])])
    world.add("CVE", "c90", "CVE-2026-7290", props={"cve_id": "CVE-2026-7290"}, edges=[states, guesses])
    world.add(
        "Indicator", "i91", "fuzz-91.example", edges=[Edge(OTX, records=[record("41", "white", [])], corrupt=BAD)]
    )
    skipped = Edge("cisa_ics", records=[record("42", "white", [])], corrupt=BAD)
    world.add("CVE", "c91", "CVE-2026-7291", props={"cve_id": "CVE-2026-7291"}, edges=[skipped])
    for ref in PULSES:
        world.report(ref, pulses[ref][0], ["81"])
    for ref in ADVISORIES:
        world.report(ref, "white", ["82"])
    return world


@pytest.fixture
def compiled_feeds(client, raw_driver):
    build(raw_driver, feeds_fixture(random.Random(SEED)))
    with raw_driver.session() as session:  # the sectors of an entry the compiler skips stay on its edge
        session.run(
            f"MATCH (n:{LABEL})-[sf:SOURCED_FROM]->() WHERE n.uuid IN ['i91', 'c91'] "
            "SET sf.zones = ['energy'], sf.stated_zones = ['energy']"
        ).consume()
    for kind in KINDS:
        compile_(client, kind)


def test_the_acceptance_checks_pass_on_the_compiled_links(raw_driver, compiled_feeds, monkeypatch):
    checks = _checks(raw_driver, monkeypatch)
    assert {name: checks[name]["ok"] for name in CHECKS} == dict.fromkeys(CHECKS, True), {
        name: checks[name]["detail"] for name in CHECKS if checks[name]["ok"] is not True
    }
    links = {kind: own(raw_driver, kind) for kind in KINDS}
    for kind, pair in ((link_kinds.K17, "i90"), (link_kinds.K19, "m90"), (link_kinds.K22, "c90")):
        (link,) = [p for (start, _end), p in links[kind].items() if start == pair]
        assert (link["tlp"], link["match_type"]) == ("green", "zone_classification") and link["restricted_refs"]
    assert not [1 for kind in KINDS for start, _end in links[kind] if start in ("i91", "c91")]
    assert checks["sector_links_complete"]["detail"]["node_sectors"] >= 60
    assert checks["otx_stated_sectors_linked_as_otx_industries"]["detail"]["stated"] >= 20
    (row,) = _run(raw_driver, "MATCH ()-[r:TARGETS]->(:Sector) RETURN count(r) AS all, count(r.tlp) AS restricted")
    assert 0 < row["restricted"] < row["all"]


@pytest.mark.parametrize("name, defect", DEFECTS, ids=[name for name, _ in DEFECTS])
def test_each_acceptance_check_sees_its_defect(raw_driver, compiled_feeds, monkeypatch, name, defect):
    with raw_driver.session() as session:
        assert session.run(defect).consume().counters.contains_updates, "the defect was planted"
    checks = _checks(raw_driver, monkeypatch)
    assert checks[name]["ok"] is False, checks[name]["detail"]
