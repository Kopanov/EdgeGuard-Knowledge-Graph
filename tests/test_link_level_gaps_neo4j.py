"""Two gaps in how a link's restriction level is refreshed, on a real Neo4j (2026-12-22).

The tests run the pipeline's own steps in the DAG's order: the sync's settle (``MISPToNeo4jSync._settle_link_tlp``),
the build (``build_relationships.build_relationships``) and the campaign builder
(``enrichment_jobs.build_campaign_nodes``).

* A restricted entry of a link the settler re-levels (``Neo4jClient.settle_link_tlp``) whose report was deleted and
  whose ref nothing in the levels map names keeps its stored level, amber at least: the ref and its events stay out
  of the open lists, on the campaign links and on every other type the settler writes. A ref whose report node exists
  and is white opens.
* A ref that a skipped entry read red (``LinkLevels.forced``) and that no entry forces any more: the settle compiles
  the own links that still hold it as ``red|<ref>``, so they equal a build's, after a failed settle too.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
import link_kinds_model as mdl  # noqa: E402
import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import MITRE, OTX, Edge, W, World, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_compiler_wiring_neo4j import _run, _set_records, _sync_settle  # noqa: E402
from test_link_tlp_settler_neo4j import _checks  # noqa: E402

import build_relationships as br  # noqa: E402
import enrichment_jobs  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import run_misp_to_neo4j as sync_module  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

# Two pulses whose reports link every item of the world, while no item edge names them (the MISP writer keeps a later
# pulse's ref off the edges of the items it already holds).
R = "alienvault_otx:" + "9" * 24
R2 = "alienvault_otx:" + "8" * 24
EVENTS = {W: "501", R: "502", R2: "503"}
CLOSED = ("amber", "amber+strict", "red")
CORRUPT = "{not json"


@pytest.fixture(autouse=True)
def pipeline(monkeypatch):
    """The build and the campaign builder on the test database, without their pauses."""

    def connected() -> neo4j_client.Neo4jClient:
        return neo4j_client.Neo4jClient(
            URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
        )

    monkeypatch.setattr(br, "Neo4jClient", connected)
    monkeypatch.setattr(br, "query_pause", lambda: None)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)


# --------------------------------------------------------------------------- #
# The pipeline's steps
# --------------------------------------------------------------------------- #


def settle(client, *, levels: Optional[Dict[str, str]] = None, delete: Iterable[str] = (), ok: bool = True) -> Any:
    """One sync run's report phase and settle: the reports of *levels* re-tagged, those of *delete* deleted by the
    reconcile's own delete, then ``_settle_link_tlp``."""
    sync = _sync_settle(client, lc.read_run_start(client))
    for ref, level in (levels or {}).items():
        _run(client.driver, f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $r}}) SET r.tlp = $t", r=ref, t=level)
    for ref in delete:
        result = client.delete_report_nodes(
            "ThreatReport", [ref], sync_module.REPORT_DELETE_REASONS[0], event_id=EVENTS[ref]
        )
        assert result.ok and result.deleted == (ref,), result
        sync._note_report_refs_relinked(result.deleted)
    sync._settle_link_tlp()
    assert (sync.stats["link_tlp_errors"] == 0) is ok, sync.stats
    return sync.stats


def build() -> None:
    assert br.build_relationships() is True


def campaigns(client) -> None:
    enrichment_jobs.build_campaign_nodes(client)
    _run(client.driver, f"MATCH (c:Campaign) SET c:{LABEL}")


def day(client, **kw: Any) -> Any:
    """One DAG run: the sync's settle, the build, the campaign builder."""
    stats = settle(client, **kw)
    build()
    campaigns(client)
    return stats


# --------------------------------------------------------------------------- #
# A deleted report's entry on a link the settler re-levels
# --------------------------------------------------------------------------- #
CAMPAIGN_LINKS = ("RUNS ThreatActor", "PART_OF_CAMPAIGN Malware", "PART_OF_CAMPAIGN Indicator")


def campaign_world(on_items: Sequence[str], reports: Sequence[str]) -> World:
    """A malware, its actor and an indicator, each stated by every report of *reports* and by nothing else; their item
    edges cite the refs of *on_items* only."""
    world = World()
    world.add("Malware", "m1", "quietloader")
    world.add("ThreatActor", "a1", "quiet group")
    world.add("Indicator", "i1", "192.0.2.77")
    for node in world.nodes.values():
        node.edges.append(Edge(OTX, records=[record("71", "white", list(on_items))]))
    for ref in reports:
        world.report(ref, "white", [EVENTS[ref]], list(world.nodes))
    return world


def write(driver, world: World) -> None:
    mdl.write_world(driver, world, LABEL)
    _run(
        driver,
        f"MATCH (i:Indicator:{LABEL}) SET i.active = true, i.indicator_type = 'ipv4', i.value = i.name, "
        "i.first_imported_at = datetime('2026-12-01T00:00:00Z')",
    )


def links(driver, *types: str) -> Dict[str, Dict[str, Any]]:
    rows = _run(
        driver,
        "MATCH (s)-[r]->() WHERE type(r) IN $t RETURN type(r) + ' ' + [l IN labels(s) WHERE l <> $l][0] AS k, "
        "properties(r) AS p",
        t=list(types),
        l=LABEL,
    )
    assert len({r["k"] for r in rows}) == len(rows)
    return {r["k"]: dict(r["p"]) for r in rows}


def campaign_links(driver) -> Dict[str, Dict[str, Any]]:
    found = links(driver, "RUNS", "PART_OF_CAMPAIGN")
    assert set(found) == set(CAMPAIGN_LINKS), found
    return found


def assert_kept(link: Dict[str, Any], ref: str, level: str, where: Any = "") -> None:
    """*ref* is an entry at *level*, neither it nor its event is open, and the level lists agree."""
    assert f"{level}|{ref}" in (link.get("restricted_refs") or []), (where, link)
    assert ref not in (link.get("source_refs") or []), (where, link)
    assert EVENTS[ref] not in (link.get("misp_event_ids") or []), (where, link)
    assert EVENTS[ref] in (link.get("restricted_event_ids") or []), (where, link)


def assert_gone(link: Dict[str, Any], ref: str, where: Any = "") -> None:
    """Nothing of *ref* on the link, open or restricted: the campaign builder writes a link from what states it now
    (2026-12-24)."""
    assert ref not in str(link) and EVENTS[ref] not in str(link.get("misp_event_ids")), (where, link)
    assert EVENTS[ref] not in str(link.get("restricted_event_ids")), (where, link)


@pytest.mark.parametrize("level", CLOSED)
def test_a_deleted_reports_entry_stays_closed_on_the_campaign_links(client, raw_driver, monkeypatch, level):
    """R is restricted, then deleted, and no item edge names it: its entry, beside the open pulse W, keeps its level
    through the settle of the deletion and further settles, and the next campaign builder leaves nothing of it; the
    link's own level does not change."""
    write(raw_driver, campaign_world([W], [W, R]))
    day(client)
    assert all(R in x["source_refs"] for x in campaign_links(raw_driver).values()), "open while R is white"
    day(client, levels={R: level})
    before = campaign_links(raw_driver)
    for where, link in before.items():
        assert_kept(link, R, level, where)
        assert W in link["source_refs"] and link.get("tlp") is None, (where, link)
    stats = settle(client, delete=[R])
    assert R not in client.read_link_levels().as_param(), "nothing in the levels map names R"
    assert stats["link_tlp_refs_opened"] == 0
    for step in ("the deletion's settle", "a second settle", "the build and the campaign builder", "the next run"):
        if step == "a second settle":
            assert settle(client)["link_tlp_refs_opened"] == 0
        elif step == "the build and the campaign builder":
            build()
            campaigns(client)
        elif step == "the next run":
            day(client)
        after = campaign_links(raw_driver)
        for where, link in after.items():
            assert link["source_refs"] == [W] and link["sources"] == [OTX], (step, where, link)
            assert link.get("tlp") is None, (step, where, link)
            if step.endswith("settle"):
                assert_kept(link, R, level, (step, where))
                assert link["restricted_refs"] == before[where]["restricted_refs"], (step, where)
            else:
                assert_gone(link, R, (step, where))
        checks = _checks(raw_driver, monkeypatch)
        assert [name for name, c in checks.items() if c["ok"] is False] == [], (step, checks)


@pytest.mark.parametrize("level", CLOSED)
def test_a_campaign_that_rested_on_the_deleted_report_alone_shows_nothing_of_it(client, raw_driver, level):
    """No other pulse states the campaign: until the campaign builder deletes it, its links hold no open assertion."""
    world = campaign_world([], [R])
    world.report(W, "white", [EVENTS[W]])  # the feed keeps a report node: it is a settled feed
    write(raw_driver, world)
    day(client)
    day(client, levels={R: level})
    settle(client, delete=[R])
    for where, link in campaign_links(raw_driver).items():
        assert_kept(link, R, level, where)
        assert link["sources"] == [] and link["source_refs"] == [] and link["misp_event_ids"] == [], (where, link)
        assert link["tlp"] == level, (where, link)
    build()
    campaigns(client)
    assert links(raw_driver, "RUNS", "PART_OF_CAMPAIGN") == {}, "no evidence is left"


def _open_evidence_world() -> World:
    """``campaign_world`` of R alone, with ATT&CK stating the pair openly and ThreatFox the indicator."""
    world = campaign_world([], [R])
    world.report(W, "white", [EVENTS[W]])
    world.nodes["i1"].edges.append(Edge("threatfox", records=[record("77", "white", [], mf="quietloader")]))
    actor = world.nodes["a1"]
    actor.props = {**(actor.props or {}), "uses_malware": ["quietloader"]}
    actor.edges.append(Edge(MITRE, records=[record("90", "white", [])]))
    return world


@pytest.mark.parametrize("level", CLOSED)
def test_a_restricted_report_beside_open_evidence_leaves_the_campaign_links_open(
    client, raw_driver, monkeypatch, level
):
    """ATT&CK states the pair openly and R stated it too; R is restricted, then deleted. The campaign rests on the open
    link alone from the run that restricts R (2026-12-24): its links are open and R is no open ref or event of them; only
    the indicator's, which R states too, holds it as a restricted entry. From the run of the deletion on, nothing of R is
    on them."""
    write(raw_driver, _open_evidence_world())
    day(client)
    day(client, levels={R: level})
    for run in range(3):
        for where, link in campaign_links(raw_driver).items():
            if run == 0 and where == "PART_OF_CAMPAIGN Indicator":
                assert_kept(link, R, level, where)
            else:
                assert_gone(link, R, (run, where))
            assert link["sources"] and link.get("tlp") is None, (run, where, link)
        assert [name for name, c in _checks(raw_driver, monkeypatch).items() if c["ok"] is False] == [], run
        day(client, delete=[R] if run == 0 else ())


@pytest.mark.parametrize("level", CLOSED)
def test_a_kept_entry_does_not_hide_a_campaign_link_open_evidence_states(client, raw_driver, monkeypatch, level):
    """R alone states the pair; it is restricted, then deleted, and the same run brings ATT&CK's open statement. The
    links are at R's level, its entry kept, until the campaign builder of that run, which no longer finds R, sets them
    open; no later settle closes them again."""
    write(raw_driver, _open_evidence_world())
    named = f"MATCH (a:ThreatActor:{LABEL}) SET a.uses_malware = $names"
    _run(client.driver, named, names=[])
    day(client)
    day(client, levels={R: level})
    for run in range(3):
        settle(client, delete=[R] if run == 0 else ())
        for where, link in campaign_links(raw_driver).items():
            if run == 0:
                assert_kept(link, R, level, (run, where))
            else:
                assert_gone(link, R, (run, where))
            assert link.get("tlp") == (level if run == 0 else None), (run, where, link)
            assert run == 0 or link["sources"], (run, where, link)  # R's source is no open one
        _run(client.driver, named, names=["quietloader"])
        build()
        campaigns(client)
        for where, link in campaign_links(raw_driver).items():
            assert_gone(link, R, (run, where))
            assert link.get("tlp") is None, (run, where, link)
        assert [name for name, c in _checks(raw_driver, monkeypatch).items() if c["ok"] is False] == [], run


def test_a_white_report_still_opens(client, raw_driver):
    """The report node exists and turned white: its ref and its events open, as before."""
    write(raw_driver, campaign_world([W], [W, R]))
    day(client)
    day(client, levels={R: "amber"})
    stats = settle(client, levels={R: "white"})
    assert stats["link_tlp_refs_opened"] == len(CAMPAIGN_LINKS)
    for where, link in campaign_links(raw_driver).items():
        assert link["source_refs"] == sorted([W, R]) and link.get("restricted_refs") is None, (where, link)
        assert EVENTS[R] in link["misp_event_ids"] and link.get("restricted_event_ids") is None, (where, link)


def test_a_kept_entry_beside_an_entry_that_opens(client, raw_driver):
    """R is deleted and R2 turns white in one run: R2 opens, R stays, and the events of the link stay restricted
    (they are not kept per record)."""
    write(raw_driver, campaign_world([W], [W, R, R2]))
    day(client)
    day(client, levels={R: "red", R2: "amber"})
    stats = settle(client, levels={R2: "white"}, delete=[R])
    assert stats["link_tlp_refs_opened"] == len(CAMPAIGN_LINKS), "R2's, not R's"
    for where, link in campaign_links(raw_driver).items():
        assert_kept(link, R, "red", where)
        assert link["restricted_refs"] == [f"red|{R}"] and link["source_refs"] == sorted([W, R2]), (where, link)


def test_a_failed_read_of_the_report_nodes_opens_nothing_and_fails_the_settle(client, raw_driver, monkeypatch):
    """The settler cannot tell whether R still has its report: the campaign types fail, their links stay as they were,
    no report is stamped, and the next clean settle does the work."""
    write(raw_driver, campaign_world([W], [W, R, R2]))
    day(client)
    day(client, levels={R: "amber", R2: "amber"})
    before = campaign_links(raw_driver)
    strict = neo4j_client.Neo4jClient._strict_rows

    def failing(self, query, params=None, **kw):
        if query in link_tlp.REPORT_NODE_REFS_QUERIES.values():
            raise RuntimeError("injected")
        return strict(self, query, params, **kw)

    monkeypatch.setattr(neo4j_client.Neo4jClient, "_strict_rows", failing)
    stats = settle(client, levels={R2: "white"}, delete=[R], ok=False)
    assert stats["link_tlp_errors"] == 2, "RUNS and PART_OF_CAMPAIGN"
    assert campaign_links(raw_driver) == before
    stamp = f"MATCH (r:ThreatReport:{LABEL} {{record_ref: $r}}) RETURN r.link_tlp_settled AS s"
    assert _run(raw_driver, stamp, r=R2) == [{"s": "amber"}]
    monkeypatch.setattr(neo4j_client.Neo4jClient, "_strict_rows", strict)
    settle(client)
    for where, link in campaign_links(raw_driver).items():
        assert_kept(link, R, "amber", where)
        assert link["source_refs"] == sorted([W, R2]), (where, link)
    assert _run(raw_driver, stamp, r=R2) == [{"s": "white"}]


@pytest.mark.parametrize("level", CLOSED)
@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside W"])
def test_another_type_the_settler_writes_keeps_the_entry_too(client, raw_driver, beside, level):
    """A link whose item's edge no longer names the record it was written from (a record given another ref, or moved to
    another feed): once the record's report is deleted, the settler keeps the entry. ``tlp`` is computed from the
    lists, so a link that rests on the entry alone stays at its level."""
    world = campaign_world([W], [W])
    world.report(R, level, [EVENTS[R]], ["i1"])
    write(raw_driver, world)
    # The kept entry does not depend on how the link was written: the shape the writer of a campaign's technique leaves,
    # the one feed link that is not the link compiler's.
    _run(
        raw_driver,
        f"CREATE (c:Campaign:{LABEL} {{uuid: 'k1', name: 'a campaign'}}) "
        f"CREATE (t:Technique:{LABEL} {{uuid: 't1', mitre_id: 'T1566'}}) "
        f"CREATE (c)-[r:EMPLOYS_TECHNIQUE {{edgeguard_managed: true, sources: $s, source_refs: $refs, "
        "misp_event_ids: $events, restricted_refs: [$e], restricted_event_ids: ['502'], tlp: $tlp}]->(t)",
        s=[OTX] if beside else [],
        refs=[W] if beside else [],
        events=["501"] if beside else [],
        e=f"{level}|{R}",
        tlp=None if beside else level,
    )
    where = "EMPLOYS_TECHNIQUE Campaign"
    before = links(raw_driver, "EMPLOYS_TECHNIQUE")[where]
    for step in ("the deletion's settle", "a second settle"):
        settle(client, delete=[R] if step == "the deletion's settle" else ())
        after = links(raw_driver, "EMPLOYS_TECHNIQUE")[where]
        assert_kept(after, R, level, step)
        assert after == before, step


# --------------------------------------------------------------------------- #
# A ref that stopped being forced red
# --------------------------------------------------------------------------- #
KINDS = hist.named("K5", "K6", "K7")  # the kinds this world has links of
PAIRS = dict(zip(KINDS, (("m1", "a1"), ("i1", "m1"), ("i1", "c1")), strict=True))


def forced_world(corrupt: bool = True) -> World:
    """R's report states one link of each compiled kind; a CVE it does not list carries R too, on an edge with an entry
    not of the entry form, so R reads red on every link."""
    world = campaign_world([R], [])
    world.add("CVE", "c1", "CVE-2026-0001", edges=[Edge(OTX, records=[record("502", "white", [R])])])
    world.report(R, "white", [EVENTS[R]], list(world.nodes))
    entries = [CORRUPT] if corrupt else []
    world.add("CVE", "c9", "CVE-2026-0009", edges=[Edge(OTX, records=[record("502", "white", [R])], corrupt=entries)])
    if corrupt:  # the refs earlier writes stored on the edge
        world.nodes["c9"].edges[0].refs, world.nodes["c9"].edges[0].tlp = [R], "white"
    return world


def own_pairs(driver) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    found = hist.own_links(driver, KINDS)
    assert {k: set(v) for k, v in found.items()} == {k: {p} for k, p in PAIRS.items()}, found
    return {k: found[k][p] for k, p in PAIRS.items()}


def assert_as_a_build(client, driver) -> None:
    """Every own link has the build's value, and a build after the settle writes nothing."""
    assert hist.differing(hist.own_links(driver, KINDS), hist.fresh_links(client, KINDS)) == {}
    results = hist.build(client, KINDS)
    assert all(r.ok for r in results) and hist.written(results) == 0


def forced_graph(client, driver) -> None:
    write(driver, forced_world())
    build()
    assert client.read_link_levels().forced == (R,)
    for kind, link in own_pairs(driver).items():
        assert link["restricted_refs"] == [f"red|{R}"] and link["source_refs"] == [], (kind, link)


def test_the_settle_after_a_good_write_opens_what_the_skipped_entry_closed(client, raw_driver):
    """The next write of the record replaces the entry: the settle visits the CVE the sync wrote and every own link
    that still holds ``red|R``."""
    forced_graph(client, raw_driver)
    start = lc.read_run_start(client)
    _set_records(raw_driver, "c9", record("502", "white", [R]))
    sync = _sync_settle(client, start)
    sync._settle_link_tlp()
    assert sync.stats["link_tlp_errors"] == 0 and client.read_link_levels().forced == ()
    for kind, link in own_pairs(raw_driver).items():
        assert link["source_refs"] == [R] and link.get("restricted_refs") is None, (kind, link)
    assert_as_a_build(client, raw_driver)


FAULTS = [("touched", None), ("levels", None), *(("batch", kind) for kind in KINDS)]


@pytest.mark.parametrize("fault, kind", FAULTS, ids=[f if k is None else f"{f} {k[0]} {k[2]}" for f, k in FAULTS])
def test_a_failed_settle_in_between_loses_nothing(client, raw_driver, monkeypatch, fault, kind):
    """The settle of the run that replaced the entry fails; the next run writes nothing at all, and its clean settle
    still gives the build's links."""
    forced_graph(client, raw_driver)
    start = lc.read_run_start(client)
    _set_records(raw_driver, "c9", record("502", "white", [R]))
    failed = _sync_settle(client, start)
    with monkeypatch.context() as patched:
        if fault == "touched":
            patched.setattr(lc, "read_touched", _raise)
        elif fault == "levels":
            patched.setattr(client, "read_link_levels", _raise)
        with hist.Fault("batch", kind).active(client, monkeypatch) if kind else contextlib.nullcontext():
            failed._settle_link_tlp()
    assert failed.stats["link_tlp_errors"] > 0
    for k, link in own_pairs(raw_driver).items():
        assert (f"red|{R}" in (link.get("restricted_refs") or [])) is (kind in (None, k)), (k, link)
    settle(client)
    assert_as_a_build(client, raw_driver)


def test_a_failed_read_of_those_refs_leaves_the_links_closed_until_the_next_settle(
    client, raw_driver, monkeypatch, caplog
):
    forced_graph(client, raw_driver)
    before = own_pairs(raw_driver)
    start = lc.read_run_start(client)
    _set_records(raw_driver, "c9", record("502", "white", [R]))
    with monkeypatch.context() as patched, caplog.at_level(logging.WARNING):
        patched.setattr(lc, "read_unforced_refs", _raise)
        sync = _sync_settle(client, start)
        sync._settle_link_tlp()
    assert sync.stats["link_tlp_errors"] == 0, "the links are only more closed than a build's"
    assert "the refs no longer read red could not be read: RuntimeError" in caplog.text and R not in caplog.text
    assert own_pairs(raw_driver) == before
    settle(client)
    assert_as_a_build(client, raw_driver)


def _raise(*_a: Any, **_kw: Any) -> Any:
    raise RuntimeError("injected")


def test_a_ref_another_skipped_entry_still_forces_stays_red(client, raw_driver):
    world = forced_world()
    world.add("CVE", "c8", "CVE-2026-0008", edges=[Edge(OTX, tlp="white", refs=[R], corrupt=[CORRUPT])])
    write(raw_driver, world)
    build()
    before = own_pairs(raw_driver)
    start = lc.read_run_start(client)
    _set_records(raw_driver, "c9", record("502", "white", [R]))
    sync = _sync_settle(client, start)
    sync._settle_link_tlp()
    assert sync.stats["link_tlp_errors"] == 0 and client.read_link_levels().forced == (R,)
    assert own_pairs(raw_driver) == before
    assert_as_a_build(client, raw_driver)


def test_the_read_names_only_the_refs_no_longer_read_red(client, raw_driver):
    """``read_unforced_refs``: nothing while the entry forces R or on a graph without a red entry; R once it is good;
    never a ref only a partner's link holds, nor one of a feed without report nodes, whose links keep their write
    level."""

    def read() -> List[str]:
        return sorted(lc.read_unforced_refs(client, lc.registered_kinds(), client.read_link_levels()))

    write(raw_driver, forced_world(corrupt=False))
    build()
    assert read() == []
    _run(
        raw_driver,
        f"MATCH (i:Indicator:{LABEL}), (c:CVE:{LABEL} {{uuid: 'c9'}}) CREATE (i)-[:INDICATES {{restricted_refs: [$e]}}]->(c)",
        e=f"red|{R}",
    )
    assert read() == [], "a partner's link"
    k57t._wipe(raw_driver)
    forced_graph(client, raw_driver)
    assert read() == []
    _set_records(raw_driver, "c9", record("502", "white", [R]))
    assert read() == [R]
    _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL}) SET r.tlp = 'red'")
    assert read() == [], "the report itself is red"
    _run(raw_driver, f"MATCH (r:ThreatReport:{LABEL}) DETACH DELETE r")
    assert read() == [], "a feed without report nodes"
