"""The owner's accepted follow-ups of slice S2c on a real Neo4j (2026-12-19): (a) a second own link of one stated pair
is stale, in the compile and in check 18e; (b) a malformed record or fact entry is skipped and counted by the per-pass
reads of K5 and K6 instead of failing them; (g) a K6 batch is sent only the report events its rows need.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kind_k6_neo4j as k6t  # noqa: E402
import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import A2, OTX, A, Edge, W, fact, pid, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build, compile_, params  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import metrics_server  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K5, K6, K7 = link_kinds.K5, link_kinds.K6, link_kinds.K7


def _run(driver, query: str, **kw: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, **kw)]


def _own_links(driver, kind) -> List[Dict[str, Any]]:
    rel, start, end = kind
    return _run(
        driver,
        f"MATCH (s:{start}:{LABEL})-[r:{rel}]->(e:{end}:{LABEL}) WHERE r.edgeguard_managed = true "
        "RETURN s.uuid AS s, e.uuid AS e, elementId(r) AS id, properties(r) AS p ORDER BY id",
    )


# --------------------------------------------------------------------------- #
# (a) a second own link of one stated pair is stale
# --------------------------------------------------------------------------- #


def _second_own_link(driver) -> List[Dict[str, Any]]:
    """A copy of the compiled K7 link on the same pair, as a writer that created rather than merged would leave."""
    _run(
        driver,
        f"MATCH (i:Indicator:{LABEL})-[r:INDICATES {{edgeguard_managed: true}}]->(c:CVE:{LABEL}) "
        "CREATE (i)-[r2:INDICATES]->(c) SET r2 = properties(r)",
    )
    links = _own_links(driver, K7)
    assert len(links) == 2 and links[0]["p"] == links[1]["p"]
    return links


def test_a_second_own_link_of_a_stated_pair_is_stale_in_18e_and_the_compile_deletes_it(client, raw_driver):
    """Follow-up (a): the pair is stated and its first own link (the smaller element id) is right; the second is
    stale. 18e reports it as stale (not as a second ``differs`` or as a clean pair); the compile deletes it as a lost
    link and keeps the first unchanged; 18e is clean after."""
    build(raw_driver, k57t._k7_world(W, "white", ["501"], "white"))
    compile_(client, K7)
    first, second = _second_own_link(raw_driver)
    row = lc.check_kind(client, K7, params(client))
    assert {d: row[d] for d in lc.LINK_CHECK_DEFECTS if row[d]} == {"stale": 1}
    assert row["own_links"] == 2
    result = compile_(client, K7)
    assert (result.stats["deleted"], result.stats["written"], result.stats["unchanged"]) == (1, 0, 1)
    (kept,) = _own_links(raw_driver, K7)
    assert kept["id"] == first["id"] and kept["p"] == first["p"], "the first own link is the one the compile keeps"
    row = lc.check_kind(client, K7, params(client))
    assert not any(row[d] for d in lc.LINK_CHECK_DEFECTS), row


def test_a_second_own_link_beside_a_partner_link_yields_with_the_first(client, raw_driver):
    """Follow-up (a) with the partner rule (O-C8): a partner link joins the pair, so both own links yield (deleted),
    the second as the first."""
    build(raw_driver, k57t._k7_world(W, "white", ["501"], "white"))
    compile_(client, K7)
    _second_own_link(raw_driver)
    _run(
        raw_driver,
        f"MATCH (i:Indicator:{LABEL}), (c:CVE:{LABEL}) CREATE (i)-[:INDICATES {{match_type: 'partner'}}]->(c)",
    )
    result = compile_(client, K7)
    assert result.stats["yielded"] == 2 and _own_links(raw_driver, K7) == []


# --------------------------------------------------------------------------- #
# (b) a malformed entry is skipped and counted by the per-pass reads of K5 and K6
# --------------------------------------------------------------------------- #


def _counted(read: str) -> float:
    return metrics_server.REGISTRY.get_sample_value("edgeguard_link_entries_malformed_total", {"read": read}) or 0.0


def _malformed_edge(driver, uuid: str, feed: str = OTX) -> None:
    """Add an entry ``apoc.convert.fromJsonMap`` cannot parse to the node's item edge to *feed*."""
    _run(
        driver,
        f"MATCH (n:{LABEL} {{uuid: $u}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
        "SET sf.record_tlps = sf.record_tlps + ['{\"r\": [\"' + $ref + '\"]']",
        u=uuid,
        f=feed,
        ref=W,
    )


def test_k5_per_pass_reads_skip_a_malformed_entry(client, raw_driver, caplog):
    """Follow-up (b): the several-actor marks and the pair table read past an entry they cannot parse (counted, a
    WARNING with counts only) and still give the rows of the well-formed entries. The pulses of an Indicator OTX edge
    that holds such an entry count as naming several actors (2026-12-19, S2c, owner decision): W, the pulse of i1's
    edge, joins A2 there."""
    world = k57t.pair_world()
    world.report(W, "white", ["501"])
    # The pair names pulse A, which is not on i1's edge: the corrupt edge makes W several-actor, not A.
    world.add("Indicator", "i1", edges=[k57t.otx(record("72", "white", [W], pp=[f"kazuar::turla::{pid(A)}"]))])
    world.add("Indicator", "i2", edges=[k57t.otx(record("73", "white", [A2], sa=[pid(A2)]))])
    build(raw_driver, world)
    _malformed_edge(raw_driver, "i1")
    _malformed_edge(raw_driver, "i2")
    before = _counted(K5[0])
    caplog.set_level(logging.WARNING, logger="link_tlp")
    values = link_kinds.read_k5_params(client)
    assert sorted(values["k5_several_refs"]) == sorted([A2, W]), "the well-formed mark, and the corrupt edge's pulse"
    ((row,),) = values["k5_pairs"].values()
    assert row["pid"] == pid(A)
    assert _counted(K5[0]) == before + 4, "two entries, each skipped by the two reads"
    lines = [r.getMessage() for r in caplog.records if "[LINK-ENTRIES-MALFORMED] ATTRIBUTED_TO" in r.getMessage()]
    assert len(lines) == 2 and all(": 2 record or fact entries skipped" in x for x in lines), lines


def test_k6_per_pass_reads_skip_a_malformed_entry(client, raw_driver):
    """Follow-up (b): the family labels of K6 read past an entry not of the entry form, even one that holds the text
    the read filters on (``mf``)."""
    world = k6t.k6_world(k6t.tf(record("80", "white", [k6t.TF1], mf="Emotet")))
    build(raw_driver, world)
    _run(
        raw_driver,
        f"MATCH (n:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source) "
        'SET sf.record_tlps = sf.record_tlps + [\'{"mf": "Emotet"\']',
    )
    before = _counted(K6[0])
    values = link_kinds.read_k6_params(client)
    assert values["family_targets"], "the well-formed record's label is read"
    assert _counted(K6[0]) == before + 1


@pytest.mark.parametrize("kind", ["K7", "K6"])
def test_a_malformed_entry_of_a_start_node_is_skipped_by_the_compile_and_the_checks(client, raw_driver, kind, caplog):
    """Follow-up (b) in the batch statements: the generators parse the entries of the entry form only (the plan, the
    compile, the debug entry and 18e; 2026-12-19, S2c: in every pass, not only after a parse error).
    The node still compiles; the edge's refs read red through the levels map (2026-12-19, S2c, owner decision: the
    skipped entry's level is unknown); the skipped entry is counted under the link type. K7: a bad record entry beside the record of report W; K6: a bad fact entry beside a
    MISP tag fact."""
    if kind == "K7":
        spec, world, edge_feed, bad = K7, k57t._k7_world(W, "white", ["501"], "white"), OTX, "{bad"
    else:
        tag = fact("INDICATES", "Malware", "emotet", "misp", "white", "52", m="misp_attribute_tag")
        spec, world, edge_feed, bad = K6, k6t.k6_world(Edge("misp", facts=[tag])), "misp", '{"t": '
    build(raw_driver, world)
    field = "record_tlps" if kind == "K7" else "link_facts"
    _run(
        raw_driver,
        f"MATCH (n:{LABEL} {{uuid: 'i1'}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) "
        f"SET sf.{field} = sf.{field} + [$bad]",
        f=edge_feed,
        bad=bad,
    )
    before = _counted(spec[0])
    caplog.set_level(logging.WARNING, logger="link_tlp")
    result = compile_(client, spec)
    assert result.stats["written"] == 1
    # 2026-12-20 (S2c follow-up): counted once per pass (the plan's batches; the compile's read the same nodes), in one
    # line without the refs clause of the levels map
    assert _counted(spec[0]) - before == 1, "the compile pass counts the entry it skipped once"
    lines = [r.getMessage() for r in caplog.records if f"[LINK-ENTRIES-MALFORMED] {spec[0]}:" in r.getMessage()]
    assert lines == [f"[LINK-ENTRIES-MALFORMED] {spec[0]}: 1 record or fact entries skipped (not of the entry form)"]
    before = _counted(spec[0])
    lc.check_kind(client, spec, params(client))
    assert _counted(spec[0]) - before == 1, "a check counts it once"
    (link,) = _own_links(raw_driver, spec)
    entries = k57t.debug(client, spec)
    (pair,) = entries
    k57t.assert_fields(link["p"], entries[pair]["derived"])
    if kind == "K7":
        assert link["p"]["tlp"] == "red" and link["p"]["restricted_refs"] == [f"red|{W}"], "W reads red"
    else:
        assert link["p"]["misp_event_ids"] == ["52"], "the well-formed fact still asserts the link"
    row = lc.check_kind(client, spec, params(client))
    assert not any(row[d] for d in lc.LINK_CHECK_DEFECTS), row


def test_a_failure_that_is_not_an_entry_fails_the_per_pass_read(client, raw_driver, monkeypatch):
    """A failed read fails K5's plan (0.8): only an entry not of the entry form is skipped."""
    build(raw_driver, k57t.pair_world())
    real = client.run_strict

    def broken(query, params=None, **kw):
        if "AS pulses" in query:
            raise RuntimeError("lost the connection")
        return real(query, params, **kw)

    monkeypatch.setattr(client, "run_strict", broken)
    with pytest.raises(RuntimeError, match="lost the connection"):
        link_kinds.read_k5_params(client)


# --------------------------------------------------------------------------- #
# (g) a K6 batch gets only the report events its rows need
# --------------------------------------------------------------------------- #


def test_a_k6_batch_gets_only_the_report_events_of_the_refs_its_start_nodes_cite(client, raw_driver, monkeypatch):
    """Follow-up (g): two OTX reports with events; the indicator's record cites W only. The compile and the plan
    statements of the batch carry W's events and not A2's, and the link is the same as with the whole map."""
    world = k6t.k6_world(k6t.otx(record("501", "white", [W], pf=["emotet"])))
    world.report(W, "white", ["501"])
    world.report(A2, "white", ["507"])
    build(raw_driver, world)
    whole = link_kinds.read_k6_params(client)["k6_report_events"]
    assert set(whole) == {W, A2}
    seen: List[Dict[str, Any]] = []
    real = client.run_strict

    def spy(query, params=None, **kw):
        if params and "k6_report_events" in params and "lc_ids" in params:
            seen.append(dict(params["k6_report_events"]))
        return real(query, params, **kw)

    monkeypatch.setattr(client, "run_strict", spy)
    compile_(client, K6)
    assert seen and all(events == {W: whole[W]} for events in seen), seen
    monkeypatch.setattr(client, "run_strict", real)
    debug = k57t.debug(client, K6)
    stored = k57t.own(raw_driver, K6)
    assert set(stored) == {("i1", "m1")}
    k57t.assert_fields(stored[("i1", "m1")], debug[("i1", "m1")]["derived"])


def test_a_k6_batch_whose_start_nodes_cite_no_report_gets_no_report_events(client, raw_driver, monkeypatch):
    """Follow-up (g): a batch of indicators with facts only gets an empty map (no report is read for it)."""
    world = k6t.k6_world(
        Edge("misp", facts=[fact("INDICATES", "Malware", "emotet", "misp", "white", "52", m="misp_attribute_tag")])
    )
    world.report(W, "white", ["501"])
    build(raw_driver, world)
    seen: List[Dict[str, Any]] = []
    real = client.run_strict

    def spy(query, params=None, **kw):
        if params and "k6_report_events" in params and "lc_ids" in params:
            seen.append(dict(params["k6_report_events"]))
        return real(query, params, **kw)

    monkeypatch.setattr(client, "run_strict", spy)
    compile_(client, K6)
    assert seen and all(events == {} for events in seen), seen
