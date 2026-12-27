"""The node open view on a real Neo4j (2026-12-24, slice S5, build spec NV): the node compile (``node_view``).

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS.parent / "scripts", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import Edge, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build  # noqa: E402

import enrichment_jobs  # noqa: E402
import link_compiler  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import node_view  # noqa: E402
import report_links  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

OTX, FOX, BAZAAR = "alienvault_otx", "threatfox", "malwarebazaar"
KEY = "0a000000-0000-4000-8000-00000000000a"
BAD = '["{not an entry"]'


# What ``link_kinds_model.write_world`` puts on every node.
FIXTURE = ("name", "aliases", "pulse_ids")


def _run(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _node(driver, uuid: str) -> Dict[str, Any]:
    (row,) = _run(driver, "MATCH (n {uuid: $u}) RETURN properties(n) AS p", u=uuid)
    return row["p"]


def _derived(driver, uuid: str) -> Dict[str, Any]:
    node = _node(driver, uuid)
    keys = ("source", "misp_event_ids", "zone", "tags", "tag", "tlp", *node_view._INDICATOR_LISTS)
    return {key: node[key] for key in keys if key in node}


def _compile(client, **kw) -> node_view.NodeViewResult:
    """The compile of every node, after what the settle does before it (``_list_left_out``)."""
    _list_left_out(client)
    return node_view.compile_nodes(client, client.read_link_levels(), **kw)


def _list_left_out(client) -> None:
    """What the settle of the sync writes on an open node with a record that is not (``VALUES_LEFT_OUT``); the worlds here
    are built without one."""
    levels = client.read_link_levels()
    for label in node_view.NODE_LABELS:
        ids = [r["id"] for r in client.run_strict(f"MATCH (n:{label}) RETURN elementId(n) AS id", {})]
        rows = client.run_strict(
            node_view.mixed_statement(label), {**node_view.view_params(label, levels), "nv_ids": ids}
        )
        client.run_strict(
            f"UNWIND $rows AS row MATCH (n:{label}) WHERE elementId(n) = row.id "
            f"SET n.{link_records.VALUES_LEFT_OUT} = row.left",
            {"rows": [{"id": r["id"], "left": r["left"]} for r in rows if r["open"] and r["left"]]},
        )


def _checked(client, listed: bool = False) -> Dict[str, Dict[str, Any]]:
    """Check 18g's row per label; every one without a defect. *listed*: the graph has its lists of records left out."""
    if not listed:
        _list_left_out(client)
    levels = client.read_link_levels()
    out = {}
    for label in node_view.NODE_LABELS:
        params = node_view.view_params(label, levels)
        (row,) = client.run_strict(node_view.check_statement(label), params)
        assert (row["defects"], row["restricted_open"], row["fields"], row["examples"]) == (0, 0, {}, []), (label, row)
        out[label] = dict(row)
    return out


def _seen(**props: Any) -> Dict[str, Any]:
    """An EdgeGuard node that holds values of every record, as the sync wrote them before."""
    stale = {
        "source": [FOX, OTX, BAZAAR],
        "misp_event_ids": ["1", "2", "3"],
        "zone": ["energy", "finance"],
        "tags": [FOX],
        "tlp": "red",
        "confidence_score": 0.8,
        "malware_family": "x",
    }
    return {"edgeguard_managed": True, "indicator_type": "ipv4", "value": "192.0.2.1", **stale, **props}


def test_only_the_open_records_reach_the_node(client, raw_driver):
    """An address two open feeds hold and an amber pulse lists (review finding 4)."""
    world = World()
    amber = record("3", "amber", [f"{OTX}:p3"], z=["finance"], pf=["fam"], pp=["fam|actor|p3"], sa=["p3"])
    edges = [
        Edge(FOX, records=[record("11", "white", [], a=KEY, z=["global"]), record("2", "green", [], z=["energy"])]),
        Edge(BAZAAR, records=[record("9", "clear", [], z=["global"])]),
        Edge(OTX, records=[amber]),
    ]
    node = world.add("Indicator", "i1", props=_seen(), edges=edges)
    world.report(f"{OTX}:p3", "amber")
    build(raw_driver, world)
    assert _compile(client).ok
    assert _derived(raw_driver, "i1") == {
        "source": [BAZAAR, FOX],
        "misp_event_ids": ["11", "9", "2"],
        "zone": ["energy"],
        "tags": [BAZAAR, FOX],
        "tlp": "white",
    }
    after = _node(raw_driver, node.uuid)
    assert after["misp_attribute_ids"] == [KEY], "a uuid; the other keys are an event and an attribute number"
    assert (after["confidence_score"], after["malware_family"]) == (0.8, "x"), "it has open records"
    assert _checked(client)["Indicator"]["nodes"] == 1


def test_an_open_pulse_gives_its_lists_and_an_amber_one_beside_it_none(client, raw_driver):
    def pulse(pid: str, level: str) -> Dict[str, Any]:
        marks = {"pf": [f"fam {pid}"], "pp": [f"fam {pid}|actor|{pid}"], "sa": [pid]}
        return record("5", level, [f"{OTX}:{pid}"], z=["global"], **marks)

    world = World()
    world.add("Indicator", "i1", props=_seen(), edges=[Edge(OTX, records=[pulse("p1", "green"), pulse("p2", "amber")])])
    # The record is open, its report is not: the record is not split, it is closed.
    world.add("Indicator", "i2", props=_seen(value="192.0.2.2"), edges=[Edge(OTX, records=[pulse("p2", "white")])])
    # A pulse without a report node, while the feed has some, reads as amber.
    world.add("Indicator", "i3", props=_seen(value="192.0.2.3"), edges=[Edge(OTX, records=[pulse("p9", "white")])])
    world.report(f"{OTX}:p1", "white")
    world.report(f"{OTX}:p2", "amber+strict")
    build(raw_driver, world)
    assert _compile(client).ok
    assert _derived(raw_driver, "i1") == {
        "source": [OTX],
        "misp_event_ids": ["5"],
        "zone": ["global"],
        "tags": [OTX],
        "tlp": "green",
        "pulse_malware_families": ["fam p1"],
        "pulse_malware_actor_pairs": ["fam p1|actor|p1"],
        "several_actor_pulses": ["p1"],
    }
    closed = {"source": [], "misp_event_ids": [], "zone": [], "tags": []}
    assert _derived(raw_driver, "i2") == {**closed, "tlp": "amber+strict"}
    assert _derived(raw_driver, "i3") == {**closed, "tlp": "amber"}
    # Their records are open at their own level: the values stay, for the day the report opens.
    assert [_node(raw_driver, u).get("malware_family") for u in ("i2", "i3")] == ["x", "x"]
    assert _checked(client)["Indicator"]["restricted"] == 2


def test_an_indicator_only_its_report_closes_goes_on_ageing(client, raw_driver):
    """2026-12-24: it keeps its aging values, so the aging job retires it when its time comes: a restricted campaign
    counts it by ``active``. One whose own record is amber lost them, and the job gives it none."""
    old = {
        "first_imported_at": datetime(2022, 1, 1, tzinfo=timezone.utc),
        "last_reported_at": datetime(2022, 1, 2, tzinfo=timezone.utc),
        "source_confidence": 0.8,
        "aging_evaluated_at": datetime(2022, 1, 3, tzinfo=timezone.utc),
        "active": True,
    }
    world = World()
    cites = Edge(OTX, records=[record("1", "white", [f"{OTX}:p1"])])
    world.add("Indicator", "i1", props=_seen(**old), edges=[cites])
    own = Edge(FOX, records=[record("2", "amber")])
    world.add("Indicator", "i2", props=_seen(**{**old, "value": "192.0.2.2"}), edges=[own])
    world.report(f"{OTX}:p1", "amber")
    build(raw_driver, world)
    assert _compile(client).ok
    enrichment_jobs.decay_ioc_confidence(client)
    one, two = _node(raw_driver, "i1"), _node(raw_driver, "i2")
    assert (one["tlp"], one["active"], one["retired_by"]) == ("amber", False, "decay")
    assert (two["tlp"], two.get("active"), two.get("aging_evaluated_at")) == ("amber", None, None)
    assert enrichment_jobs.decay_ioc_confidence(client)["changed"] == 0


def test_a_node_without_an_open_record_loses_the_values_of_its_records(client, raw_driver):
    """Every gated property goes; a partner's node keeps its own. A closed or corrupt entry opens no node."""
    world = World()
    for i, label in enumerate(node_view.NODE_LABELS):
        gated = {prop: "stale" for prop in node_view.GATED_PROPERTIES[label]}
        local = {"first_seen": "kept"} if label == "CVE" else {}
        props = {**gated, **local, "edgeguard_managed": True, "retired_by": "kept", "source": ["x"], "tlp": "white"}
        world.add(label, f"n{i}", f"name {i}", props=props, edges=[Edge("feed", records=[record("1", "amber")])])
    partner = {"description": "the partner's", "tlp": "white"}
    world.add("CVE", "p1", "CVE-2026-1", props=partner, edges=[Edge("nvd", records=[record("1", "red")])])
    closed = Edge("nvd", records=[record("1", "white", x=True)])
    world.add("CVE", "c1", "CVE-2026-2", props={**partner, "edgeguard_managed": True}, edges=[closed])
    world.add(
        "CVE", "c2", "CVE-2026-3", props={"edgeguard_managed": True, "status": "s"}, edges=[Edge("nvd", corrupt=BAD)]
    )
    mixed = [Edge("nvd", corrupt=BAD), Edge("cisa_kev", records=[record("4", "white", z=["global"])])]
    world.add("CVE", "c3", "CVE-2026-4", props={"edgeguard_managed": True, "status": "s"}, edges=mixed)
    build(raw_driver, world)
    assert _compile(client).ok
    for i, label in enumerate(node_view.NODE_LABELS):
        node = _node(raw_driver, f"n{i}")
        assert not set(node) & set(node_view.GATED_PROPERTIES[label]), label
        assert (node["tlp"], node["source"], node["retired_by"]) == ("amber", [], "kept"), label
        assert set(node) <= {*node_view.derived_properties(label), *node_view.LOCAL_PROPERTIES[label], *FIXTURE}
    assert _node(raw_driver, "n1")["first_seen"] == "kept"
    assert [(_node(raw_driver, u)["tlp"], _node(raw_driver, u).get("description")) for u in ("p1", "c1")] == [
        ("red", "the partner's"),
        ("amber", "the partner's"),  # open at its own level, awaiting its removal
    ]
    assert (_node(raw_driver, "c2")["tlp"], _node(raw_driver, "c2").get("status")) == ("red", None)
    assert (_node(raw_driver, "c3")["tlp"], _node(raw_driver, "c3")["source"]) == ("white", ["cisa_kev"])
    _checked(client)


@pytest.mark.parametrize("label", sorted(node_view.ATTACK_LISTS))
@pytest.mark.parametrize(
    "attack, kept", [("green", True), ("amber", False), (None, False)], ids=["open", "restricted", "removed"]
)
def test_attack_s_lists_stay_only_beside_an_open_attack_record(client, raw_driver, label, attack, kept):
    """2026-12-24: only ATT&CK's attributes fill these lists, so a fresh graph has them only from an open record of it.
    The node's other values stay with its other open record."""
    lists = {prop: ["x"] for prop in node_view.ATTACK_LISTS[label]}
    edges = [Edge(OTX, records=[record("2", "white", [], z=["global"])])]
    if attack:
        edges.append(Edge("mitre_attck", records=[record("1", attack, [], z=["global"])]))
    world = World()
    ours = world.add(label, "n1", props={"edgeguard_managed": True, "confidence_score": 0.5, **lists}, edges=edges)
    partner = world.add(label, "n2", props=dict(lists), edges=edges)
    build(raw_driver, world)
    assert _compile(client).ok
    node = _node(raw_driver, ours.uuid)
    assert {prop: node.get(prop) for prop in lists} == (lists if kept else dict.fromkeys(lists))
    assert (node["confidence_score"], node["tlp"]) == (0.5, "white")
    theirs = _node(raw_driver, partner.uuid)
    assert {prop: theirs[prop] for prop in lists} == lists, "a node of a partner keeps its own values"
    assert _compile(client).total("written") == 0, "a second compile writes nothing"


def test_a_node_that_lost_its_last_record_is_closed_and_a_node_without_records_is_left_alone(client, raw_driver):
    removed = {link_records.SOURCED_REMOVED_AT: "2026-12-24", "source": ["nvd"], "tag": "nvd"}
    world = World()
    world.add(
        "CVE", "c1", "CVE-2026-1", props={**removed, "edgeguard_managed": True, "tlp": "white", "cwe": ["CWE-79"]}
    )
    world.add("CVE", "c2", "CVE-2026-2", props={**removed, "edgeguard_enriched": True, "tlp": "red", "cwe": ["CWE-79"]})
    # A withdrawn curated claim marks its subject too: a partner's node, never written by EdgeGuard, stays as it is.
    world.add("ThreatActor", "a1", "partner's", props={**removed, "tlp": "white"})
    # Its item edge is from before the entries: not judged.
    world.add("CVE", "c3", "CVE-2026-3", props={"source": ["nvd"], "edgeguard_managed": True}, edges=[Edge("nvd")])
    world.add("Indicator", "i1", props=_seen(source=["resilmesh"]))
    claim = fact("USES_MALWARE", "Malware", "x", "pkg", "white", "41", q="C")
    world.add("ThreatActor", "a2", "claimed", props={"source": ["pkg"]}, edges=[Edge("pkg", facts=[claim])])
    build(raw_driver, world)
    untouched = {u: _node(raw_driver, u) for u in ("a1", "a2", "c3", "i1")}
    assert _compile(client, release=True).ok
    assert {u: _node(raw_driver, u) for u in untouched} == untouched
    first, second = _node(raw_driver, "c1"), _node(raw_driver, "c2")
    assert (first["tlp"], first["source"], first.get("tag"), first.get("cwe")) == ("amber", [], None, None)
    assert (second["tlp"], second["source"], second.get("cwe")) == ("red", ["nvd"], ["CWE-79"]), "the partner's own"
    assert second["edgeguard_enriched"] is False and _checked(client)["CVE"]["nodes"] == 1


def test_a_corrupt_entry_that_names_a_report_closes_its_own_node_only(client, raw_driver):
    """Its report reads red on every link (S2), at its own level for the other nodes: no node waits for the repair."""
    world = World()
    broken = Edge(OTX, refs=[f"{OTX}:p1"], corrupt=[BAD])
    world.add("Indicator", "i1", props=_seen(), edges=[broken])
    good = Edge(OTX, records=[record("6", "white", [f"{OTX}:p1"])])
    world.add("Indicator", "i2", props=_seen(value="192.0.2.2"), edges=[good])
    world.report(f"{OTX}:p1", "green")
    build(raw_driver, world)
    assert client.read_link_levels().forced == (f"{OTX}:p1",)
    assert _compile(client).ok
    assert [_derived(raw_driver, u)["tlp"] for u in ("i1", "i2")] == ["red", "green"]
    _checked(client)


def test_the_tag_names_a_feed_of_an_open_record(client, raw_driver):
    world = World()
    for uuid, tag, level in (("c1", "nvd", "white"), ("c2", "nvd", "amber"), ("c3", None, "white")):
        edges = [Edge("nvd", records=[record("1", level)]), Edge("cisa_kev", records=[record("2", "white")])]
        props = {"edgeguard_managed": True, **({"tag": tag} if tag else {})}
        world.add("CVE", uuid, f"CVE-2026-{uuid[1]}", props=props, edges=edges)
    build(raw_driver, world)
    assert _compile(client).ok
    assert [_node(raw_driver, u)["tag"] for u in ("c1", "c2", "c3")] == ["nvd", "cisa_kev", "cisa_kev"]


def test_a_second_compile_writes_nothing_and_a_batch_that_fails_is_closed(client, raw_driver, monkeypatch, caplog):
    world = World()
    for n in range(3):
        world.add(
            "Indicator", f"i{n}", props=_seen(value=f"192.0.2.{n}"), edges=[Edge(FOX, records=[record("1", "white")])]
        )
    build(raw_driver, world)
    first, second = _compile(client), _compile(client)
    assert (first.total("nodes"), first.total("written"), second.total("written")) == (3, 3, 0)
    ids = [r["id"] for r in _run(raw_driver, "MATCH (n:Indicator) RETURN elementId(n) AS id ORDER BY n.uuid")]
    broken = node_view.compile_statement("Indicator") + " garbage"
    monkeypatch.setattr(node_view, "compile_statement", lambda label: broken)
    result = node_view.compile_nodes(client, client.read_link_levels(), {"Indicator": ids[:1]})
    assert (result.ok, result.counts["Indicator"]["closed"]) == (False, 1)
    assert "[NODE-VIEW-FAILED] Indicator stage=batch" in caplog.text
    without = node_view.compile_nodes(client, None, {"Indicator": ids[1:2]})
    assert (without.ok, without.counts["Indicator"]["closed"]) == (False, 1)
    assert [_derived(raw_driver, f"i{n}")["tlp"] for n in range(3)] == ["amber", "amber", "white"]
    assert _derived(raw_driver, "i0")["source"] == []


PARTNER = {"edgeguard_enriched": True, "source": ["scanner"], "tags": ["mine"], "zone": ["energy"], "tag": "scanner"}


def _partner_world(tlp: Any, level: str) -> World:
    world = World()
    edge = Edge("nvd", records=[record("7", level, z=["finance"])])
    world.add("CVE", "p1", "CVE-2026-9", props={**PARTNER, "tlp": tlp}, edges=[edge])
    return world


@pytest.mark.parametrize(
    "own, level, expected",
    [("red", "white", "red"), ("green", "amber", "amber"), ("green", "white", "green"), (None, "white", "white")],
)
def test_a_partners_node_keeps_the_values_its_creator_gave_it(client, raw_driver, own, level, expected):
    build(raw_driver, _partner_world(own, level))
    before = _derived(raw_driver, "p1")
    for written in (1, 0):
        result = _compile(client)
        assert (result.ok, result.counts["CVE"]["written"]) == (True, written)
        node = _derived(raw_driver, "p1")
        feeds = [] if level == "amber" else ["nvd"]
        assert (node["tlp"], node["tag"]) == (expected, "scanner")
        assert (node["source"], node["tags"]) == (["scanner", *feeds], ["mine", *feeds])
        assert node["zone"] == ["energy", *(["finance"] if feeds else [])]
        _checked(client)
    # The mark says whether a record is open; a wrong one is a defect, and the next compile puts it right.
    assert _node(raw_driver, "p1")["edgeguard_enriched"] is bool(feeds)
    _run(raw_driver, "MATCH (n {uuid: 'p1'}) SET n.edgeguard_enriched = $wrong", wrong=not feeds)
    (row,) = client.run_strict(
        node_view.check_statement("CVE"), node_view.view_params("CVE", client.read_link_levels())
    )
    assert (row["defects"], row["fields"]) == (1, {"edgeguard_enriched": 1})
    assert _compile(client).counts["CVE"]["written"] == 1
    assert _node(raw_driver, "p1")["edgeguard_enriched"] is bool(feeds)
    # The creator changes its node afterwards: a stricter level holds, a looser one follows.
    for tlp in ("red", "white"):
        _run(raw_driver, "MATCH (n {uuid: 'p1'}) SET n.tlp = $t, n.tags = ['other']", t=tlp)
        assert _compile(client).ok
        held = _derived(raw_driver, "p1")
        assert held["tlp"] == ("red" if tlp == "red" else "white" if feeds else "amber"), tlp
        assert held["tags"][0] == "other" and "mine" not in held["tags"]
        _checked(client)
    # EdgeGuard's last record goes: the node is its creator's again, and no surface serves it.
    _run(
        raw_driver,
        "MATCH (n {uuid: 'p1'})-[r:SOURCED_FROM]->() DELETE r SET n.tlp = $t, n.tags = ['mine'], "
        f"n.{link_records.SOURCED_REMOVED_AT} = datetime()",
        t=own,
    )
    # Until the settle has compiled its links it is closed, and keeps the mark that leads the next settle to it.
    for written in (1, 0):
        assert _compile(client).counts["CVE"]["written"] == written
        node = _node(raw_driver, "p1")
        assert node["tlp"] == ("red" if own == "red" else "amber") and node["edgeguard_enriched"] is False
        assert (node["source"], node["tags"]) == (before["source"], before["tags"])
        assert link_records.SOURCED_REMOVED_AT in node
    assert _compile(client, release=True).ok
    node = _node(raw_driver, "p1")
    assert {key: node.get(key) for key in before} == before and node.get("tlp") == own
    assert not {node_view.PARTNER_VALUES, link_records.SOURCED_REMOVED_AT} & set(node)
    assert node["edgeguard_enriched"] is False


def test_a_partners_node_whose_batch_failed_is_raised_to_amber_until_the_next_compile(client, raw_driver, monkeypatch):
    build(raw_driver, _partner_world("green", "white"))
    broken = node_view.compile_statement("CVE") + " garbage"
    with monkeypatch.context() as patched:
        patched.setattr(node_view, "compile_statement", lambda label: broken)
        assert not _compile(client).ok
    node = _derived(raw_driver, "p1")
    assert (node["tlp"], node["source"], node["tags"]) == ("amber", ["scanner"], ["mine"])
    assert _compile(client).ok
    node = _derived(raw_driver, "p1")
    assert (node["tlp"], node["source"], node["tags"]) == ("green", ["scanner", "nvd"], ["mine", "nvd"])


def test_a_closed_cve_gives_no_score_to_a_later_open_record(client, raw_driver):
    score = {"cvss_v31_data": {"base_score": 9.8, "base_severity": "CRITICAL", "attack_vector": "NETWORK"}}
    cve = {"cve_id": "CVE-2026-77", "tag": "nvd", "zone": ["global"], "source": ["nvd"], "nvd_record": True, **score}
    entry = {"a": KEY, "e": "7", "r": []}
    _run(raw_driver, f"UNWIND ['nvd', 'cisa_kev'] AS s CREATE (:Source:{lkn.LABEL} {{source_id: s}})")
    assert client.merge_cve({**cve, "records": [{**entry, "l": "white"}]}, source_id="nvd")
    # A partner's own metric node stays (the last part of the test).
    _run(raw_driver, "MATCH (c:CVE) CREATE (c)-[:HAS_CVSS_v2]->(:CVSSv2 {cve_id: 'partner', base_score: 5.0})")
    _run(raw_driver, f"MATCH (n) WHERE NOT n:Source SET n:{lkn.LABEL}")
    assert _compile(client).ok
    (row,) = _run(raw_driver, "MATCH (c:CVE)-[:HAS_CVSS_v31]->(s) RETURN c.cvss_score AS c, s.base_score AS s")
    assert row == {"c": 9.8, "s": 9.8}
    _run(
        raw_driver,
        "MATCH (:CVE)-[r:SOURCED_FROM]->() SET r.tlp = 'amber', "
        'r.record_tlps = [x IN r.record_tlps | replace(x, \'"l":"white"\', \'"l":"amber"\')]',
    )
    assert _compile(client).ok
    kev = {"cve_id": "CVE-2026-77", "tag": "cisa_kev", "zone": ["global"], "source": ["cisa_kev"]}
    record_ = {"a": KEY.replace("0a", "0b"), "e": "8", "l": "white", "r": []}
    assert client.merge_cve({**kev, "records": [record_]}, source_id="cisa_kev")
    assert _compile(client).ok
    (row,) = _run(
        raw_driver,
        "MATCH (c:CVE) RETURN c.cvss_score AS score, c.severity AS severity, c.source AS source, "
        "[(c)-[h]->(s) WHERE type(h) STARTS WITH 'HAS_CVSS' | s.cve_id] AS metrics",
    )
    # The partner's metric is the only one left to read; the restricted record's 9.8 is gone.
    assert (row["score"], row["source"], row["metrics"]) == (5.0, ["cisa_kev"], ["partner"]), row


@pytest.mark.parametrize("gone", ["unlisted", "deleted"])
def test_an_indicator_its_report_no_longer_lists_loses_the_reports_techniques(client, raw_driver, gone):
    """The indicator is another feed's too, so none of its records names the report: only the link's removal tells the
    settle."""
    world = World()
    world.report("alienvault_otx:p1", "white", ["1"])
    world.report("alienvault_otx:p2", "white", ["2"])
    world.add("Indicator", "i1", props=_seen(), edges=[Edge(FOX, records=[record("1", "white")])])
    build(raw_driver, world)
    _run(
        raw_driver,
        "MATCH (p:ThreatReport {record_ref: 'alienvault_otx:p1'}), (i:Indicator) SET p.technique_ids = ['T1566'], "
        "p.edgeguard_managed = true "
        "CREATE (p)-[:REPORTS_INDICATOR {edgeguard_managed: true, links_write_id: 'before'}]->(i)",
    )
    assert _compile(client).ok
    assert _node(raw_driver, "i1")["attack_ids"] == ["T1566"]
    _run(raw_driver, "MATCH ()-[r:SOURCED_FROM]->() SET r.updated_at = datetime() - duration('P1D')")
    start = link_compiler.read_run_start(client)
    if gone == "unlisted":
        statement = report_links.REPORT_LINK_STATEMENTS["delete REPORTS_INDICATOR"]
        client.run_strict(statement, {"reports": [{"record_ref": "alienvault_otx:p1"}], "write_id": "now"})
    else:
        client.run_strict(neo4j_client.report_delete_query("ThreatReport"), {"refs": ["alienvault_otx:p1"]})
    refs = [] if gone == "unlisted" else ["alienvault_otx:p1"]
    result = link_compiler.settle_kinds(
        client, client.read_link_levels(), run_start=start, refs=refs, report_refs=["alienvault_otx:p1"]
    )
    assert result.nodes is not None and result.nodes.ok
    assert "attack_ids" not in _node(raw_driver, "i1")
    _checked(client)


@pytest.mark.parametrize("report, dated", [("white", True), ("amber", False), (None, False)])
def test_a_source_date_counts_only_while_the_cited_report_is_open(client, raw_driver, report, dated):
    world = World()
    world.report("cisa_ics:other", "white", ["9"])
    if report:
        world.report("cisa_ics:a1", report, ["1"])
    edges = [Edge("cisa_ics", records=[record("1", "white", ["cisa_ics:a1"])])]
    world.add("CVE", "c1", "CVE-2026-1", props={"edgeguard_managed": True}, edges=edges)
    build(raw_driver, world)
    _run(raw_driver, "MATCH (p:ThreatReport) SET p:VulnerabilityAdvisory REMOVE p:ThreatReport")
    (row,) = _run(raw_driver, f"MATCH (:CVE)-[r:SOURCED_FROM]->() RETURN {link_records.cypher_edge_open('r')} AS open")
    assert row["open"] is dated


# --------------------------------------------------------------------------- #
# What the surfaces and the acceptance check read
# --------------------------------------------------------------------------- #


def test_the_sector_labels_follow_the_compiled_zones(client, raw_driver):
    """S5-9: a sector only a restricted record states is no label either; a partner's node keeps its labels."""

    def edges() -> List[Edge]:
        return [
            Edge(FOX, records=[record("1", "white", z=["finance"])]),
            Edge(BAZAAR, records=[record("2", "amber", z=["energy"])]),
        ]

    world = World()
    world.add("Indicator", "i1", props=_seen(), edges=edges())
    world.add("Malware", "m1", "theirs", props={"zone": ["energy"]}, edges=edges())
    world.add("Malware", "m2", "closed", props={"edgeguard_managed": True}, edges=edges()[1:])
    build(raw_driver, world)
    _run(raw_driver, "MATCH (n) WHERE n.uuid IN ['i1', 'm1', 'm2'] SET n:Energy")
    assert _compile(client).ok
    rows = _run(raw_driver, "MATCH (n) WHERE n.uuid IN ['i1', 'm1', 'm2'] RETURN n.uuid AS u, labels(n) AS l")
    labels = {r["u"]: {x for x in r["l"] if x in ("Energy", "Finance", "Healthcare")} for r in rows}
    assert labels == {"i1": {"Finance"}, "m1": {"Energy", "Finance"}, "m2": set()}
    # The closed form gives none.
    ids = [r["id"] for r in _run(raw_driver, "MATCH (n {uuid: 'i1'}) RETURN elementId(n) AS id")]
    assert not node_view.compile_nodes(client, None, {"Indicator": ids}).ok
    assert _run(raw_driver, "MATCH (n:Finance {uuid: 'i1'}) RETURN n") == []


def _acceptance(client, monkeypatch) -> tuple:
    import verify_fresh_baseline as vfb

    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=0: client.run_strict(statement, params))
    rep = vfb.Report()
    vfb._node_view_check(rep, client.read_link_levels())
    (row,) = [c for c in rep.checks if c["check"] == "nodes_show_open_records_only"]
    return row["ok"], row["detail"]["labels"]


def test_the_acceptance_check_finds_a_field_that_is_not_the_open_records(client, raw_driver, monkeypatch):
    """18g: passes after a compile; each field a restricted record would add, and an open level on a restricted-only
    node, fails it; an open link to a restricted-only node is counted, not failed."""
    world = World()
    edges = [Edge(FOX, records=[record("1", "white", z=["global"])]), Edge(OTX, records=[record("2", "amber")])]
    world.add("Indicator", "i1", props=_seen(), edges=edges)
    world.add(
        "Malware", "m1", "hidden", props={"edgeguard_managed": True}, edges=[Edge(FOX, records=[record("3", "red")])]
    )
    build(raw_driver, world)
    _run(raw_driver, "MATCH (i {uuid: 'i1'}), (m {uuid: 'm1'}) CREATE (i)-[:INDICATES {tlp: 'white'}]->(m)")
    assert _acceptance(client, monkeypatch)[0] is False, "before the compile"
    assert _compile(client).ok
    ok, labels = _acceptance(client, monkeypatch)
    assert ok is True
    assert (labels["Indicator"]["judged_nodes"], labels["Malware"]["restricted_only"]) == (1, 1)
    assert labels["Malware"]["open_links_to_restricted_nodes"] == 1
    assert labels["CVE"]["note"] == "not exercised: no node has a record"
    no_list = f"MATCH (n {{uuid: 'i1'}}) SET n.{link_records.VALUES_LEFT_OUT} = null"
    for change, label, fields in (
        (no_list, "Indicator", {link_records.VALUES_LEFT_OUT: 1}),  # no settle judged its values
        ("MATCH (n {uuid: 'i1'}) SET n.misp_event_ids = n.misp_event_ids + '2'", "Indicator", {"misp_event_ids": 1}),
        ("MATCH (n {uuid: 'i1'}) SET n.pulse_malware_families = ['fam']", "Indicator", {"pulse_malware_families": 1}),
        ("MATCH (n {uuid: 'm1'}) SET n.tlp = 'white'", "Malware", {"tlp": 1}),
        ("MATCH (n {uuid: 'm1'}) SET n.source = ['threatfox'], n.zone = null", "Malware", {"source": 1, "zone": 1}),
    ):
        _run(raw_driver, change)
        ok, labels = _acceptance(client, monkeypatch)
        assert (ok, labels[label]["defects"], labels[label]["fields"]) == (False, 1, fields), change
        assert _compile(client).ok and _acceptance(client, monkeypatch)[0] is True


@pytest.mark.parametrize("by", ["its own level", "its report"])
@pytest.mark.parametrize("held", ["snake", "turla"])
def test_a_merge_gives_the_node_the_open_view_of_both(client, raw_driver, monkeypatch, held, by):
    """S5-T9: the alias merge folds ``snake`` into ``turla``; only a restricted record gives *held*: it is amber *by*
    its own level or the level of the report it cites. The merged node is open, its fields hold the open record alone,
    and a name only a restricted record gives is on no list a surface shows: neither the folded node's own nor one it
    holds, nor its description. The canonical name itself is the public reference's; what a record of it that is not
    open stated (its values, the names folded into it before) goes, whatever closes it: the merge opens the node."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    world = World()
    world.report(f"{OTX}:held", "amber")
    for name in ("turla", "snake"):
        level, event, refs = "white", "21", []
        if name == held:
            level, event, refs = ("amber", "31", []) if by == "its own level" else ("white", "31", [f"{OTX}:held"])
        props = {"edgeguard_managed": True, "tlp": "red", "source": [OTX], "misp_event_ids": [event]}
        aliases = [f"{name} team"]
        if name == "snake":
            props.update(description="what snake is", description_source=OTX, confidence_score=0.5)
        else:
            props.update(merged_from=["krypton"])
            aliases.append("krypton")
        edges = [Edge(OTX, records=[record(event, level, refs)])]
        world.add("ThreatActor", name, name, props=props, aliases=aliases, edges=edges)
    build(raw_driver, world)
    assert _compile(client).ok
    assert enrichment_jobs.merge_alias_duplicate_actors(client)["merged"] == 1
    (node,) = [r["p"] for r in _run(raw_driver, "MATCH (a:ThreatActor) RETURN properties(a) AS p")]
    assert (node["name"], node["tlp"], node["source"], node["misp_event_ids"]) == ("turla", "white", [OTX], ["21"])
    shown, internal = node.get("merged_from"), node.get("merged_from_restricted")
    assert (shown, internal) == ((["krypton"], ["snake"]) if held == "snake" else (["snake"], ["krypton"]))
    given = {"snake": {"snake", "snake team"}, "turla": {"krypton", "turla team"}}
    del given[held]
    assert set(node.get("aliases") or []) == set().union(*given.values())
    described = (node.get("description"), node.get("description_source"), node.get("confidence_score"))
    assert described == ((None, None, None) if held == "snake" else ("what snake is", OTX, 0.5))
    assert _checked(client, listed=True)["ThreatActor"]["nodes"] == 1


def _sectors(world: World) -> None:
    """The sector nodes the compile after a merge links to, with the test's label."""
    for name in ("finance", "energy", "global"):
        world.add("Sector", f"sector {name}", name, props={"zone": [name]})


@pytest.mark.parametrize("theirs", ["turla", "snake"], ids=["the canonical name", "the other name"])
@pytest.mark.parametrize("level", ["white", "amber"])
@pytest.mark.parametrize("enriched", [True, False], ids=["enriched", "not enriched"])
def test_a_node_another_system_created_takes_no_part_in_a_merge(
    client, raw_driver, monkeypatch, theirs, level, enriched
):
    """2026-12-24 (owner decision): EdgeGuard deletes no node it did not create and joins nothing into one, so the two
    names stay two nodes, each with its values and links. EdgeGuard's own two names beside them still merge."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    world = World()
    for name, event in (("turla", "21"), ("snake", "22"), ("venomous bear", "23"), ("waterbug", "24")):
        props = {"edgeguard_managed": True, "tlp": "white"}
        edges = [Edge(OTX, records=[record(event, "white")])]
        if name == theirs:
            props = {"tlp": level, "source": ["scanner", "scanner"], "notes": "a partner's text", "zone": "energy"}
            if enriched:
                props["edgeguard_enriched"] = True
            else:
                edges = []
        world.add("ThreatActor", name, name, props=props, edges=edges)
    build(raw_driver, world)
    assert _compile(client).ok
    state = (
        f"MATCH (n:ThreatActor {{name: '{theirs}'}}) OPTIONAL MATCH (n)-[r]-(x) RETURN properties(n) AS p, "
        "labels(n) AS labels, collect([type(r), properties(r), x.source_id]) AS links, elementId(n) AS i"
    )
    before = _run(raw_driver, state)
    assert before[0]["p"].get("edgeguard_enriched") is (True if enriched else None)
    result = enrichment_jobs.merge_alias_duplicate_actors(client)
    names = {r["n"] for r in _run(raw_driver, "MATCH (n:ThreatActor) RETURN n.name AS n")}
    if theirs == "turla":  # no node of EdgeGuard's has the canonical name
        assert (result["candidates"], result["merged"], len(names)) == (0, 0, 4)
    else:
        assert (result["candidates"], result["merged"], names) == (2, 2, {"turla", "snake"})
    assert _run(raw_driver, state) == before
    assert enrichment_jobs.merge_alias_duplicate_actors(client)["merged"] == 0


def test_the_names_folded_into_a_restricted_duplicate_stay_internal(client, raw_driver, monkeypatch):
    """``uroburos`` was folded into ``snake`` while both were open; ``snake`` has only an amber record now."""
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    world = World()
    ours = {"edgeguard_managed": True, "tlp": "white"}
    world.add("ThreatActor", "turla", "turla", props=ours, edges=[Edge(OTX, records=[record("21", "white")])])
    held = {"edgeguard_managed": True, "tlp": "amber", "merged_from": ["uroburos"]}
    world.add("ThreatActor", "snake", "snake", props=held, edges=[Edge(OTX, records=[record("22", "amber")])])
    build(raw_driver, world)
    assert _compile(client).ok
    assert enrichment_jobs.merge_alias_duplicate_actors(client)["merged"] == 1
    node = _node(raw_driver, "turla")
    assert "merged_from" not in node and sorted(node["merged_from_restricted"]) == ["snake", "uroburos"]
    assert not {"snake", "uroburos"} & set(node.get("aliases") or [])


@pytest.mark.parametrize("default", ["white", "amber"])
def test_a_campaign_without_a_level_is_open_whatever_the_default(raw_driver, client, monkeypatch, default):
    """2026-12-24: the campaign builder stores no level when every link a campaign rests on is white or clear, so no
    level means open there; another node without one counts at ``EDGEGUARD_DEFAULT_TLP``."""
    monkeypatch.setattr("config.EDGEGUARD_DEFAULT_TLP", default)
    build(raw_driver, World())
    nodes = [("Campaign", None), ("Campaign", "green"), ("Campaign", "amber"), ("Sector", None), ("Malware", None)]
    seen = []
    for label, tlp in nodes:
        with raw_driver.session() as session, session.begin_transaction() as tx:
            row = tx.run(f"CREATE (n:{label}) SET n.tlp = $t WITH n RETURN {link_tlp.node_open('n')} AS o", t=tlp)
            seen.append(row.single()["o"])
            tx.rollback()
    assert seen == [True, True, False, True, default == "white"]
