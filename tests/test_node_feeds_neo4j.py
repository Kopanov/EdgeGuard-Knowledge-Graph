"""Which feed gives a node, on a real Neo4j (2026-12-24, slice S5). ``source`` names only the feeds of a node's open
records, so a step that asks "is this MITRE's node" asks the node's records of every level (``link_records.cypher_fed_by``,
``cypher_feeds``). Here a node whose MITRE record is restricted and whose ``source`` is empty:

* is never a duplicate of an actor alias merge or a Malware twin merge, and is a canonical of both;
* keeps its own name (the folded names), and rule 2 of the family resolution still prefers it to an OTX-only twin;
* gets ``revoked_ids``;
* a CVE another feed gives too, restricted, is not NVD's alone.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import Edge, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build  # noqa: E402

import attack_software_names as names  # noqa: E402
import build_relationships  # noqa: E402
import enrichment_jobs  # noqa: E402
import family_resolution  # noqa: E402
import link_records  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

MITRE, OTX = "mitre_attck", "alienvault_otx"
P = {"mitre_source": MITRE}


def _run(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _edge(feed: str, level: str = "amber") -> Edge:
    return Edge(feed, records=[record("40", level, [])])


def _managed(**props: Any) -> Dict[str, Any]:
    return {"source": [], "edgeguard_managed": True, **props}


@pytest.fixture
def graph(client, raw_driver):
    world = World()
    world.add("Malware", "m1", "salat stealer", props=_managed(mitre_id="S0331"), edges=[_edge(MITRE)])
    world.add("Malware", "m2", "salat-stealer", props=_managed(source=[OTX]), edges=[_edge(OTX, "white")])
    world.add("Malware", "m3", "other - s0331", props=_managed(source=[OTX]), edges=[_edge(OTX, "white")])
    world.add("ThreatActor", "a1", "apt x", aliases=["shared"], props=_managed(mitre_id="G0001"), edges=[_edge(MITRE)])
    world.add("ThreatActor", "a2", "shared", aliases=["apt x"], props=_managed(), edges=[_edge(MITRE, "red")])
    world.add("ThreatActor", "a3", "claimed", props=_managed(source=["pkg"]))
    build(raw_driver, world)
    return raw_driver


def test_a_restricted_mitre_record_is_still_mitre_s(graph):
    read = f"MATCH (n:ThreatActor) RETURN n.uuid AS u, {link_records.cypher_fed_by('n', '$mitre_source')} AS by, "
    rows = _run(graph, read + f"{link_records.cypher_feeds('n')} AS feeds ORDER BY u", **P)
    assert [(r["u"], r["by"], r["feeds"]) for r in rows] == [
        ("a1", True, [MITRE]),
        ("a2", True, [MITRE]),
        ("a3", False, ["pkg"]),
    ]


def test_an_edge_that_holds_no_record_of_the_node_gives_no_feed(client, raw_driver):
    """A curated claim's edge holds facts of the subject, not a record of it. A single value reads as a list."""
    claim = fact("USES_MALWARE", "Malware", "x", "pkg", "white", "41", q="C")
    world = World()
    world.add("ThreatActor", "a1", "apt y", props=_managed(source="alienvault_otx"), edges=[Edge("pkg", facts=[claim])])
    build(raw_driver, world)
    (row,) = _run(
        raw_driver,
        f"MATCH (n:ThreatActor) RETURN {link_records.cypher_feeds('n')} AS feeds, "
        f"{link_records.cypher_fed_by('n', '$otx')} AS otx, {link_records.cypher_fed_by('n', '$pkg')} AS pkg",
        otx=OTX,
        pkg="pkg",
    )
    assert row == {"feeds": [OTX], "otx": True, "pkg": False}


def test_the_folded_names_and_the_family_rule_know_the_mitre_node(graph):
    rows = _run(graph, names.CYPHER_FOLDED_FAMILIES_READ, **P)
    assert [(r["name"], r["mitre"]) for r in rows] == [("salat stealer", True)]
    malware = _run(graph, family_resolution.CYPHER_MALWARE_NAMES_READ)
    resolution = family_resolution.resolve_feed_families(["SalatStealer"], malware)
    assert resolution.targets == {"SalatStealer": ["salat stealer"]}, "rule 2 prefers the ATT&CK node"
    assert _run(graph, names.CYPHER_BASE_NODES_READ, bases=["salat stealer", "salat-stealer"], **P) == [
        {"name": "salat-stealer", "aliases": []}
    ]


def test_a_mitre_node_is_a_canonical_and_never_a_duplicate_of_a_merge(graph):
    rows = _run(graph, enrichment_jobs._ACTOR_ALIAS_MERGE_CANDIDATES_CYPHER, placeholders=[], **P)
    assert rows == [], "a2 is an alias of a1, but it is MITRE's own node"
    groups = [{"canonical": "apt x", "duplicates": ["shared", "claimed"]}]
    guard = enrichment_jobs._alias_merge_groups_cypher("ThreatActor", link_records.cypher_fed_by("c", "$mitre_source"))
    assert _run(graph, guard + "UNWIND dups AS d RETURN d.name AS name", groups=groups, **P) == [{"name": "claimed"}]
    twins = _run(graph, enrichment_jobs._MALWARE_TWIN_CANDIDATES_CYPHER, suffixed=names.CYPHER_SUFFIXED_NAME, **P)
    assert [r["name"] for r in twins] == ["other - s0331"]
    attack = _run(graph, enrichment_jobs._MALWARE_TWIN_ATTACK_NODES_CYPHER, **P)
    assert [(r["name"], r["attack_id"]) for r in attack] == [("salat stealer", "S0331")]
    actors = _run(graph, enrichment_jobs._ACTOR_ALIAS_MERGE_ACTORS_CYPHER)
    assert {r["name"]: r["source"] for r in actors} == {"apt x": [MITRE], "shared": [MITRE], "claimed": ["pkg"]}


def test_the_revoked_ids_reach_the_mitre_node(graph):
    pairs = [{"successor": "S0331", "ids": ["S0001"]}]
    assert _run(graph, build_relationships._revoked_ids_set_query("Malware"), pairs=pairs, **P) == [{"c": 1}]


@pytest.mark.parametrize("other, alone", [(None, True), ("cisa_ics", False)])
def test_a_cve_with_a_restricted_record_of_another_feed_is_not_nvd_s_alone(client, raw_driver, other, alone):
    """An NVD record without a CWE removes the node's list only where NVD is the one feed of the node."""
    edges = [_edge("nvd", "white")] + ([_edge(other)] if other else [])
    world = World()
    props = {"cve_id": "CVE-2026-7401", "cwe": ["CWE-79"], **_managed(source=["nvd"])}
    world.add("CVE", "c1", "CVE-2026-7401", props=props, edges=edges)
    build(raw_driver, world)
    assert client._replace_nvd_owned_cve_data("CVE-2026-7401", {"cwe": []}) is True
    (row,) = _run(raw_driver, "MATCH (c:CVE) RETURN c.cwe AS cwe")
    assert row["cwe"] == (None if alone else ["CWE-79"])
