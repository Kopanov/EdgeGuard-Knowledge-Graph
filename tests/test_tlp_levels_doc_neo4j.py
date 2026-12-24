"""The examples of docs/TLP_LEVELS.md hold (2026-12-24): every row of its table is built on a real Neo4j, compiled, and
compared with the levels the page states."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS.parent / "scripts", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kinds_neo4j as lkn  # noqa: E402  (fixtures and helpers; no test is imported)
from link_kinds_model import Edge, World, record  # noqa: E402
from test_actor_alias_merge_neo4j import URI  # noqa: E402  (same guards)

import link_tlp  # noqa: E402
import node_view  # noqa: E402

raw_driver, client = lkn.raw_driver, lkn.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

PAGE = (TESTS.parent / "docs" / "TLP_LEVELS.md").read_text(encoding="utf-8")
FEEDS = {
    "ThreatFox": "threatfox",
    "URLhaus": "urlhaus",
    "MalwareBazaar": "malwarebazaar",
    "OTX": "alienvault_otx",
}
KIND = ("INDICATES", "Indicator", "Malware")
PULSE = "alienvault_otx:p1"


def _examples() -> List[Tuple[str, str, str, str]]:
    table = PAGE.split("<!-- examples: ", 1)[1].split("\n\n", 2)[1]
    rows = [tuple(cell.strip() for cell in line.strip("|").split("|")) for line in table.splitlines()[2:]]
    assert rows and all(len(row) == 4 for row in rows), rows
    return rows  # type: ignore[return-value]


def _records(text: str) -> Tuple[List[Edge], str]:
    """The item edges the first column names, and the level of the pulse ("" for none)."""
    pulse = "".join(re.findall(r"its pulse ([a-z+]+)", text))
    edges = []
    for feed, level in re.findall(r"(ThreatFox|URLhaus|MalwareBazaar|OTX) ([a-z+]+)", text):
        refs = [PULSE] if feed == "OTX" else []
        edges.append(Edge(FEEDS[feed], records=[record(str(len(edges) + 1), level, refs, z=["global"], mf="kazuar")]))
    assert len(edges) + bool(pulse) == len(text.split(",")), f"a part of {text!r} was not read"
    return edges, pulse


def test_the_page_has_its_examples():
    assert len(_examples()) == 10


@pytest.mark.parametrize("records, node, link, reader", _examples(), ids=lambda value: value.replace(" ", "_"))
def test_an_example_of_the_page_holds(client, raw_driver, records, node, link, reader):
    edges, pulse = _records(records)
    world = World()
    world.add("Indicator", "i1", props={"edgeguard_managed": True, "value": "192.0.2.1"}, edges=edges)
    world.add("Malware", "m1", "kazuar", edges=[Edge("mitre_attck", records=[record("9", "white", [], z=["global"])])])
    if pulse:
        world.report(PULSE, pulse)
    lkn.build(raw_driver, world)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    lkn.compile_(client, KIND)

    names = sorted(FEEDS[name] for name in reader.split(", ")) if reader != "nothing" else []
    with raw_driver.session() as session:
        stored: Dict = dict(
            session.run("MATCH (i:Indicator {uuid: 'i1'}) RETURN i.tlp AS tlp, i.source AS source").single()
        )
    (props,) = lkn.own(raw_driver, KIND).values()
    assert (stored["tlp"], stored["source"]) == (node, names)
    assert (props.get("tlp") or "open", props["sources"]) == (link, names)
    levels = [[e.records[0]["l"]] + ([pulse] if pulse and e.feed == FEEDS["OTX"] else []) for e in edges]
    restricted = [own for own in levels if not all(map(link_tlp.is_open, own))]
    assert len(props.get("restricted_refs") or []) == len(restricted), "the restricted records are kept, inside"


def test_the_query_of_the_page_says_why_a_node_is_restricted(client, raw_driver):
    """A restricted report, a report that is missing and a source without reports each show."""
    otx = [record("1", "white", [PULSE], z=["global"]), record("2", "white", ["alienvault_otx:p2"], z=["global"])]
    world = World()
    world.add(
        "Indicator",
        "i1",
        props={"edgeguard_managed": True, "value": "192.0.2.1"},
        edges=[Edge("alienvault_otx", records=otx), Edge("urlhaus", records=[record("3", "amber", [], z=["global"])])],
    )
    world.report(PULSE, "amber")
    lkn.build(raw_driver, world)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    query = PAGE.split("**See why a node is restricted.**", 1)[1].split("```cypher\n", 1)[1].split("```", 1)[0]
    with raw_driver.session() as session:
        rows = {row["source"]: (row["node"], sorted(row["reports"])) for row in session.run(query.rstrip("; \n"))}
    missing = "alienvault_otx:p2 no report or no level: counts as amber"
    assert rows == {"alienvault_otx": ("amber", [f"{PULSE} amber", missing]), "urlhaus": ("amber", [])}


def test_the_order_and_the_groups_of_the_page():
    order = PAGE.split("From least to most restrictive: ", 1)[1].split(".", 1)[0]
    ranks = [link_tlp.rank(name.strip()) for name in re.split(r"[<=]", order)]
    assert ranks == sorted(ranks) and len(ranks) == len(link_tlp.TLP_LEVELS)
    groups = dict(re.findall(r"^\| (`[^|]+`) \| (open|restricted) \|", PAGE, re.M))
    stated = {level: group for names, group in groups.items() for level in re.findall(r"`([^`]+)`", names)}
    assert stated == {level: "open" if link_tlp.is_open(level) else "restricted" for level in link_tlp.TLP_LEVELS}
