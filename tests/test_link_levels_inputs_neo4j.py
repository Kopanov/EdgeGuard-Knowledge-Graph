"""The levels map reads its missing refs from the link inputs (2026-12-19, build spec slice S2a: S2-7, S2-T15 live part,
the levels-map part of GC-T6 2d-9108, GAP-11).

A report ref without a report node is missing (amber in ``$link_levels``) whatever input of an item's ``SOURCED_FROM``
edge to the feed carries it: ``source_refs``, a record entry's ``r`` (``record_tlps``) or an R fact's ``r``
(``link_facts``). An F or C fact's ``r`` and a ref that only a feed link (not a technique link of steps 5b and 6b)
carries are not read. GC-T6 2d-9108: a ref that only the records of an item carry, while the feed has other report
nodes, reads as amber, so a link the item's record states is not built open from it.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``; every node it
writes holds the test label, and it deletes them.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

import neo4j
import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_records  # noqa: E402
import link_tlp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

KEY = "3f1c9b9e-4a51-4c4e-9a7e-0d8a1f2b3c4d"
OTHER_KEY = "5d2e8a7f-1b3c-4d5e-8f9a-0b1c2d3e4f5a"


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def session(raw_driver):
    with raw_driver.session() as s:
        s.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "cisa_ics", "misp"):
            s.run(f"CREATE (:Source:{LABEL} {{source_id: $s}})", s=source_id).consume()
        # Each feed has report nodes, so its missing refs are read: the OTX one is open, the ICS one amber.
        s.run(f'CREATE (:ThreatReport:{LABEL} {{record_ref: "alienvault_otx:present", tlp: "white"}})').consume()
        s.run(f'CREATE (:VulnerabilityAdvisory:{LABEL} {{record_ref: "cisa_ics:present", tlp: "amber"}})').consume()
        yield s
        s.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        foreign = s.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _record(refs: List[str], level: str = "white", a: str = KEY) -> str:
    return link_records.record_entry({"a": a, "e": "52", "l": level, "r": refs})


def _fact(kind: str, refs: List[str], feed: str = "alienvault_otx") -> str:
    return link_records.fact_entry(
        {
            "a": KEY,
            "t": "INDICATES",
            "to": "m-uuid",
            "k": "uuid",
            "q": kind,
            "f": feed,
            "r": refs,
            "l": "white",
            "e": "52",
        }
    )


def _item(session, feed: str, *, source_refs=None, records=None, facts=None, uuid: str = "i-1") -> None:
    session.run(
        f"CREATE (n:Indicator:{LABEL} {{uuid: $uuid}}) WITH n MATCH (s:Source:{LABEL} {{source_id: $feed}}) "
        "CREATE (n)-[:SOURCED_FROM {source_refs: $refs, record_tlps: $recs, link_facts: $facts}]->(s)",
        uuid=uuid,
        feed=feed,
        refs=source_refs,
        recs=records,
        facts=facts,
    ).consume()


def _levels(session) -> link_tlp.LinkLevels:
    def run(query: str, params: Dict[str, Any]):
        return [dict(r) for r in session.run(query, params)]

    return link_tlp.load_link_levels(run)


def test_a_ref_only_in_a_record_entry_is_missing(session):
    _item(session, "alienvault_otx", records=[_record(["alienvault_otx:gone", "alienvault_otx:present"])])
    _item(session, "cisa_ics", records=[_record(["cisa_ics:gone"])], uuid="i-2")
    levels = _levels(session)
    assert levels.missing == {"alienvault_otx": ["alienvault_otx:gone"], "cisa_ics": ["cisa_ics:gone"]}
    assert levels.as_param()["alienvault_otx:gone"] == "amber" and "alienvault_otx:present" not in levels.as_param()


def test_a_ref_only_in_an_r_fact_is_missing(session):
    _item(session, "alienvault_otx", facts=[_fact("R", ["alienvault_otx:gone-r"])])
    _item(session, "cisa_ics", facts=[_fact("R", ["cisa_ics:gone-r"], feed="cisa_ics")], uuid="i-2")
    assert _levels(session).missing == {"alienvault_otx": ["alienvault_otx:gone-r"], "cisa_ics": ["cisa_ics:gone-r"]}


def test_an_f_or_c_fact_ref_is_not_read(session):
    _item(session, "alienvault_otx", facts=[_fact("F", []), _fact("C", ["alienvault_otx:cited-by-a-claim"])])
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_ref_only_a_feed_link_carries_is_not_read(session):
    session.run(
        f"CREATE (:Indicator:{LABEL} {{uuid: 'i-9'}})-[:INDICATES {{edgeguard_managed: true, "
        f"source_refs: ['alienvault_otx:link-only']}}]->(:Malware:{LABEL} {{name: 'm'}})"
    ).consume()
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_record_on_another_feeds_edge_is_not_read_for_this_feed(session):
    _item(session, "misp", records=[_record(["alienvault_otx:gone-elsewhere"])])
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_a_report_nodes_own_edge_is_not_read(session):
    session.run(
        f"MATCH (t:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:present'}}), "
        f"(s:Source:{LABEL} {{source_id: 'alienvault_otx'}}) CREATE (t)-[:SOURCED_FROM {{record_tlps: $recs}}]->(s)",
        recs=[_record(["alienvault_otx:gone-on-the-report"])],
    ).consume()
    assert _levels(session).missing == {"alienvault_otx": [], "cisa_ics": []}


def test_gc_t6_2d_9108_a_record_without_its_report_node_reads_amber(session):
    # Item A's only report record (no report node, others of the feed exist) carries a ref in its record entry and in
    # its R fact, not in source_refs (a writer that left the ref out of the open list).
    _item(
        session,
        "alienvault_otx",
        source_refs=[],
        records=[_record(["alienvault_otx:p-9108"], a=KEY), _record([], a=OTHER_KEY)],
        facts=[_fact("R", ["alienvault_otx:p-9108"])],
    )
    param = _levels(session).as_param()
    assert param["alienvault_otx:p-9108"] == "amber"
    assert link_tlp.level_of(param.get("alienvault_otx:p-9108", "white")) not in link_tlp.PUBLIC_TLP


def test_a_malformed_entry_fails_the_read(session):
    _item(session, "alienvault_otx", records=["{not json"])
    with pytest.raises(neo4j.exceptions.Neo4jError):
        _levels(session)
