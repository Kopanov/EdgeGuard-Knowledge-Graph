"""A malware with a pulse MISP deleted, on a real Neo4j (golden case GC-HELD, build spec S1-9; 2026-12-23, S3-11).

A Malware M whose OTX edge holds the refs of two pulses, W (white, states (M, T)) and D (lists M). MISP deletes D's Event
Report, so D's report node goes and its ref stays on M's edge. Then W's revision drops T. M's links are those of a fresh
build of these records: no ``IMPLEMENTS_TECHNIQUE`` M to T, with ATT&CK also stating it only the ATT&CK part. (Before the
link compiler such a node was held apart and kept the link with W, more open than fresh.)

The edges are written by the sync's writers: M's OTX edge by ``merge_malware`` with one record per pulse
(``record_tlps``), the ATT&CK edge likewise, the report nodes by the sync's report writer, the links by
``build_relationships()``. White records only. Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from link_tlp_fixtures import rel_props  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_otx_technique_links_neo4j import (  # noqa: E402  (the fixtures and helpers of the technique link tests)
    EVENT,
    MAL_TECH,
    W2,
    W,
    _build,
    _reports,
    _settle,
    _state,
    client,
    raw_driver,
)
from test_otx_technique_removal_neo4j import _done, _drop_technique  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

__all__ = ["client", "raw_driver"]  # the imported fixtures

D = W2  # the pulse whose Event Report MISP deletes
X1 = "mitre_attck:S9001"
M = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
FIELDS = (
    "sources",
    "source_refs",
    "restricted_refs",
    "misp_event_ids",
    "restricted_event_ids",
    "claim_tlps",
    "attribute_tlp",
    "tlp",
    "match_type",
    "confidence_score",
)


def _uuid(n: int) -> str:
    return f"44444444-4444-4444-8444-{n:012d}"


def _record(n: int, event: str, refs) -> Dict[str, Any]:
    return {"a": _uuid(n), "e": event, "l": "white", "r": list(refs)}


def _lists_the_malware(raw_driver, ref: str) -> None:
    """The report *ref* lists M (its EdgeGuard ``REPORTS_MALWARE``) and states no technique of M."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) MATCH {M} "
            "MERGE (rp)-[a:REPORTS_MALWARE]->(x) SET a.edgeguard_managed = true, a.sources = ['alienvault_otx'], "
            "a.source_refs = [$ref], a.misp_event_ids = rp.misp_event_ids, a.tlp = rp.tlp, a.match_type = 'source_report'",
            ref=ref,
        ).consume()


def _link(raw_driver) -> Optional[Dict[str, Any]]:
    props = rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert len(props) <= 1, props
    return {k: props[0].get(k) for k in FIELDS} if props else None


def _gc_held(client, raw_driver, monkeypatch, attack: bool) -> Dict[str, Any]:
    """GC-HELD through the sync's writers; returns what is stored at the end."""
    _reports(client, raw_driver, [W, D])
    _state(raw_driver, W, "T1566")  # #1 t1: W (white) states (M, T)
    _lists_the_malware(raw_driver, D)  # #2 t1: D lists M
    for n, ref in enumerate((W, D), start=1):  # M's OTX records, one per pulse event, through the node writer
        item = {"name": "itmalware", "misp_event_id": EVENT[ref], "records": [_record(n, EVENT[ref], [ref])]}
        assert client.merge_malware(item, source_id="alienvault_otx")
    if attack:  # #3: the ATT&CK record X1 (white, event 21) also states (M, T)
        item = {"name": "itmalware", "uses_techniques": ["T1566"], "misp_event_id": "21"}
        item["records"] = [_record(3, "21", [X1])]
        assert client.merge_malware(item, source_id="mitre_attck")
    _done(raw_driver, [W, D])
    _build(monkeypatch)
    before = _link(raw_driver)
    assert before is not None and W in before["source_refs"], before
    # #2' t2: MISP deletes D's Event Report; the reconcile deletes its node, D stays on M's edge
    with raw_driver.session() as session:
        session.run("MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=D).consume()
    _settle(client)
    # #1' t3: W's revision drops T
    _drop_technique(raw_driver, W, "T1566")
    _build(monkeypatch)
    with raw_driver.session() as session:
        edge = session.run(
            f"MATCH {M}-[e:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) RETURN e.source_refs AS r, "
            "size(coalesce(e.record_tlps, [])) AS n"
        ).single()
    return {
        "otx_edge_refs": list(edge["r"]),
        "otx_edge_entries": edge["n"],
        "link": _link(raw_driver),
    }


# The value a fresh build of the records gives (golden case GC-HELD).
FRESH = {
    False: None,
    True: {
        "sources": ["mitre_attck"],
        "source_refs": [X1],
        "restricted_refs": None,
        "misp_event_ids": ["21"],
        "restricted_event_ids": None,
        "claim_tlps": None,
        "attribute_tlp": "white",
        "tlp": None,
        "match_type": "mitre_explicit",
        "confidence_score": 0.95,
    },
}


@pytest.mark.parametrize("attack", [False, True], ids=["otx only", "with attack"])
def test_gc_held_the_link_is_that_of_a_fresh_build(client, raw_driver, monkeypatch, attack):
    seen = _gc_held(client, raw_driver, monkeypatch, attack)
    assert seen["otx_edge_refs"] == sorted([W, D]) and seen["otx_edge_entries"] == 2, "D's ref is still on M's edge"
    assert seen["link"] == FRESH[attack], seen
