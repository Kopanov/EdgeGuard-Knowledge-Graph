"""The held-node probe on a real Neo4j (2026-12-19, build spec S1-9, S1-T11, golden case GC-HELD).

L2's removal of OTX technique links that no report states runs only on a covered node (``link_tlp.otx_node_covered``,
the removal outer of steps 5b and 6b in ``build_relationships``). GC-HELD: a Malware M whose OTX edge holds the refs of
two pulses, W (white, states (M, T)) and D (lists M). MISP deletes D's Event Report, so D's report node goes and its ref
stays on M's edge: M is not covered (held). Then W's revision drops T. A fresh build of these records has no
``IMPLEMENTS_TECHNIQUE`` M to T (with ATT&CK also stating it: only the ATT&CK part). On S1's code the held node keeps
the link with W: more open than fresh. This probe pins today's value and carries the fresh value as a strict xfail, to
flip in S3 (the hold goes).

The edges are written by S1's writers: M's OTX edge by ``merge_malware`` with one record per pulse (``record_tlps``),
the ATT&CK edge likewise, the report nodes by the sync's report writer, the links by ``build_relationships()``. White
records only (B3 rule 3 needs no amber fixture here). Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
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
from test_otx_technique_removal_neo4j import _caplog_info, _done, _drop_technique  # noqa: E402

import link_tlp  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

__all__ = ["client", "raw_driver"]  # the imported fixtures

SHARE = "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE"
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


def _covered(raw_driver) -> bool:
    with raw_driver.session() as session:
        return session.run(f"MATCH {M} RETURN {link_tlp.otx_node_covered('x')} AS c").single()["c"]


def _link(raw_driver) -> Optional[Dict[str, Any]]:
    props = rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert len(props) <= 1, props
    return {k: props[0].get(k) for k in FIELDS} if props else None


def _gc_held(client, raw_driver, monkeypatch, attack: bool) -> Dict[str, Any]:
    """GC-HELD on S1's writers; returns what the probe observed."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, D])
    _state(raw_driver, W, "T1566")  # #1 t1: W (white) states (M, T)
    _lists_the_malware(raw_driver, D)  # #2 t1: D lists M
    for n, ref in enumerate((W, D), start=1):  # M's OTX records, one per pulse event, through S1's node writer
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
    covered_before = _covered(raw_driver)
    # #2' t2: MISP deletes D's Event Report; the reconcile deletes its node, D stays on M's edge
    with raw_driver.session() as session:
        session.run("MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=D).consume()
    _settle(client)
    # #1' t3: W's revision drops T
    _drop_technique(raw_driver, W, "T1566")
    with _caplog_info() as records:
        _build(monkeypatch)
    with raw_driver.session() as session:
        edge = session.run(
            f"MATCH {M}-[e:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) RETURN e.source_refs AS r, "
            "size(coalesce(e.record_tlps, [])) AS n"
        ).single()
    return {
        "covered_before": covered_before,
        "covered_after": _covered(raw_driver),
        "held_line": "1 nodes held" in records.text,
        "otx_edge_refs": list(edge["r"]),
        "otx_edge_entries": edge["n"],
        "link": _link(raw_driver),
    }


# The value a fresh build of the records gives (golden case GC-HELD, slice 3).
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
def test_gc_held_today_the_held_node_keeps_the_link_open(client, raw_driver, monkeypatch, attack):
    # S1-9: today's value on S1's code. M is held (D's ref on its edge has no report node), so the removal skips it:
    # the link keeps W, open, more open than fresh.
    seen = _gc_held(client, raw_driver, monkeypatch, attack)
    assert seen["covered_before"] is True and seen["covered_after"] is False, seen
    assert seen["held_line"], seen
    assert seen["otx_edge_refs"] == sorted([W, D]) and seen["otx_edge_entries"] == 2, seen
    link = seen["link"]
    assert link is not None, seen
    assert link["tlp"] is None and link["restricted_refs"] is None, link
    if attack:
        assert (link["sources"], link["source_refs"]) == (["alienvault_otx", "mitre_attck"], sorted([W, X1])), link
    else:
        assert (link["sources"], link["source_refs"], link["match_type"]) == (["alienvault_otx"], [W], "otx_pulse")
    assert link != FRESH[attack], "more open than fresh"


@pytest.mark.xfail(strict=True, reason="slice S3 removes the hold (graft 16): the held node then takes the fresh value")
@pytest.mark.parametrize("attack", [False, True], ids=["otx only", "with attack"])
def test_gc_held_fresh_value(client, raw_driver, monkeypatch, attack):
    seen = _gc_held(client, raw_driver, monkeypatch, attack)
    assert seen["link"] == FRESH[attack], seen
