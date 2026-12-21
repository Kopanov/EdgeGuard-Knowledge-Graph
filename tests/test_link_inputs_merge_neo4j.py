"""The merges keep both nodes' link inputs, and check 18f judges what S1b writes, on a real Neo4j (2026-12-19, build
spec S1b: S1-5, S1-T8, S1-10 with real entries).

The actor alias merge and the Malware twin merge (``apoc.refactor.mergeNodes``, ``mergeRels: true``) collapse two
nodes' ``SOURCED_FROM`` edges to one ``Source`` into one edge. ``record_tlps`` and ``link_facts`` are ``combine`` in
both strategies, so the collapsed edge keeps both entry sets; the normalise step sorts them, drops repeats, and
recomputes the edge's values from the merged entries as its writer would (0.2.2: events by the cap rule, sorted refs,
zones, ``tlp``), and a curated claim edge's ``tlp`` from its merged facts. Without S1-5 the wildcard ``discard`` drops
the duplicate's entries (readers.md 2.2).

Every edge here is written by S1b's writers: the node writers with ``records`` and tag ``facts``, and the curated claim
writer. Check 18f then passes on the graph they leave, and fails on one entry broken by hand. White and amber records:
only converted writers run (B3 rule 3). Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, REFERENCE, URI, open_test_database  # noqa: E402  (same guards)

import enrichment_jobs  # noqa: E402
import link_records  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SOURCES = ("alienvault_otx", "mitre_attck", "coreideas")
W = "alienvault_otx:6759e5dfca3e1d4cf399f586"
A = "alienvault_otx:aaaaaaaaaaaaaaaaaaaa0001"


def _uuid(n: int) -> str:
    return f"55555555-5555-4555-8555-{n:012d}"


def _record(n: int, event: str, level: str, refs: Sequence[str] = (), **extra: Any) -> Dict[str, Any]:
    return dict({"a": _uuid(n), "e": event, "l": level, "r": list(refs)}, **extra)


def _fact(n: int, event: str, level: str, technique: str, ref: str) -> Dict[str, Any]:
    return {
        "a": _uuid(n),
        "t": "EMPLOYS_TECHNIQUE",
        "to": "Technique",
        "k": technique,
        "q": "R",
        "f": "alienvault_otx",
        "r": [ref],
        "l": level,
        "e": event,
    }


def _claim(n: int, label: str, name: str, level: str, technique: str) -> Dict[str, Any]:
    fact = {
        "a": _uuid(n),
        "t": "EMPLOYS_TECHNIQUE" if label == "ThreatActor" else "IMPLEMENTS_TECHNIQUE",
        "to": "Technique",
        "k": technique,
        "q": "C",
        "f": "coreideas",
        "r": [f"coreideas:c{n}"],
        "l": level,
        "e": "31",
    }
    return {"a": _uuid(n), "subject": [label, "name", name], "facts": [fact]}


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _label_all(raw_driver) -> None:
    with raw_driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


@pytest.fixture
def client(raw_driver, monkeypatch, tmp_path):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        assert session.run(link_tlp.LINK_INPUTS_COUNT_QUERY).single()["edges"] == 0, "a foreign edge holds a list"
        for source_id in SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    path = tmp_path / "canonical_threat_actors.json"
    path.write_text(json.dumps(REFERENCE), encoding="utf-8")
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(path))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _label_all(raw_driver)


def _edges(raw_driver, label: str, name: str) -> Dict[str, Dict[str, Any]]:
    """The node's SOURCED_FROM edges by feed: their properties and the Cypher type of each list."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{label} {{name: $name}})-[r:SOURCED_FROM]->(s:Source) "
            "RETURN s.source_id AS s, properties(r) AS p, "
            "apoc.meta.cypher.type(r.record_tlps) AS rt, apoc.meta.cypher.type(r.link_facts) AS ft",
            name=name,
        ).data()
    out = {}
    for row in rows:
        assert row["s"] not in out, f"two edges of {name} to {row['s']}"
        out[row["s"]] = dict(row["p"], _types=(row["rt"], row["ft"]))
    return out


def _write(client, raw_driver, label: str, item: Dict[str, Any], source_id: str) -> None:
    writer = client.merge_actor if label == "ThreatActor" else client.merge_malware
    assert writer(item, source_id=source_id)
    _label_all(raw_driver)


def _write_claims(client, raw_driver, rows: List[Dict[str, Any]]) -> None:
    out = client.merge_curated_claim_facts(rows)
    assert out["attributes_written"] == len(rows) and out["attributes_failed"] == 0, out
    _label_all(raw_driver)


def _entries(texts: Sequence[str]) -> List[str]:
    return sorted(set(texts))


def _vfb():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "vfb_link_inputs_merge_it", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _check_18f(raw_driver, monkeypatch):
    vfb = _vfb()

    def post(statement, params=None, timeout=180):
        with raw_driver.session() as session:
            return session.run(statement, params or {}).data()

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    return rep.checks[-1]["ok"], rep.checks[-1]["detail"]


# The two nodes of each merge: the canonical and the node folded into it, with entries on parallel edges.
CASES = {
    "actor alias": ("ThreatActor", "apt28", "fancy bear", {"aliases": ["APT28", "Fancy Bear"], "mitre_id": "G0007"}),
    "malware twin": ("Malware", "cobalt strike", "cobalt strike - s0154", {"mitre_id": "S0154"}),
}


def _record3(stated: bool = False) -> Dict[str, Any]:
    """The folded node's own OTX record (white, the highest event); with *stated* it states its zone (``sz``, ``sr``)."""
    extra: Dict[str, Any] = {"z": ["finance"]}
    if stated:
        extra.update(sz=["finance"], sr=[f"finance|{W}"])
    return _record(3, "510", "white", [W], **extra)


def _build_pair(client, raw_driver, case: str, stated: bool = False):
    """Both nodes with OTX edges (records and tag facts) and curated claim edges, written by S1b's writers. The
    record 9 sits on both nodes' OTX edges (one stale entry of a value written to two nodes): the merge keeps one.
    *stated*: the folded node's record 3 states its zone (``_record3``)."""
    label, canonical, duplicate, attack = CASES[case]
    _write(
        client,
        raw_driver,
        label,
        dict(attack, name=canonical, misp_event_id="21", records=[_record(1, "21", "white", ["mitre_attck:x1"])]),
        "mitre_attck",
    )
    otx_canonical = [_record(2, "506", "amber", [A], z=["energy"]), _record(9, "509", "white", [W])]
    _write(
        client,
        raw_driver,
        label,
        {"name": canonical, "records": otx_canonical, "facts": [_fact(2, "506", "amber", "T1566", A)]},
        "alienvault_otx",
    )
    # the folded node's OTX records: its own (white, the highest event) and the shared record 9
    otx_duplicate = [_record3(stated), _record(9, "509", "white", [W])]
    _write(
        client,
        raw_driver,
        label,
        {"name": duplicate, "records": otx_duplicate, "facts": [_fact(3, "510", "white", "T1059", W)]},
        "alienvault_otx",
    )
    _write_claims(
        client,
        raw_driver,
        [_claim(4, label, canonical, "white", "T1566"), _claim(5, label, duplicate, "amber", "T1059")],
    )
    return label, canonical, duplicate, otx_canonical + otx_duplicate


def _merge(client, case: str) -> Dict[str, Any]:
    if case == "actor alias":
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
    else:
        res = enrichment_jobs.merge_malware_attack_twins(client)
    assert res["errors"] == 0 and res["merged"] == 1, res
    return res


@pytest.mark.parametrize("case", sorted(CASES))
def test_s1_t8_a_merge_keeps_both_entry_sets_and_recomputes_the_edge(client, raw_driver, monkeypatch, case):
    label, canonical, duplicate, otx_records = _build_pair(client, raw_driver, case)
    before_c, before_d = _edges(raw_driver, label, canonical), _edges(raw_driver, label, duplicate)
    otx_entries = _entries(before_c["alienvault_otx"]["record_tlps"] + before_d["alienvault_otx"]["record_tlps"])
    fact_entries = _entries(before_c["alienvault_otx"]["link_facts"] + before_d["alienvault_otx"]["link_facts"])
    claim_entries = _entries(before_c["coreideas"]["link_facts"] + before_d["coreideas"]["link_facts"])
    assert len(otx_entries) == 3, "records 2, 3 and 9 (9 on both nodes, one text)"
    ok, detail = _check_18f(raw_driver, monkeypatch)
    assert ok is True and detail["judged_edges"] == 5, detail  # record 9 on two nodes is no defect: one item edge each

    _merge(client, case)

    edges = _edges(raw_driver, label, canonical)
    assert _edges(raw_driver, label, duplicate) == {}, "the folded node is gone"
    assert sorted(edges) == ["alienvault_otx", "coreideas", "mitre_attck"]
    otx = edges["alienvault_otx"]
    # both entry sets, sorted, the shared record once (S1-5)
    assert otx["record_tlps"] == otx_entries and otx["link_facts"] == fact_entries, otx
    assert otx["_types"] == ("LIST OF STRING", "LIST OF STRING")
    # the edge's values from the merged entries (0.2.2): events by the cap rule (the folded node's 510 first), sorted
    # refs, zones, the strictest level
    assert otx["misp_event_ids"] == link_tlp.cap_event_ids(r["e"] for r in otx_records) == ["510", "509", "506"]
    assert otx["source_refs"] == sorted({W, A})
    assert (otx["zones"], otx.get("stated_zones"), otx.get("stated_refs")) == (["energy", "finance"], None, None)
    assert otx["tlp"] == "amber"
    # the curated claim edge: both claims, its tlp the strictest of its facts, its lists still lists (checks 8, 12b)
    claims = edges["coreideas"]
    assert claims["link_facts"] == claim_entries and claims.get("record_tlps") is None
    assert (claims["tlp"], claims["source_refs"], claims["misp_event_ids"]) == ("amber", [], [])
    # the ATT&CK edge is the canonical's alone and unchanged
    mitre = edges["mitre_attck"]
    assert mitre["record_tlps"] == before_c["mitre_attck"]["record_tlps"]
    assert (mitre["source_refs"], mitre["misp_event_ids"], mitre.get("tlp")) == (["mitre_attck:x1"], ["21"], "white")

    ok, detail = _check_18f(raw_driver, monkeypatch)
    assert ok is True and detail["defects"] == 0, detail
    assert (detail["edges_with_record_tlps"], detail["edges_with_link_facts"]) == (2, 2), detail


def test_a_merge_of_one_white_claim_edge_with_an_amber_one_loosens_nothing(client, raw_driver, monkeypatch):
    # The curated edge's tlp is recomputed from the merged facts, never from the canonical's old value: a canonical
    # whose claims are amber keeps amber when the folded node's claims are white.
    label, canonical, duplicate, _records = _build_pair(client, raw_driver, "actor alias")
    _write_claims(client, raw_driver, [_claim(4, label, canonical, "amber", "T1566")])
    _write_claims(client, raw_driver, [_claim(5, label, duplicate, "white", "T1059")])
    assert _edges(raw_driver, label, duplicate)["coreideas"]["tlp"] == "white"
    _merge(client, "actor alias")
    claims = _edges(raw_driver, label, canonical)["coreideas"]
    assert claims["tlp"] == "amber" and len(claims["link_facts"]) == 2


def test_the_normalise_recomputes_an_edge_its_entries_disagree_with(client, raw_driver, monkeypatch):
    # The merge statement sets every edge of a collapsing group to the group's most restrictive tlp and APOC combines
    # the lists in arrival order; the normalise reads the entries. An item edge whose stored values were left stale
    # (written by hand here) takes its entries' values after a merge, and a curated edge its facts' level.
    label, canonical, duplicate, otx_records = _build_pair(client, raw_driver, "actor alias")
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{label} {{name: $name}})-[r:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
            "SET r.tlp = 'red', r.source_refs = ['alienvault_otx:stale'], r.misp_event_ids = ['1'], r.zones = ['global']",
            name=duplicate,
        ).consume()
        session.run(
            f"MATCH (n:{label} {{name: $name}})-[r:SOURCED_FROM]->(:Source {{source_id: 'coreideas'}}) SET r.tlp = 'red'",
            name=duplicate,
        ).consume()
    _merge(client, "actor alias")
    edges = _edges(raw_driver, label, canonical)
    otx = edges["alienvault_otx"]
    assert (otx["tlp"], otx["source_refs"], otx["misp_event_ids"], otx["zones"]) == (
        "amber",
        sorted({W, A}),
        ["510", "509", "506"],
        ["energy", "finance"],
    )
    assert edges["coreideas"]["tlp"] == "amber"


@pytest.mark.parametrize("case", sorted(CASES))
@pytest.mark.parametrize("how", ["{not json", "repeated level"])
def test_a_merge_skips_an_entry_not_of_the_form_and_reads_its_edge_red(client, raw_driver, monkeypatch, case, how):
    # 2026-12-20 (S2c follow-up): the normalise folds an edge's values from its entries of the entry form only, as the
    # writers do. The folded node's OTX record 3 (white) and its claim fact are replaced by an entry not of the form:
    # one that does not parse (it failed the whole merge batch) or one with a repeated "l":"white" after its own red
    # (APOC keeps the last, so it loosened the merged edge to white). The merge goes ahead; each edge holding such an
    # entry is red and keeps the refs, events and zones it held besides those of its other entries. Record 3 states its
    # zone, so its edge's stated zones and stated refs, which feed a sector link's citations, are kept too.
    label, canonical, duplicate, _records = _build_pair(client, raw_driver, case, stated=True)
    record3 = link_records.encode(dict(_record3(stated=True), l="red"))
    bad = {"{not json": "{not json", "repeated level": record3[:-1] + ',"l":"white"}'}[how]
    assert not any(link_records.has_entry_form(bad, name) for name in link_records.LIST_NAMES)
    prefix = link_records.record_prefix(_uuid(3))
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{label} {{name: $name}})-[r:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
            "SET r.record_tlps = [e IN r.record_tlps WHERE NOT e STARTS WITH $prefix] + [$bad]",
            name=duplicate,
            prefix=prefix,
            bad=bad,
        ).consume()
        session.run(
            f"MATCH (n:{label} {{name: $name}})-[r:SOURCED_FROM]->(:Source {{source_id: 'coreideas'}}) "
            "SET r.link_facts = [$bad]",
            name=duplicate,
            bad=bad,
        ).consume()
    before = _edges(raw_driver, label, duplicate)["alienvault_otx"]
    _merge(client, case)
    edges = _edges(raw_driver, label, canonical)
    otx = edges["alienvault_otx"]
    assert bad in otx["record_tlps"] and len(otx["record_tlps"]) == 3, "records 2 and 9, and the corrupt entry"
    assert otx["tlp"] == "red"
    # the refs, events and zones of the folded edge stay (the corrupt entry's are unknown), with those of the others
    assert otx["source_refs"] == sorted({W, A}) and set(before["source_refs"]) <= set(otx["source_refs"])
    assert {"510", "509", "506"} <= set(otx["misp_event_ids"])
    assert otx["zones"] == ["energy", "finance"]
    assert (before.get("stated_zones"), before.get("stated_refs")) == (["finance"], [f"finance|{W}"]), before
    assert (otx.get("stated_zones"), otx.get("stated_refs")) == (["finance"], [f"finance|{W}"]), otx
    claims = edges["coreideas"]
    assert bad in claims["link_facts"] and claims["tlp"] == "red"
    assert edges["mitre_attck"]["tlp"] == "white", "an edge without a corrupt entry folds as before"


def test_check_18f_passes_on_the_writers_graph_and_fails_on_a_broken_entry(client, raw_driver, monkeypatch):
    # S1-10 exercised by real entries: every edge S1b's writers leave passes, a hand-broken entry fails, no entry text
    # in the output
    _build_pair(client, raw_driver, "actor alias")
    ok, detail = _check_18f(raw_driver, monkeypatch)
    assert ok is True and detail["defects"] == 0 and detail["edges_with_record_tlps"] == 3, detail
    assert detail["edges_with_link_facts"] == 4 and detail["judged_edges"] == 5, detail
    broken = link_records.encode({"a": _uuid(7), "e": "1", "l": "white", "r": [], "note": "zz-hand-broken"})
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:ThreatActor:{LABEL} {{name: 'apt28'}})-[r:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
            "SET r.record_tlps = apoc.coll.sort(r.record_tlps + [$bad])",
            bad=broken,
        ).consume()
    ok, detail = _check_18f(raw_driver, monkeypatch)
    # 2026-12-21 (owner decision): a key the format does not name leaves the entry out of the entry form too
    assert ok is False and (detail["unknown_keys"], detail["not_entry_form"], detail["defects"]) == (1, 1, 2), detail
    assert "zz-hand-broken" not in json.dumps(detail, default=str)
    with raw_driver.session() as session:
        uuid = session.run(f"MATCH (n:ThreatActor:{LABEL} {{name: 'apt28'}}) RETURN n.uuid AS u").single()["u"]
    assert detail["examples"] == [uuid]
