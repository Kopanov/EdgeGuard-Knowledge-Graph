"""The technique links of steps 5, 5b, 6 and 6b on a real Neo4j (2026-11-30, build spec L2).

Steps 5b and 6b link (n, t) when one OTX report has an EdgeGuard ``REPORTS_ACTOR`` (``REPORTS_MALWARE``) to n and an
EdgeGuard ``REPORTS_TECHNIQUE`` to t, and replace the link's OTX part with the stating reports at each build: an open
report goes to ``sources``, ``source_refs`` and ``misp_event_ids``, a report that is not open to ``restricted_refs``
(``"<level>|<ref>"``) and ``restricted_event_ids``; ``r.tlp`` is the least level of the link's assertions. Steps 5
and 6 write the ATT&CK part with the same model. Each test runs ``build_relationships()`` itself, against this
database, with only those four steps sent (``_build``); the levels map is the build's own read.

The report nodes are written by the sync's node writer (``merge_reports_batch``) from real white and green records and
from the derived amber, amber+strict and red records (``tests/fixtures/link_tlp_amber_2026_11_29.json``: real records
rebuilt at that level with neutral text, writer commit ``13ec0ee``). The report links have the shape the report link
writer gives them (marker, ``source_refs``, events, level, ``cited_ids``). Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from link_tlp_fixtures import (  # noqa: E402
    GREEN_OTX,
    WHITE_OTX,
    assert_split_invariants,
    derived_record,
    link_check_counts,
    node_row,
    real_record,
    rel_props,
    write_report_nodes,
)
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import build_relationships as br  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

WHITE, _we, _wt = real_record(WHITE_OTX)
WHITE2, _w2e, _w2t = real_record("alienvault_otx_otx_actor_malware_industries")
WHITE3, _w3e, _w3t = real_record("alienvault_otx_otx_cve_revoked_technique")
WHITE4, _w4e, _w4t = real_record("alienvault_otx_otx_tactic_ids")
GREEN, _ge, _gt = real_record(GREEN_OTX)
AMBER, _ae, _at = derived_record("otx_amber")
AMBER2, _a2e, _a2t = derived_record("otx_amber_twin")
STRICT, _se, _st = derived_record("otx_amber_strict")
RED, _re, _rt = derived_record("otx_red")
W, W2, W3, W4, G, A, A2, S, R = (
    x["record_ref"] for x in (WHITE, WHITE2, WHITE3, WHITE4, GREEN, AMBER, AMBER2, STRICT, RED)
)
# The MISP event of each report node (one event per report here, so the event lists show which report gave which).
EVENT = {W: "501", W2: "502", W3: "503", W4: "504", G: "505", A: "506", A2: "507", S: "508", R: "509"}
RECORDS = {
    W: (WHITE, _wt),
    W2: (WHITE2, _w2t),
    W3: (WHITE3, _w3t),
    W4: (WHITE4, _w4t),
    G: (GREEN, _gt),
    A: (AMBER, _at),
    A2: (AMBER2, _a2t),
    S: (STRICT, _st),
    R: (RED, _rt),
}

# Marker strings (L2-T4): a node name and a report title and description that no log line may hold.
MARKER_NAME = "zz-marker-l2-node-6d1e"
MARKER_TEXT = "zz-marker-l2-report-0b7c"

TECHNIQUE_STEPS = (
    "ThreatActor → Technique (ATT&CK explicit)",
    "ThreatActor → Technique (reported)",
    "Malware → Technique (MITRE explicit)",
    "Malware → Technique (reported)",
)

FIXTURE = f"""
CREATE (:Malware:{LABEL} {{name: 'itmalware', uuid: 'u-m', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware2', uuid: 'u-m2', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware3', uuid: 'u-m3', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware4', uuid: 'u-m4', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware5', uuid: 'u-m5', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: '{MARKER_NAME}', uuid: 'u-mk', tlp: 'amber'}})
CREATE (:ThreatActor:{LABEL} {{name: 'itactor', uuid: 'u-a', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1566', uuid: 'u-t1566', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1059', uuid: 'u-t1059', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1685', uuid: 'u-t1685', tlp: 'white'}})
"""

MAL_TECH = f"(:Malware:{LABEL} {{name: $name}})-[r:IMPLEMENTS_TECHNIQUE]->(:Technique:{LABEL} {{mitre_id: $tid}})"
ACT_TECH = f"(:ThreatActor:{LABEL} {{name: 'itactor'}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL} {{mitre_id: $tid}})"


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _client() -> neo4j_client.Neo4jClient:
    return neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "mitre_attck", "coreideas"):
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
        session.run(FIXTURE).consume()
    c = _client()
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


# --------------------------------------------------------------------------- helpers


def _reports(client, raw_driver, refs: Sequence[str], tlp: Optional[Dict[str, str]] = None) -> None:
    """Write the report nodes of *refs* as the sync writes them (each at its record's level, or at ``tlp[ref]``)."""
    tlp = tlp or {}
    rows = [node_row(RECORDS[ref][0], EVENT[ref], RECORDS[ref][1], tlp.get(ref)) for ref in refs]
    write_report_nodes(client, raw_driver, "ThreatReport", rows, LABEL)


def _state(
    raw_driver, ref: str, technique: str, *, malware: Optional[str] = "itmalware", actor: bool = False, cited=None
):
    """The report *ref* states (n, technique): its EdgeGuard report link to n (``REPORTS_MALWARE`` to the malware
    *malware*, or ``REPORTS_ACTOR`` to the actor) and its ``REPORTS_TECHNIQUE``, as the report link writer leaves them."""
    start = (
        f"MATCH (n:ThreatActor:{LABEL} {{name: 'itactor'}})"
        if actor
        else f"MATCH (n:Malware:{LABEL} {{name: $malware}})"
    )
    rel = "REPORTS_ACTOR" if actor else "REPORTS_MALWARE"
    with raw_driver.session() as session:
        session.run(
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) {start} "
            f"MATCH (t:Technique:{LABEL} {{mitre_id: $tid}}) "
            f"MERGE (rp)-[a:{rel}]->(n) SET a.edgeguard_managed = true, a.sources = ['alienvault_otx'], a.source_refs = [$ref], "
            "a.misp_event_ids = rp.misp_event_ids, a.tlp = rp.tlp, a.match_type = 'source_report' "
            "MERGE (rp)-[b:REPORTS_TECHNIQUE]->(t) SET b.edgeguard_managed = true, b.sources = ['alienvault_otx'], "
            "b.source_refs = [$ref], "
            "b.misp_event_ids = rp.misp_event_ids, b.tlp = rp.tlp, b.match_type = 'source_report', b.cited_ids = $cited",
            ref=ref,
            malware=malware,
            tid=technique,
            cited=cited,
        ).consume()


def _sourced_from(raw_driver, match: str, feed: str, refs: Sequence[str], events: Sequence[str], tlp: Optional[str]):
    with raw_driver.session() as session:
        session.run(
            f"MATCH {match} MATCH (s:Source:{LABEL} {{source_id: $feed}}) MERGE (x)-[e:SOURCED_FROM]->(s) "
            "SET e.source_refs = $refs, e.misp_event_ids = $events, e.tlp = $tlp, e.edgeguard_managed = true",
            feed=feed,
            refs=list(refs),
            events=list(events),
            tlp=tlp,
        ).consume()


def _attack(
    raw_driver, match: str, techniques: Sequence[str], ref: str, event: str = "21", tlp: Optional[str] = "white"
):
    """The node is an ATT&CK node that uses *techniques*: ``uses_techniques`` and its ``mitre_attck`` edge."""
    with raw_driver.session() as session:
        session.run(f"MATCH {match} SET x.uses_techniques = $t", t=list(techniques)).consume()
    _sourced_from(raw_driver, match, "mitre_attck", [ref], [event], tlp)


# The removal statements of steps 5b and 6b (build spec L2-5), by the step they belong to.
REMOVAL_STEP = {
    removal: f"{label} → Technique (reported)" for label, removals in br._REMOVAL_LABELS.items() for removal in removals
}


def _build(monkeypatch, steps: Sequence[str] = TECHNIQUE_STEPS, ok: bool = True) -> List[str]:
    """Run ``build_relationships()`` against this database with only *steps* sent (the others are skipped, so no
    ``Sector`` node is created); returns the steps that ran, the removals of 5b and 6b with their step. The build
    reads the levels map itself; *ok* is the build's expected result."""
    real = br._safe_run_batched
    ran: List[str] = []

    def batched(client, label, outer, inner, stats, key, *args, **kwargs):
        if label not in steps and REMOVAL_STEP.get(label) not in steps:
            stats[key] = 0
            return True
        ran.append(label)
        return real(client, label, outer, inner, stats, key, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(br, "_safe_run_batched", batched)
        m.setattr(br, "Neo4jClient", _client)
        m.setattr(br, "query_pause", lambda: None)
        assert br.build_relationships() is ok
    assert [s for s in ran if s not in REMOVAL_STEP] == [s for s in TECHNIQUE_STEPS if s in steps]
    return ran


def _one(raw_driver, pattern: str, **params: Any) -> Dict[str, Any]:
    props = rel_props(raw_driver, pattern, **params)
    assert len(props) == 1, props
    assert_split_invariants(props[0])
    return props[0]


def _lists(props: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("sources", "source_refs", "misp_event_ids", "restricted_refs", "restricted_event_ids", "tlp")
    return {k: props.get(k) for k in keys}


def _sync(client):
    import run_misp_to_neo4j

    sync = run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=client)
    sync.stats = dict(run_misp_to_neo4j._report_phase_stats())
    # 2026-12-19 (S2c): the settle compiles the link compiler's kinds over the nodes written since the run's start,
    # which ``run()`` reads first; a test that calls the settle alone reads it here.
    sync._run_start = sync._read_run_start()
    return sync


def _settle(client):
    sync = _sync(client)
    sync._settle_link_tlp()
    assert sync.stats["link_tlp_errors"] == 0
    return sync.stats


def _amber_refs_in_open_lists(raw_driver) -> int:
    def run(query, params):
        with raw_driver.session() as session:
            return [dict(r) for r in session.run(query, params)]

    levels = link_tlp.load_link_levels(run)
    amber = sorted(ref for ref, level in levels.as_param().items() if level not in link_tlp.PUBLIC_TLP)
    with raw_driver.session() as session:
        return session.run(
            "MATCH ()-[r]->() WHERE r.edgeguard_managed = true AND NOT type(r) IN $skip "
            "AND any(x IN coalesce(r.source_refs, []) WHERE x IN $amber) RETURN count(r) AS c",
            skip=["SOURCED_FROM", *rgc.REPORT_REL_TYPES],
            amber=amber,
        ).single()["c"]


# --------------------------------------------------------------------------- L2-T10: a white and an amber report


def test_a_white_and_an_amber_report_give_an_open_link_with_the_amber_ref_apart(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W, A, W2])
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _state(raw_driver, A, "T1566", cited=["T1002"])
    _state(raw_driver, W, "T1566", actor=True, cited=["T1001"])
    _state(raw_driver, A, "T1566", actor=True, cited=["T1002"])
    # W2 names the malware and another technique: it does not state (itmalware, T1566).
    _state(raw_driver, W2, "T1059")
    # The OTX edge of the node cites every pulse that names it, with the attribute events (what the build before
    # 2026-11-30 copied onto every technique link of the node).
    _sourced_from(
        raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W, A, W2], ["31"], "white"
    )
    with raw_driver.session() as session:
        session.run(
            f"MATCH (m:Malware:{LABEL} {{name: 'itmalware'}}), (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) "
            "CREATE (m)-[:IMPLEMENTS_TECHNIQUE {edgeguard_managed: true, match_type: 'otx_pulse', confidence_score: 0.6, "
            "sources: ['alienvault_otx'], source_refs: $refs, misp_event_ids: ['31'], src_uuid: m.uuid, trg_uuid: t.uuid}]->(t)",
            refs=sorted([W, A, W2]),
        ).consume()
    _build(monkeypatch)
    for pattern, params in ((MAL_TECH, {"name": "itmalware", "tid": "T1566"}), (ACT_TECH, {"tid": "T1566"})):
        r = _one(raw_driver, pattern, **params)
        assert (r["match_type"], r["confidence_score"]) == ("otx_pulse", 0.6)
        assert r["source_refs"] == [W] and r["misp_event_ids"] == [EVENT[W]]
        assert r["restricted_refs"] == [f"amber|{A}"] and r["restricted_event_ids"] == [EVENT[A]]
        assert r["sources"] == ["alienvault_otx"] and r.get("tlp") is None
        assert r["cited_ids"] == ["T1001"], "cited ids from the open report only"
        assert r.get("attribute_tlp") is None and r.get("claim_tlps") is None
    # The second pair of W2 is linked with W2 alone.
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1059")
    assert (r["source_refs"], r["misp_event_ids"], r.get("restricted_refs")) == ([W2], [EVENT[W2]], None)
    assert _amber_refs_in_open_lists(raw_driver) == 0
    counts = link_check_counts(raw_driver, f"(:{LABEL})-[r:IMPLEMENTS_TECHNIQUE|EMPLOYS_TECHNIQUE]->(:{LABEL})")
    assert all(c["defects"] == 0 for c in counts.values()), counts
    assert counts["z1"]["judged"] == 2 and counts["z2"]["judged"] == 2 and counts["a"]["judged"] == 2


# --------------------------------------------------------------------------- L2-T11: an amber report alone


def test_an_amber_report_alone_gives_an_amber_link_with_empty_open_lists(client, raw_driver, monkeypatch):
    import importlib.util

    _reports(client, raw_driver, [A])
    _state(raw_driver, A, "T1566", cited=["T1002"])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == ([], [], [])
    assert r["restricted_refs"] == [f"amber|{A}"] and r["restricted_event_ids"] == [EVENT[A]]
    assert r["tlp"] == "amber" and (r["match_type"], r["confidence_score"]) == ("otx_pulse", 0.6)
    assert r["cited_ids"] == ["T1002"], "no open report states it: from every stating report"
    assert r["edgeguard_managed"] is True and r["src_uuid"] == "u-m" and r["trg_uuid"] == "u-t1566"
    assert r["created_at"] is not None
    # Check 12 (relationships_name_their_source), 12b (the contract keys), 17z1 and 17z2 on it.
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_l2", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    vfb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vfb)
    with raw_driver.session() as session:
        unsourced = [
            dict(x) for x in session.run(vfb.UNSOURCED_RELATIONSHIPS_QUERY, types=list(vfb.PROVENANCE_REL_TYPES))
        ]
    assert unsourced == []
    for key in vfb.REL_PROVENANCE_CONTRACT["IMPLEMENTS_TECHNIQUE"]:
        assert r.get(key) is not None, key
    counts = link_check_counts(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert counts["z1"]["defects"] == 0 and counts["z2"]["defects"] == 0 and counts["a"]["defects"] == 0
    assert counts["z2"]["judged"] == 1 and counts["a"]["judged"] == 1


# --------------------------------------------------------------------------- L2-T12: the levels of the link


def test_the_level_is_the_least_level_of_the_stating_reports(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [G, W, S, R, W3, W4])
    _state(raw_driver, G, "T1566", malware="itmalware")  # green alone
    _state(raw_driver, G, "T1566", malware="itmalware2")  # green and white
    _state(raw_driver, W, "T1566", malware="itmalware2")
    _state(raw_driver, S, "T1566", malware="itmalware3")  # amber+strict and red
    _state(raw_driver, R, "T1566", malware="itmalware3")
    _state(raw_driver, W3, "T1566", malware="itmalware4")  # a report without a level
    _state(raw_driver, W4, "T1566", malware="itmalware5")  # a report of a level the model does not know
    with raw_driver.session() as session:
        session.run("MATCH (rp:ThreatReport {record_ref: $ref}) REMOVE rp.tlp", ref=W3).consume()
        session.run("MATCH (rp:ThreatReport {record_ref: $ref}) SET rp.tlp = 'tlp:purple'", ref=W4).consume()
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["tlp"], r["source_refs"], r["sources"], r.get("restricted_refs")) == (
        "green",
        [G],
        ["alienvault_otx"],
        None,
    )
    r = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (r.get("tlp"), r["source_refs"]) == (None, sorted([G, W]))
    r = _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1566")
    assert r["tlp"] == "amber+strict" and r["restricted_refs"] == sorted([f"amber+strict|{S}", f"red|{R}"])
    assert (r["sources"], r["source_refs"]) == ([], [])
    for name, ref in (("itmalware4", W3), ("itmalware5", W4)):
        r = _one(raw_driver, MAL_TECH, name=name, tid="T1566")
        assert (r["tlp"], r["restricted_refs"], r["source_refs"]) == ("amber", [f"amber|{ref}"], []), name
    assert _amber_refs_in_open_lists(raw_driver) == 0


# --------------------------------------------------------------------------- L2-T13: an ATT&CK link with an amber pulse


def test_an_amber_pulse_never_closes_an_attack_link(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [A])
    _state(raw_driver, A, "T1566", cited=["T1002"])
    _state(raw_driver, A, "T1566", actor=True)
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    a = f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})"
    _attack(raw_driver, m, ["T1566"], "mitre_attck:S0001", "21")
    _attack(raw_driver, a, ["T1566"], "mitre_attck:G0001", "22")
    _sourced_from(raw_driver, m, "alienvault_otx", [A], ["31"], "amber")
    # The actor's OTX edge also carries the ATT&CK event 22 (an event both feeds carry): replacing the OTX part drops
    # the events of the OTX edges, and the ATT&CK recompute adds 22 back.
    _sourced_from(raw_driver, a, "alienvault_otx", [A], ["22", "32"], "amber")
    # A also states a technique ATT&CK does not give the malware: an OTX link on an ATT&CK node names no ATT&CK.
    _state(raw_driver, A, "T1059")
    # The links as the build before 2026-11-30 left them: every OTX ref and event of the node in the open lists.
    with raw_driver.session() as session:
        for match, ref, ev, oev in ((m, "mitre_attck:S0001", "21", "31"), (a, "mitre_attck:G0001", "22", "32")):
            session.run(
                f"MATCH {match}, (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) MERGE (x)-[r:"
                + ("IMPLEMENTS_TECHNIQUE" if "Malware" in match else "EMPLOYS_TECHNIQUE")
                + "]->(t) SET r.edgeguard_managed = true, r.match_type = 'mitre_explicit', r.confidence_score = 0.95, "
                "r.sources = ['alienvault_otx', 'mitre_attck'], r.source_refs = $refs, r.misp_event_ids = $events",
                refs=sorted([ref, A]),
                events=[ev, oev],
            ).consume()
    _build(monkeypatch)
    for pattern, params, ref, ev in (
        (MAL_TECH, {"name": "itmalware", "tid": "T1566"}, "mitre_attck:S0001", "21"),
        (ACT_TECH, {"tid": "T1566"}, "mitre_attck:G0001", "22"),
    ):
        r = _one(raw_driver, pattern, **params)
        assert (r["match_type"], r["confidence_score"], r.get("tlp")) == ("mitre_explicit", 0.95, None)
        # The ATT&CK refs and events are exactly the node's ATT&CK edge (prov_with(MITRE)); the amber ref is apart.
        assert (r["source_refs"], r["misp_event_ids"], r["sources"]) == ([ref], [ev], ["mitre_attck"])
        assert r["restricted_refs"] == [f"amber|{A}"] and r["restricted_event_ids"] == [EVENT[A]]
        assert r["attribute_tlp"] == "white"
        assert r.get("cited_ids") is None, "no open report cites an id; ATT&CK cited the technique's own id"
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1059")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == ([], [], [])
    assert (r["restricted_refs"], r["tlp"], r.get("attribute_tlp")) == ([f"amber|{A}"], "amber", None)
    assert (r["match_type"], r["confidence_score"]) == ("otx_pulse", 0.6)
    assert _amber_refs_in_open_lists(raw_driver) == 0


def test_an_amber_attack_assertion_never_relabels_an_open_otx_link(client, raw_driver, monkeypatch):
    """The open-view rule on steps 5 and 6: an ATT&CK write that is not open sets the label only on a link with no
    open assertion; the first open report then sets its own (a reset), and later amber ATT&CK writes leave it."""
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21", tlp="amber")
    for _ in range(2):
        _build(monkeypatch)
        r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
        assert (r["match_type"], r["confidence_score"], r.get("tlp")) == ("otx_pulse", 0.6, None)
        assert (r["sources"], r["source_refs"]) == (["alienvault_otx"], [W])
        assert r["restricted_refs"] == ["amber|mitre_attck:S0001"] and r.get("attribute_tlp") is None
        assert r["cited_ids"] == ["T1001"]


def test_the_cited_ids_of_a_link_with_other_assertions(client, raw_driver, monkeypatch):
    """L2-6 on a link that is not OTX-only: the stored ids plus the open reports' ids; the first open assertion on a
    link that had none replaces them (the open-view rule). Step 6 keeps one id per row of a node's
    ``uses_techniques`` (two rows, a revoked id and its successor, reach one link)."""
    _reports(client, raw_driver, [W, W3])
    # An amber curated claim with its own cited id, then a white report: the report replaces the closed claim's id.
    claim = dict(_claim_row("amber"), to_key={"mitre_id": "T1566"}, cited_ids=["T9999"])
    assert client.create_misp_relationships_batch([claim], link_levels={}).failed == 0
    assert _one(raw_driver, ACT_TECH, tid="T1566")["cited_ids"] == ["T9999"]
    _state(raw_driver, W, "T1566", actor=True, cited=["T1001"])
    # ATT&CK gives the malware the revoked id and its successor; a white report states the successor with its own id.
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1562.001", "T1685"], "mitre_attck:S0001")
    _state(raw_driver, W3, "T1685", cited=["T1562.002"])
    _build(monkeypatch)
    r = _one(raw_driver, ACT_TECH, tid="T1566")
    assert (r["cited_ids"], r["sources"], r["claim_tlps"]) == (
        ["T1001"],
        ["alienvault_otx"],
        ["amber|coreideas:claim-1"],
    )
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1685")
    assert r["cited_ids"] == ["T1562.001", "T1562.002"]
    assert (r["match_type"], r["sources"]) == ("mitre_explicit", ["alienvault_otx", "mitre_attck"])


# --------------------------------------------------------------------------- L2-T14: the levels of the ATT&CK part


def _claim_row(tlp: str) -> Dict[str, Any]:
    from source_registry import curated_label_for, format_source_ref

    return {
        "rel_type": "EMPLOYS_TECHNIQUE",
        "from_type": "ThreatActor",
        "from_key": {"name": "itactor"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1059"},
        "confidence": 0.85,
        "match_type": curated_label_for("coreideas"),
        "source": "coreideas",
        "source_refs": [format_source_ref("coreideas", "claim-1")],
        "misp_event_id": "41",
        "exact_names": True,
        "tlp": tlp,
        "kind": "C",
        "cited_ids": [],
    }


def test_the_attack_part_takes_its_edge_level(client, raw_driver, monkeypatch):
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    a = f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})"
    _attack(raw_driver, m, ["T1566"], "mitre_attck:S0001", "21", tlp="green")
    _attack(raw_driver, a, ["T1566", "T1059"], "mitre_attck:G0001", "22", tlp="green")
    # An amber curated claim on the actor's T1059 link, written by the sync's curated template first.
    written = client.create_misp_relationships_batch([_claim_row("amber")], link_levels={})
    assert written.failed == 0
    r = _one(raw_driver, ACT_TECH, tid="T1059")
    assert (r["sources"], r["tlp"]) == ([], "amber")
    _build(monkeypatch)
    for pattern, params in ((MAL_TECH, {"name": "itmalware", "tid": "T1566"}), (ACT_TECH, {"tid": "T1566"})):
        r = _one(raw_driver, pattern, **params)
        assert (r["tlp"], r["attribute_tlp"], r["sources"]) == ("green", "green", ["mitre_attck"])
        assert r["match_type"] == "mitre_explicit"
    # The ATT&CK write opens the amber-only curated link: its level is ATT&CK's (green), the claim stays apart, the
    # label is ATT&CK's (the first open assertion sets it).
    r = _one(raw_driver, ACT_TECH, tid="T1059")
    assert (r.get("tlp"), r["attribute_tlp"], r["sources"]) == ("green", "green", ["mitre_attck"])
    assert r["restricted_refs"] == ["amber|coreideas:claim-1"] and r["claim_tlps"] == ["amber|coreideas:claim-1"]
    assert (r["match_type"], r["confidence_score"]) == ("mitre_explicit", 0.95)
    # At white the ATT&CK part gives no level.
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:{LABEL})-[e:SOURCED_FROM]->(:Source {{source_id: 'mitre_attck'}}) SET e.tlp = 'white'"
        ).consume()
        session.run(f"MATCH (:{LABEL})-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE]->(:{LABEL}) DELETE r").consume()
    written = client.create_misp_relationships_batch([_claim_row("amber")], link_levels={})
    assert written.failed == 0
    _build(monkeypatch)
    r = _one(raw_driver, ACT_TECH, tid="T1059")
    assert (r.get("tlp"), r["attribute_tlp"]) == (None, "white")
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r.get("tlp"), r["attribute_tlp"]) == (None, "white")
    assert _amber_refs_in_open_lists(raw_driver) == 0


def test_an_attack_edge_without_a_level_counts_at_the_node_level(client, raw_driver, monkeypatch):
    """L2-2: the F level is the node's ``mitre_attck`` ``SOURCED_FROM.tlp``, else the node's ``tlp`` (an edge written
    before the edge carried a level); a node without an ATT&CK edge asserts ``mitre_attck`` at its own level."""
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    _attack(raw_driver, m, ["T1566"], "mitre_attck:S0001", "21", tlp=None)
    with raw_driver.session() as session:
        session.run(f"MATCH {m} SET x.tlp = 'green'").consume()
        session.run(f"MATCH (x:Malware:{LABEL} {{name: 'itmalware2'}}) SET x.uses_techniques = ['T1566']").consume()
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["tlp"], r["attribute_tlp"], r["source_refs"]) == ("green", "green", ["mitre_attck:S0001"])
    r = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["mitre_attck"], [], [])
    assert (r.get("tlp"), r["attribute_tlp"], r["match_type"]) == (None, "white", "mitre_explicit")


# --------------------------------------------------------------------------- L2-T16 / L2-T17: level changes


def _retag(client, raw_driver, ref: str, tlp: str) -> None:
    """Write the report node again at *tlp*, as the sync's node write does after a TLP change in MISP (PR4)."""
    _reports(client, raw_driver, [ref], {ref: tlp})


def test_a_level_change_moves_the_ref_both_ways_and_the_settler_and_the_build_agree(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W, A])
    for ref in (W, A):
        # (one REPORTS_TECHNIQUE per report and technique: both malware read the same cited ids)
        _state(raw_driver, ref, "T1566", cited=[f"T100{EVENT[ref][-1]}"])
        _state(raw_driver, ref, "T1566", malware="itmalware2", cited=[f"T100{EVENT[ref][-1]}"])
    # itmalware2's link also has an ATT&CK part (open), so it is a mixed link.
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", ["T1566"], "mitre_attck:S0002", "22")
    _settle(client)
    _build(monkeypatch)
    otx_only = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (otx_only["source_refs"], otx_only["restricted_refs"]) == ([W], [f"amber|{A}"])
    # L2-T17: a build with an unchanged set of stating records changes no list and no level.
    before = {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in ("itmalware", "itmalware2")}
    _build(monkeypatch)
    assert {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before} == before

    # A turns white: the node write, the settler, then the build.
    _retag(client, raw_driver, A, "white")
    _settle(client)
    settled = {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before}
    assert settled["itmalware"]["source_refs"] == sorted([A, W]) and settled["itmalware"]["restricted_refs"] is None
    assert _amber_refs_in_open_lists(raw_driver) == 0
    _build(monkeypatch)
    built = {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before}
    assert built == settled, "every list and the level agree"
    assert _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")["cited_ids"] == ["T1001", "T1006"]
    assert _amber_refs_in_open_lists(raw_driver) == 0

    # W turns amber while A stays open.
    _retag(client, raw_driver, W, "amber")
    _settle(client)
    settled = {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before}
    assert settled["itmalware"]["source_refs"] == [A] and settled["itmalware"]["restricted_refs"] == [f"amber|{W}"]
    assert _amber_refs_in_open_lists(raw_driver) == 0
    _build(monkeypatch)
    built = {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before}
    # The refs, the restricted entries, the sources and the level agree on every link.
    for name in before:
        for key in ("sources", "source_refs", "restricted_refs", "tlp"):
            assert built[name][key] == settled[name][key], (name, key)
    # The events do not, on a link left with open and restricted assertions: events carry no record, so the settler
    # keeps every event in misp_event_ids and copies them all to restricted_event_ids (L1's settler); the build knows
    # each report's event and narrows both lists.
    assert (
        settled["itmalware"]["misp_event_ids"] == settled["itmalware"]["restricted_event_ids"] == [EVENT[A], EVENT[W]]
    )
    assert (built["itmalware"]["misp_event_ids"], built["itmalware"]["restricted_event_ids"]) == (
        [EVENT[A]],
        [EVENT[W]],
    )
    assert settled["itmalware2"]["misp_event_ids"] == [EVENT[A], EVENT[W], "22"]
    # On the mixed link the build replaces only the OTX events: the ATT&CK event the settler copied to the restricted
    # list stays there (events carry no record; the hidden list over-includes, the open list does not).
    assert (built["itmalware2"]["misp_event_ids"], built["itmalware2"]["restricted_event_ids"]) == (
        [EVENT[A], "22"],
        [EVENT[W], "22"],
    )
    assert _amber_refs_in_open_lists(raw_driver) == 0
    # The next build changes nothing.
    _build(monkeypatch)
    assert {name: _lists(_one(raw_driver, MAL_TECH, name=name, tid="T1566")) for name in before} == built

    # Both amber: the link has no open assertion; then A white again opens it (the settler, then the build).
    _retag(client, raw_driver, A, "amber")
    _settle(client)
    settled_closed = _lists(_one(raw_driver, MAL_TECH, name="itmalware", tid="T1566"))
    _build(monkeypatch)
    built_closed = _lists(_one(raw_driver, MAL_TECH, name="itmalware", tid="T1566"))
    assert built_closed == settled_closed
    assert (built_closed["sources"], built_closed["source_refs"], built_closed["misp_event_ids"]) == ([], [], [])
    assert built_closed["tlp"] == "amber"
    assert _amber_refs_in_open_lists(raw_driver) == 0


# --------------------------------------------------------------------------- L2-T15 (narrowing part): a report drops the pair


def test_a_report_that_stops_stating_the_pair_leaves_the_link(client, raw_driver, monkeypatch):
    """A revision drops the malware from W's record (its REPORTS_MALWARE goes); W2 still states the pair: the link
    stays, narrowed to W2, and W's ref and event leave it (W's event is on no edge of the node any more). The removal
    of a link no report states is build spec L2-5."""
    _reports(client, raw_driver, [W, W2])
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _state(raw_driver, W2, "T1566", cited=["T1002"])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["source_refs"], r["misp_event_ids"], r["cited_ids"]) == (
        sorted([W, W2]),
        [EVENT[W2], EVENT[W]],
        ["T1001", "T1002"],
    )
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:ThreatReport {{record_ref: $ref}})-[e:REPORTS_MALWARE]->(:Malware:{LABEL}) DELETE e", ref=W
        ).consume()
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["source_refs"], r["misp_event_ids"], r["cited_ids"]) == ([W2], [EVENT[W2]], ["T1002"])
    assert (r["sources"], r.get("restricted_refs"), r.get("tlp")) == (["alienvault_otx"], None, None)


# --------------------------------------------------------------------------- L2-T22: revoked ids


def test_a_revoked_id_reaches_the_successor_with_its_cited_id(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W3, A, W, W4])
    # The report link writer translates T1562.001 to T1685 and keeps the stated id (report_links._techniques).
    _state(raw_driver, W3, "T1685", cited=["T1562.001"])
    # A report that states the revoked id and its successor: its report link cites both, the derived link only the
    # revoked id (r.cited_ids names the revoked ids the sources cited).
    _state(raw_driver, W4, "T1685", malware="itmalware3", cited=["T1562.001", "T1685"])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1685")
    assert (r["source_refs"], r["cited_ids"], r.get("tlp")) == ([W3], ["T1562.001"], None)
    assert _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1685")["cited_ids"] == ["T1562.001"]
    # An amber report states T1562.001 and a white one T1685 itself: the open link names no cited id.
    _state(raw_driver, A, "T1685", malware="itmalware2", cited=["T1562.001"])
    _state(raw_driver, W, "T1685", malware="itmalware2", cited=None)
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1685")
    assert (r["source_refs"], r["restricted_refs"], r.get("cited_ids")) == ([W], [f"amber|{A}"], None)


# --------------------------------------------------------------------------- L2-T23: the same lists in any order


def _many_reports(raw_driver, count: int, reverse: bool) -> List[str]:
    """*count* white report nodes, each with its own event, that state (itmalware, T1566); written in reverse order
    when *reverse*. Only the properties the derivation reads are set."""
    refs = [f"alienvault_otx:{i:024x}" for i in range(1, count + 1)]
    order = list(reversed(refs)) if reverse else refs
    with raw_driver.session() as session:
        for ref in order:
            event = str(1000 + refs.index(ref))
            session.run(
                f"MERGE (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) SET rp.tlp = 'white', rp.misp_event_ids = [$ev], "
                "rp.edgeguard_managed = true",
                ref=ref,
                ev=event,
            ).consume()
            _state(raw_driver, ref, "T1566")
    return refs


def test_two_builds_and_another_report_order_give_the_same_lists(client, raw_driver, monkeypatch):
    refs = _many_reports(raw_driver, 205, reverse=False)
    _build(monkeypatch)
    first = _lists(_one(raw_driver, MAL_TECH, name="itmalware", tid="T1566"))
    assert first["source_refs"] == sorted(refs)
    assert len(first["misp_event_ids"]) == 200
    assert first["misp_event_ids"] == [str(1000 + i) for i in range(204, 4, -1)], "the 200 newest events, newest first"
    _build(monkeypatch)
    assert _lists(_one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")) == first
    with raw_driver.session() as session:
        session.run(f"MATCH (rp:ThreatReport:{LABEL}) DETACH DELETE rp").consume()
        session.run(f"MATCH (:{LABEL})-[r:IMPLEMENTS_TECHNIQUE]->(:{LABEL}) DELETE r").consume()
    _many_reports(raw_driver, 205, reverse=True)
    _build(monkeypatch)
    assert _lists(_one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")) == first


# --------------------------------------------------------------------------- partners' edges and other reports


def test_a_partner_report_edge_and_another_feeds_report_state_nothing(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1566")
    # W names itmalware3 too, so the step reads itmalware3's reports, the other feed's report among them.
    _state(raw_driver, W, "T1566", malware="itmalware3")
    with raw_driver.session() as session:
        # A partner's report edge (no marker) to the technique of another malware.
        session.run(
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (m:Malware:{LABEL} {{name: 'itmalware2'}}), "
            f"(t:Technique:{LABEL} {{mitre_id: 'T1059'}}) MERGE (rp)-[:REPORTS_MALWARE]->(m) "
            "MERGE (rp)-[:REPORTS_TECHNIQUE]->(t)",
            ref=W,
        ).consume()
        # A ThreatReport of another source with EdgeGuard report links.
        session.run(
            f"CREATE (rp:ThreatReport:{LABEL} {{record_ref: 'other_feed:r1', tlp: 'white', misp_event_ids: ['9']}}) "
            f"WITH rp MATCH (m:Malware:{LABEL} {{name: 'itmalware3'}}), (t:Technique:{LABEL} {{mitre_id: 'T1059'}}) "
            "MERGE (rp)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m) "
            "MERGE (rp)-[:REPORTS_TECHNIQUE {edgeguard_managed: true}]->(t)"
        ).consume()
    _build(monkeypatch)
    links = rel_props(raw_driver, f"(:Malware:{LABEL})-[r:IMPLEMENTS_TECHNIQUE]->(:Technique:{LABEL})")
    assert len(links) == 2 and all(link["source_refs"] == [W] for link in links)
    assert rel_props(raw_driver, MAL_TECH, name="itmalware3", tid="T1059") == []
    # (itmalware, T1059): W's EdgeGuard REPORTS_MALWARE to itmalware and the partner's REPORTS_TECHNIQUE to T1059 do
    # not state the pair either.
    assert rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1059") == []


# --------------------------------------------------------------------------- L2-T4: no text in the logs


def test_the_build_logs_hold_no_title_description_or_name(client, raw_driver, monkeypatch, caplog):
    _reports(client, raw_driver, [A, W])
    with raw_driver.session() as session:
        session.run(f"MATCH (rp:ThreatReport:{LABEL}) SET rp.title = $t, rp.description = $t", t=MARKER_TEXT).consume()
    _state(raw_driver, A, "T1566", malware=MARKER_NAME, cited=["T1002"])
    _state(raw_driver, W, "T1059", malware=MARKER_NAME)
    # W states (marker, T1566) too: three stating rows, two pairs.
    _state(raw_driver, W, "T1566", malware=MARKER_NAME)
    _state(raw_driver, A, "T1566", actor=True)
    with caplog.at_level(logging.DEBUG):
        _build(monkeypatch)
    assert MARKER_NAME not in caplog.text and MARKER_TEXT not in caplog.text
    assert "[LINK-TLP] levels map: 1 report ref(s) above white; 0 ref(s) without a report node" in caplog.text
    assert (
        "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 2 pairs from 2 reports; 2 created; 1 with restricted refs; "
        "0 removed; 0 stripped; 0 nodes held"
    ) in caplog.text
    assert (
        "[OTX-TECHNIQUE-LINKS] EMPLOYS_TECHNIQUE: 1 pairs from 1 reports; 1 created; 1 with restricted refs"
        in caplog.text
    )
    r = _one(raw_driver, MAL_TECH, name=MARKER_NAME, tid="T1566")
    assert r["restricted_refs"] == [f"amber|{A}"] and r["source_refs"] == [W] and r.get("tlp") is None


# --------------------------------------------------------------------------- the statements inside apoc


def test_every_statement_plans_on_neo4j(client, raw_driver):
    """EXPLAIN of each statement of the four steps as Neo4j plans it (the inner statements also run inside
    ``apoc.periodic.iterate`` in every test above, through the build's own ``_safe_run_batched``)."""
    for label in ("ThreatActor", "Malware"):
        var = "a" if label == "ThreatActor" else "m"
        statements = (
            (br._reported_technique_outer(label), {}),
            (br._reported_technique_inner(label), {"n": None, "link_levels": {}}),
            (br._attack_technique_inner(label), {var: None, "link_levels": {}, "revoked": {}}),
            (br._reported_technique_summary(label), {}),
            (br._reported_technique_skip(label), {}),
        )
        for statement, params in statements:
            with raw_driver.session() as session:
                session.run("EXPLAIN " + statement, params).consume()
