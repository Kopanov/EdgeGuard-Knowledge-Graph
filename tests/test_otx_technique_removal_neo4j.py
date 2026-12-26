"""What happens to a technique link when its inputs change, and checks 19a, 19b and 18c, on a real Neo4j (2026-11-30,
build spec L2; 2026-12-23, S3-2 and S3-11: the link compiler writes the links).

A build writes a link (``EMPLOYS_TECHNIQUE`` from a ThreatActor, ``IMPLEMENTS_TECHNIQUE`` from a Malware) from the inputs
that state it now: the ATT&CK list, the OTX reports, the facts on the node's edges. So a statement that goes leaves the
link with the others, and a link nothing states goes, on every node (before the compiler a node with a deleted or
pending report kept its links). A pass that would delete more than the removal guard allows deletes none and fails.
Each test runs ``build_relationships()`` itself against this database.

The report nodes are written by the sync's node writer from real white and green records and from the derived amber
records (``tests/fixtures/link_tlp_amber_2026_11_29.json``: real records rebuilt at amber with neutral text, writer
commit ``13ec0ee``). L2-T24 runs the 17 real record fixtures through the report link writer
(``report_links.plan_links``, ``Neo4jClient.write_report_links``). Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from link_tlp_fixtures import LIVE, link_check_counts, node_row, real_record, rel_props, write_report_nodes  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_otx_technique_links_neo4j import (  # noqa: E402  (the fixtures and helpers of the upsert tests)
    A2,
    ACT_TECH,
    EVENT,
    MAL_TECH,
    W2,
    W3,
    A,
    G,
    W,
    _amber_refs_in_open_lists,
    _attack,
    _build,
    _claims,
    _one,
    _reports,
    _retag,
    _settle,
    _sourced_from,
    _state,
    _tag,
    client,
    raw_driver,
)

import link_tlp  # noqa: E402
from graph_shape_checks import TECHNIQUE_CLAIMS_QUERIES, technique_params  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

__all__ = ["client", "raw_driver"]  # the imported fixtures
NO_MAP = technique_params({})  # no revoked id


# --------------------------------------------------------------------------- helpers


def _done(raw_driver, refs: Sequence[str]) -> None:
    """The report link writer has written the links of *refs* (their nodes' ``links_pending`` is false)."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH (rp:ThreatReport:{LABEL}) WHERE rp.record_ref IN $refs SET rp.links_pending = false",
            refs=list(refs),
        ).consume()


def _drop_technique(raw_driver, ref: str, technique: str) -> None:
    """A revision of the record *ref* no longer states *technique* (PR5's token delete of its REPORTS_TECHNIQUE)."""
    with raw_driver.session() as session:
        session.run(
            "MATCH (:ThreatReport {record_ref: $ref})-[e:REPORTS_TECHNIQUE]->(:Technique {mitre_id: $tid}) DELETE e",
            ref=ref,
            tid=technique,
        ).consume()


def _technique_links(raw_driver) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Every technique link of the test graph by (start name, technique id)."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{LABEL})-[r:IMPLEMENTS_TECHNIQUE|EMPLOYS_TECHNIQUE]->(t:Technique:{LABEL}) "
            "RETURN n.name AS n, t.mitre_id AS t, properties(r) AS p"
        )
        return {(r["n"], r["t"]): dict(r["p"]) for r in rows}


def _vfb():
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_l2", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _otx_checks(raw_driver) -> Dict[str, Tuple[Any, Dict[str, Any]]]:
    """Checks 19a, 19b and 18c for the two kinds, as the acceptance script runs them, on this
    database (it holds the test's nodes only)."""
    vfb = _vfb()

    def run(statement, params):
        with raw_driver.session() as session:
            return [dict(r) for r in session.run(statement, params)]

    levels = link_tlp.load_link_levels(run)
    params = link_tlp.otx_technique_check_params(levels)
    labels = vfb.OTX_TECHNIQUE_LABELS
    complete = {label: run(link_tlp.otx_technique_complete_query(label), params)[0] for label in labels}
    supported = {label: run(link_tlp.otx_technique_supported_query(label), params)[0] for label in labels}
    rows = {label: run(link_tlp.feed_link_level_rows_query(label), params) for label in labels}
    return {
        "19a": vfb.otx_technique_complete_verdict(complete),
        "19b": vfb.otx_technique_supported_verdict(supported),
        "18c": vfb.feed_link_levels_verdict(levels, rows),
    }


def _assert_checks_pass(raw_driver, *, judged: Sequence[str] = ()) -> Dict[str, Tuple[Any, Dict[str, Any]]]:
    """No defect in 17z1, 17z2, 18a (on every technique link), 18c, 19a and 19b; the checks of *judged* judged links."""
    counts = link_check_counts(raw_driver, f"(:{LABEL})-[r:IMPLEMENTS_TECHNIQUE|EMPLOYS_TECHNIQUE]->(:{LABEL})")
    assert all(c["defects"] == 0 for c in counts.values()), counts
    checks = _otx_checks(raw_driver)
    for name in ("19a", "19b", "18c"):
        assert checks[name][0] is not False, (name, checks[name][1])
    for name in judged:
        assert checks[name][0] is True, (name, checks[name][1])
    assert _amber_refs_in_open_lists(raw_driver) == 0
    return checks


def _create(raw_driver, statement: str, **params: Any) -> None:
    with raw_driver.session() as session:
        session.run(statement, **params).consume()


def _techniques(raw_driver, ids: Sequence[str]) -> None:
    for tid in ids:
        _create(
            raw_driver,
            f"MERGE (t:Technique:{LABEL} {{mitre_id: $tid}}) SET t.uuid = coalesce(t.uuid, $u), t.tlp = 'white'",
            tid=tid,
            u=compute_node_uuid("Technique", {"mitre_id": tid}),
        )


def _assert_unchanged(raw_driver, before: Dict[Any, Dict[str, Any]]) -> None:
    """A build over unchanged inputs writes no link: every stored property is the same, ``updated_at`` included."""
    assert _technique_links(raw_driver) == before


# --------------------------------------------------------------------------- L2-T15: a report stops stating a pair


def test_a_mixed_link_that_loses_its_only_report_keeps_its_attack_part(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W])
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    _attack(raw_driver, m, ["T1566"], "mitre_attck:S0001", "21")
    _sourced_from(raw_driver, m, "alienvault_otx", [W], ["21", "31"], "white")
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _state(raw_driver, W, "T1059")  # W keeps naming the malware after its revision
    _done(raw_driver, [W])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"]) == (["alienvault_otx", "mitre_attck"], sorted(["mitre_attck:S0001", W]))
    assert r["cited_ids"] == ["T1001"]
    created = r["created_at"]
    _drop_technique(raw_driver, W, "T1566")
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["mitre_attck"], ["mitre_attck:S0001"], ["21"])
    assert (r["match_type"], r["confidence_score"], r.get("tlp"), r["attribute_tlp"]) == (
        "mitre_explicit",
        0.95,
        None,
        "white",
    )
    assert r.get("restricted_refs") is None and r.get("restricted_event_ids") is None
    assert r.get("cited_ids") is None, "the report's cited id goes with the report"
    assert r["created_at"] == created, "the link itself stays"
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    before = _technique_links(raw_driver)
    _build(monkeypatch)
    _assert_unchanged(raw_driver, before)


def test_a_revision_that_drops_a_technique_deletes_an_otx_only_link(client, raw_driver, monkeypatch):
    _reports(client, raw_driver, [W, W2, W3])
    for name in ("itmalware", "itmalware2"):
        _state(raw_driver, W, "T1566", malware=name)
        _state(raw_driver, W, "T1059", malware=name)
    _state(raw_driver, W2, "T1566", malware="itmalware2")
    _state(raw_driver, W3, "T1685", malware="itmalware5")  # the only report link of itmalware5
    _done(raw_driver, [W, W2, W3])
    _build(monkeypatch)
    assert len(_technique_links(raw_driver)) == 5
    _drop_technique(raw_driver, W, "T1566")
    # A revision of W3 no longer names itmalware5: no report links the node any more, and its link goes too.
    _create(
        raw_driver,
        f"MATCH (:ThreatReport {{record_ref: $ref}})-[e:REPORTS_MALWARE]->(:Malware:{LABEL} {{name: 'itmalware5'}}) "
        "DELETE e",
        ref=W3,
    )
    _build(monkeypatch)
    links = _technique_links(raw_driver)
    kept = links[("itmalware2", "T1566")]
    assert (kept["source_refs"], kept["misp_event_ids"], kept["sources"]) == ([W2], [EVENT[W2]], ["alienvault_otx"])
    assert set(links) == {("itmalware", "T1059"), ("itmalware2", "T1059"), ("itmalware2", "T1566")}
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))


# --------------------------------------------------------------------------- L2-T18, S3-11: a record deleted in MISP


@pytest.mark.parametrize("level", ["white", "amber"])
def test_a_record_deleted_in_misp_takes_its_link_at_the_settle(client, raw_driver, monkeypatch, level):
    """MISP deletes a report: the pair only it stated goes at the same run's settle, open or restricted, and the next
    build agrees. The node's other pair stays, and no ref of the deleted report is left on a link."""
    deleted = {"white": W2, "amber": A}[level]
    _reports(client, raw_driver, [W, deleted])
    _state(raw_driver, W, "T1059")
    _state(raw_driver, deleted, "T1566")
    _state(raw_driver, deleted, "T1059")
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    _sourced_from(raw_driver, m, "alienvault_otx", [W, deleted], ["31"], "white")
    _done(raw_driver, [W, deleted])
    _settle(client)
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["source_refs"], r.get("restricted_refs")) == (([W2], None) if level == "white" else ([], [f"amber|{A}"]))
    # The reconcile deletes the report node; the ref stays on the node's OTX edge until its own record goes.
    _create(raw_driver, "MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=deleted)
    _settle(client)
    links = _technique_links(raw_driver)
    assert set(links) == {("itmalware", "T1059")}
    r = links[("itmalware", "T1059")]
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["alienvault_otx"], [W], [EVENT[W]])
    assert r.get("restricted_refs") is None and r.get("restricted_event_ids") is None and r.get("tlp") is None
    assert _amber_refs_in_open_lists(raw_driver) == 0
    _build(monkeypatch)
    _assert_unchanged(raw_driver, links)
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))


@pytest.mark.parametrize("cause", ["no_report_node", "links_pending", "not_linked", "partner_edge"])
def test_a_node_with_another_pulse_not_in_the_graph_loses_an_unstated_link_too(client, raw_driver, monkeypatch, cause):
    """S3-11: a pulse on the node's OTX edge that has no report node, whose report links are not written yet or that
    does not link the node keeps no link of another report (before the compiler such a node was held apart)."""
    _reports(client, raw_driver, [W] if cause == "no_report_node" else [W, W2])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1059")
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    _sourced_from(raw_driver, m, "alienvault_otx", [W, W2], ["31"], "white")  # W2 is on the edge in every case
    _done(raw_driver, [W])
    if cause == "links_pending":
        _state(raw_driver, W2, "T1059")
    elif cause in ("not_linked", "partner_edge"):
        _done(raw_driver, [W2])
    if cause == "partner_edge":
        _create(
            raw_driver,
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (m:Malware:{LABEL} {{name: 'itmalware'}}) "
            "MERGE (rp)-[:REPORTS_MALWARE]->(m)",
            ref=W2,
        )
    _build(monkeypatch)
    _drop_technique(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1685")
    _build(monkeypatch)
    links = _technique_links(raw_driver)
    assert set(links) == {("itmalware", "T1059"), ("itmalware", "T1685")}, cause
    assert links[("itmalware", "T1685")]["source_refs"] == [W]
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))


# --------------------------------------------------------------------------- L2-T19: the removal guard


@pytest.mark.parametrize("share_env", ["EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE"])
def test_the_removal_guard(client, raw_driver, monkeypatch, share_env):
    """The compiler's guard on a technique kind, by its setting and by the setting's former name (one release): above
    the share nothing is deleted, the build fails, the kind's metric counts it and so does the former one."""
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MIN_LINKS", "0")
    ids = [f"T10{i:02d}" for i in range(10)]
    _techniques(raw_driver, ids)
    _reports(client, raw_driver, [W])
    for tid in ids:
        _state(raw_driver, W, tid)
    _done(raw_driver, [W])
    _build(monkeypatch)
    assert len(_technique_links(raw_driver)) == 10
    for tid in ids[:3]:
        _drop_technique(raw_driver, W, tid)
    from prometheus_client import REGISTRY

    def refused() -> List[float]:
        former = {"rel_type": "IMPLEMENTS_TECHNIQUE"}
        own = {"kind": "IMPLEMENTS_TECHNIQUE:Malware->Technique"}
        return [
            REGISTRY.get_sample_value("edgeguard_link_removal_refused_total", own) or 0,
            REGISTRY.get_sample_value("edgeguard_otx_technique_link_removal_refused_total", former) or 0,
        ]

    before = refused()
    monkeypatch.setenv(share_env, "0.2")  # 3 of 10 is above it
    _build(monkeypatch, ok=False)
    links = _technique_links(raw_driver)
    assert len(links) == 10
    assert all(links[("itmalware", tid)]["source_refs"] == [] for tid in ids[:3]), "the unstated links are closed"
    assert refused() == [x + 1 for x in before]
    monkeypatch.setenv(share_env, "0")  # nothing is removed and the step does not fail
    _build(monkeypatch)
    assert len(_technique_links(raw_driver)) == 10
    monkeypatch.setenv(share_env, "0.5")
    _build(monkeypatch)
    assert sorted(t for _n, t in _technique_links(raw_driver)) == ids[3:]
    assert refused() == [x + 1 for x in before]


# --------------------------------------------------------------------------- L2-T20: whose link it is


def test_partners_and_campaigns_links_are_never_touched(client, raw_driver, monkeypatch):
    """The compiler owns the EdgeGuard links of its kinds only: a partner's link and a Campaign's link of the same type
    keep every property, stated or not. A link of the kind that no input states goes, whatever its lists say, and a
    report of another feed states nothing."""
    _reports(client, raw_driver, [W])
    for name in ("itmalware", "itmalware2"):
        _state(raw_driver, W, "T1059", malware=name)
    _done(raw_driver, [W])
    _create(raw_driver, f"CREATE (:Campaign:{LABEL} {{name: 'itcampaign', uuid: 'u-c'}})")
    otx = {"sources": ["alienvault_otx"], "source_refs": [W], "misp_event_ids": [EVENT[W]], "match_type": "otx_pulse"}
    for start, rel, extra in (
        (f"(s:Malware:{LABEL} {{name: 'itmalware'}})", "IMPLEMENTS_TECHNIQUE", {}),  # a partner's link: no marker
        (f"(s:Campaign:{LABEL} {{name: 'itcampaign'}})", "EMPLOYS_TECHNIQUE", {"edgeguard_managed": True}),
        (f"(s:Malware:{LABEL} {{name: 'itmalware2'}})", "IMPLEMENTS_TECHNIQUE", {"edgeguard_managed": True}),
    ):
        _partner_rel(raw_driver, start, "T1566", rel, {**otx, **extra})
    _create(
        raw_driver,
        f"CREATE (rp:ThreatReport:{LABEL} {{record_ref: 'other_feed:r1', tlp: 'white', links_pending: false}}) "
        f"WITH rp MATCH (m:Malware:{LABEL} {{name: 'itmalware2'}}), (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) "
        "MERGE (rp)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m) "
        "MERGE (rp)-[:REPORTS_TECHNIQUE {edgeguard_managed: true}]->(t)",
    )
    campaign = f"(:Campaign:{LABEL})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})"
    before = [rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"), rel_props(raw_driver, campaign)]
    assert all(before)
    _build(monkeypatch)
    after = [rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"), rel_props(raw_driver, campaign)]
    assert after == before
    assert rel_props(raw_driver, MAL_TECH, name="itmalware2", tid="T1566") == []


def test_a_link_takes_the_label_of_the_strongest_statement_left(client, raw_driver, monkeypatch):
    """0.5.7: the label and confidence are the open assertion's with the highest confidence, the restricted ones' when
    none is open. So each statement that goes leaves the link the label of what remains."""
    _reports(client, raw_driver, [W, W2])
    links = {
        "claim": (MAL_TECH, {"name": "itmalware", "tid": "T1566"}),
        "tag": (ACT_TECH, {"tid": "T1566"}),
        "attack": (MAL_TECH, {"name": "itmalware2", "tid": "T1566"}),
    }
    for name in ("itmalware", "itmalware2"):
        _state(raw_driver, W, "T1566", malware=name)
    _state(raw_driver, W, "T1566", actor=True)
    _done(raw_driver, [W, W2])
    from source_registry import curated_label_for

    claim = {"p": "implements_technique", "o": "T1566", "id": "c1"}
    _claims(client, "Malware", "itmalware", [claim])
    _tag(raw_driver, "T1566")
    # An ATT&CK assertion that is not open beside the open report.
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", ["T1566"], "mitre_attck:S0004", "24", "amber")

    def labels() -> Dict[str, Tuple[Any, ...]]:
        rows = {name: _one(raw_driver, pattern, **params) for name, (pattern, params) in links.items()}
        return {n: (r["match_type"], r["confidence_score"], r["sources"], r.get("tlp")) for n, r in rows.items()}

    package = curated_label_for("coreideas")
    _build(monkeypatch)
    assert labels() == {
        "claim": (package, 0.85, ["alienvault_otx", "coreideas"], None),
        "tag": ("otx_pulse", 0.6, ["alienvault_otx", "misp"], None),
        "attack": ("otx_pulse", 0.6, ["alienvault_otx"], None),
    }
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    _drop_technique(raw_driver, W, "T1566")
    _build(monkeypatch)
    assert labels() == {
        "claim": (package, 0.85, ["coreideas"], None),
        "tag": ("misp_attribute_tag", 0.3, ["misp"], None),
        "attack": ("mitre_explicit", 0.95, [], "amber"),
    }


# --------------------------------------------------------------------------- L2-T5 on a real graph: each defect found


def test_the_checks_find_each_defect(client, raw_driver, monkeypatch):
    """19a, 19b and 18c as the acceptance script runs them, on links written by hand (no build): each counter finds
    its defect, so none of the three passes by default."""
    _reports(client, raw_driver, [W, W2, G])
    _done(raw_driver, [W, W2, G])
    _state(raw_driver, W, "T1566")  # (itmalware, T1566): stated, no link
    _state(raw_driver, W, "T1566", malware="itmalware2")
    _state(raw_driver, W, "T1566", malware="itmalware4")
    _state(raw_driver, G, "T1566", malware="itmalware5")
    otx = {"edgeguard_managed": True, "match_type": "otx_pulse", "confidence_score": 0.6, "misp_event_ids": []}
    for name, tid, props in (
        ("itmalware2", "T1566", {"sources": ["alienvault_otx"], "source_refs": [W2]}),  # W missing, W2 not stating
        ("itmalware3", "T1059", {"sources": ["alienvault_otx"], "source_refs": [W]}),  # no report states it
        ("itmalware2", "T1059", {"sources": ["alienvault_otx"], "source_refs": [W]}),  # W states another technique
        ("itmalware4", "T1566", {"sources": [], "source_refs": [W]}),  # an open stating report, no OTX in sources
        ("itmalware5", "T1566", {"sources": ["alienvault_otx"], "source_refs": [G]}),  # green alone, no tlp
    ):
        _create(
            raw_driver,
            f"MATCH (s:Malware:{LABEL} {{name: $name}}), (t:Technique:{LABEL} {{mitre_id: $tid}}) "
            "CREATE (s)-[r:IMPLEMENTS_TECHNIQUE]->(t) SET r += $props, r.src_uuid = s.uuid, r.trg_uuid = t.uuid",
            name=name,
            tid=tid,
            props={**otx, **props},
        )
    _create(  # a tlp that no assertion gives
        raw_driver,
        f"MATCH (s:ThreatActor:{LABEL} {{name: 'itactor'}}), (t:Technique:{LABEL} {{mitre_id: 'T1059'}}) "
        "CREATE (s)-[r:EMPLOYS_TECHNIQUE {edgeguard_managed: true, match_type: 'mitre_explicit', sources: ['mitre_attck'], "
        "source_refs: ['mitre_attck:G0001'], misp_event_ids: [], tlp: 'amber', src_uuid: 'u-a', trg_uuid: 'u-t1059'}]->(t)",
    )
    checks = _otx_checks(raw_driver)
    ok, detail = checks["19a"]
    assert ok is False and (
        detail["pairs"],
        detail["pairs_without_link"],
        detail["links_missing_a_stating_record"],
    ) == (
        4,
        1,
        1,
    )
    assert sorted(detail["examples"]) == ["u-m -> T1566", "u-m2 -> T1566"]
    ok, detail = checks["19b"]
    assert ok is False and detail["judged_links"] == 5 and detail["defects"] == 4
    assert (detail["unsupported"], detail["cites_a_non_stating_record"], detail["sources_disagree"]) == (2, 3, 1)
    assert sorted(detail["examples"]) == ["u-m2 -> T1059", "u-m2 -> T1566", "u-m3 -> T1059", "u-m4 -> T1566"]
    ok, detail = checks["18c"]
    assert ok is False and (detail["mismatched"], detail["tlp_without_cause"]) == (1, 1)
    assert detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["mismatches_by_level"] == {"stored none, expected green": 1}
    assert sorted(detail["examples"]) == ["u-a -> T1059", "u-m5 -> T1566"]


# --------------------------------------------------------------------------- L2-T21: amber end to end per caller


def _amber_attack(raw_driver, label: str) -> None:
    name, ref = ("itactor", "mitre_attck:G0001") if label == "ThreatActor" else ("itmalware", "mitre_attck:S0001")
    _attack(raw_driver, f"(x:{label}:{LABEL} {{name: '{name}'}})", ["T1566"], ref, "22", "amber")


@pytest.mark.parametrize("label", ["ThreatActor", "Malware"])
@pytest.mark.parametrize("stated_by", ["attack", "report", "claim"])
def test_amber_end_to_end_per_input(client, raw_driver, monkeypatch, stated_by, label):
    """An amber statement of each input, beside a white report where there is one, never reaches an open list."""
    actor = label == "ThreatActor"
    link = (ACT_TECH, {"tid": "T1566"}) if actor else (MAL_TECH, {"name": "itmalware", "tid": "T1566"})
    _reports(client, raw_driver, [W, A, A2])
    _done(raw_driver, [W, A, A2])
    _state(raw_driver, W, "T1059", actor=actor)
    if stated_by == "attack":
        _amber_attack(raw_driver, label)
        want = ([], [f"amber|mitre_attck:{'G' if actor else 'S'}0001"], "amber", "mitre_explicit")
    elif stated_by == "report":
        _state(raw_driver, A, "T1566", actor=actor, cited=["T1002"])
        _state(raw_driver, W, "T1566", actor=actor)
        want = ([W], [f"amber|{A}"], None, "otx_pulse")
    else:
        predicate = "uses_technique" if actor else "implements_technique"
        claim = {"p": predicate, "o": "T1566", "id": "claim-1"}
        _claims(client, label, "itactor" if actor else "itmalware", [claim], tlp="amber")
        from source_registry import curated_label_for

        want = ([], ["amber|coreideas:claim-1"], "amber", curated_label_for("coreideas"))
    _build(monkeypatch)
    r = _one(raw_driver, link[0], **link[1])
    assert (r["source_refs"], r["restricted_refs"], r.get("tlp"), r["match_type"]) == want
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))


# --------------------------------------------------------------------------- L2-T24: the real record fixtures


def _rebuilt(record: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    """*record* rebuilt with ``report_records.build_record`` with *fields* replaced (the writer's own normalisation)."""
    import report_records as rr

    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _technique_pairs(plans) -> Dict[Tuple[str, str, str], List[str]]:
    """The pairs the plans of the OTX records state: per record, its malware and actors x its techniques, with the
    stating refs."""
    stated: Dict[Tuple[str, str, str], List[str]] = {}
    for plan in plans:
        if plan.label != "ThreatReport":
            continue
        techniques = [row["mitre_id"] for row in plan.types["REPORTS_TECHNIQUE"].rows]
        for rel_type, kind in (("REPORTS_MALWARE", "IMPLEMENTS_TECHNIQUE"), ("REPORTS_ACTOR", "EMPLOYS_TECHNIQUE")):
            for row in plan.types[rel_type].rows:
                for tid in techniques:
                    stated.setdefault((kind, row["name"], tid), []).append(plan.record_ref)
    return stated


def _typed_technique_links(raw_driver) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    with raw_driver.session() as session:
        return {
            (r["type"], r["n"], r["t"]): dict(r["p"])
            for r in session.run(
                f"MATCH (n:{LABEL})-[r:IMPLEMENTS_TECHNIQUE|EMPLOYS_TECHNIQUE]->(t:Technique:{LABEL}) "
                "RETURN type(r) AS type, n.name AS n, t.mitre_id AS t, properties(r) AS p"
            )
        }


def test_the_real_records_end_to_end(client, raw_driver, monkeypatch):
    """L2-T24: the 17 real record fixtures (white and green; the test MISP of 2026-11-27) through the report link
    writer (``plan_links``, ``write_report_links``), then a build: the technique links are exactly the pairs the
    reports state, each with its stating records. The real green record states no pair, so a green copy of a real
    white record (``otx_tactic_ids``: a new record id, neutral text, ``derived``) states that record's pairs too; once a
    revision of the white record drops its techniques, those pairs rest on the green copy alone and their links are
    green."""
    import report_links as rl
    from attack_revoked import RevokedAttackIds

    names = sorted(p.stem for p in LIVE.glob("*.json"))
    assert len(names) == 17
    records = [real_record(name) for name in names]
    white, white_event, white_ts = real_record("alienvault_otx_otx_tactic_ids")
    green_copy = _rebuilt(
        white,
        record_id="0d0e0d0e0d0e0d0e0d0e0d0e",
        tlp="green",
        title="Derived green copy (neutral text)",
        description="A real white record rebuilt at TLP:GREEN with neutral text for a test.",
    )
    records.append((green_copy, white_event, white_ts))
    otx = [rec for rec, _e, _t in records if rec["source"] == "alienvault_otx"]
    keys = sorted(
        {
            rl.name_key(name)
            for rec in otx
            for name in rl.report_actor_names(rec.get("adversary"), rec.get("malware_families"), None).kept
            if rl.name_key(name)
        }
    )
    ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds(), actor_rows=[{"name": k} for k in keys])
    plans = [rl.plan_links(rec, ctx, misp_event_ids=[ev]) for rec, ev, _ts in records]
    members: Dict[str, set] = {"Malware": set(), "ThreatActor": set(), "Technique": set()}
    for plan in plans:
        for rel_type, label, key in (
            ("REPORTS_MALWARE", "Malware", "name"),
            ("REPORTS_ACTOR", "ThreatActor", "name"),
            ("REPORTS_TECHNIQUE", "Technique", "mitre_id"),
        ):
            if rel_type in plan.types:
                members[label].update(row[key] for row in plan.types[rel_type].rows)
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE NOT n:Source DETACH DELETE n").consume()
        session.run(
            f"MERGE (s:Source:{LABEL} {{source_id: 'cisa_ics'}}) SET s.uuid = $u",
            u=compute_node_uuid("Source", {"source_id": "cisa_ics"}),
        ).consume()
        for label, values in members.items():
            key = "mitre_id" if label == "Technique" else "name"
            for value in sorted(values):
                session.run(
                    f"CREATE (n:{label}:{LABEL} {{{key}: $v, uuid: $u, tlp: 'white'}})",
                    v=value,
                    u=compute_node_uuid(label, {key: value}),
                ).consume()
    for label in ("ThreatReport", "VulnerabilityAdvisory"):
        rows = [
            node_row(rec, ev, ts) for rec, ev, ts in records if rl.report_records.report_label(rec["source"]) == label
        ]
        write_report_nodes(client, raw_driver, label, rows, LABEL)
    result = client.write_report_links(plans)
    assert not result.failed, result.failed
    _build(monkeypatch)
    stated = _technique_pairs(plans)
    links = _typed_technique_links(raw_driver)
    assert stated, "the real records state technique pairs"
    assert set(links) == set(stated)
    copied = {key for key, refs in stated.items() if green_copy["record_ref"] in refs}
    assert copied and all(white["record_ref"] in stated[key] for key in copied)
    for key, props in links.items():
        assert props["source_refs"] == sorted(set(stated[key])), key
        assert props["sources"] == ["alienvault_otx"] and props.get("restricted_refs") is None, key
        assert props.get("tlp") is None, key
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))

    # A revision of the white record drops its techniques: its REPORTS_TECHNIQUE links go (the link writer's rebuild),
    # and the pairs rest on the green copy alone.
    revised = _rebuilt(white, attack_ids=[])
    assert revised["record_ref"] == white["record_ref"] and revised["digest"] != white["digest"]
    write_report_nodes(client, raw_driver, "ThreatReport", [node_row(revised, white_event, white_ts + 60)], LABEL)
    result = client.write_report_links([rl.plan_links(revised, ctx, misp_event_ids=[white_event])])
    assert not result.failed, result.failed
    _build(monkeypatch)
    links = _typed_technique_links(raw_driver)
    assert set(links) == set(stated), "the same pairs: the green copy still states them"
    for key in copied:
        assert links[key]["source_refs"] == [green_copy["record_ref"]], key
        assert links[key]["tlp"] == "green", key
    for key in set(links) - copied:
        assert links[key].get("tlp") is None, key
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))


# --------------------------------------------------------------------------- review findings (2026-11-30)


def _partner_rel(raw_driver, start: str, tid: str, rel: str, props: Dict[str, Any]) -> None:
    _create(
        raw_driver,
        f"MATCH {start}, (t:Technique:{LABEL} {{mitre_id: $tid}}) CREATE (s)-[r:{rel}]->(t) SET r += $props",
        tid=tid,
        props=props,
    )


def test_a_partner_link_on_a_stated_pair_is_never_changed_or_deleted(client, raw_driver, monkeypatch):
    """L2-T20 on a pair a report and ATT&CK state: a partner's technique link (no marker) is left to the partner, as a
    report link's pair is. The compiler never writes it, the pair gets no EdgeGuard link, check 19a and the completeness
    of the ATT&CK claims count it apart (no defect, so INV-4 passes), and it stays when the statements go. A link with its
    own label and one with none, for both kinds."""
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1059")
    _state(raw_driver, W, "T1566", actor=True)
    _state(raw_driver, W, "T1059", actor=True)
    _done(raw_driver, [W])
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21")
    _attack(raw_driver, f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})", ["T1566"], "mitre_attck:G0001", "22")
    malware, actor = f"(s:Malware:{LABEL} {{name: 'itmalware'}})", f"(s:ThreatActor:{LABEL} {{name: 'itactor'}})"
    _partner_rel(
        raw_driver,
        malware,
        "T1566",
        "IMPLEMENTS_TECHNIQUE",
        {"match_type": "partner_analyst", "confidence_score": 0.7, "partner_note": "resilmesh"},
    )
    _partner_rel(raw_driver, actor, "T1566", "EMPLOYS_TECHNIQUE", {"partner_note": "resilmesh"})
    before = {
        "malware": rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"),
        "actor": rel_props(raw_driver, ACT_TECH, tid="T1566"),
    }
    _build(monkeypatch)
    after = {
        "malware": rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"),
        "actor": rel_props(raw_driver, ACT_TECH, tid="T1566"),
    }
    assert after == before, "one link per pair, the partner's, unchanged"
    assert _one(raw_driver, MAL_TECH, name="itmalware", tid="T1059")["source_refs"] == [W]
    checks = _otx_checks(raw_driver)
    ok, detail = checks["19a"]
    assert ok is True, detail
    assert (detail["pairs"], detail["pairs_without_link"], detail["pairs_with_partner_link"]) == (4, 0, 2)
    # INV-4's clause reads the same statement: no pair without its link.
    params = link_tlp.otx_technique_check_params(link_tlp.EMPTY_LINK_LEVELS)
    with raw_driver.session() as session:
        for label in link_tlp.OTX_TECHNIQUE_KINDS:
            row = session.run(link_tlp.otx_technique_complete_query(label), params).single()
            assert (row["pairs_without_link"], row["pairs_with_partner_link"]) == (0, 1), label
            claims = session.run(TECHNIQUE_CLAIMS_QUERIES[(label, link_tlp.OTX_TECHNIQUE_KINDS[label][0])], NO_MAP)
            row = claims.single()
            assert (row["claims_with_target"], row["edge_missing"], row["with_partner_link"]) == (1, 0, 1), label
    # The report stops stating the pairs.
    _drop_technique(raw_driver, W, "T1566")
    _build(monkeypatch)
    assert {
        "malware": rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"),
        "actor": rel_props(raw_driver, ACT_TECH, tid="T1566"),
    } == before


def test_a_galaxy_claim_takes_its_packages_label(client, raw_driver, monkeypatch):
    """A galaxy claim (claim source ``misp_galaxy``) of a package whose source is ``coreideas`` is labelled
    ``curated_label_for("coreideas")``, not as an unregistered source, alone and beside a report."""
    from source_registry import CURATED_OTHER_LABEL, curated_label_for

    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1059", actor=True)
    _done(raw_driver, [W])
    claims = [
        {"p": "uses_technique", "o": t, "src": "misp_galaxy", "id": i} for t, i in (("T1059", "g-1"), ("T1685", "g-2"))
    ]
    _claims(client, "ThreatActor", "itactor", claims, event="199")
    _build(monkeypatch)
    package = curated_label_for("coreideas")
    assert package != CURATED_OTHER_LABEL
    alone, beside = (_one(raw_driver, ACT_TECH, tid=t) for t in ("T1685", "T1059"))
    assert (alone["match_type"], alone["confidence_score"], alone["sources"]) == (package, 0.85, ["misp_galaxy"])
    assert (alone["source_refs"], alone["misp_event_ids"]) == (["misp_galaxy:g-2"], ["199"])
    assert (beside["match_type"], beside["sources"]) == (package, ["alienvault_otx", "misp_galaxy"])
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))


@pytest.mark.parametrize("tlp", ["white", "amber"])
def test_a_tag_of_an_otx_attribute_without_a_pulse_id(client, raw_driver, monkeypatch, tlp):
    """An actor's OTX attribute without a pulse id carries a technique tag: the link rests on the feed, not on a record.
    Alone and beside a report, open or restricted, the checks accept it: 19b judges an open one, whose
    ``alienvault_otx`` in ``sources`` no ref explains, by the fact."""
    _reports(client, raw_driver, [W])
    _done(raw_driver, [W])
    _state(raw_driver, W, "T1566", actor=True)
    _tag(raw_driver, "T1566", feed="alienvault_otx", tlp=tlp, event="77")
    _tag(raw_driver, "T1059", feed="alienvault_otx", tlp=tlp, event="78")
    _build(monkeypatch)
    beside, alone = (_one(raw_driver, ACT_TECH, tid=tid) for tid in ("T1566", "T1059"))
    closed = tlp == "amber"
    assert (beside["sources"], beside["source_refs"]) == (["alienvault_otx"], [W])
    assert beside.get("restricted_refs") == (["amber|alienvault_otx"] if closed else None)
    assert (alone["sources"], alone["source_refs"], alone.get("tlp")) == (
        ([], [], "amber") if closed else (["alienvault_otx"], [], None)
    )
    assert (alone["match_type"], alone["confidence_score"]) == ("misp_attribute_tag", 0.3)
    checks = _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    assert checks["19b"][1]["judged_links"] == (1 if closed else 2)


@pytest.mark.parametrize("where", ["malware", "tag"])
def test_a_report_raised_by_a_record_that_carries_its_ref_passes_the_checks(client, raw_driver, monkeypatch, where):
    """O-C10: a record or fact above its report's level raises the ref on the links it touches (``amber|W`` for a white
    report W). 19a and 19b accept the stricter entry; a more open one than the map's level is a defect
    (``test_the_checks_find_each_defect_of_a_restricted_record``)."""
    _reports(client, raw_driver, [W])
    _done(raw_driver, [W])
    link = (MAL_TECH, {"name": "itmalware", "tid": "T1566"}) if where == "malware" else (ACT_TECH, {"tid": "T1566"})
    if where == "malware":  # the malware's own OTX record of the pulse is amber
        _state(raw_driver, W, "T1566")
        _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W], ["31"], "amber")
    else:  # an amber tag of the pulse's actor attribute, no report link
        _tag(raw_driver, "T1566", feed="alienvault_otx", tlp="amber", event="79", ref=W)
    _build(monkeypatch)
    r = _one(raw_driver, link[0], **link[1])
    assert (r["sources"], r["source_refs"], r["restricted_refs"]) == ([], [], [f"amber|{W}"])
    checks = _otx_checks(raw_driver)
    assert checks["19a"][0] is (True if where == "malware" else None), checks["19a"][1]
    assert checks["19b"][0] is True, checks["19b"][1]


def test_the_checks_find_each_defect_of_a_restricted_record(client, raw_driver, monkeypatch):
    """19a and 19b on links written by hand that hold an amber stating record wrongly: each restricted half finds its
    defect. (i) a link that leaves the amber stating record out of ``restricted_refs``; (ii) one that holds it at a
    level more open than its own (``green|<ref>``; a stricter one, ``red|<ref>`` on itmalware3, is none); (iii) one that holds it in ``source_refs``; (iv) an ATT&CK link whose only
    OTX trace is an entry of a record that does not state the pair."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, A, "T1566")
    for name in ("itmalware2", "itmalware3", "itmalware4"):
        _state(raw_driver, A, "T1566", malware=name)
    _state(raw_driver, A, "T1566", malware="itmalware5")  # A links itmalware5, but does not state T1059 for it
    base = {"edgeguard_managed": True, "misp_event_ids": [], "confidence_score": 0.6, "match_type": "otx_pulse"}
    for name, tid, props in (
        ("itmalware", "T1566", {"sources": ["alienvault_otx"], "source_refs": [W]}),  # (i)
        ("itmalware2", "T1566", {"sources": [], "source_refs": [], "restricted_refs": [f"green|{A}"], "tlp": "green"}),
        ("itmalware3", "T1566", {"sources": [], "source_refs": [], "restricted_refs": [f"red|{A}"], "tlp": "red"}),
        ("itmalware4", "T1566", {"sources": [], "source_refs": [A], "restricted_refs": [f"amber|{A}"]}),  # (iii)
        (
            "itmalware5",
            "T1059",
            {
                "sources": ["mitre_attck"],
                "source_refs": ["mitre_attck:S0005"],
                "restricted_refs": [f"amber|{A}"],
                "match_type": "mitre_explicit",
            },
        ),
    ):
        _create(
            raw_driver,
            f"MATCH (s:Malware:{LABEL} {{name: $name}}), (t:Technique:{LABEL} {{mitre_id: $tid}}) "
            "CREATE (s)-[r:IMPLEMENTS_TECHNIQUE]->(t) SET r += $props, r.src_uuid = s.uuid, r.trg_uuid = t.uuid",
            name=name,
            tid=tid,
            props={**base, **props},
        )
    checks = _otx_checks(raw_driver)
    ok, detail = checks["19a"]
    assert ok is False
    assert (detail["pairs"], detail["pairs_without_link"], detail["links_missing_a_stating_record"]) == (5, 1, 2)
    ok, detail = checks["19b"]
    assert ok is False and detail["judged_links"] == 5
    assert (detail["unsupported"], detail["cites_a_non_stating_record"], detail["sources_disagree"]) == (1, 3, 1)
    assert sorted(detail["examples"]) == ["u-m2 -> T1566", "u-m4 -> T1566", "u-m5 -> T1059"]


def test_inv4_reads_the_same_pairs_without_the_levels_map(client, raw_driver, monkeypatch):
    """INV-4 reads 19a's statement with an empty levels map, where every record reads as white: a correct restricted
    link is still no defect (its entry is stricter), and the examples name the pairs without their link only."""
    _reports(client, raw_driver, [A])
    _state(raw_driver, A, "T1566")
    _done(raw_driver, [A])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert r["restricted_refs"] == [f"amber|{A}"] and A not in (r.get("source_refs") or [])
    _state(raw_driver, A, "T1059")  # stated after the build: no link yet

    def run(statement, params):
        with raw_driver.session() as session:
            return [dict(x) for x in session.run(statement, params)]

    query = link_tlp.otx_technique_complete_query("Malware")
    empty = run(query, link_tlp.otx_technique_check_params(link_tlp.EMPTY_LINK_LEVELS))[0]
    assert (empty["pairs"], empty["pairs_without_link"]) == (2, 1)
    assert empty["links_missing_a_stating_record"] == 0, "the restricted link's record is not missing"
    assert empty["examples"] == empty["unlinked_examples"] == ["u-m -> T1059"]
    real = run(query, link_tlp.otx_technique_check_params(link_tlp.load_link_levels(run)))[0]
    assert (real["pairs_without_link"], real["links_missing_a_stating_record"]) == (1, 0)
    assert real["examples"] == real["unlinked_examples"] == ["u-m -> T1059"]


def test_18c_judges_a_link_that_carries_claim_levels_only(client, raw_driver, monkeypatch):
    """18c's judged set holds a link with ``claim_tlps`` and no other list (build spec L2 18c): a green claim's link
    carries ``green`` and a white galaxy claim's link no ``tlp``; both are judged and pass."""
    _claims(client, "ThreatActor", "itactor", [{"p": "uses_technique", "o": "T1059", "id": "c-1"}], tlp="green")
    galaxy = {"p": "implements_technique", "o": "T1566", "src": "misp_galaxy", "id": "g-1"}
    _claims(client, "Malware", "itmalware", [galaxy], event="42", n=2)
    _build(monkeypatch)
    a = _one(raw_driver, ACT_TECH, tid="T1059")
    assert (a["claim_tlps"], a.get("restricted_refs"), a.get("attribute_tlp"), a["tlp"]) == (
        ["green|coreideas:c-1"],
        None,
        None,
        "green",
    )
    m = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (m["claim_tlps"], m.get("restricted_refs"), m.get("tlp")) == (["white|misp_galaxy:g-1"], None, None)
    ok, detail = _otx_checks(raw_driver)["18c"]
    assert ok is True, detail
    assert (detail["judged_links"], detail["defects"]) == (2, 0)
    assert detail["by_type"]["EMPLOYS_TECHNIQUE"]["judged_links"] == 1
    assert detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["judged_links"] == 1


# --------------------------------------------------------------------------- completeness (2026-11-30)


def test_18c_judges_an_attack_link_above_white(client, raw_driver, monkeypatch):
    """18c's judged set holds a link whose only level is an ``attribute_tlp`` above white (build spec L2 18c): the
    ATT&CK links of a green ``mitre_attck`` edge are green, with no restricted entry, no claim and no
    report ref; 18c judges both kinds and passes. A white edge gives no level, and its link is not judged."""
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21", "green")
    _attack(raw_driver, f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})", ["T1566"], "mitre_attck:G0001", "22", "green")
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", ["T1566"], "mitre_attck:S0002", "23", "white")
    _build(monkeypatch)
    for pattern, params in ((MAL_TECH, {"name": "itmalware", "tid": "T1566"}), (ACT_TECH, {"tid": "T1566"})):
        r = _one(raw_driver, pattern, **params)
        assert (r["tlp"], r["attribute_tlp"], r.get("restricted_refs"), r.get("claim_tlps")) == (
            "green",
            "green",
            None,
            None,
        )
    r = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (r.get("tlp"), r["attribute_tlp"]) == (None, "white")
    ok, detail = _otx_checks(raw_driver)["18c"]
    assert ok is True, detail
    assert (detail["judged_links"], detail["defects"], detail["tlp_without_cause"]) == (2, 0, 0)
    assert detail["by_type"]["EMPLOYS_TECHNIQUE"]["judged_links"] == 1
    assert detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["judged_links"] == 1


def test_18c_joins_a_restricted_ref_the_levels_map_does_not_hold(client, raw_driver, monkeypatch):
    """O-D27 (2026-12-11, build spec S1-1): 18c reads the stating reports when a cited report level is above white,
    also for a restricted entry whose ref the levels map does not hold. Here report W is white (the map holds only
    levels above white) and the link cites W as ``amber|W`` (a record raised above its report's level). The rows
    statement's ``joined`` names W, which states the pair, so 18c counts no unjoined link. The link rests on the amber
    record only: 18c expects amber, as the derive gives, and fails on the same link without a level (it would be served
    as open)."""
    _reports(client, raw_driver, [W])
    _done(raw_driver, [W])
    _state(raw_driver, W, "T1566")
    props = {
        "edgeguard_managed": True,
        "sources": [],
        "source_refs": [],
        "misp_event_ids": [],
        "restricted_refs": [f"amber|{W}"],
        "restricted_event_ids": [EVENT[W]],
        "confidence_score": 0.6,
        "match_type": "otx_pulse",
    }
    _create(
        raw_driver,
        f"MATCH (s:Malware:{LABEL} {{name: 'itmalware'}}), (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) "
        "CREATE (s)-[r:IMPLEMENTS_TECHNIQUE]->(t) SET r += $props, r.src_uuid = s.uuid, r.trg_uuid = t.uuid",
        props=props,
    )

    def run(statement, params):
        with raw_driver.session() as session:
            return [dict(x) for x in session.run(statement, params)]

    levels = link_tlp.load_link_levels(run)
    assert W not in levels.as_param(), "a white report is not in the levels map"
    rows = run(link_tlp.feed_link_level_rows_query("Malware"), link_tlp.otx_technique_check_params(levels))
    assert [(r["judged"], r["joined"], r["tlp"]) for r in rows] == [(True, [W], None)]
    assert link_tlp.r_join_applies(rows[0], levels.as_param()) is True
    ok, detail = _otx_checks(raw_driver)["18c"]
    assert (ok, detail["judged_links"], detail["defects"], detail["unjoined"]) == (False, 1, 1, 0)
    mismatches = detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["mismatches_by_level"]
    assert mismatches == {"stored none, expected amber": 1}
    stated = {"kind": "R", "feed": "alienvault_otx", "key": W, "stated": True}
    derived = link_tlp.derive(
        [{**stated, "level": level} for level in ("white", "amber")], ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique")
    )
    assert (derived["tlp"], derived["restricted_refs"]) == ("amber", props["restricted_refs"])
    _create(raw_driver, f"MATCH (:Malware:{LABEL})-[r:IMPLEMENTS_TECHNIQUE]->() SET r.tlp = $tlp", tlp=derived["tlp"])
    ok, detail = _otx_checks(raw_driver)["18c"]
    assert (ok, detail["judged_links"], detail["defects"], detail["unjoined"]) == (True, 1, 0, 0)


def test_a_link_holds_every_statement_apart(client, raw_driver, monkeypatch):
    """A partner's open tag (no ref: its feed in ``sources``, its level in ``attribute_tlp``), an amber curated claim, a
    white and an amber report state one pair of an actor: each is on the link at its own level, with its own event. A
    second build writes nothing."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    _tag(raw_driver, "T1566", event="61")
    claim = {"p": "uses_technique", "o": "T1566", "id": "claim-1"}
    _claims(client, "ThreatActor", "itactor", [claim], tlp="amber")
    _state(raw_driver, W, "T1566", actor=True, cited=["T1001"])
    _state(raw_driver, A, "T1566", actor=True, cited=["T1002"])
    _build(monkeypatch)
    r = _one(raw_driver, ACT_TECH, tid="T1566")
    assert (r["sources"], r["source_refs"]) == (["alienvault_otx", "misp"], [W])
    assert r["restricted_refs"] == sorted([f"amber|{A}", "amber|coreideas:claim-1"])
    assert (r["claim_tlps"], r["attribute_tlp"], r.get("tlp")) == (["amber|coreideas:claim-1"], "white", None)
    assert sorted(r["misp_event_ids"]) == sorted(["61", EVENT[W]])
    assert sorted(r["restricted_event_ids"]) == sorted(["41", EVENT[A]])
    assert (r["match_type"], r["confidence_score"], r["cited_ids"]) == ("otx_pulse", 0.6, ["T1001"])
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))
    before = _technique_links(raw_driver)
    _build(monkeypatch)
    _assert_unchanged(raw_driver, before)


def test_an_attack_link_stays_open_when_its_report_turns_amber(client, raw_driver, monkeypatch):
    """When the white report that also states an ATT&CK link turns amber, the settle and the next build move its ref to
    ``restricted_refs`` and the link stays open (``mitre_explicit``, no ``tlp``), for both kinds."""
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _state(raw_driver, W, "T1566", actor=True)
    _done(raw_driver, [W])
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21")
    _attack(raw_driver, f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})", ["T1566"], "mitre_attck:G0001", "22")
    links = (
        (MAL_TECH, {"name": "itmalware", "tid": "T1566"}, "mitre_attck:S0001"),
        (ACT_TECH, {"tid": "T1566"}, "mitre_attck:G0001"),
    )
    _build(monkeypatch)
    for pattern, params, ref in links:
        r = _one(raw_driver, pattern, **params)
        assert (r["sources"], r["source_refs"], r.get("tlp"), r["attribute_tlp"], r["match_type"]) == (
            ["alienvault_otx", "mitre_attck"],
            sorted([ref, W]),
            None,
            "white",
            "mitre_explicit",
        )

    def assert_open_with_the_report_apart():
        for pattern, params, ref in links:
            r = _one(raw_driver, pattern, **params)
            assert (r["sources"], r["source_refs"], r["restricted_refs"]) == (["mitre_attck"], [ref], [f"amber|{W}"])
            assert (r.get("tlp"), r["attribute_tlp"], r["match_type"]) == (None, "white", "mitre_explicit")

    _retag(client, raw_driver, W, "amber")
    _done(raw_driver, [W])
    _settle(client)
    assert_open_with_the_report_apart()
    _build(monkeypatch)
    assert_open_with_the_report_apart()
    assert _amber_refs_in_open_lists(raw_driver) == 0
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))
