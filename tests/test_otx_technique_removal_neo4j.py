"""The removal of OTX technique links no report states, and checks 19a, 19b and 18c, on a real Neo4j (2026-11-30,
build spec L2-5, L2-T15 removal half, L2-T18 to L2-T21, L2-T24).

After each upsert of step 5b (``EMPLOYS_TECHNIQUE`` from a ThreatActor) and 6b (``IMPLEMENTS_TECHNIQUE`` from a
Malware), a link with an OTX part that no OTX report states any more loses that part, on a covered node only (every
pulse on the node's OTX edge has a report node whose links are written and which links the node). A link with only OTX
provenance and the ``otx_pulse`` label is deleted (B1); every other such link keeps its other parts and loses the OTX
part (B2). A run that would remove more than ``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` of a type's OTX links
removes none and fails the step. Each test runs ``build_relationships()`` itself against this database with the four
technique steps (and the removals of 5b and 6b) sent.

The report nodes are written by the sync's node writer from real white and green records and from the derived amber
records (``tests/fixtures/link_tlp_amber_2026_11_29.json``: real records rebuilt at amber with neutral text, writer
commit ``13ec0ee``). L2-T24 runs the 17 real record fixtures through the report link writer
(``report_links.plan_links``, ``Neo4jClient.write_report_links``). Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``.
"""

from __future__ import annotations

import importlib.util
import logging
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
    TECHNIQUE_STEPS,
    W2,
    W3,
    A,
    G,
    W,
    _amber_refs_in_open_lists,
    _attack,
    _build,
    _claim_row,
    _one,
    _reports,
    _retag,
    _settle,
    _sourced_from,
    _state,
    client,
    raw_driver,
)

import build_relationships as br  # noqa: E402
import link_tlp  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

__all__ = ["client", "raw_driver"]  # the imported fixtures

SHARE = "EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE"
MALWARE_STEPS = ("Malware → Technique (MITRE explicit)", "Malware → Technique (reported)")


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
    """Checks 19a, 19b (with the held warning) and 18c for the two kinds, as the acceptance script runs them, on this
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
    main, held = vfb.otx_technique_supported_verdicts(supported)
    return {
        "19a": vfb.otx_technique_complete_verdict(complete),
        "19b": main,
        "held": held,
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


# --------------------------------------------------------------------------- L2-T15 (removal half)


def test_a_mixed_link_that_loses_its_only_report_keeps_its_attack_part_and_label(client, raw_driver, monkeypatch):
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W])
    m = f"(x:Malware:{LABEL} {{name: 'itmalware'}})"
    _attack(raw_driver, m, ["T1566"], "mitre_attck:S0001", "21")
    # The OTX edge also carries the ATT&CK event 21 (an event both feeds carry): the strip drops the OTX events and the
    # ATT&CK recompute adds 21 back.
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
    with _caplog_info() as records:
        ran = _build(monkeypatch)
    assert br._REMOVAL_LABELS["Malware"][1] in ran and br._REMOVAL_LABELS["Malware"][0] not in ran
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["mitre_attck"], ["mitre_attck:S0001"], ["21"])
    assert (r["match_type"], r["confidence_score"], r.get("tlp"), r["attribute_tlp"]) == (
        "mitre_explicit",
        0.95,
        None,
        "white",
    )
    assert r.get("restricted_refs") is None and r.get("restricted_event_ids") is None
    assert r["cited_ids"] == ["T1001"], "a mixed link's cited ids are never removed (L2-6)"
    assert r["created_at"] == created
    assert (
        "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 1 pairs from 1 reports; 0 created; 0 with restricted refs; "
        "0 removed; 1 stripped; 0 nodes held"
    ) in records.text
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    # The next build changes nothing.
    before = _technique_links(raw_driver)
    _build(monkeypatch)
    after = _technique_links(raw_driver)
    assert {k: {p: v for p, v in d.items() if p != "updated_at"} for k, d in after.items()} == {
        k: {p: v for p, v in d.items() if p != "updated_at"} for k, d in before.items()
    }


class _caplog_info:
    """A small capture of the build's INFO lines (the build tests run the build inside ``monkeypatch.context``)."""

    def __enter__(self):
        self.handler = logging.Handler()
        self.lines: List[str] = []
        self.handler.emit = lambda record: self.lines.append(record.getMessage())  # type: ignore[method-assign]
        br.logger.addHandler(self.handler)
        self.level = br.logger.level
        br.logger.setLevel(logging.INFO)
        return self

    def __exit__(self, *exc):
        br.logger.removeHandler(self.handler)
        br.logger.setLevel(self.level)
        return False

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def test_a_revision_that_drops_a_technique_deletes_an_otx_only_link(client, raw_driver, monkeypatch):
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, W2, W3])
    for name in ("itmalware", "itmalware2"):
        _state(raw_driver, W, "T1566", malware=name)
        _state(raw_driver, W, "T1059", malware=name)
    _state(raw_driver, W2, "T1566", malware="itmalware2")
    _state(raw_driver, W3, "T1685", malware="itmalware5")  # the only report link of itmalware5
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W], ["31"], "white")
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", "alienvault_otx", [W, W2], ["31"], "white")
    _done(raw_driver, [W, W2, W3])
    _build(monkeypatch)
    assert len(_technique_links(raw_driver)) == 5
    _drop_technique(raw_driver, W, "T1566")
    # A revision of W3 no longer names itmalware5: no report links the node any more (it is outside the upsert's
    # outer statement), and its link goes too.
    _create(
        raw_driver,
        f"MATCH (:ThreatReport {{record_ref: $ref}})-[e:REPORTS_MALWARE]->(:Malware:{LABEL} {{name: 'itmalware5'}}) "
        "DELETE e",
        ref=W3,
    )
    with _caplog_info() as records:
        ran = _build(monkeypatch)
    assert br._REMOVAL_LABELS["Malware"][0] in ran and br._REMOVAL_LABELS["Malware"][1] not in ran
    links = _technique_links(raw_driver)
    assert ("itmalware", "T1566") not in links, "only OTX provenance, no report states it: deleted"
    assert ("itmalware5", "T1685") not in links, "the node no report links any more"
    kept = links[("itmalware2", "T1566")]
    assert (kept["source_refs"], kept["misp_event_ids"], kept["sources"]) == ([W2], [EVENT[W2]], ["alienvault_otx"])
    assert set(links) == {("itmalware", "T1059"), ("itmalware2", "T1059"), ("itmalware2", "T1566")}
    assert "0 created; 0 with restricted refs; 2 removed; 0 stripped; 0 nodes held" in records.text
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))


# --------------------------------------------------------------------------- L2-T18: a record deleted in MISP


def test_a_record_deleted_in_misp_holds_its_node_and_its_link_turns_amber(client, raw_driver, monkeypatch):
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, W2])
    _state(raw_driver, W, "T1059")
    _state(raw_driver, W2, "T1566")  # W2 is the record MISP will delete
    _state(raw_driver, W, "T1059", malware="itmalware2")  # a covered node: 19b judges its link
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W, W2], ["31"], "white")
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", "alienvault_otx", [W], ["31"], "white")
    _done(raw_driver, [W, W2])
    _build(monkeypatch)
    assert _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")["source_refs"] == [W2]
    # PR4's reconcile deletes the report node; the ref stays on the node's OTX edge.
    _create(raw_driver, "MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=W2)
    _settle(client)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [], [f"amber|{W2}"], "amber")
    with _caplog_info() as records:
        ran = _build(monkeypatch)
    assert not any(step in ran for step in br._REMOVAL_LABELS["Malware"])
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [], [f"amber|{W2}"], "amber")
    assert "0 removed; 0 stripped; 1 nodes held" in records.text
    assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 1 node(s) held" in records.text
    assert "e.g. u-m" in records.text
    checks = _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    held_ok, held = checks["held"]
    assert held_ok is False, "the warning counts the link"
    assert (held["links_on_held_nodes"], held["would_fail"], held["examples"]) == (2, 1, ["u-m -> T1566"])


# --------------------------------------------------------------------------- L2-T19: the coverage and share guards


@pytest.mark.parametrize("cause", ["no_report_node", "links_pending", "not_linked", "partner_edge"])
def test_an_uncovered_node_keeps_its_unsupported_link(client, raw_driver, monkeypatch, cause):
    monkeypatch.setenv(SHARE, "1")
    refs = [W] if cause == "no_report_node" else [W, W2]
    _reports(client, raw_driver, refs)
    _state(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1059")
    _state(raw_driver, W, "T1059", malware="itmalware2")  # W names a covered node too
    pulses = [W, W2]  # W2's ref is on the node's OTX edge in every case
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", pulses, ["31"], "white")
    _done(raw_driver, [W])
    if cause == "links_pending":
        _state(raw_driver, W2, "T1059")  # it names the node, but its links are pending
    elif cause == "not_linked":
        _done(raw_driver, [W2])  # its links are written, and none reaches the node
    elif cause == "partner_edge":
        # Its links are written, and only a partner's report edge (no marker) reaches the node: guard 1 counts an
        # EdgeGuard REPORTS_MALWARE / REPORTS_ACTOR only (build spec L2-5).
        _done(raw_driver, [W2])
        _create(
            raw_driver,
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (m:Malware:{LABEL} {{name: 'itmalware'}}) "
            "MERGE (rp)-[:REPORTS_MALWARE]->(m)",
            ref=W2,
        )
    _build(monkeypatch)
    _drop_technique(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1685")  # a new pair of the node: the upsert still writes it
    with _caplog_info() as records:
        ran = _build(monkeypatch)
    assert br._REMOVAL_LABELS["Malware"][0] in ran, "the covered node's link is removed in the same run"
    links = _technique_links(raw_driver)
    assert ("itmalware", "T1566") in links, cause
    assert ("itmalware2", "T1566") not in links, cause
    assert links[("itmalware", "T1685")]["source_refs"] == [W]
    assert "1 removed; 0 stripped; 1 nodes held" in records.text


def test_the_share_guard(client, raw_driver, monkeypatch):
    ids = [f"T10{i:02d}" for i in range(10)]
    _techniques(raw_driver, ids)
    _reports(client, raw_driver, [W])
    for tid in ids:
        _state(raw_driver, W, tid)
    _done(raw_driver, [W])
    monkeypatch.setenv(SHARE, "1")
    _build(monkeypatch, steps=MALWARE_STEPS)
    assert len(_technique_links(raw_driver)) == 10
    for tid in ids[:3]:
        _drop_technique(raw_driver, W, tid)
    from prometheus_client import REGISTRY

    def refused() -> float:
        labels = {"rel_type": "IMPLEMENTS_TECHNIQUE"}
        return REGISTRY.get_sample_value("edgeguard_otx_technique_link_removal_refused_total", labels) or 0

    # 3 of 10 above 0.2: nothing is removed, the step fails, the metric counts it
    before = refused()
    monkeypatch.setenv(SHARE, "0.2")
    with _caplog_info() as records:
        _build(monkeypatch, steps=MALWARE_STEPS, ok=False)
    assert len(_technique_links(raw_driver)) == 10
    assert (
        "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 3 of 10 links lost every report statement (above 0.2); "
        "removal skipped"
    ) in records.text
    assert refused() == before + 1
    # a share of 0: nothing is removed and the step does not fail
    monkeypatch.setenv(SHARE, "0")
    _build(monkeypatch, steps=MALWARE_STEPS)
    assert len(_technique_links(raw_driver)) == 10
    # 3 of 10 within 0.5: the three are deleted
    monkeypatch.setenv(SHARE, "0.5")
    _build(monkeypatch, steps=MALWARE_STEPS)
    assert sorted(t for _n, t in _technique_links(raw_driver)) == ids[3:]
    assert refused() == before + 1


# --------------------------------------------------------------------------- L2-T20: what the removal never touches


def test_what_the_removal_never_touches(client, raw_driver, monkeypatch):
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W])
    for name in ("itmalware", "itmalware2", "itmalware3"):
        _state(raw_driver, W, "T1059", malware=name)  # W names each malware (covered) and states T1059 only
    _done(raw_driver, [W])
    _create(raw_driver, f"CREATE (:Campaign:{LABEL} {{name: 'itcampaign', uuid: 'u-c'}})")
    _create(raw_driver, f"CREATE (:Tool:{LABEL} {{name: 'ittool', uuid: 'u-tool', mitre_id: 'S9999'}})")
    otx = {"sources": ["alienvault_otx"], "source_refs": [W], "misp_event_ids": [EVENT[W]], "match_type": "otx_pulse"}
    for start, extra in (
        (f"(s:Malware:{LABEL} {{name: 'itmalware'}})", {}),  # a partner's link: no marker
        (f"(s:Campaign:{LABEL} {{name: 'itcampaign'}})", {"edgeguard_managed": True}),
        (f"(s:Tool:{LABEL} {{name: 'ittool'}})", {"edgeguard_managed": True}),
        # an amber curated claim beside the OTX ref: B1 skips it, B2 strips the OTX part
        (
            f"(s:Malware:{LABEL} {{name: 'itmalware2'}})",
            {
                "edgeguard_managed": True,
                "claim_tlps": ["amber|coreideas:claim-9"],
                "restricted_refs": ["amber|coreideas:claim-9"],
                "restricted_event_ids": ["41"],
            },
        ),
        # an OTX assertion without a ref behind attribute_tlp: B1 skips it; the strip takes the pulse ref and keeps
        # the row (alienvault_otx stays in sources), and the next build leaves it alone
        (f"(s:Malware:{LABEL} {{name: 'itmalware3'}})", {"edgeguard_managed": True, "attribute_tlp": "white"}),
    ):
        rel = "EMPLOYS_TECHNIQUE" if "Campaign" in start else "IMPLEMENTS_TECHNIQUE"
        _create(
            raw_driver,
            f"MATCH {start}, (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) CREATE (s)-[r:{rel}]->(t) SET r += $props",
            props={**otx, **extra},
        )
    # only OTX provenance and another label: B1 skips it, and it is left alone
    _create(
        raw_driver,
        f"MATCH (s:Malware:{LABEL} {{name: 'itmalware3'}}), (t:Technique:{LABEL} {{mitre_id: 'T1685'}}) "
        "CREATE (s)-[r:IMPLEMENTS_TECHNIQUE]->(t) SET r += $props",
        props={**otx, "edgeguard_managed": True, "match_type": "misp_attribute_tag", "confidence_score": 0.5},
    )
    # A report of another source with EdgeGuard report links states (itmalware2, T1566): it does not count.
    _create(
        raw_driver,
        f"CREATE (rp:ThreatReport:{LABEL} {{record_ref: 'other_feed:r1', tlp: 'white', links_pending: false}}) "
        f"WITH rp MATCH (m:Malware:{LABEL} {{name: 'itmalware2'}}), (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) "
        "MERGE (rp)-[:REPORTS_MALWARE {edgeguard_managed: true}]->(m) "
        "MERGE (rp)-[:REPORTS_TECHNIQUE {edgeguard_managed: true}]->(t)",
    )
    partner_before = rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    with _caplog_info() as records:
        _build(monkeypatch)
    assert rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566") == partner_before
    for pattern in (
        f"(:Campaign:{LABEL})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})",
        f"(:Tool:{LABEL})-[r:IMPLEMENTS_TECHNIQUE]->(:Technique:{LABEL})",
    ):
        (props,) = rel_props(raw_driver, pattern)
        assert (props["source_refs"], props["match_type"]) == ([W], "otx_pulse"), pattern
    stripped = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (stripped["sources"], stripped["source_refs"], stripped["misp_event_ids"]) == ([], [], [])
    assert stripped["restricted_refs"] == ["amber|coreideas:claim-9"] and stripped["restricted_event_ids"] == ["41"]
    from source_registry import curated_label_for

    assert (stripped["match_type"], stripped["confidence_score"], stripped["tlp"]) == (
        curated_label_for("coreideas"),
        0.85,
        "amber",
    )
    left = _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1566")
    assert (left["sources"], left["source_refs"], left["match_type"]) == (["alienvault_otx"], [], "otx_pulse")
    assert left["attribute_tlp"] == "white"
    other = _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1685")
    assert (other["source_refs"], other["match_type"], other["confidence_score"]) == ([W], "misp_attribute_tag", 0.5)
    assert "0 removed; 2 stripped; 0 nodes held" in records.text
    assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 1 link(s) whose OTX part no report states" in records.text
    # The next build changes neither: nothing the strip could take is left on the row's link.
    with _caplog_info() as records:
        _build(monkeypatch)
    assert "0 removed; 0 stripped; 0 nodes held" in records.text
    assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 2 link(s) whose OTX part no report states" in records.text
    assert rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566") == partner_before


def test_a_stripped_link_takes_the_label_of_what_remains(client, raw_driver, monkeypatch):
    """L2-5's relabel: an ``otx_pulse`` link that keeps an open curated claim takes its package's label at 0.85; one
    that keeps a tag row alone ``misp_attribute_tag`` at 0.3; one that keeps an ATT&CK assertion ``mitre_explicit``
    at 0.95; another label stays."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, W2])
    for name in ("itmalware", "itmalware2", "itmalware3"):
        _state(raw_driver, W, "T1059", malware=name)
    _done(raw_driver, [W, W2])
    from source_registry import curated_label_for

    base = {"edgeguard_managed": True, "source_refs": [W], "misp_event_ids": [EVENT[W]]}
    for name, props in (
        ("itmalware", {"sources": ["alienvault_otx", "coreideas"], "source_refs": [W, "coreideas:c1"],
                       "claim_tlps": ["white|coreideas:c1"], "match_type": "otx_pulse"}),
        ("itmalware2", {"sources": ["alienvault_otx", "misp"], "match_type": "otx_pulse"}),
        ("itmalware3", {"sources": ["alienvault_otx", "misp"], "match_type": "misp_attribute_tag",
                        "confidence_score": 0.5}),
    ):  # fmt: skip
        _create(
            raw_driver,
            f"MATCH (s:Malware:{LABEL} {{name: $name}}), (t:Technique:{LABEL} {{mitre_id: 'T1566'}}) "
            "CREATE (s)-[r:IMPLEMENTS_TECHNIQUE]->(t) SET r += $props",
            name=name,
            props={**base, **props},
        )
    # An ATT&CK assertion that is not open: step 6 labels the new link mitre_explicit, the open report then sets
    # otx_pulse (the first open assertion); once the report stops stating the pair, the strip names ATT&CK again.
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware4'}})", ["T1566"], "mitre_attck:S0004", "24", "amber")
    _state(raw_driver, W2, "T1566", malware="itmalware4")
    _build(monkeypatch)
    assert _one(raw_driver, MAL_TECH, name="itmalware4", tid="T1566")["match_type"] == "otx_pulse"
    _drop_technique(raw_driver, W2, "T1566")
    _build(monkeypatch)
    attack = _one(raw_driver, MAL_TECH, name="itmalware4", tid="T1566")
    assert (attack["sources"], attack["restricted_refs"], attack["tlp"]) == ([], ["amber|mitre_attck:S0004"], "amber")
    assert (attack["match_type"], attack["confidence_score"]) == ("mitre_explicit", 0.95)
    curated = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (curated["sources"], curated["source_refs"]) == (["coreideas"], ["coreideas:c1"])
    assert (curated["match_type"], curated["confidence_score"]) == (curated_label_for("coreideas"), 0.85)
    tag = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (tag["sources"], tag["source_refs"], tag["match_type"], tag["confidence_score"]) == (
        ["misp"],
        [],
        "misp_attribute_tag",
        0.3,
    )
    other = _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1566")
    assert (other["sources"], other["match_type"], other["confidence_score"]) == (["misp"], "misp_attribute_tag", 0.5)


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
    assert (detail["unsupported"], detail["cites_a_non_stating_record"], detail["sources_disagree"]) == (2, 3, 3)
    assert sorted(detail["examples"]) == ["u-m2 -> T1059", "u-m2 -> T1566", "u-m3 -> T1059", "u-m4 -> T1566"]
    assert checks["held"][0] is None
    ok, detail = checks["18c"]
    assert ok is False and (detail["mismatched"], detail["tlp_without_cause"]) == (1, 1)
    assert detail["by_type"]["IMPLEMENTS_TECHNIQUE"]["mismatches_by_level"] == {"stored none, expected green": 1}
    assert sorted(detail["examples"]) == ["u-a -> T1059", "u-m5 -> T1566"]


# --------------------------------------------------------------------------- L2-T21: amber end to end per caller


def _amber_5(raw_driver):
    _attack(raw_driver, f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})", ["T1566"], "mitre_attck:G0001", "22", "amber")


def _amber_6(raw_driver):
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21", "amber")


@pytest.mark.parametrize("caller", ["5", "5b", "6", "6b", "strip"])
def test_amber_end_to_end_per_caller(client, raw_driver, monkeypatch, caller):
    monkeypatch.setenv(SHARE, "1")
    steps = {
        "5": TECHNIQUE_STEPS[:1],
        "5b": TECHNIQUE_STEPS[1:2],
        "6": TECHNIQUE_STEPS[2:3],
        "6b": TECHNIQUE_STEPS[3:],
        "strip": MALWARE_STEPS,
    }[caller]
    if caller == "5":
        _amber_5(raw_driver)
    elif caller == "6":
        _amber_6(raw_driver)
    else:
        _reports(client, raw_driver, [W, A, A2])
        actor = caller == "5b"
        _state(raw_driver, A, "T1566", actor=actor, cited=["T1002"])
        _state(raw_driver, W, "T1059", actor=actor)
        _state(raw_driver, W, "T1566", actor=actor)
        _done(raw_driver, [W, A, A2])
        if caller == "strip":
            # An amber curated claim on the link, then the build gives it a white and an amber report.
            claim = dict(_claim_row("amber"), rel_type="IMPLEMENTS_TECHNIQUE", from_type="Malware")
            claim.update(from_key={"name": "itmalware"}, to_key={"mitre_id": "T1566"})
            assert client.create_misp_relationships_batch([claim], link_levels={}).failed == 0
            _build(monkeypatch, steps=steps)
            r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
            assert r["source_refs"] == [W] and sorted(r["restricted_refs"]) == sorted(
                [f"amber|{A}", "amber|coreideas:claim-1"]
            )
            # Both reports stop stating it: the OTX part goes, the amber claim stays.
            _drop_technique(raw_driver, W, "T1566")
            _drop_technique(raw_driver, A, "T1566")
    ran = _build(monkeypatch, steps=steps)
    if caller == "strip":
        assert br._REMOVAL_LABELS["Malware"][1] in ran
        r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
        assert (r["sources"], r["source_refs"], r["restricted_refs"], r["tlp"]) == (
            [],
            [],
            ["amber|coreideas:claim-1"],
            "amber",
        )
    elif caller in ("5", "6"):
        pattern, params = (
            (ACT_TECH, {"tid": "T1566"}) if caller == "5" else (MAL_TECH, {"name": "itmalware", "tid": "T1566"})
        )
        r = _one(raw_driver, pattern, **params)
        assert (r["sources"], r["tlp"], r["match_type"]) == ([], "amber", "mitre_explicit")
    else:
        pattern, params = (
            (ACT_TECH, {"tid": "T1566"}) if caller == "5b" else (MAL_TECH, {"name": "itmalware", "tid": "T1566"})
        )
        r = _one(raw_driver, pattern, **params)
        assert (r["source_refs"], r["restricted_refs"], r.get("tlp")) == ([W], [f"amber|{A}"], None)
    judged = ("19a", "19b") if caller in ("5b", "6b") else ()
    _assert_checks_pass(raw_driver, judged=judged)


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
    writer (``plan_links``, ``write_report_links``), then steps 5b and 6b: the technique links are exactly the pairs the
    reports state, each with its stating records. The real green record states no pair, so a green copy of a real
    white record (``otx_tactic_ids``: a new record id, neutral text, ``derived``) states that record's pairs too; once a
    revision of the white record drops its techniques, those pairs rest on the green copy alone and their links are
    green."""
    import report_links as rl
    from attack_revoked import RevokedAttackIds

    monkeypatch.setenv(SHARE, "1")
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
    """L2-T20 on a pair a report states: a partner's technique link (no marker) is left to the partner, as a report
    link's pair is. Steps 5b and 6b never match it (no marker, no OTX lists, no label or confidence of theirs), the pair
    gets no EdgeGuard link, check 19a counts it apart (no defect, so INV-4 passes), and once the report stops stating
    the pair the removal never deletes it. A link with its own label and one with none, for both kinds."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, W, "T1059")  # the malware keeps a pair: its node stays covered
    _state(raw_driver, W, "T1566", actor=True)
    _state(raw_driver, W, "T1059", actor=True)
    _done(raw_driver, [W])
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
    # The report stops stating the pairs: the removal never reaches the partner's links.
    _drop_technique(raw_driver, W, "T1566")
    _build(monkeypatch)
    assert {
        "malware": rel_props(raw_driver, MAL_TECH, name="itmalware", tid="T1566"),
        "actor": rel_props(raw_driver, ACT_TECH, tid="T1566"),
    } == before


def test_a_galaxy_claim_left_by_the_strip_takes_its_packages_label(client, raw_driver, monkeypatch):
    """L2-5's relabel names the package: a galaxy claim (claim source ``misp_galaxy``) of a package whose source is
    ``coreideas`` is labelled ``curated_label_for("coreideas")`` by the sync. When that claim reaches an OTX
    link after step 5b wrote it (a package synced later, M4.3) and the report then stops stating the pair, the strip
    gives the link the same label, not the label of an unregistered source: the label the sync gave the package's
    event, read from a link the package's claims alone assert. The rows come from the sync's own row builder and
    writer."""
    import run_misp_to_neo4j
    from source_registry import CURATED_OTHER_LABEL, curated_label_for

    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1059", actor=True)
    _state(raw_driver, W, "T1566", actor=True)
    _done(raw_driver, [W])
    _build(monkeypatch)
    assert _one(raw_driver, ACT_TECH, tid="T1059")["match_type"] == "otx_pulse"
    claims = [
        {"p": "uses_technique", "o": "T1059", "src": "misp_galaxy", "id": "g-1"},
        {"p": "uses_technique", "o": "T1685", "src": "misp_galaxy", "id": "g-2"},
    ]
    rows = run_misp_to_neo4j._curated_claim_rows(
        claims, "ThreatActor", {"name": "itactor"}, "coreideas", "199", tlp="white"
    )
    assert [(r["source"], r["match_type"]) for r in rows] == [("misp_galaxy", curated_label_for("coreideas"))] * 2
    assert client.create_misp_relationships_batch(rows, link_levels={}).failed == 0
    alone = _one(raw_driver, ACT_TECH, tid="T1685")
    assert (alone["match_type"], alone["confidence_score"]) == (curated_label_for("coreideas"), 0.85)
    assert _one(raw_driver, ACT_TECH, tid="T1059")["match_type"] == "otx_pulse", "an open link keeps its label"
    _drop_technique(raw_driver, W, "T1059")
    _build(monkeypatch)
    stripped = _one(raw_driver, ACT_TECH, tid="T1059")
    assert (stripped["sources"], stripped["source_refs"]) == (["misp_galaxy"], ["misp_galaxy:g-1"])
    assert stripped["misp_event_ids"] == ["199"]
    assert (stripped["match_type"], stripped["confidence_score"]) == (curated_label_for("coreideas"), 0.85)
    assert curated_label_for("coreideas") != CURATED_OTHER_LABEL


def test_a_claim_link_with_an_otx_row_without_a_ref_is_stripped_once(client, raw_driver, monkeypatch):
    """A link with a curated claim and an open OTX row without a ref (``attribute_tlp``; L1's bare-feed rule keeps
    ``alienvault_otx`` in ``sources``) loses its OTX ref once; then the strip would change nothing, so the removal
    leaves it alone (counted) instead of stripping it again at every build."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W])
    _state(raw_driver, W, "T1059")  # W names the malware (covered) and does not state T1566
    _done(raw_driver, [W])
    _partner_rel(
        raw_driver,
        f"(s:Malware:{LABEL} {{name: 'itmalware'}})",
        "T1566",
        "IMPLEMENTS_TECHNIQUE",
        {
            "edgeguard_managed": True,
            "sources": ["alienvault_otx", "coreideas"],
            "source_refs": sorted([W, "coreideas:c1"]),
            "misp_event_ids": [EVENT[W], "41"],
            "claim_tlps": ["white|coreideas:c1"],
            "attribute_tlp": "white",
            "match_type": "otx_pulse",
            "confidence_score": 0.6,
        },
    )
    with _caplog_info() as records:
        _build(monkeypatch)
    assert "0 removed; 1 stripped; 0 nodes held" in records.text
    from source_registry import curated_label_for

    first = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (first["sources"], first["source_refs"]) == (["alienvault_otx", "coreideas"], ["coreideas:c1"])
    assert (first["match_type"], first["confidence_score"]) == (curated_label_for("coreideas"), 0.85)
    for _ in range(2):
        with _caplog_info() as records:
            ran = _build(monkeypatch)
        assert br._REMOVAL_LABELS["Malware"][1] not in ran
        assert "0 removed; 0 stripped; 0 nodes held" in records.text
        assert "[OTX-TECHNIQUE-LINKS] IMPLEMENTS_TECHNIQUE: 1 link(s) whose OTX part no report states" in records.text
        again = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
        assert {k: v for k, v in again.items() if k != "updated_at"} == {
            k: v for k, v in first.items() if k != "updated_at"
        }


def _bare_otx_row(tlp: str, event: str, name: str = "itmalware", tid: str = "T1566") -> Dict[str, Any]:
    """A sync row of an OTX attribute without a pulse id (an F assertion without a ref, L1-4)."""
    return {
        "rel_type": "IMPLEMENTS_TECHNIQUE",
        "from_type": "Malware",
        "from_key": {"name": name},
        "to_type": "Technique",
        "to_key": {"mitre_id": tid},
        "confidence": 0.5,
        "match_type": "misp_attribute_tag",
        "source": "alienvault_otx",
        "source_refs": [],
        "misp_event_id": event,
        "tlp": tlp,
        "kind": link_tlp.row_kind("alienvault_otx", []),
    }


def test_an_otx_row_without_a_ref_stays_on_the_link(client, raw_driver, monkeypatch):
    """The OTX part 5b, 6b and the strip replace is the report refs (``alienvault_otx:`` keys, build spec L2-4, L2-5):
    an amber OTX row without a pulse id (``amber|alienvault_otx``, written by the sync's writer) stays on a link a
    white report states, and a link whose only OTX trace it is is no removal candidate (at the default share the
    removal would otherwise be refused and fail the step). A link that also holds a stale pulse ref is no B1 link: the
    strip takes the ref and keeps the row."""
    monkeypatch.delenv(SHARE, raising=False)  # the default share
    _reports(client, raw_driver, [W, W2, W3])
    _state(raw_driver, W, "T1566")  # itmalware: stated by W, plus an amber OTX row without a ref
    for name in ("itmalware2", "itmalware3"):  # covered nodes; nothing states their links to T1566 / T1685
        _state(raw_driver, W2, "T1059", malware=name)
        _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: '{name}'}})", "alienvault_otx", [W2], ["31"], "white")
    _done(raw_driver, [W, W2, W3])
    rows = [
        _bare_otx_row("amber", "77"),
        _bare_otx_row("amber", "78", name="itmalware2"),
        _bare_otx_row("amber", "79", name="itmalware3", tid="T1685"),
    ]
    assert client.create_misp_relationships_batch(rows, link_levels={}).failed == 0
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware2'}})", ["T1566"], "mitre_attck:S0002", "22")
    with _caplog_info() as records:
        _build(monkeypatch)
    assert "removal skipped" not in records.text and "left alone" not in records.text, "no candidate"
    assert "0 removed; 0 stripped; 0 nodes held" in records.text
    # 19b judges no link whose only OTX trace is such a row; every check passes.
    _assert_checks_pass(raw_driver, judged=("19a", "19b"))
    stated = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (stated["source_refs"], stated["restricted_refs"]) == ([W], ["amber|alienvault_otx"])
    assert (stated["misp_event_ids"], stated["restricted_event_ids"]) == ([EVENT[W]], ["77"])
    assert stated.get("tlp") is None
    attack = _one(raw_driver, MAL_TECH, name="itmalware2", tid="T1566")
    assert (attack["source_refs"], attack["restricted_refs"]) == (["mitre_attck:S0002"], ["amber|alienvault_otx"])
    # A stale pulse ref beside the row: B2 takes the ref and keeps the row.
    monkeypatch.setenv(SHARE, "1")
    _create(
        raw_driver,
        f"MATCH (:Malware:{LABEL} {{name: 'itmalware3'}})-[r:IMPLEMENTS_TECHNIQUE]->(:Technique {{mitre_id: 'T1685'}}) "
        "SET r.source_refs = [$w], r.sources = ['alienvault_otx'], r.misp_event_ids = [$ev], "
        "r.match_type = 'otx_pulse'",
        w=W3,
        ev=EVENT[W3],
    )
    with _caplog_info() as records:
        _build(monkeypatch)
    assert "0 removed; 1 stripped; 0 nodes held" in records.text
    stale = _one(raw_driver, MAL_TECH, name="itmalware3", tid="T1685")
    assert (stale["sources"], stale["source_refs"], stale["misp_event_ids"]) == ([], [], [])
    assert (stale["restricted_refs"], stale["restricted_event_ids"], stale["tlp"]) == (
        ["amber|alienvault_otx"],
        ["79"],
        "amber",
    )


@pytest.mark.parametrize("where", ["on_no_edge", "on_an_indicator_edge"])
def test_a_deleted_amber_record_only_a_link_cites_stays_amber_and_holds_its_node(
    client, raw_driver, monkeypatch, where
):
    """L2-T18 for a record whose ref is on no edge of the node: a later pulse's report states the pair while the MISP
    writer kept its ref off the node's OTX edge. MISP deletes the record: the levels map still counts its ref as
    missing (amber), because a technique link cites it, so the settler keeps ``amber|<ref>`` (never opens it), and the
    node is held, so the build keeps the link. The same when the ref is on another item's edge only."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, A])
    _state(raw_driver, W, "T1059")  # the node's OTX edge names W only; W states another pair
    _state(raw_driver, A, "T1566", cited=["T1002"])
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W], ["31"], "white")
    if where == "on_an_indicator_edge":
        _create(raw_driver, f"CREATE (:Indicator:{LABEL} {{indicator_type: 'ip', value: '192.0.2.1', uuid: 'u-i'}})")
        _sourced_from(raw_driver, f"(x:Indicator:{LABEL} {{uuid: 'u-i'}})", "alienvault_otx", [A], ["33"], "amber")
    _done(raw_driver, [W, A])
    _build(monkeypatch)
    amber = ([], [], [f"amber|{A}"], [EVENT[A]], "amber")

    def lists():
        r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
        return (r["sources"], r["source_refs"], r["restricted_refs"], r["restricted_event_ids"], r["tlp"])

    assert lists() == amber
    _create(raw_driver, "MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=A)
    stats = _settle(client)
    assert stats["link_tlp_refs_opened"] == 0 and stats["link_tlp_missing_refs"]["alienvault_otx"] == 1
    assert lists() == amber, "never opened"
    assert _amber_refs_in_open_lists(raw_driver) == 0
    with _caplog_info() as records:
        ran = _build(monkeypatch)
    assert not any(step in ran for step in br._REMOVAL_LABELS["Malware"])
    assert "0 removed; 0 stripped; 1 nodes held" in records.text
    assert lists() == amber, "held: kept until the next wipe"


def test_a_deleted_amber_records_event_never_reaches_the_open_list(client, raw_driver, monkeypatch):
    """A white and an amber report state the pair; MISP deletes the amber record. Its node is held and its entry
    stays amber until the next build narrows the link to the white report: the amber record's event goes with its
    entry and never moves to ``misp_event_ids``."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, A])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, A, "T1566")
    _sourced_from(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", "alienvault_otx", [W, A], ["31"], "white")
    _done(raw_driver, [W, A])
    _build(monkeypatch)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["misp_event_ids"], r["restricted_refs"], r["restricted_event_ids"]) == (
        [EVENT[W]],
        [f"amber|{A}"],
        [EVENT[A]],
    )
    _create(raw_driver, "MATCH (rp:ThreatReport {record_ref: $ref}) DETACH DELETE rp", ref=A)
    _settle(client)
    for _ in range(2):
        _build(monkeypatch)
        r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
        assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["alienvault_otx"], [W], [EVENT[W]])
        assert r.get("restricted_refs") is None and r.get("restricted_event_ids") is None and r.get("tlp") is None


def test_the_strip_never_moves_a_dropped_entrys_events_to_the_open_list(client, raw_driver, monkeypatch):
    """The strip drops a restricted OTX entry and leaves no restricted entry: the stored restricted events go with it.
    One of them (599) is an event its report no longer lists (the record left that event), so neither ``otx_ev`` nor the
    cited reports' events name it; it must not reach ``misp_event_ids`` of the open ATT&CK link."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [A])
    _state(raw_driver, A, "T1059")  # A names the malware (covered) and no longer states T1566
    _done(raw_driver, [A])
    _attack(raw_driver, f"(x:Malware:{LABEL} {{name: 'itmalware'}})", ["T1566"], "mitre_attck:S0001", "21")
    _partner_rel(
        raw_driver,
        f"(s:Malware:{LABEL} {{name: 'itmalware'}})",
        "T1566",
        "IMPLEMENTS_TECHNIQUE",
        {
            "edgeguard_managed": True,
            "sources": ["mitre_attck"],
            "source_refs": ["mitre_attck:S0001"],
            "misp_event_ids": ["21"],
            "restricted_refs": [f"amber|{A}"],
            "restricted_event_ids": sorted([EVENT[A], "599"]),
            "attribute_tlp": "white",
            "match_type": "mitre_explicit",
            "confidence_score": 0.95,
        },
    )
    with _caplog_info() as records:
        _build(monkeypatch, steps=MALWARE_STEPS)
    assert "0 removed; 1 stripped; 0 nodes held" in records.text
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == (["mitre_attck"], ["mitre_attck:S0001"], ["21"])
    assert r.get("restricted_refs") is None and r.get("restricted_event_ids") is None and r.get("tlp") is None


def test_the_checks_find_each_defect_of_a_restricted_record(client, raw_driver, monkeypatch):
    """19a and 19b on links written by hand that hold an amber stating record wrongly: each restricted half finds its
    defect. (i) a link that leaves the amber stating record out of ``restricted_refs``; (ii) one that holds it at a
    level it does not have (``red|<ref>``); (iii) one that holds it in ``source_refs``; (iv) an ATT&CK link whose only
    OTX trace is an entry of a record that does not state the pair."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    _state(raw_driver, W, "T1566")
    _state(raw_driver, A, "T1566")
    for name in ("itmalware2", "itmalware4"):
        _state(raw_driver, A, "T1566", malware=name)
    _state(raw_driver, A, "T1566", malware="itmalware5")  # A links itmalware5, but does not state T1059 for it
    base = {"edgeguard_managed": True, "misp_event_ids": [], "confidence_score": 0.6, "match_type": "otx_pulse"}
    for name, tid, props in (
        ("itmalware", "T1566", {"sources": ["alienvault_otx"], "source_refs": [W]}),  # (i)
        ("itmalware2", "T1566", {"sources": [], "source_refs": [], "restricted_refs": [f"red|{A}"], "tlp": "red"}),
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
    assert (detail["pairs"], detail["pairs_without_link"], detail["links_missing_a_stating_record"]) == (4, 1, 2)
    ok, detail = checks["19b"]
    assert ok is False and detail["judged_links"] == 4
    assert (detail["unsupported"], detail["cites_a_non_stating_record"], detail["sources_disagree"]) == (1, 3, 0)
    assert sorted(detail["examples"]) == ["u-m2 -> T1566", "u-m4 -> T1566", "u-m5 -> T1059"]


def test_inv4_examples_name_only_the_pairs_without_their_link(client, raw_driver, monkeypatch):
    """INV-4 reads 19a's statement with an empty levels map, where every record reads as white: a correct restricted
    link then counts as missing a stating record and enters ``examples``. ``unlinked_examples`` names the pairs
    without their link only, under either map (2026-11-30 review)."""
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
    assert sorted(empty["examples"]) == ["u-m -> T1059", "u-m -> T1566"], "the restricted link, misread as white"
    assert empty["unlinked_examples"] == ["u-m -> T1059"]
    real = run(query, link_tlp.otx_technique_check_params(link_tlp.load_link_levels(run)))[0]
    assert (real["pairs_without_link"], real["links_missing_a_stating_record"]) == (1, 0)
    assert real["examples"] == real["unlinked_examples"] == ["u-m -> T1059"]


def test_18c_judges_a_link_that_carries_claim_levels_only(client, raw_driver, monkeypatch):
    """18c's judged set holds a link with ``claim_tlps`` and no other list (build spec L2 18c): a green claim's link
    carries ``green`` and a white galaxy claim's link no ``tlp``; both are judged and pass. The rows come from the
    sync's own row builder and writer."""
    import run_misp_to_neo4j

    green = run_misp_to_neo4j._curated_claim_rows(
        [{"p": "uses_technique", "o": "T1059", "src": "coreideas", "id": "c-1"}],
        "ThreatActor",
        {"name": "itactor"},
        "coreideas",
        "41",
        tlp="green",
    )
    white = run_misp_to_neo4j._curated_claim_rows(
        [{"p": "implements_technique", "o": "T1566", "src": "misp_galaxy", "id": "g-1"}],
        "Malware",
        {"name": "itmalware"},
        "coreideas",
        "42",
        tlp="white",
    )
    assert client.create_misp_relationships_batch(green + white, link_levels={}).failed == 0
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
    """18c's judged set holds a link whose only level is an ``attribute_tlp`` above white (build spec L2 18c): steps
    5 and 6 write the ATT&CK links of a green ``mitre_attck`` edge at green, with no restricted entry, no claim and no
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
    statement's ``joined`` names W, which states the pair, so 18c counts no unjoined link and expects W's white; the
    old condition (a cited ref of the map) left ``joined`` empty, counted the link unjoined and expected amber."""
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
    assert ok is True, detail
    assert (detail["judged_links"], detail["defects"], detail["unjoined"]) == (1, 0, 0)


def test_the_upsert_keeps_the_parts_that_are_neither_otx_nor_attack(client, raw_driver, monkeypatch):
    """Build spec L2-4 and O-15: steps 5b and 6b replace the link's OTX part only. A partner's open tag row (no ref,
    so only its feed in ``sources`` and its level in ``attribute_tlp``) and an amber curated claim stay as stored, with
    their events, beside a white and an amber stating report; the label the tag row gave stays (mode ``create``). The
    rows come from the sync's writer. A second build changes nothing."""
    monkeypatch.setenv(SHARE, "1")
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    tag = {
        "rel_type": "IMPLEMENTS_TECHNIQUE",
        "from_type": "Malware",
        "from_key": {"name": "itmalware"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1566"},
        "confidence": 0.5,
        "match_type": "misp_attribute_tag",
        "source": "misp",
        "source_refs": [],
        "misp_event_id": "61",
        "tlp": "white",
        "kind": link_tlp.row_kind("misp", []),
    }
    claim = dict(_claim_row("amber"), rel_type="IMPLEMENTS_TECHNIQUE", from_type="Malware")
    claim.update(from_key={"name": "itmalware"}, to_key={"mitre_id": "T1566"})
    assert client.create_misp_relationships_batch([tag, claim], link_levels={}).failed == 0
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"], r["restricted_refs"], r["attribute_tlp"]) == (
        ["misp"],
        [],
        ["amber|coreideas:claim-1"],
        "white",
    )
    _state(raw_driver, W, "T1566", cited=["T1001"])
    _state(raw_driver, A, "T1566", cited=["T1002"])
    _build(monkeypatch, steps=MALWARE_STEPS)
    r = _one(raw_driver, MAL_TECH, name="itmalware", tid="T1566")
    assert (r["sources"], r["source_refs"]) == (["alienvault_otx", "misp"], [W])
    assert r["restricted_refs"] == sorted([f"amber|{A}", "amber|coreideas:claim-1"])
    assert (r["claim_tlps"], r["attribute_tlp"], r.get("tlp")) == (["amber|coreideas:claim-1"], "white", None)
    assert sorted(r["misp_event_ids"]) == sorted(["61", EVENT[W]])
    assert sorted(r["restricted_event_ids"]) == sorted(["41", EVENT[A]])
    assert (r["match_type"], r["confidence_score"]) == ("misp_attribute_tag", 0.5)
    _assert_checks_pass(raw_driver, judged=("19a", "19b", "18c"))
    before = _technique_links(raw_driver)
    _build(monkeypatch, steps=MALWARE_STEPS)
    after = _technique_links(raw_driver)
    assert {k: {p: v for p, v in d.items() if p != "updated_at"} for k, d in after.items()} == {
        k: {p: v for p, v in d.items() if p != "updated_at"} for k, d in before.items()
    }


def test_an_attack_link_stays_open_when_its_report_turns_amber(client, raw_driver, monkeypatch):
    """L1's accepted in-between state (the level rule sees ATT&CK only through ``attribute_tlp``, L1 deviation 41)
    ends for steps 5, 5b, 6 and 6b: steps 5 and 6 write ``attribute_tlp``, so when the white report that also states
    an ATT&CK link turns amber, the settler and the next build move its ref to ``restricted_refs`` and the link stays
    open (``mitre_explicit``, no ``tlp``), for both kinds."""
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
