"""The OTX node lists on a real Neo4j (2026-11-30, build spec L4: L4-T4 to L4-T10, L4-T2 on a graph, and the cases
the completeness pass of 2026-12-01 added: every level that is not open, a node no report names any more, the actor
export of ``scripts/build_canonical_threat_actors.py``), and one strict xfail outside the node lists: step 2d does not yet
remove an attribution the sync wrote from an amber pulse that names two actors.

Step 1c of ``build_relationships`` sets a Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` from the
report links, on every node it judges, covered by the report layer or not (none while the OTX feed has no report
node): the open ``alienvault_otx`` reports with an
EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR`` to the node (open by the levels map), their stated technique ids (a
link's ``cited_ids``, else its technique's id; plus the ``technique_ids`` no link reaches), tactic and invalid ids left
out. The sync no longer writes either list. ``REPORT_ACTORS_QUERY`` reads the report layer at every level and the pulses
on the actors' OTX ``SOURCED_FROM`` edges.

Each test runs ``build_relationships()`` itself, against this database, with only the statements it names sent
(``_build``); the levels map is the build's own read. The report nodes are written by the sync's node writer
(``merge_reports_batch``) from real white and green records and from the derived amber records
(``tests/fixtures/link_tlp_amber_2026_11_29.json``: real records rebuilt at amber with neutral text, writer commit
``13ec0ee``); L4-T4 and L4-T8 run real records through the report link writer (``report_links.plan_links``,
``Neo4jClient.write_report_links``), with records rebuilt from real ones (a new record id, neutral text) where one
malware must be named by several reports. Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from link_tlp_fixtures import link_report, node_row, real_record, write_report_nodes  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_otx_technique_links_neo4j import (  # noqa: E402  (the fixtures and helpers of the technique-link tests)
    A2,
    W2,
    W3,
    W4,
    A,
    G,
    R,
    S,
    W,
    _reports,
    client,
    raw_driver,
)

import build_relationships as br  # noqa: E402
import canonical_threat_actors as cta  # noqa: E402
import link_records  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

__all__ = ["client", "raw_driver"]  # the imported fixtures

NODE_LIST_STEPS = tuple(br._NODE_LIST_STEP.values())
# 2026-12-19 (S2c, build spec S2-9): step 2d is the link compiler's K5, K6 and K7 (``_compile_kinds_step``), in place of
# the same-pulse statements; ``_build`` runs it when *steps* holds this name.
STEP_2D = ("link compiler: K5-K7",)


_VFB: Dict[str, Any] = {}


def acceptance_script() -> Any:
    """The acceptance script ``scripts/verify_fresh_baseline.py`` as a module (loaded once)."""
    if "module" not in _VFB:
        spec = importlib.util.spec_from_file_location(
            "verify_fresh_baseline_l4", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _VFB["module"] = module
    return _VFB["module"]


def _pid(ref: str) -> str:
    return ref.split(":", 1)[1]


# --------------------------------------------------------------------------- helpers


def _run(raw_driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _node(raw_driver, label: str, name: str, **props: Any) -> None:
    """An EdgeGuard node of *label* (the sync's marker and level), as the sync leaves it."""
    _run(
        raw_driver,
        f"MERGE (n:{label}:{LABEL} {{name: $name}}) SET n.uuid = $uuid, n.edgeguard_managed = true, n.tlp = 'white' "
        "SET n += $props",
        name=name,
        uuid=compute_node_uuid(label, {"name": name}),
        props=props,
    )


def _techniques(raw_driver, ids: Sequence[str]) -> None:
    for tid in ids:
        _run(
            raw_driver,
            f"MERGE (t:Technique:{LABEL} {{mitre_id: $tid}}) SET t.uuid = coalesce(t.uuid, $u), t.tlp = 'white'",
            tid=tid,
            u=compute_node_uuid("Technique", {"mitre_id": tid}),
        )


def _otx_edge(raw_driver, label: str, name: str, refs: Sequence[str]) -> None:
    """The node's ``alienvault_otx`` ``SOURCED_FROM`` edge, citing *refs* (the pulses MISP stored it from)."""
    _run(
        raw_driver,
        f"MATCH (x:{label}:{LABEL} {{name: $name}}) MATCH (s:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
        "MERGE (x)-[e:SOURCED_FROM]->(s) SET e.source_refs = $refs, e.misp_event_ids = ['31'], e.tlp = 'white', "
        "e.edgeguard_managed = true",
        name=name,
        refs=list(refs),
    )


def _pair_indicator(raw_driver, value: str, pairs: Sequence[str], ref: str) -> None:
    """An indicator whose OTX record (pulse *ref*) carries the malware-actor *pairs* (``pp``), as the sync writes it
    since S1b; step 2d (K5) reads the pairs there (2026-12-19, S2c)."""
    entry = link_records.record_entry({"a": "31/1", "e": "31", "l": "white", "r": [ref], "pp": list(pairs)})
    _run(
        raw_driver,
        f"MATCH (s:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
        f"CREATE (i:Indicator:{LABEL} {{indicator_type: 'domain', value: $v, uuid: 'u-' + $v, edgeguard_managed: true, "
        "tlp: 'white'}) "
        "CREATE (i)-[:SOURCED_FROM {record_tlps: [$entry], source_refs: [$ref], misp_event_ids: ['31'], tlp: 'white', "
        "edgeguard_managed: true}]->(s)",
        v=value,
        entry=entry,
        ref=ref,
    )


def _names(raw_driver, ref: str, label: str, name: str) -> None:
    """The report *ref* names the node (its EdgeGuard ``REPORTS_MALWARE`` / ``REPORTS_ACTOR``)."""
    rel = "REPORTS_ACTOR" if label == "ThreatActor" else "REPORTS_MALWARE"
    link_report(raw_driver, ref, rel, f"(x:{label}:{LABEL} {{name: $name}})", name=name)


def _states(raw_driver, ref: str, tid: str, cited: Optional[List[str]] = None) -> None:
    """The report *ref* states the technique *tid* (its EdgeGuard ``REPORTS_TECHNIQUE``, with *cited* ids)."""
    _run(
        raw_driver,
        f"MATCH (rp {{record_ref: $ref}}) MATCH (t:Technique:{LABEL} {{mitre_id: $tid}}) "
        "MERGE (rp)-[e:REPORTS_TECHNIQUE]->(t) SET e.edgeguard_managed = true, e.source_refs = [$ref], "
        "e.cited_ids = $cited",
        ref=ref,
        tid=tid,
        cited=cited,
    )


def _done(raw_driver, refs: Sequence[str], pending: bool = False) -> None:
    """The report link writer has written (or, *pending*, not yet written) the links of *refs*."""
    _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL}) WHERE rp.record_ref IN $refs SET rp.links_pending = $pending",
        refs=list(refs),
        pending=pending,
    )


def _lists(raw_driver, label: str, name: str) -> Tuple[Any, Any, Any]:
    (row,) = _run(
        raw_driver,
        f"MATCH (n:{label}:{LABEL} {{name: $name}}) RETURN n.pulse_ids AS p, n.reported_techniques AS t, "
        "n.last_updated AS u",
        name=name,
    )
    return row["p"], row["t"], row["u"]


def _build(monkeypatch, steps: Sequence[str] = NODE_LIST_STEPS, ok: bool = True) -> List[str]:
    """Run ``build_relationships()`` against this database with only *steps* sent; returns the steps that ran. Step
    1c's counts run as they are (reads); step 2d, the link compiler's kinds, runs when *steps* holds ``STEP_2D``."""
    real = br._safe_run_batched
    real_compile = br._compile_kinds_step
    ran: List[str] = []

    def batched(client, label, outer, inner, stats, key, *args, **kwargs):
        if label not in steps:
            stats[key] = 0
            return True
        ran.append(label)
        return real(client, label, outer, inner, stats, key, *args, **kwargs)

    def compile_kinds(client, link_levels, stats):
        if STEP_2D[0] not in steps:
            return 0
        ran.append(STEP_2D[0])
        return real_compile(client, link_levels, stats)

    from test_otx_technique_links_neo4j import _client

    with monkeypatch.context() as m:
        m.setattr(br, "_safe_run_batched", batched)
        m.setattr(br, "_compile_kinds_step", compile_kinds)
        m.setattr(br, "Neo4jClient", _client)
        m.setattr(br, "query_pause", lambda: None)
        assert br.build_relationships() is ok
    return ran


def _rebuilt(record: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    """*record* rebuilt with ``report_records.build_record`` with *fields* replaced (the writer's own normalisation):
    a derived record with neutral text."""
    import report_records as rr

    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(
        {"title": "Derived record (neutral text)", "description": "A real record rebuilt for a test.", **fields}
    )
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _link_records(client, raw_driver, records: Sequence[Tuple[Dict[str, Any], str, int]]) -> List[Any]:
    """Write the report nodes of *records* and their links with the sync's writers (``merge_reports_batch``,
    ``report_links.plan_links`` with the pinned revoked-id map, ``write_report_links``); the targets must exist."""
    import report_links as rl
    from attack_revoked import load_revoked_ids

    keys = sorted(
        {
            rl.name_key(name)
            for rec, _e, _t in records
            for name in rl.report_actor_names(rec.get("adversary"), rec.get("malware_families"), None).kept
            if rl.name_key(name)
        }
    )
    ctx = rl.build_link_context(reference=None, revoked=load_revoked_ids(), actor_rows=[{"name": k} for k in keys])
    write_report_nodes(client, raw_driver, "ThreatReport", [node_row(r, e, t) for r, e, t in records], LABEL)
    plans = [rl.plan_links(rec, ctx, misp_event_ids=[ev]) for rec, ev, _t in records]
    result = client.write_report_links(plans)
    assert not result.failed, result.failed
    return plans


def _technique_targets(plans) -> List[str]:
    return sorted({row["mitre_id"] for plan in plans for row in plan.types["REPORTS_TECHNIQUE"].rows})


def _check_19c(raw_driver, monkeypatch) -> Dict[str, Dict[str, Any]]:
    """Check 19c and its warning as the acceptance script runs them (``_otx_node_list_checks``: step 1c's count
    statement per label), on this database with its own levels map. Returns the two checks by name."""
    import link_tlp

    vfb = acceptance_script()

    def run(statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return _run(raw_driver, statement, **dict(params or {}))

    levels = link_tlp.load_link_levels(run)
    rep = vfb.Report()
    with monkeypatch.context() as m:
        m.setattr(vfb, "_one", lambda statement, params=None: (run(statement, params) or [{}])[0])
        vfb._otx_node_list_checks(rep, levels)
    return {c["check"]: c for c in rep.checks}


# --------------------------------------------------------------------------- L4-T4


def test_open_reports_give_the_lists_and_an_amber_report_adds_nothing(client, raw_driver, monkeypatch, caplog):
    """L4-T4: a white, a green and an amber report name one malware and one actor (real records through the report
    link writer; the green and amber ones rebuilt from real records with new ids and neutral text). ``pulse_ids``
    are the white and green ids; ``reported_techniques`` their stated ids: a revoked id the link translated keeps its
    spelling, an id no Technique node stands for stays, tactic ids leave; the amber report adds nothing."""
    white, white_ev, white_ts = real_record("alienvault_otx_otx_tactic_ids")  # T1102, T1552.005, TA0009, TA0010
    revoked, revoked_ev, revoked_ts = real_record("alienvault_otx_otx_cve_revoked_technique")
    green = _rebuilt(
        revoked,
        record_id="0d0e0d0e0d0e0d0e0d0e4c01",
        tlp="green",
        malware_families=white["malware_families"],
        adversary=white["adversary"],
        attack_ids=["T1562.001", "T1059", "TA0001", "not-an-id"],
    )
    amber = _rebuilt(
        white,
        record_id="0d0e0d0e0d0e0d0e0d0e4c02",
        tlp="amber",
        attack_ids=["T1003", "T1102"],
    )
    malware, actor = white["malware_families"][0].lower(), white["adversary"].lower()
    _node(raw_driver, "Malware", malware)
    _node(raw_driver, "ThreatActor", actor)
    # T1552.005 has no node; T1685 is the successor of the revoked T1562.001
    _techniques(raw_driver, ["T1102", "T1685", "T1059", "T1003"])
    for label, name in (("Malware", malware), ("ThreatActor", actor)):
        _otx_edge(raw_driver, label, name, [white["record_ref"]])  # MISP stored the node from the white pulse only
    records = [(white, white_ev, white_ts), (green, revoked_ev, revoked_ts), (amber, white_ev, white_ts)]
    _link_records(client, raw_driver, records)
    # a partner's Malware node (no marker) the white report links: never written
    _run(raw_driver, f"CREATE (:Malware:{LABEL} {{name: 'partner-node', uuid: 'u-partner'}})")
    _names(raw_driver, white["record_ref"], "Malware", "partner-node")
    # a partner's report edge (no marker) from another open report, and a report node of another feed: neither counts
    _reports(client, raw_driver, [W2])
    _done(raw_driver, [W2])
    _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (m:Malware:{LABEL} {{name: $m}}) "
        "CREATE (rp)-[:REPORTS_MALWARE {source_refs: [$ref]}]->(m)",
        ref=W2,
        m=malware,
    )
    _run(
        raw_driver,
        f"CREATE (:ThreatReport:{LABEL} {{record_ref: 'cisa_ics:ICSA-00-000-00', tlp: 'white', links_pending: false, "
        "edgeguard_managed: true})",
    )
    link_report(
        raw_driver, "cisa_ics:ICSA-00-000-00", "REPORTS_MALWARE", f"(x:Malware:{LABEL} {{name: $m}})", m=malware
    )
    (amber_node,) = _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}})-[:REPORTS_TECHNIQUE]->(t) "
        "RETURN rp.tlp AS tlp, collect(t.mitre_id) AS t",
        ref=amber["record_ref"],
    )
    assert amber_node["tlp"] == "amber" and sorted(amber_node["t"]) == ["T1003", "T1102"]
    (green_node,) = _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) RETURN rp.cited_tactic_ids AS ta, rp.links_pending AS p",
        ref=green["record_ref"],
    )
    assert green_node == {"ta": ["TA0001"], "p": False}, "the report node keeps its tactic ids"
    caplog.clear()  # the report writers log record refs (allowed); the build's own lines are judged
    with caplog.at_level(logging.INFO):
        ran = _build(monkeypatch)
    assert ran == list(NODE_LIST_STEPS)
    expected_pulses = sorted([_pid(white["record_ref"]), _pid(green["record_ref"])])
    expected_techniques = ["T1059", "T1102", "T1552.005", "T1562.001"]
    for label, name in (("Malware", malware), ("ThreatActor", actor)):
        pulses, techniques, updated = _lists(raw_driver, label, name)
        assert pulses == expected_pulses, label
        assert techniques == expected_techniques, label
        assert updated is not None
    assert _lists(raw_driver, "Malware", "partner-node")[:2] == (None, None)
    assert "[OTX-NODE-LISTS] Malware: 1 node(s) judged; 1 take new lists from the report links; 0 held" in caplog.text
    assert _pid(amber["record_ref"]) not in caplog.text


# --------------------------------------------------------------------------- L4-T5


def test_a_later_amber_pulse_changes_no_list(client, raw_driver, monkeypatch):
    """L4-T5: a white malware stored first, then named by an amber pulse (MISP kept the stored copy, so the node stays
    white): its lists stay as they were, and the node is not written again, though another node of the label takes
    new lists in the same run. A partner's technique edge (no marker) of the open report states nothing."""
    _reports(client, raw_driver, [W, A, W3])
    _done(raw_driver, [W, A, W3])
    _node(raw_driver, "Malware", "itm-l4")
    _node(raw_driver, "Malware", "itm-l4b")
    _techniques(raw_driver, ["T1566", "T1059", "T1218"])
    _otx_edge(raw_driver, "Malware", "itm-l4", [W])
    _names(raw_driver, W, "Malware", "itm-l4")
    _states(raw_driver, W, "T1566")
    _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (t:Technique:{LABEL} {{mitre_id: 'T1218'}}) "
        "CREATE (rp)-[:REPORTS_TECHNIQUE {source_refs: [$ref]}]->(t)",
        ref=W,
    )
    # the report's ids no link reaches: one technique id (kept), a tactic id and a value that is no id (left out)
    _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) SET rp.technique_ids = ['T1566', 'TA0011', 'T1027', 'x1']",
        ref=W,
    )
    _build(monkeypatch)
    first = _lists(raw_driver, "Malware", "itm-l4")
    assert first[:2] == ([_pid(W)], ["T1027", "T1566"])
    _names(raw_driver, A, "Malware", "itm-l4")
    _states(raw_driver, A, "T1059", cited=["T1086"])
    _names(raw_driver, W3, "Malware", "itm-l4b")  # another node takes new lists in the same run
    _build(monkeypatch)
    assert _lists(raw_driver, "Malware", "itm-l4") == first, "same lists, and last_updated not moved"
    assert _lists(raw_driver, "Malware", "itm-l4b")[0] == [_pid(W3)]


# --------------------------------------------------------------------------- L4-T6


@pytest.mark.parametrize("cause", ["no_report_node", "links_pending", "report_does_not_link"])
def test_an_uncovered_node_takes_its_lists_from_the_report_links_and_is_counted(
    client, raw_driver, monkeypatch, caplog, cause
):
    """L4-T6, as changed by the review of 2026-11-30 (findings 3 and 4): a node with a pulse on its OTX edge whose
    report is missing, pending or does not link it is held (counted), and its lists follow the report links like a
    covered node's: its stored lists (here a pulse and a technique no report states) go. 19c judges it."""
    _reports(client, raw_driver, [W, W2])
    _done(raw_driver, [W, W2])
    _techniques(raw_driver, ["T1566"])
    _states(raw_driver, W, "T1566")
    stale = {"pulse_ids": ["stale-pulse"], "reported_techniques": ["T9999"]}
    for label, held, covered in (("Malware", "held-m", "covered-m"), ("ThreatActor", "held-a", "covered-a")):
        _node(raw_driver, label, held, **stale)
        _node(raw_driver, label, covered, **stale)
        for name in (held, covered):
            _names(raw_driver, W, label, name)
        _otx_edge(raw_driver, label, covered, [W])
        if cause == "no_report_node":
            _otx_edge(raw_driver, label, held, [W, "alienvault_otx:ffffffffffffffffffff0001"])
        elif cause == "links_pending":
            _otx_edge(raw_driver, label, held, [W, W2])
            _names(raw_driver, W2, label, held)
            _done(raw_driver, [W2], pending=True)
        else:
            _otx_edge(raw_driver, label, held, [W, W2])  # W2 exists, links nothing of the node
    # the held node's reports: W (white, links it); with links pending, W2 (white, its last links name the node)
    expected_held = ([_pid(W), _pid(W2)] if cause == "links_pending" else [_pid(W)], ["T1566"])
    with caplog.at_level(logging.INFO):
        _build(monkeypatch)
    for label, held, covered in (("Malware", "held-m", "covered-m"), ("ThreatActor", "held-a", "covered-a")):
        assert _lists(raw_driver, label, held)[:2] == (sorted(expected_held[0]), expected_held[1]), (label, cause)
        assert _lists(raw_driver, label, covered)[:2] == ([_pid(W)], ["T1566"]), (label, cause)
        line = f"[OTX-NODE-LISTS] {label}: 2 node(s) judged; 2 take new lists from the report links; 1 held"
        assert line in caplog.text, (label, cause)
        assert held not in caplog.text, "counts only, never names"
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING and "[OTX-NODE-LISTS]" in r.getMessage()]
    # L4-T3 on a graph: 19c judges every node and passes; its warning check counts the held ones, by uuid
    checks = _check_19c(raw_driver, monkeypatch)
    main, warning = checks["otx_node_report_lists"], checks["otx_node_lists_on_held_nodes"]
    assert main["ok"] is True and main["detail"]["judged_nodes"] == 4 and main["detail"]["defects"] == 0
    assert warning["ok"] is None and warning["mandatory"] is False
    held_uuids = sorted(compute_node_uuid(label, {"name": name}) for label, name in (("Malware", "held-m"),
                                                                                    ("ThreatActor", "held-a")))  # fmt: skip
    assert warning["detail"]["nodes_held"] == 2 and "would_differ" not in warning["detail"]
    assert sorted(warning["detail"]["examples"]) == held_uuids
    assert "stale-pulse" not in json.dumps(checks, default=str), "uuids and counts only"


def test_report_actors_query_reads_the_report_layer_and_the_actors_edges(client, raw_driver):
    """L4-T2 on a graph: a report that links two actors at any level is a pulse naming several actors (an amber one
    too); so is a pulse on two actors' OTX ``SOURCED_FROM`` edges whose record has no report node (review finding 5);
    a stored ``pulse_ids`` is not read (step 1c writes it from the open reports the first part reads)."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    for name in ("act-1", "act-2"):
        _node(raw_driver, "ThreatActor", name)
        _names(raw_driver, A, "ThreatActor", name)  # the amber report names both
    _names(raw_driver, W, "ThreatActor", "act-1")  # the white report names one
    _run(  # and a partner's edge (no marker) from it to a second actor counts for nothing
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}), (a:ThreatActor:{LABEL} {{name: 'act-2'}}) "
        "CREATE (rp)-[:REPORTS_ACTOR {source_refs: [$ref]}]->(a)",
        ref=W,
    )
    for name in ("held-1", "held-2"):  # uncovered: a pulse on the edge without a report node, no list
        _node(raw_driver, "ThreatActor", name)
        _otx_edge(raw_driver, "ThreatActor", name, ["alienvault_otx:p-held"])
    for name in ("cov-1", "cov-2"):  # no OTX edge, with a list a pre-L4 sync could have left: not read
        _node(raw_driver, "ThreatActor", name, pulse_ids=["p-cov"])
    (row,) = _run(raw_driver, cta.REPORT_ACTORS_QUERY)
    reports = {r["pid"]: sorted(r["names"]) for r in row["reports"]}
    assert reports == {_pid(A): ["act-1", "act-2"], "p-held": ["held-1", "held-2"]}
    assert row["pulses"] == 3, "W, A and p-held"


# --------------------------------------------------------------------------- L4-T7


def test_1c_runs_before_2d_and_an_amber_pulse_naming_two_actors_only_removes(client, raw_driver, monkeypatch, caplog):
    """L4-T7: step 1c runs before 2d, and 2d's ``_shared`` reads the recomputed lists: a pair without a pulse id whose
    stored lists (a pre-L4 sync's) share only an amber pulse that names two actors is linked once the lists name the
    open report both ends share. ``REPORT_ACTORS_QUERY`` returns that amber pulse; 2d removes the attribution resting
    on it alone; only counts are logged."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    _node(raw_driver, "Malware", "kazuar", pulse_ids=[_pid(A)])
    _node(raw_driver, "Malware", "pterolnk")
    _node(raw_driver, "ThreatActor", "turla", pulse_ids=[_pid(A)])
    _node(raw_driver, "ThreatActor", "gamaredon group")
    _names(raw_driver, W, "Malware", "kazuar")
    _names(raw_driver, W, "ThreatActor", "turla")
    _names(raw_driver, A, "ThreatActor", "turla")
    _names(raw_driver, A, "ThreatActor", "gamaredon group")
    _otx_edge(raw_driver, "Malware", "kazuar", [W])
    _otx_edge(raw_driver, "ThreatActor", "turla", [W])
    _pair_indicator(raw_driver, "l4.it.example", ["kazuar::turla"], W)
    # An attribution an earlier run of step 2d wrote from A. Step 2d's removal reads a link's pulses in
    # ``source_refs`` (``canonical_threat_actors.attribution_reports_cypher``), so the link names A there.
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL} {{name: 'pterolnk'}}), (a:ThreatActor:{LABEL} {{name: 'gamaredon group'}}) "
        "CREATE (m)-[:ATTRIBUTED_TO {match_type: 'otx_pulse', confidence_score: 0.6, edgeguard_managed: true, "
        "sources: ['alienvault_otx'], source_refs: [$ref], misp_event_ids: ['506'], "
        "src_uuid: m.uuid, trg_uuid: a.uuid}]->(a)",
        ref=A,
    )
    reference = cta.load_canonical_reference()
    assert len(cta.actor_identities(["turla", "gamaredon group"], reference)) == 2
    caplog.clear()  # the report writers log record refs (allowed); the build's own lines are judged
    with caplog.at_level(logging.INFO):
        ran = _build(monkeypatch, NODE_LIST_STEPS + STEP_2D)
    assert ran[:2] == list(NODE_LIST_STEPS) and ran[2] == STEP_2D[0], ran
    text = caplog.text
    assert text.index("[OTX-NODE-LISTS] ThreatActor:") < text.index("[LINK] 2d/20")
    assert _lists(raw_driver, "Malware", "kazuar")[0] == [_pid(W)]
    assert _lists(raw_driver, "ThreatActor", "turla")[0] == [_pid(W)], "the amber pulse left the list"
    assert _lists(raw_driver, "ThreatActor", "gamaredon group")[0] is None
    links = _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL})-[r:ATTRIBUTED_TO]->(a:ThreatActor:{LABEL}) "
        "RETURN m.name AS m, a.name AS a, r.source_refs AS refs, r.sources AS sources",
    )
    assert links == [{"m": "kazuar", "a": "turla", "refs": [W], "sources": ["alienvault_otx"]}]
    assert "[LINK-COMPILE] ATTRIBUTED_TO: 1 pulse(s) name several actors" in text
    assert _pid(A) not in text, "the amber pulse's id is never logged"


def _require(condition: bool, reason: str) -> None:
    """A precondition of a strict xfail test: ``pytest.fail`` is no ``AssertionError``, so a broken precondition fails
    the test instead of counting as the expected failure."""
    if not condition:
        pytest.fail(reason)


def test_2d_removes_a_sync_attribution_resting_only_on_an_amber_pulse_naming_two_actors(
    client, raw_driver, monkeypatch, caplog
):
    """The link in the shape the sync wrote before S2c (``create_misp_relationships_batch``: the amber pulse A went to
    ``restricted_refs``). A named one actor when the sync wrote the link and names two now. ``REPORT_ACTORS_QUERY``
    returns A, so step 2d removes the attribution resting on A alone. 2026-12-19 (S2c): step 2d is K5's compile,
    which removes an own link without an input, so the strict xfail of step 2d's removal (it read ``source_refs``
    only) is gone; the sync writes no such link any more, so the fixture writes it in the old shape."""
    _reports(client, raw_driver, [W, A])
    _done(raw_driver, [W, A])
    _node(raw_driver, "Malware", "pterolnk")
    for name in ("turla", "gamaredon group"):
        _node(raw_driver, "ThreatActor", name)
        _names(raw_driver, A, "ThreatActor", name)
    row = {
        "rel_type": "ATTRIBUTED_TO",
        "from_type": "Malware",
        "from_key": {"name": "pterolnk"},
        "to_type": "ThreatActor",
        "to_key": {"name": "gamaredon group"},
        "confidence": 0.6,
        "match_type": "otx_pulse",
        "source": "alienvault_otx",
        "source_refs": [A],
        "misp_event_id": "506",
        "tlp": "amber",
    }
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL} {{name: 'pterolnk'}}), (a:ThreatActor:{LABEL} {{name: 'gamaredon group'}}) "
        "CREATE (m)-[:ATTRIBUTED_TO {match_type: $mt, confidence_score: $c, edgeguard_managed: true, "
        "sources: [$src], source_refs: [], restricted_refs: [$restricted], misp_event_ids: [$e], tlp: $tlp, "
        "src_uuid: m.uuid, trg_uuid: a.uuid}]->(a)",
        mt=row["match_type"],
        c=row["confidence"],
        src=row["source"],
        restricted=f"amber|{A}",
        e=row["misp_event_id"],
        tlp=row["tlp"],
    )
    pattern = f"MATCH (m:Malware:{LABEL})-[r:ATTRIBUTED_TO]->(a:ThreatActor:{LABEL}) "
    shape = _run(
        raw_driver,
        pattern + "RETURN r.source_refs AS refs, r.restricted_refs AS restricted, r.match_type AS mt, r.tlp AS tlp",
    )
    _require(
        shape == [{"refs": [], "restricted": [f"amber|{A}"], "mt": "otx_pulse", "tlp": "amber"}],
        f"the sync's shape: A in restricted_refs only ({shape})",
    )
    (actors,) = _run(raw_driver, cta.REPORT_ACTORS_QUERY)
    named = {r["pid"]: sorted(r["names"]) for r in actors["reports"]}
    _require(named == {_pid(A): ["gamaredon group", "turla"]}, f"REPORT_ACTORS_QUERY returns A: {named}")
    caplog.clear()
    with caplog.at_level(logging.INFO):
        try:
            _build(monkeypatch, NODE_LIST_STEPS + STEP_2D)
        except AssertionError as e:
            pytest.fail(f"the build failed: {e}")
    _require(
        "[LINK-COMPILE] ATTRIBUTED_TO: 1 pulse(s) name several actors" in caplog.text,
        "step 2d read A as naming several actors",
    )
    left = _run(raw_driver, pattern + "RETURN m.name AS m, a.name AS a")
    assert left == [], "the attribution resting on the amber pulse alone is removed"


# --------------------------------------------------------------------------- L4-T8


def test_a_later_pulse_misp_skipped_reaches_the_lists(client, raw_driver, monkeypatch):
    """L4-T8 (the trial-2 drift): MISP stores the malware from a first pulse; a later pulse names it too, but MISP
    skips that pulse's malware attribute (it holds the value). The sync writes the node from the stored attribute
    (no list any more); the report phase writes both reports and their links; after the build the node's lists
    include the later pulse."""
    from collectors.misp_writer import MISPWriter
    from run_misp_to_neo4j import MISPToNeo4jSync

    first, first_ev, first_ts = real_record("alienvault_otx_otx_cve_revoked_technique")  # Stanley
    other, other_ev, other_ts = real_record("alienvault_otx_otx_actor_malware_energy")
    later = _rebuilt(
        other,
        record_id="0d0e0d0e0d0e0d0e0d0e4c08",
        malware_families=first["malware_families"],
        adversary=None,
        attack_ids=["T1059", "T1566"],
    )
    name = first["malware_families"][0]
    _run(raw_driver, f"CREATE (:Malware:{LABEL} {{name: $n}})", n=name.lower())
    item = {
        "type": "malware",
        "name": name,
        "family": name,
        "malware_types": ["unknown"],
        "description": "",
        "zone": ["global"],
        "tag": "alienvault_otx",
        "source": ["alienvault_otx"],
        "reported_techniques": list(first["attack_ids"]),
        "pulse_id": _pid(first["record_ref"]),
        "tlp": "white",
    }
    attr = MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False).create_malware_attribute(item)
    attr["uuid"] = "10000000-0000-4000-8000-00000000a408"
    assert '"rt"' in attr["comment"], "MISP keeps the pulse's techniques"
    event = {"id": first_ev, "info": "EdgeGuard-alienvault_otx-2026-11-30", "date": "2026-11-30", "Tag": []}
    parsed, _rels = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attr, event)
    assert parsed is not None and "reported_techniques" not in parsed
    assert client.merge_malware(parsed, source_id="alienvault_otx") is True
    (node,) = _run(
        raw_driver,
        f"MATCH (n:Malware:{LABEL} {{name: $n}})-[e:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
        "RETURN n.pulse_ids AS p, n.reported_techniques AS t, e.source_refs AS refs, n.edgeguard_enriched AS eg",
        n=name.lower(),
    )
    # a node the sync merged into (here a node it did not create: ``edgeguard_enriched``) and wrote no list on
    assert node == {"p": None, "t": None, "refs": [first["record_ref"]], "eg": True}, "the sync writes no list"
    records = [(first, first_ev, first_ts), (later, other_ev, other_ts)]
    # the targets the link writer matches: every technique the two records state
    import report_links as rl
    from attack_revoked import load_revoked_ids

    ctx = rl.build_link_context(reference=None, revoked=load_revoked_ids())
    _techniques(raw_driver, _technique_targets([rl.plan_links(r, ctx, misp_event_ids=[e]) for r, e, _t in records]))
    _link_records(client, raw_driver, records)
    _build(monkeypatch)
    pulses, techniques, _u = _lists(raw_driver, "Malware", name.lower())
    assert pulses == sorted([_pid(first["record_ref"]), _pid(later["record_ref"])])
    assert techniques == sorted(set(first["attack_ids"]) | {"T1059", "T1566"})


# --------------------------------------------------------------------------- L4-T9


def test_an_alias_merge_of_open_lists_stays_open_and_the_next_build_equals_the_recompute(
    client, raw_driver, monkeypatch, tmp_path
):
    """L4-T9: the actor alias merge combines two nodes' open-only lists (``combine``): the union stays open-only; the
    next build writes the recompute (sorted) from the report links the merge moved."""
    import enrichment_jobs

    reference = {
        "schema_version": 1,
        "version": "2026.10.15",
        "actors": [
            {"name": "clop", "key": "clop", "mitre_attack": None, "origins": [], "records": [], "synonyms": ["cl0p"]}
        ],
        "ambiguous": [],
    }
    path = tmp_path / "canonical_threat_actors.json"
    path.write_text(json.dumps(reference), encoding="utf-8")
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(path))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    _reports(client, raw_driver, [W, W3, A2])
    _done(raw_driver, [W, W3, A2])
    _techniques(raw_driver, ["T1566", "T1059", "T1003"])
    for name, refs in (("clop", [W]), ("cl0p", [W3, A2])):
        _node(raw_driver, "ThreatActor", name, source=["alienvault_otx"], zone=["global"])
        _otx_edge(raw_driver, "ThreatActor", name, refs)
        for ref in refs:
            _names(raw_driver, ref, "ThreatActor", name)
    _states(raw_driver, W, "T1566")
    _states(raw_driver, W3, "T1059")
    _states(raw_driver, A2, "T1003")
    _build(monkeypatch)
    assert _lists(raw_driver, "ThreatActor", "clop")[:2] == ([_pid(W)], ["T1566"])
    assert _lists(raw_driver, "ThreatActor", "cl0p")[:2] == ([_pid(W3)], ["T1059"]), "the amber A2 adds nothing"
    # 2026-12-19 (S2c): the merge job compiles the link compiler's kinds after the merge, which needs a Neo4jClient
    res = enrichment_jobs.merge_alias_duplicate_actors(client)
    assert res["merged"] == 1 and res["errors"] == 0 and res["link_compile_failed"] == 0
    pulses, techniques, _u = _lists(raw_driver, "ThreatActor", "clop")
    assert sorted(pulses) == sorted([_pid(W), _pid(W3)]) and sorted(techniques) == ["T1059", "T1566"]
    assert _pid(A2) not in pulses and "T1003" not in techniques, "the union of open-only lists stays open-only"
    # 19c judges the merged node's ids, not their order: no failure between the merge and the next build
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is True and main["detail"]["defects"] == 0, main
    _build(monkeypatch)
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is True and main["detail"]["order_only"] == 0 and main["detail"]["judged_nodes"] == 1, main
    assert _lists(raw_driver, "ThreatActor", "clop")[:2] == (sorted([_pid(W), _pid(W3)]), ["T1059", "T1566"])
    (moved,) = _run(
        raw_driver,
        f"MATCH (:ThreatReport)-[r:REPORTS_ACTOR]->(a:ThreatActor:{LABEL} {{name: 'clop'}}) RETURN count(r) AS c",
    )
    assert moved["c"] == 3, "the merge moved the duplicate's report links (A2's too)"
    assert not _run(raw_driver, f"MATCH (a:ThreatActor:{LABEL} {{name: 'cl0p'}}) RETURN a")


# --------------------------------------------------------------------------- the list helpers on Neo4j


def test_the_lists_are_sorted_distinct_capped_and_null_when_empty(raw_driver):
    """``link_tlp``'s list expressions on Neo4j: sorted distinct ids, at most 512, null for no id."""
    import random

    import link_tlp

    ids = [f"T{n:04d}" for n in range(1000, 1600)]  # 600 ids
    shuffled = ids + ids[:50]
    random.Random(7).shuffle(shuffled)
    per = [{"links": [{"id": "T0999", "cited": []}], "ids": shuffled}]
    reports = [{"record_ref": f"alienvault_otx:{x}"} for x in reversed(ids)]
    (row,) = _run(
        raw_driver,
        f"RETURN {link_tlp.otx_node_reported_techniques('$per')} AS t, {link_tlp.otx_node_pulse_ids('$reports')} AS p, "
        f"{link_tlp.otx_node_reported_techniques('$none')} AS t0, {link_tlp.otx_node_pulse_ids('$none')} AS p0",
        per=per,
        reports=reports,
        none=[],
    )
    assert row["t"] == sorted(set(ids) | {"T0999"})[:512]
    assert row["p"] == ids[:512]
    assert row["t0"] is None and row["p0"] is None


# --------------------------------------------------------------------------- L4-T10


def _amber_graph(client, raw_driver) -> None:
    """One graph for every caller: white W and W3, amber A (a derived amber record, its title neutral). W names the
    malware ``e2e-m`` and the actor ``e2e-a1`` and states T1566; A names ``e2e-m``, ``e2e-a1`` and ``e2e-a2`` (an
    amber pulse that names two actors) and states T1059 alone; W3 names ``e2e-a3`` and states T1218. The three nodes A
    names hold the lists a sync before 2026-11-30 could leave: A's pulse id (and T1059 on the malware); ``e2e-a3`` holds
    its pulse and a tactic id. An indicator carries the pair ``e2e-m::e2e-a1`` without a pulse id (written before
    2026-10)."""
    _reports(client, raw_driver, [W, W3, A])
    _done(raw_driver, [W, W3, A])
    _techniques(raw_driver, ["T1566", "T1059", "T1218"])
    _node(raw_driver, "Malware", "e2e-m", pulse_ids=[_pid(A)], reported_techniques=["T1059"])
    _node(raw_driver, "ThreatActor", "e2e-a1", pulse_ids=[_pid(A)])
    _node(raw_driver, "ThreatActor", "e2e-a2", pulse_ids=[_pid(A)])
    # a stored list whose pulses are right and whose techniques hold a tactic id (the sync's lists before 2026-11-30)
    _node(raw_driver, "ThreatActor", "e2e-a3", pulse_ids=[_pid(W3)], reported_techniques=["TA0001", "T1218"])
    _otx_edge(raw_driver, "Malware", "e2e-m", [W])
    _otx_edge(raw_driver, "ThreatActor", "e2e-a1", [W])
    _otx_edge(raw_driver, "ThreatActor", "e2e-a3", [W3])
    for label, name in (("Malware", "e2e-m"), ("ThreatActor", "e2e-a1")):
        _names(raw_driver, W, label, name)
        _names(raw_driver, A, label, name)
    _names(raw_driver, A, "ThreatActor", "e2e-a2")
    _names(raw_driver, W3, "ThreatActor", "e2e-a3")
    _states(raw_driver, W, "T1566")
    _states(raw_driver, A, "T1059")
    _states(raw_driver, W3, "T1218")
    _pair_indicator(raw_driver, "l4t10.it.example", ["e2e-m::e2e-a1"], W)


def _amber_in_node_lists(raw_driver) -> int:
    (row,) = _run(
        raw_driver,
        "MATCH (n) WHERE (n:Malware OR n:ThreatActor) AND ("
        "$pid IN coalesce(n.pulse_ids, []) OR 'T1059' IN coalesce(n.reported_techniques, [])) RETURN count(n) AS c",
        pid=_pid(A),
    )
    return row["c"]


def _amber_in_open_lists(raw_driver) -> int:
    """Links other than a report's own that name A in ``source_refs`` (a report link names its own record there)."""
    (row,) = _run(
        raw_driver,
        "MATCH (s)-[r]->() WHERE NOT s:ThreatReport AND $ref IN coalesce(r.source_refs, []) RETURN count(r) AS c",
        ref=A,
    )
    return row["c"]


def _caller_1c(client, raw_driver, monkeypatch, caplog) -> None:
    _build(monkeypatch)
    assert _lists(raw_driver, "Malware", "e2e-m")[:2] == ([_pid(W)], ["T1566"])
    assert _lists(raw_driver, "ThreatActor", "e2e-a1")[:2] == ([_pid(W)], ["T1566"])
    assert _lists(raw_driver, "ThreatActor", "e2e-a2")[:2] == (None, None), "named by the amber report alone"
    assert _lists(raw_driver, "ThreatActor", "e2e-a3")[:2] == ([_pid(W3)], ["T1218"])


def _caller_2d_shared(client, raw_driver, monkeypatch, caplog) -> None:
    """2d's ``_shared`` reads the recomputed lists: the two ends of the pair without a pulse id share the open W (the
    stored lists shared only A, a pulse naming several actors, so the pair was skipped before)."""
    ran = _build(monkeypatch, NODE_LIST_STEPS + STEP_2D)
    assert ran[: len(NODE_LIST_STEPS)] == list(NODE_LIST_STEPS) and STEP_2D[0] in ran
    links = _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL})-[r:ATTRIBUTED_TO]->(a:ThreatActor:{LABEL}) "
        "RETURN m.name AS m, a.name AS a, r.source_refs AS refs, r.restricted_refs AS restricted",
    )
    # ``refs`` and ``restricted`` both: K5 (step 2d since S2c) writes both lists, and A is in neither.
    assert links == [{"m": "e2e-m", "a": "e2e-a1", "refs": [W], "restricted": None}]


def _caller_report_actors_query(client, raw_driver, monkeypatch, caplog) -> None:
    """``REPORT_ACTORS_QUERY`` reads the report layer at every level: A names two actors; the build logs its count
    only, and no node list takes A."""
    (row,) = _run(raw_driver, cta.REPORT_ACTORS_QUERY)
    assert {r["pid"]: sorted(r["names"]) for r in row["reports"]} == {_pid(A): ["e2e-a1", "e2e-a2"]}
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        _build(monkeypatch, NODE_LIST_STEPS + STEP_2D)
    ours = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("neo4j"))
    assert "[LINK-COMPILE] ATTRIBUTED_TO: 1 pulse(s) name several actors" in ours
    assert _pid(A) not in ours, "the build's own lines (DEBUG included) log the count only"


def _caller_19c(client, raw_driver, monkeypatch, caplog) -> None:
    """19c fails while a covered node's list names the amber pulse (the stored lists of a sync before 2026-11-30), by
    node uuid only; step 1c then gives the open lists."""
    checks = _check_19c(raw_driver, monkeypatch)
    main = checks["otx_node_report_lists"]
    assert main["ok"] is False and main["mandatory"] is True
    # e2e-a2 has no technique either way; e2e-a3's pulses are right and its techniques hold a tactic id
    assert (main["detail"]["pulse_ids_differ"], main["detail"]["reported_techniques_differ"]) == (3, 3)
    assert main["detail"]["defects"] == 4 and main["detail"]["judged_nodes"] == 4
    names = (("Malware", "e2e-m"), ("ThreatActor", "e2e-a1"), ("ThreatActor", "e2e-a2"), ("ThreatActor", "e2e-a3"))
    assert sorted(main["detail"]["examples"]) == sorted(compute_node_uuid(lb, {"name": n}) for lb, n in names)
    assert _pid(A) not in json.dumps(checks, default=str), "node uuids and counts only"
    _build(monkeypatch)


L4_T10_CALLERS = {
    "1c": _caller_1c,
    "2d_shared": _caller_2d_shared,
    "report_actors_query": _caller_report_actors_query,
    "19c": _caller_19c,
}


@pytest.mark.parametrize("caller", sorted(L4_T10_CALLERS))
def test_every_caller_keeps_the_amber_pulse_out_of_the_node_lists(client, raw_driver, monkeypatch, caplog, caller):
    """L4-T10: every caller of the coverage fragment and the node lists (step 1c, step 2d's ``_shared``,
    ``REPORT_ACTORS_QUERY``, check 19c) runs on a graph where an amber report names the nodes. Afterwards no node list
    names the amber pulse or a technique only it states, no link but its report's own names it in ``source_refs``,
    and check 19c passes on every node (all covered), with nothing held."""
    _amber_graph(client, raw_driver)
    assert _amber_in_node_lists(raw_driver) == 3, "the fixture starts with the amber pulse on three nodes"
    L4_T10_CALLERS[caller](client, raw_driver, monkeypatch, caplog)
    assert _amber_in_node_lists(raw_driver) == 0
    assert _amber_in_open_lists(raw_driver) == 0
    checks = _check_19c(raw_driver, monkeypatch)
    main, warning = checks["otx_node_report_lists"], checks["otx_node_lists_on_held_nodes"]
    assert main["ok"] is True and main["detail"]["judged_nodes"] == 4 and main["detail"]["defects"] == 0, main
    assert main["detail"]["order_only"] == 0
    assert warning["ok"] is None and warning["detail"]["nodes_held"] == 0


# --------------------------------------------------------------------------- review findings (2026-11-30)

# Step 5b with its removal: the build steps that narrow a malware's OTX technique link to its stating reports.
STEP_5B = ("Malware → Technique (reported)",) + tuple(br._REMOVAL_LABELS["Malware"])


def _delete_record(client, ref: str) -> None:
    """The record *ref* is deleted in MISP: the sync's reconcile deletes its report node (``delete_report_nodes``,
    every link with it); the node's ``SOURCED_FROM`` keeps the ref."""
    result = client.delete_report_nodes("ThreatReport", [ref], "row_deleted", event_id="31")
    assert result.ok and list(result.deleted) == [ref], result


def test_19c_passes_right_after_a_build_that_narrows_a_link_away_from_a_deleted_record(client, raw_driver, monkeypatch):
    """Review finding 1: the coverage of a node includes the OTX refs its technique links cite, and steps 5b and 6b
    of the same build change those refs. W stored the malware in MISP (its OTX edge cites W only); W2, a later pulse
    MISP skipped, reaches it through its report links. Both state T1059. W2's record is then deleted. In the next
    build step 1c runs while the link still cites W2 (no report node: the node is held), and 5b then narrows the link
    to W. Step 1c writes the lists whatever the coverage, so check 19c passes right after that build."""
    _reports(client, raw_driver, [W, W2])
    _done(raw_driver, [W, W2])
    _techniques(raw_driver, ["T1059"])
    _node(raw_driver, "Malware", "m-del")
    _otx_edge(raw_driver, "Malware", "m-del", [W])
    for ref in (W, W2):
        _names(raw_driver, ref, "Malware", "m-del")
        _states(raw_driver, ref, "T1059")
    link = (
        f"MATCH (:Malware:{LABEL} {{name: 'm-del'}})-[r:IMPLEMENTS_TECHNIQUE]->(:Technique:{LABEL} {{mitre_id: 'T1059'}}) "
        "RETURN r.source_refs AS refs, r.restricted_refs AS restricted"
    )
    steps = NODE_LIST_STEPS + STEP_5B
    _build(monkeypatch, steps)
    assert _lists(raw_driver, "Malware", "m-del")[:2] == (sorted([_pid(W), _pid(W2)]), ["T1059"])
    assert _run(raw_driver, link) == [{"refs": sorted([W, W2]), "restricted": None}]
    assert _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]["ok"] is True
    _delete_record(client, W2)
    from test_otx_technique_links_neo4j import _settle

    _settle(client)  # the same sync's settler: the deleted record counts as amber
    assert _run(raw_driver, link) == [{"refs": [W], "restricted": [f"amber|{W2}"]}]
    _build(monkeypatch, steps)
    assert _run(raw_driver, link) == [{"refs": [W], "restricted": None}], "5b narrowed the link to its stating report"
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is True and main["detail"]["defects"] == 0 and main["detail"]["judged_nodes"] == 1, main
    assert _lists(raw_driver, "Malware", "m-del")[:2] == ([_pid(W)], ["T1059"]), "no deleted (amber) pulse listed"


HELD_CAUSES = ("record_deleted", "revised_then_amber", "relink_pending_amber")


@pytest.mark.parametrize("cause", HELD_CAUSES)
def test_a_held_node_names_no_pulse_that_is_not_open(client, raw_driver, monkeypatch, cause):
    """Review findings 3 and 4 (build spec L4-1, O-22: a white node never names an amber pulse or its techniques). A
    node is held when a pulse on its OTX edge has no written report that links it. Its lists still follow the report
    links: a record deleted in MISP (missing counts as amber), a pulse revised away from the node and another one
    turned amber, or a pulse re-written amber whose relink is pending leave the lists, and a new open pulse joins them.
    The lists equal those of a fresh build of the same graph, and 19c judges the held node."""
    _reports(client, raw_driver, [W, W2, W3])
    _done(raw_driver, [W, W2, W3])
    _techniques(raw_driver, ["T1566", "T1059", "T1218"])
    _states(raw_driver, W, "T1566")
    _states(raw_driver, W2, "T1059")
    _states(raw_driver, W3, "T1218")
    nodes = (("Malware", "held-m"), ("ThreatActor", "held-a"))
    for label, name in nodes:
        _node(raw_driver, label, name)
        _otx_edge(raw_driver, label, name, [W, W2])
        _names(raw_driver, W, label, name)
        _names(raw_driver, W2, label, name)
    _build(monkeypatch)
    for label, name in nodes:
        assert _lists(raw_driver, label, name)[:2] == (sorted([_pid(W), _pid(W2)]), ["T1059", "T1566"]), label
    if cause == "record_deleted":
        _delete_record(client, W2)
        expected = ([_pid(W)], ["T1566"])
    elif cause == "revised_then_amber":
        # a revision of W2 drops the nodes (the report link writer's token delete removes its report links) ...
        _run(
            raw_driver,
            f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}})-[e:REPORTS_MALWARE|REPORTS_ACTOR]->() DELETE e",
            ref=W2,
        )
        # ... later W turns amber (the sync's node writer re-stamps it), and a white W3 names the nodes too
        _reports(client, raw_driver, [W], tlp={W: "amber"})
        for label, name in nodes:
            _names(raw_driver, W3, label, name)
        expected = ([_pid(W3)], ["T1218"])
    else:
        _reports(client, raw_driver, [W2], tlp={W2: "amber"})  # the node writer re-writes it; its relink is pending
        expected = ([_pid(W)], ["T1566"])
    uuids = sorted(compute_node_uuid(label, {"name": name}) for label, name in nodes)
    # before the build 19c judges the held nodes and finds their stale lists
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is False and main["detail"]["defects"] == 2 and sorted(main["detail"]["examples"]) == uuids
    _build(monkeypatch)
    for label, name in nodes:
        assert _lists(raw_driver, label, name)[:2] == expected, (label, cause)
    checks = _check_19c(raw_driver, monkeypatch)
    main, warning = checks["otx_node_report_lists"], checks["otx_node_lists_on_held_nodes"]
    assert main["ok"] is True and main["detail"]["judged_nodes"] == 2 and main["detail"]["defects"] == 0, main
    assert warning["ok"] is None and warning["mandatory"] is False, warning
    assert warning["detail"]["nodes_held"] == 2 and sorted(warning["detail"]["examples"]) == uuids, warning
    # the same graph built fresh (no stored list) gives the same lists
    _run(raw_driver, f"MATCH (n:{LABEL}) WHERE n:Malware OR n:ThreatActor REMOVE n.pulse_ids, n.reported_techniques")
    _build(monkeypatch)
    for label, name in nodes:
        assert _lists(raw_driver, label, name)[:2] == expected, (label, cause, "fresh")


def test_a_pulse_without_its_report_that_names_two_actors_attributes_nothing(client, raw_driver, monkeypatch):
    """Review finding 5 (build spec L4-3 (b)): on a graph the sync wrote after L4 no node holds a list step 1c did not
    write, so ``REPORT_ACTORS_QUERY`` reads the pulses of the actors' OTX ``SOURCED_FROM`` edges (where the sync records
    them) beside the report links. A pulse P whose record has no report node named two actors (MISP stored both from
    it), and an indicator carries the pair ``rv-fam::rv-x::P``: P names several actors, so step 2d links nothing."""
    p = W2  # no report node for it; OTX has report nodes (W)
    _reports(client, raw_driver, [W])
    _done(raw_driver, [W])
    _node(raw_driver, "Malware", "rv-fam")
    for name in ("rv-x", "rv-y"):
        _node(raw_driver, "ThreatActor", name)
    for label, name in (("Malware", "rv-fam"), ("ThreatActor", "rv-x"), ("ThreatActor", "rv-y")):
        _otx_edge(raw_driver, label, name, [p])
    _pair_indicator(raw_driver, "rv5.it.example", [f"rv-fam::rv-x::{_pid(p)}"], p)
    (row,) = _run(raw_driver, cta.REPORT_ACTORS_QUERY)
    assert {r["pid"]: sorted(r["names"]) for r in row["reports"]} == {_pid(p): ["rv-x", "rv-y"]}
    _build(monkeypatch, NODE_LIST_STEPS + STEP_2D)
    assert _run(raw_driver, f"MATCH (:Malware:{LABEL})-[r:ATTRIBUTED_TO]->() RETURN count(r) AS c") == [{"c": 0}]


# --------------------------------------------------------------------------- fix review: no OTX report node (O-7)

KEPT_NODES = (("Malware", "kept-m"), ("ThreatActor", "kept-a"))


@pytest.mark.parametrize("case", ["kept_graph", "report_nodes_deleted"])
def test_no_list_changes_while_the_otx_feed_has_no_report_node(client, raw_driver, monkeypatch, caplog, case):
    """Fix review, finding 2 (build spec 0.1, O-7, M5.1): while the OTX feed has no report node, its refs keep their
    write level and a missing report node means no deleted record. Step 1c then writes no list. A kept graph whose
    sync wrote both lists before the report layer existed, and a graph whose OTX report nodes were all deleted after a
    first build, keep both lists; a WARNING names each node by uuid, 19c judges none (informational) and its warning
    check warns. Once an OTX report node exists again, the next build takes the lists from the report links."""
    _techniques(raw_driver, ["T1566", "T1059"])
    lists = (sorted([_pid(W), _pid(W2)]), ["T1059", "T1566"])
    if case == "kept_graph":
        for label, name in KEPT_NODES:
            _node(raw_driver, label, name, pulse_ids=lists[0], reported_techniques=lists[1])
            _otx_edge(raw_driver, label, name, [W, W2])
    else:
        _reports(client, raw_driver, [W, W2])
        _done(raw_driver, [W, W2])
        _states(raw_driver, W, "T1566")
        _states(raw_driver, W2, "T1059")
        for label, name in KEPT_NODES:
            _node(raw_driver, label, name)
            _otx_edge(raw_driver, label, name, [W, W2])
            _names(raw_driver, W, label, name)
            _names(raw_driver, W2, label, name)
        _build(monkeypatch)
        for ref in (W, W2):
            _delete_record(client, ref)
    assert _run(raw_driver, "MATCH (r:ThreatReport) RETURN count(r) AS c") == [{"c": 0}]
    before = {name: _lists(raw_driver, label, name) for label, name in KEPT_NODES}
    assert all(value[:2] == lists for value in before.values()), before
    caplog.clear()
    with caplog.at_level(logging.INFO):
        ran = _build(monkeypatch)
    assert ran == [], "no list is written"
    for label, name in KEPT_NODES:
        assert _lists(raw_driver, label, name) == before[name], (label, case, "the lists and last_updated stay")
        uuid = compute_node_uuid(label, {"name": name})
        line = f"[OTX-NODE-LISTS] {label}: 1 node(s) keep their lists: the OTX feed has no report node: {uuid}"
        assert [r.levelno for r in caplog.records if r.getMessage() == line] == [logging.WARNING], (label, case)
    assert "node(s) judged" not in caplog.text
    checks = _check_19c(raw_driver, monkeypatch)
    main, warning = checks["otx_node_report_lists"], checks["otx_node_lists_on_held_nodes"]
    assert main["ok"] is None and main["detail"]["judged_nodes"] == 0 and main["detail"]["defects"] == 0, main
    assert warning["ok"] is False and warning["mandatory"] is False and warning["detail"]["lists_kept"] == 2, warning
    uuids = sorted(compute_node_uuid(label, {"name": name}) for label, name in KEPT_NODES)
    assert sorted(warning["detail"]["kept_examples"]) == uuids
    # an OTX report node again: W3 names both nodes, and the next build takes the lists from the report links
    _reports(client, raw_driver, [W3])
    _done(raw_driver, [W3])
    _states(raw_driver, W3, "T1566")
    for label, name in KEPT_NODES:
        _names(raw_driver, W3, label, name)
    assert _build(monkeypatch) == list(NODE_LIST_STEPS)
    for label, name in KEPT_NODES:
        assert _lists(raw_driver, label, name)[:2] == ([_pid(W3)], ["T1566"]), (label, case)
    checks = _check_19c(raw_driver, monkeypatch)
    assert checks["otx_node_report_lists"]["ok"] is True and checks["otx_node_lists_on_held_nodes"]["ok"] is None


# --------------------------------------------------------------------------- completeness (2026-12-01)

# Each report, the level the test gives its node (None: its record's own level; "": no level at all) and the
# technique it alone states; whether it is open. Open: green, clear and white. Not open: amber+strict, red, amber, a
# report without a level and one of a level the model does not know (both count as amber, build spec 0.1 and 0.2).
LEVEL_CASES = (
    (G, None, "T1566", True),
    (W4, "clear", "T1059", True),
    (W, None, "T1218", True),
    (S, None, "T1003", False),
    (R, None, "T1105", False),
    (W3, "", "T1027", False),
    (W2, "tlp:purple", "T1082", False),
    (A, None, "T1071", False),
)


def test_no_report_that_is_not_open_reaches_a_node_list(client, raw_driver, monkeypatch):
    """L4-1 over every level (build spec 0.2): a node's lists take the open reports only, by the levels map the build
    reads. A green, a clear and a white report add their pulse and the technique each alone states; an amber+strict,
    a red and an amber report, a report without a level and one of a level the model does not know add nothing.
    Check 19c then passes on both nodes."""
    refs = [ref for ref, _tlp, _tid, _open in LEVEL_CASES]
    _reports(client, raw_driver, refs)
    _done(raw_driver, refs)
    _techniques(raw_driver, [tid for _ref, _tlp, tid, _open in LEVEL_CASES])
    for ref, tlp, tid, _open in LEVEL_CASES:
        node = f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}}) "
        if tlp == "":
            _run(raw_driver, node + "REMOVE rp.tlp", ref=ref)
        elif tlp is not None:
            _run(raw_driver, node + "SET rp.tlp = $tlp", ref=ref, tlp=tlp)
        _states(raw_driver, ref, tid)
    levels = {
        r["ref"]: r["tlp"]
        for r in _run(raw_driver, "MATCH (rp:ThreatReport) RETURN rp.record_ref AS ref, rp.tlp AS tlp")
    }
    assert [levels[ref] for ref in (G, W, S, R, A)] == ["green", "white", "amber+strict", "red", "amber"]
    nodes = (("Malware", "lv-m"), ("ThreatActor", "lv-a"))
    for label, name in nodes:
        _node(raw_driver, label, name)
        _otx_edge(raw_driver, label, name, refs)  # MISP stored the node from every pulse, at any level
        for ref in refs:
            _names(raw_driver, ref, label, name)
    _build(monkeypatch)
    opened = [(ref, tid) for ref, _tlp, tid, is_open in LEVEL_CASES if is_open]
    expected = (sorted(_pid(ref) for ref, _tid in opened), sorted(tid for _ref, tid in opened))
    for label, name in nodes:
        assert _lists(raw_driver, label, name)[:2] == expected, label
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is True and main["detail"]["judged_nodes"] == 2 and main["detail"]["defects"] == 0, main


def test_a_node_no_report_names_any_more_loses_its_lists(client, raw_driver, monkeypatch):
    """L4-1 ("null when there are none") for a node that only its stored lists bring to step 1c and to 19c
    (``link_tlp.otx_node_list_candidate``): MISP stored the malware and the actor from another source (no OTX edge),
    and a later pulse W3 named them through the report layer only. A revision of W3 then drops both (the report link
    writer's token delete removes its report links). Check 19c fails on both nodes, by uuid; the next build sets both
    lists to none and writes the node (``last_updated``); 19c then passes on the node a report still names."""
    _reports(client, raw_driver, [W, W3])
    _done(raw_driver, [W, W3])
    _techniques(raw_driver, ["T1566", "T1218"])
    _states(raw_driver, W, "T1566")
    _states(raw_driver, W3, "T1218")
    gone = (("Malware", "rv-only-m"), ("ThreatActor", "rv-only-a"))
    for label, name in gone:
        _node(raw_driver, label, name)
        _names(raw_driver, W3, label, name)
    _node(raw_driver, "Malware", "rv-cov-m")
    _otx_edge(raw_driver, "Malware", "rv-cov-m", [W])
    _names(raw_driver, W, "Malware", "rv-cov-m")
    _build(monkeypatch)
    first = {name: _lists(raw_driver, label, name) for label, name in gone}
    for label, name in gone:
        assert first[name][:2] == ([_pid(W3)], ["T1218"]), label
    _run(
        raw_driver,
        f"MATCH (rp:ThreatReport:{LABEL} {{record_ref: $ref}})-[e:REPORTS_MALWARE|REPORTS_ACTOR]->() DELETE e",
        ref=W3,
    )
    uuids = sorted(compute_node_uuid(label, {"name": name}) for label, name in gone)
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is False and main["detail"]["judged_nodes"] == 3 and main["detail"]["defects"] == 2, main
    assert sorted(main["detail"]["examples"]) == uuids
    _build(monkeypatch)
    for label, name in gone:
        pulses, techniques, updated = _lists(raw_driver, label, name)
        assert (pulses, techniques) == (None, None), label
        assert updated != first[name][2], (label, "the node is written when its lists change")
    assert _lists(raw_driver, "Malware", "rv-cov-m")[:2] == ([_pid(W)], ["T1566"])
    main = _check_19c(raw_driver, monkeypatch)["otx_node_report_lists"]
    assert main["ok"] is True and main["detail"]["judged_nodes"] == 1 and main["detail"]["defects"] == 0, main


SCRIPT = TESTS.parent / "scripts" / "build_canonical_threat_actors.py"


def _script_constant(path: Path, name: str) -> str:
    """The string constant *name* of the script *path*, read without running the script."""
    import ast

    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {path}")


def test_the_actor_export_counts_the_open_pulses_only(client, raw_driver, monkeypatch):
    """L4-4: the actor export of ``scripts/build_canonical_threat_actors.py`` (``--export-graph-actors``) counts an
    actor's open pulses, its ``pulse_ids``, which step 1c writes from the open report links. MISP stored the actor
    from a white and two amber pulses (its OTX edge cites all three); a white, a green and the two amber reports name
    it. The export's ``pulses`` is 2: the white and the green pulse."""
    export = _script_constant(SCRIPT, "_EXPORT_CYPHER")
    refs = [W, G, A, A2]
    _reports(client, raw_driver, refs)
    _done(raw_driver, refs)
    _node(raw_driver, "ThreatActor", "exp-a")
    _otx_edge(raw_driver, "ThreatActor", "exp-a", [W, A, A2])
    for ref in refs:
        _names(raw_driver, ref, "ThreatActor", "exp-a")
    _build(monkeypatch)
    assert _lists(raw_driver, "ThreatActor", "exp-a")[0] == sorted([_pid(W), _pid(G)])
    (row,) = [r for r in _run(raw_driver, export, mitre_source="mitre_attck") if r["name"] == "exp-a"]
    assert row["pulses"] == 2
