"""The link pass of the MISP -> Neo4j sync's report phase (2026-11-28; build spec PR5-7, §3.1, §3.7; tests T5-17,
T5-18, the upgrade path).

After the node writes, the phase links every record it accepted and every record due for re-linking that no event of
the run held (read again from MISP): per link type it rebuilds what is due (``report_links.link_rebuild``: every type
on a full sync, of a new node or of a node whose links are pending; else the types whose ``link_versions`` entry
changed, and those with unresolved members once the node's retry time is reached), through one
``Neo4jClient.write_report_links`` call, then runs the capped join outside a rebuild. These tests run the phase over
the test MISP's answers of 2026-11-27 (``tests/report_sync_doubles``: views of events 201, CISA ICS, and 302, OTX) and
the in-memory graph of ``report_sync_doubles.ReportGraph``, whose link write validates, links and stamps the link
state the way the real client does (the real statements run in ``tests/test_report_link_pass_neo4j.py``).
"""

from __future__ import annotations

import copy
import dataclasses
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j, pymisp) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportGraph, ReportMisp, Response, index_row, view_event  # noqa: E402

import neo4j_client as nc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402
from node_identity import canonicalize_merge_key  # noqa: E402

pytestmark = pytest.mark.report_fetch

OTX_EVENT, ICS_EVENT = "302", "201"
TR, VA = rn.THREAT_REPORT, rn.VULNERABILITY_ADVISORY
RI, RC, RM, RA, RT, RS = (
    rl.REPORTS_INDICATOR,
    rl.REPORTS_CVE,
    rl.REPORTS_MALWARE,
    rl.REPORTS_ACTOR,
    rl.REPORTS_TECHNIQUE,
    rl.STATES_TARGETED_SECTOR,
)
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX", "EDGEGUARD_MAX_EVENT_ATTRIBUTES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    yield
    rm.INDEX_FETCH_STATE["truncated"] = False


def _events(*numbers: int) -> Dict[str, Dict[str, Any]]:
    return {str(n): view_event(n) for n in numbers}


def _syncer(misp: ReportMisp, graph: ReportGraph) -> rm.MISPToNeo4jSync:
    sync = rm.MISPToNeo4jSync(neo4j_client=graph)
    sync.misp_url = MISP_URL
    sync.session = misp
    sync.written = []
    sync.sync_to_neo4j = lambda items: (sync.written.extend(items), (len(items), 0, []))[1]
    sync._write_cross_item_relationships = lambda rels: 0
    sync._create_relationships = lambda rels, source: 0
    sync._count_relationship_writes = lambda written: None
    return sync


def _phase(listed: Dict[str, Dict[str, Any]], graph: ReportGraph, mode: str, *, misp=None) -> rm.MISPToNeo4jSync:
    """One report phase over the events *listed* (their reports in the inbox) against *graph*; *misp* answers the
    re-link reads (default: the listed events only)."""
    sync = _syncer(misp or ReportMisp(listed), graph)
    for event_id, event in listed.items():
        sync._collect_event_reports(event_id, event["info"], copy.deepcopy(event), None)
    sync._run_report_phase(mode)
    return sync


def _refs(rows) -> List[str]:
    return sorted(rr.record_from_content(r["content"])["record_ref"] for r in rows)


OTX_REFS = _refs(view_event(302)["EventReport"])
ICS_REFS = _refs(view_event(201)["EventReport"])
OTX_UUIDS = {rr.record_from_content(r["content"])["record_ref"]: r["uuid"] for r in view_event(302)["EventReport"]}


def _linked_graph() -> ReportGraph:
    """A graph as a full sync of events 201 and 302 left it (no target exists: every member unresolved)."""
    graph = ReportGraph()
    sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_errors"] == 0
    return graph


def _written_plans(graph: ReportGraph, call: int = -1) -> Dict[str, Tuple[str, ...]]:
    """record_ref -> the link types one write_report_links call rebuilt."""
    _plans, rebuild = graph.link_writes[call]
    return dict(rebuild)


def _due_now(graph: ReportGraph, ref: str) -> None:
    """The node's retry time has passed (the backoff ran out)."""
    graph.nodes[ref]["links_retry_after"] = datetime.now(timezone.utc) - timedelta(minutes=1)


# --------------------------------------------------------------------------- the selection rules (PR5-7 items 1, 2)


def _plan(record_ref: str = OTX_REFS[1]) -> rl.ReportLinkPlan:
    row = next(r for r in view_event(302)["EventReport"] if _refs([r]) == [record_ref])
    record = rr.record_from_content(row["content"])
    ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
    return rl.plan_links(record, ctx, misp_event_ids=["302"])


def _state(plan: rl.ReportLinkPlan, **fields: Any) -> Dict[str, Any]:
    """The stored state of a node the plan was written for (nothing unresolved), with *fields* changed."""
    state: Dict[str, Any] = {
        "label": plan.label,
        "link_versions": plan.link_versions,
        "link_rules": plan.link_rules,
        "links_pending": False,
        "unresolved_total": 0,
        "links_retry_after": None,
    }
    state.update(fields)
    return state


class TestLinkRebuild:
    def test_every_type_on_a_full_sync_of_a_new_node_or_of_pending_links(self):
        plan = _plan()
        every = tuple(plan.types)
        assert every == rl.THREAT_REPORT_LINK_TYPES
        assert rl.link_rebuild(plan, _state(plan), full=True, pending=False, now=NOW) == every
        assert rl.link_rebuild(plan, None, full=False, pending=False, now=NOW) == every
        assert rl.link_rebuild(plan, _state(plan), full=False, pending=True, now=NOW) == every

    def test_nothing_when_versions_rules_and_retry_state_are_unchanged(self):
        plan = _plan()
        assert rl.link_rebuild(plan, _state(plan), full=False, pending=False, now=NOW) is None

    def test_only_the_type_whose_version_changed(self):
        plan = _plan()
        stored = [v if not v.startswith(f"{RC}:") else f"{RC}:0000000000000000" for v in plan.link_versions]
        state = _state(plan, link_versions=stored)
        assert rl.link_rebuild(plan, state, full=False, pending=False, now=NOW) == (RC,)
        # an entry that is not "TYPE:version", or a type missing from the list, is due too
        state = _state(plan, link_versions=[v for v in plan.link_versions if not v.startswith(f"{RS}:")] + ["junk"])
        assert rl.link_rebuild(plan, state, full=False, pending=False, now=NOW) == (RS,)

    def test_unresolved_types_once_the_retry_time_is_reached_and_not_before(self):
        plan = _plan()
        state = _state(plan, unresolved_total=3, unresolved_malware=1, unresolved_actors=2, unresolved_cves=0)
        later = NOW + timedelta(days=2)
        assert rl.link_rebuild(plan, {**state, "links_retry_after": later}, full=False, pending=False, now=NOW) is None
        earlier = NOW - timedelta(seconds=1)
        due = rl.link_rebuild(plan, {**state, "links_retry_after": earlier}, full=False, pending=False, now=NOW)
        assert due == (RM, RA), "only the types with unresolved members"
        # a retry time without a time zone is read as UTC; one that is no datetime counts as due
        naive = earlier.replace(tzinfo=None)
        assert rl.link_rebuild(plan, {**state, "links_retry_after": naive}, full=False, pending=False, now=NOW) == due
        assert rl.link_rebuild(plan, {**state, "links_retry_after": "x"}, full=False, pending=False, now=NOW) == due

    def test_an_advisory_never_linked_rebuilds_both_types_and_is_then_done(self):
        """2026-11-28 (build spec PR6b-5): an advisory node a node write left (no link rules, no link versions, as a
        graph linked before advisory links holds them) rebuilds ADVISES_ON_CVE and STATES_DEPLOYMENT_SECTOR."""
        record = rr.record_from_content(view_event(201)["EventReport"][0]["content"])
        ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
        plan = rl.plan_links(record, ctx, misp_event_ids=["201"])
        assert plan.label == VA and tuple(plan.types) == rl.VULNERABILITY_ADVISORY_LINK_TYPES
        written_by_report_nodes = _state(plan, link_rules=None, link_versions=None)
        assert rl.link_rebuild(plan, written_by_report_nodes, full=False, pending=False, now=NOW) == tuple(plan.types)
        assert rl.link_rebuild(plan, _state(plan), full=False, pending=False, now=NOW) is None, "stamped: done"
        assert rl.relink_due(
            {"label": VA, "link_rules": "", "links_pending": False, "unresolved_total": 0},
            {VA: plan.link_rules},
            NOW,
        ), "a node linked before advisory links (link_rules '') is due for the re-link pass"

    def test_a_label_without_link_types_is_due_once_for_its_link_state(self):
        record = rr.record_from_content(view_event(201)["EventReport"][0]["content"])
        ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
        plan = dataclasses.replace(rl.plan_links(record, ctx, misp_event_ids=["201"]), types={}, link_rules="")
        written_by_report_nodes = _state(plan, link_rules=None, link_versions=None)
        assert rl.link_rebuild(plan, written_by_report_nodes, full=False, pending=False, now=NOW) == ()
        assert rl.link_rebuild(plan, _state(plan, link_versions=None), full=False, pending=False, now=NOW) is None

    def test_rules_that_differ_while_every_version_matches_rebuild_every_type(self):
        """Review fix 2026-11-28: ``()`` names a record the writer leaves out, so a ThreatReport whose stored
        ``link_rules`` differ from the plan's while every ``link_versions`` entry is the plan's (a link state the
        writer never leaves, e.g. edited by hand) rebuilds every type: its link state is written again and it is not
        due every run."""
        plan = _plan()
        state = _state(plan, link_rules=None)
        assert rl.link_rebuild(plan, state, full=False, pending=False, now=NOW) == rl.THREAT_REPORT_LINK_TYPES
        assert rl.link_rebuild(plan, _state(plan, link_rules="other"), full=False, pending=False, now=NOW) == tuple(
            plan.types
        )
        # end to end: the stand-in writer gets the record with every type and its link state is repaired
        graph = _linked_graph()
        ref = OTX_REFS[1]
        graph.nodes[ref].pop("link_rules", None)
        _phase(_events(302), graph, "incremental")
        assert _written_plans(graph)[ref] == rl.THREAT_REPORT_LINK_TYPES
        (written,) = [p for p in graph.link_writes[-1][0] if p.record_ref == ref]
        assert graph.nodes[ref]["link_rules"] == written.link_rules and written.link_rules

    def test_retry_due(self):
        assert rl.retry_due({"unresolved_total": 0, "links_retry_after": None}, NOW) is False
        assert rl.retry_due({"unresolved_total": 2, "links_retry_after": NOW}, NOW) is True
        assert rl.retry_due({"unresolved_total": 2, "links_retry_after": NOW + timedelta(seconds=1)}, NOW) is False
        assert rl.retry_due({"unresolved_total": 2, "links_retry_after": None}, NOW) is True
        assert rl.retry_due({"unresolved_total": True, "links_retry_after": None}, NOW) is False

    def test_relink_due(self):
        rules = {TR: "REPORTS_CVE=cve-v1", VA: ""}
        linked = {"label": TR, "link_rules": "REPORTS_CVE=cve-v1", "links_pending": False, "unresolved_total": 0}
        assert rl.relink_due(linked, rules, NOW) is False
        assert rl.relink_due({**linked, "links_pending": True}, rules, NOW) is True
        assert rl.relink_due({**linked, "link_rules": "REPORTS_CVE=cve-v0"}, rules, NOW) is True
        assert rl.relink_due({**linked, "link_rules": None}, rules, NOW) is True, "a node never linked"
        retry = {**linked, "unresolved_total": 1, "links_retry_after": NOW - timedelta(days=1)}
        assert rl.relink_due(retry, rules, NOW) is True
        assert rl.relink_due({**retry, "links_retry_after": NOW + timedelta(days=1)}, rules, NOW) is False
        advisory = {"label": VA, "link_rules": "", "links_pending": False, "unresolved_total": 0}
        assert rl.relink_due(advisory, rules, NOW) is False
        assert rl.relink_due({**advisory, "link_rules": None}, rules, NOW) is True
        # 2026-11-28: a node held out of the pass (its row did not bind when last read) is never due
        held = {rn.RELINK_HELD_AT: NOW - timedelta(days=40)}
        for due in ({**linked, "links_pending": True}, {**linked, "link_rules": None}, retry):
            assert rl.relink_due({**due, **held}, rules, NOW) is False
        assert rl.relink_due({**retry, rn.RELINK_HELD_AT: None}, rules, NOW) is True


# --------------------------------------------------------------------------- the pass over the run's records


class TestLinkPass:
    def test_a_full_sync_links_every_type_of_every_record_and_an_incremental_rerun_links_nothing(self):
        graph = _linked_graph()
        (plans, rebuild), *_rest = graph.link_writes
        assert sorted(p.record_ref for p in plans) == sorted(OTX_REFS + ICS_REFS)
        assert all(rebuild[p.record_ref] == tuple(p.types) for p in plans), "every type of every record"
        assert all(node["links_pending"] is False for node in graph.nodes.values())
        rules = rl.build_link_context(reference=None, revoked=RevokedAttackIds()).link_rules(VA)
        assert {node["link_rules"] for ref, node in graph.nodes.items() if ref in ICS_REFS} == {rules}
        assert {rebuild[ref] for ref in ICS_REFS} == {rl.VULNERABILITY_ADVISORY_LINK_TYPES}

        sync = _phase(_events(201, 302), graph, "incremental")
        assert sync._report_nodes_changed == set(), "no node is new"
        assert len(graph.link_writes) == 1, "nothing is due: no link write"
        assert sync.stats["report_errors"] == 0 and sync.stats["report_link_rows_written"] == 0

    def test_a_record_whose_content_changed_is_rebuilt_with_every_type(self):
        graph = _linked_graph()
        events = _events(201, 302)
        row = events[OTX_EVENT]["EventReport"][1]
        record = rr.record_from_content(row["content"])
        given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
        given["title"] = record["title"] + " (revised)"
        row["content"] = rr.render_content(rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX))
        _phase(events, graph, "incremental")
        assert _written_plans(graph) == {record["record_ref"]: rl.THREAT_REPORT_LINK_TYPES}

    def test_a_rule_version_change_rebuilds_that_type_only(self, monkeypatch):
        graph = _linked_graph()
        monkeypatch.setitem(rl.RULE_VERSION_BASES, RC, "cve-v2")
        _phase(_events(201, 302), graph, "incremental")
        assert _written_plans(graph) == {ref: (RC,) for ref in OTX_REFS}, "REPORTS_CVE is no advisory type"
        assert all(graph.nodes[ref]["link_rules"].count("REPORTS_CVE=cve-v2") == 1 for ref in OTX_REFS)

    def test_unresolved_members_are_retried_once_the_backoff_ran_out(self):
        graph = _linked_graph()
        ref = OTX_REFS[1]
        node = graph.nodes[ref]
        assert node["unresolved_total"] > 0 and node["links_retry_count"] == 1
        assert node["links_retry_after"] > datetime.now(timezone.utc) + timedelta(days=1), "2 days after the write"
        _phase(_events(201, 302), graph, "incremental")
        assert len(graph.link_writes) == 1, "the backoff holds"

        _due_now(graph, ref)
        unresolved = [t for t in rl.THREAT_REPORT_LINK_TYPES if graph.nodes[ref][rl.unresolved_key(t)]]
        _phase(_events(201, 302), graph, "incremental")
        assert _written_plans(graph) == {ref: tuple(unresolved)}
        assert graph.nodes[ref]["links_retry_count"] == 2, "still unresolved: the next wait is 4 days"
        wait = graph.nodes[ref]["links_retry_after"] - datetime.now(timezone.utc)
        assert timedelta(days=3, hours=23) < wait <= timedelta(days=4)

    def test_a_record_whose_node_write_failed_is_not_linked(self):
        graph = ReportGraph()
        graph.fail_write.add(OTX_REFS[0])
        sync = _phase(_events(201, 302), graph, "full")
        plans, _rebuild = graph.link_writes[0]
        assert OTX_REFS[0] not in {p.record_ref for p in plans} and len(plans) == 6
        assert sync.stats["report_errors"] == 1, "the node write, not the link pass"

    def test_a_link_context_that_cannot_be_read_is_a_report_error_and_links_nothing(self, caplog):
        graph = ReportGraph()
        graph.fail_context = True
        with caplog.at_level(logging.ERROR):
            sync = _phase(_events(201, 302), graph, "full")
        assert graph.link_writes == [] and sync.stats["report_errors"] == 1
        assert "[REPORT-SYNC-FAILED] stage=links the link context could not be read: 7 record(s)" in caplog.text
        assert all(node["links_pending"] is True for node in graph.nodes.values()), "linked by the next run"

    def test_a_failed_link_write_is_a_report_error_and_the_next_run_links_the_record(self):
        graph = ReportGraph()
        graph.fail_links.add(OTX_REFS[0])
        sync = _phase(_events(201, 302), graph, "full")
        assert sync.stats["report_errors"] == 1
        assert graph.nodes[OTX_REFS[0]]["links_pending"] is True and graph.nodes[OTX_REFS[1]]["links_pending"] is False
        graph.fail_links.clear()
        sync = _phase(_events(201, 302), graph, "incremental")
        assert _written_plans(graph) == {OTX_REFS[0]: rl.THREAT_REPORT_LINK_TYPES}
        assert sync.stats["report_errors"] == 0

    def test_a_link_write_that_raises_counts_every_record_it_held(self, monkeypatch, caplog):
        graph = ReportGraph()

        def raising(plans, **_kw):
            raise RuntimeError("SECRET-TEXT")

        monkeypatch.setattr(graph, "write_report_links", raising)
        with caplog.at_level(logging.ERROR):
            sync = _phase(_events(201, 302), graph, "full")
        assert sync.stats["report_errors"] == 7
        assert "stage=links the link write of 7 record(s) failed: RuntimeError" in caplog.text
        assert "SECRET-TEXT" not in caplog.text

    def test_the_link_counts_reach_the_stats_and_the_summary(self, caplog):
        graph = ReportGraph()
        row = next(r for r in view_event(302)["EventReport"] if _refs([r]) == [OTX_REFS[1]])
        record = rr.record_from_content(row["content"])
        # 2026-11-28: the advisories of event 201 state 7 CVEs (CVE-2026-111497 in three of them) and the energy
        # zone twice; the stand-in graph holds that CVE and the energy Sector for the advisory link types.
        graph.targets = {
            RS: {("energy",), ("finance",)},
            RC: {(record["cve_ids"][0],)},
            rl.ADVISES_ON_CVE: {("CVE-2026-111497",)},
            rl.STATES_DEPLOYMENT_SECTOR: {("energy",)},
        }
        sync = _phase(_events(201, 302), graph, "full")
        stats = sync.stats
        assert stats["report_link_rows_written"] > 0 and stats["report_links_created"] == 3 + 3 + 2
        assert stats[f"report_links_unresolved_{RC}"] == len(record["cve_ids"]) - 1
        assert stats[f"report_links_unresolved_{RS}"] == 0
        assert stats[f"report_links_unresolved_{rl.ADVISES_ON_CVE}"] == 4
        assert stats[f"report_links_unresolved_{rl.STATES_DEPLOYMENT_SECTOR}"] == 0
        for source, types in (
            ("alienvault_otx", rl.THREAT_REPORT_LINK_TYPES),
            ("cisa_ics", rl.VULNERABILITY_ADVISORY_LINK_TYPES),
        ):
            per_type = sum(stats[f"report_links_unresolved_{t}"] for t in types)
            assert per_type == sum(stats["report_members_unresolved"][source].values()), source
        assert stats["report_members_unresolved"]["alienvault_otx"]["cves"] == len(record["cve_ids"]) - 1
        assert stats["report_members_unresolved"]["cisa_ics"] == {"cves": 4, "sectors": 0}
        lines = sync._report_link_summary_lines()
        assert lines and lines[0][0] is False and lines[0][1].startswith("[REPORT-LINK] ")
        assert f"{RS} 0" in lines[0][1] and f"{RC} {len(record['cve_ids']) - 1}" in lines[0][1]
        warn, line = sync._report_summary_line()
        assert "links: 8 created, 0 deleted," in line

    def test_every_count_of_the_link_write_reaches_its_own_stat_and_the_summary(self, monkeypatch):
        """PR5-7 item 4: each count the link write returns lands in its own stat and summary field (distinct values,
        so a stat fed from another count, or left at 0, fails); records whose node the write did not find are counted,
        and are no report error."""
        graph = ReportGraph()
        real = graph.write_report_links
        gone = frozenset({"alienvault_otx:000000000000000000000a01", "alienvault_otx:000000000000000000000a02"})

        def counted(plans, *, rebuild=None, write_id=None):
            result = real(plans, rebuild=rebuild, write_id=write_id)
            return result._replace(
                rows_written=11,
                created=13,
                deleted=17,
                beyond_list=19,
                actor_names_dropped=23,
                attack_ids_invalid=29,
                missing=gone,
            )

        monkeypatch.setattr(graph, "write_report_links", counted)
        sync = _phase(_events(201, 302), graph, "full")
        stats = sync.stats
        assert graph.joins == [], "no capped report: the counts are the link write's alone"
        assert (
            stats["report_link_rows_written"],
            stats["report_links_created"],
            stats["report_links_deleted"],
            stats["report_links_beyond_list"],
            stats["report_actor_names_dropped"],
            stats["report_attack_ids_invalid"],
            stats["report_links_missing_nodes"],
        ) == (11, 13, 17, 19, 23, 29, 2)
        assert stats["report_errors"] == 0, "a node the write did not find is no report error"
        _warn, line = sync._report_summary_line()
        assert "links: 13 created, 17 deleted," in line
        (link_line,) = [text for _w, text in sync._report_link_summary_lines() if text.startswith("[REPORT-LINK] ")]
        assert link_line.startswith("[REPORT-LINK] 11 link rows written, 19 links beyond a capped list;")
        assert link_line.endswith("; 23 stated adversary names set aside, 29 ATT&CK values that are no id")

    def test_the_capped_join_outside_a_rebuild_runs_for_a_capped_report_linked_before(self):
        graph = _linked_graph()
        assert graph.joins == [], "no capped report: no statement"
        ref = OTX_REFS[0]
        graph.nodes[ref].update(indicator_count=5000, indicators_listed=2000)
        assert graph.nodes[ref]["unresolved_indicators"] > 0
        _phase(_events(201, 302), graph, "incremental")
        assert graph.joins == [], "2026-11-28: listed members unresolved: left to the retry rebuild (mode i)"
        graph.nodes[ref]["unresolved_indicators"] = 0
        _phase(_events(201, 302), graph, "incremental")
        assert graph.joins == [()], "not rebuilt this run, every listed member linked: joined by mode (ii)"
        graph.nodes[ref]["links_pending"] = True
        _phase(_events(201, 302), graph, "incremental")
        assert graph.joins == [()], "the only capped report was rebuilt (mode i): no mode (ii) statement"

    def test_the_capped_join_skips_the_reports_this_run_rebuilt_and_counts_a_failure(self):
        graph = _linked_graph()
        for ref in OTX_REFS:
            graph.nodes[ref].update(indicator_count=5000, indicators_listed=2000, unresolved_indicators=0)
        graph.nodes[OTX_REFS[0]]["links_pending"] = True
        graph.join_result = nc.CappedJoinResult(True, 4, (OTX_REFS[1],))
        sync = _phase(_events(201, 302), graph, "incremental")
        assert graph.joins == [(OTX_REFS[0],)], "REPORTS_INDICATOR of the pending record was rebuilt (mode i)"
        assert sync.stats["report_links_beyond_list"] == 4 and sync.stats["report_links_created"] == 4
        assert sync._report_refs_relinked == set(OTX_REFS[:2]), "the settle visits the joined report too (2026-12-23)"
        graph.join_result = nc.CappedJoinResult(False, 0, ())
        sync = _phase(_events(201, 302), graph, "incremental")
        assert sync.stats["report_errors"] == 1


# --------------------------------------------------------------------------- T5-18: records no listed event holds


class TestRelink:
    def test_t5_18_a_record_no_event_of_the_run_holds_is_read_by_its_uuid_and_linked(self):
        """The member's target appears after the record was linked (run 1: unresolved), and the record's event is
        not listed again: once the backoff ran out, the record is read through ``/eventReports/view/<uuid>`` and its
        event's metadata, bound and written as a listed row (unchanged), and linked; the other OTX record, whose
        backoff has not run out, is not read."""
        graph = _linked_graph()
        ref, other = OTX_REFS[1], OTX_REFS[0]
        row = next(r for r in view_event(302)["EventReport"] if _refs([r]) == [ref])
        record = rr.record_from_content(row["content"])
        graph.targets = {RC: {(record["cve_ids"][0],)}}
        _due_now(graph, ref)
        unresolved = tuple(t for t in rl.THREAT_REPORT_LINK_TYPES if graph.nodes[ref][rl.unresolved_key(t)])
        misp = ReportMisp(_events(201, 302))
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{OTX_UUIDS[ref]}" in misp.paths("GET")
        assert f"/eventReports/view/{OTX_UUIDS[other]}" not in misp.paths("GET"), "its backoff holds"
        assert ("POST", "/events/restSearch") in [(c[0], c[1]) for c in misp.calls]
        assert graph.links[(ref, RC)] == [(record["cve_ids"][0],)]
        assert _written_plans(graph) == {ref: unresolved}, "the types with unresolved members"
        assert sync.stats["report_relink"] == {"due": 1, "read": 1, "failed": 0, "deferred": 0, "by_index": 0}
        counts = sync.stats["report_records"]["alienvault_otx"]
        assert (counts["listed"], counts["unchanged"], counts["written"]) == (1, 1, 0), "a row of the run"
        assert sync.stats["report_errors"] == 0
        assert misp.paths("GET").count("/users/view/me") == 1, "the writer's organisation is read once per run"
        (warn, line), *_ = [x for x in sync._report_link_summary_lines() if x[1].startswith("[REPORT-RELINK]")]
        assert not warn and line.startswith("[REPORT-RELINK] 1 record(s) due for re-linking")

    def test_t5_18_the_bound_defers_the_rest_to_the_next_run(self, monkeypatch, caplog):
        graph = _linked_graph()
        for ref in OTX_REFS:
            _due_now(graph, ref)
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "1")
        misp = ReportMisp(_events(201, 302))
        with caplog.at_level(logging.WARNING):
            sync = _phase(_events(201), graph, "incremental", misp=misp)
        views = [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        assert views == [f"/eventReports/view/{OTX_UUIDS[OTX_REFS[0]]}"], "the first by record_ref"
        assert sync.stats["report_relink_deferred"] == 1 and sync.stats["report_relink"]["deferred"] == 1
        assert "[REPORT-RELINK] 2 report record(s) are due for re-linking" in caplog.text
        assert "1 wait for the next run (EDGEGUARD_REPORT_RELINK_MAX=1)" in caplog.text
        assert (
            "re-links deferred" in sync._report_summary_line()[1]
            and "1 re-links deferred" in (sync._report_summary_line()[1])
        )
        warn, _line = [x for x in sync._report_link_summary_lines() if x[1].startswith("[REPORT-RELINK]")][0]
        assert warn is True

        monkeypatch.delenv("EDGEGUARD_REPORT_RELINK_MAX")
        misp = ReportMisp(_events(201, 302))
        _phase(_events(201), graph, "incremental", misp=misp)
        views = [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        assert views == [f"/eventReports/view/{OTX_UUIDS[OTX_REFS[1]]}"], "the deferred one; the other waits 4 days"

    def test_a_bound_of_zero_reads_none(self, monkeypatch):
        graph = _linked_graph()
        _due_now(graph, OTX_REFS[0])
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "0")
        misp = ReportMisp(_events(201, 302))
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert not [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        assert sync.stats["report_relink_deferred"] == 1

    def test_more_than_the_view_bound_are_read_per_event_through_the_named_index(self, monkeypatch):
        graph = _linked_graph()
        for ref in OTX_REFS:
            _due_now(graph, ref)
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", "1")
        misp = ReportMisp(_events(201, 302))
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        reads = [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        assert reads == [f"/eventReports/index/event_id:{OTX_EVENT}/context:all"], "one request for the event"
        assert sync.stats["report_relink"]["by_index"] == 1 and sync.stats["report_relink"]["read"] == 2
        assert set(_written_plans(graph)) == set(OTX_REFS)

    def test_items_of_an_event_index_that_are_no_report_rows_count_apart_as_for_a_listed_event(
        self, monkeypatch, caplog
    ):
        """2026-11-28 (the sync's rule for a listed event, ``report_items_unreadable``): an item of an event's reports
        index that is no report row is no row of the re-link pass either: it counts in ``report_items_unreadable``
        and as ``invalid/item``, logged ``[REPORT-SYNC-ITEM]``, never as a listed or invalid row; also for an event
        a due node names whose index holds no due record (here only such an item)."""
        graph = _linked_graph()
        for ref in OTX_REFS:
            _due_now(graph, ref)
        graph.nodes[OTX_REFS[0]]["misp_event_ids"] = [OTX_EVENT, "250"]
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", "1")
        events = _events(201, 302)
        other = copy.deepcopy(events[OTX_EVENT])
        other.update(id="250", info="EdgeGuard-alienvault_otx-2026-11-25", Attribute=[], EventReport=[])
        misp = ReportMisp({**events, "250": other})
        misp.index_answer[OTX_EVENT] = lambda _attempt: Response(200, misp.index_body(OTX_EVENT) + [None])
        misp.index_answer["250"] = lambda _attempt: Response(200, ["not a report row"])
        with caplog.at_level(logging.WARNING):
            sync = _phase(_events(201), graph, "incremental", misp=misp)
        stats = sync.stats
        assert stats["report_relink"]["by_index"] == 1
        assert (stats["report_relink"]["read"], stats["report_relink"]["failed"]) == (2, 0)
        assert stats["report_items_unreadable"]["alienvault_otx"] == 2
        assert stats["report_records_rejected"]["alienvault_otx"] == {"invalid/item": 2}
        counts = stats["report_records"]["alienvault_otx"]
        assert counts["listed"] == 2 and counts["invalid"] == 0, "the items are no rows"
        assert counts["listed"] == sum(n for outcome, n in counts.items() if outcome != "listed")
        assert f"[REPORT-SYNC-ITEM] event={OTX_EVENT}: 1 item(s)" in caplog.text
        assert "[REPORT-SYNC-ITEM] event=250: 1 item(s)" in caplog.text
        assert "[REPORT-SYNC-INVALID]" not in caplog.text
        assert set(_written_plans(graph)) == set(OTX_REFS)
        warn, line = sync._report_summary_line()
        assert warn is True and "; 2 unreadable items;" in line

    def test_a_record_that_cannot_be_read_again_is_counted_and_stays_due(self, caplog):
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        misp = ReportMisp(_events(201))  # MISP holds no such report any more: 404
        with caplog.at_level(logging.WARNING):
            sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert sync.stats["report_relink"]["failed"] == 1 and sync.stats["report_errors"] == 0
        assert f"could not be read from MISP (tried again next run): {OTX_UUIDS[ref]}" in caplog.text
        assert len(graph.link_writes) == 1
        assert rl.relink_due(graph.nodes[ref], sync._report_link_rules(), datetime.now(timezone.utc))

    def test_an_event_that_cannot_be_confirmed_leaves_its_records_due(self):
        graph = _linked_graph()
        _due_now(graph, OTX_REFS[0])
        misp = ReportMisp(_events(201, 302))
        misp.meta_status[OTX_EVENT] = 503
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert sync.stats["report_relink"]["failed"] == 1 and len(graph.link_writes) == 1

    def test_a_record_read_again_goes_through_the_binding(self):
        """The record's event was renamed in MISP: the row read again is rejected (``event_name``) like a listed
        one, counted, and not linked; its node is kept."""
        graph = _linked_graph()
        _due_now(graph, OTX_REFS[0])
        events = _events(201, 302)
        events[OTX_EVENT]["info"] = "Not an EdgeGuard event"
        sync = _phase(_events(201), graph, "incremental", misp=ReportMisp(events))
        assert sync.stats["report_records"]["alienvault_otx"]["rejected"] == 1
        assert sync.stats["report_records_rejected"]["alienvault_otx"] == {"rejected/event_name": 1}
        assert len(graph.link_writes) == 1 and OTX_REFS[0] in graph.nodes

    def test_records_of_the_run_are_never_read_again(self):
        """A record listed this run is linked from its listing, and a node of an event the run listed completely is
        the reconcile's (it was not listed: it goes): neither is read again."""
        graph = _linked_graph()
        for ref in OTX_REFS:
            graph.nodes[ref]["links_pending"] = True
        misp = ReportMisp(_events(201, 302))
        _phase(_events(201, 302), graph, "incremental", misp=misp)
        assert not [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        events = _events(201, 302)
        events[OTX_EVENT]["EventReport"] = events[OTX_EVENT]["EventReport"][1:]
        graph.nodes[OTX_REFS[0]]["links_pending"] = True
        misp = ReportMisp(_events(201, 302))
        _phase(events, graph, "incremental", misp=misp)
        assert not [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        assert OTX_REFS[0] not in graph.nodes, "absent from its complete listing: deleted"

    def test_a_row_of_the_run_that_does_not_bind_is_not_read_again(self):
        """The row of a due node is listed this run in another event (its node names event 302, which the run does
        not list) and does not bind there (it names event 302): it counts once, as a rejected row of the run, and
        the node is not read again by its uuid."""
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        events = _events(201, 302)
        other = copy.deepcopy(events[OTX_EVENT])
        other.update(id="250", info="EdgeGuard-alienvault_otx-2026-11-25", Attribute=[])
        other["EventReport"] = [r for r in other["EventReport"] if r["uuid"] == OTX_UUIDS[ref]]
        misp = ReportMisp({**events, "250": other})
        sync = _phase({ICS_EVENT: events[ICS_EVENT], "250": other}, graph, "incremental", misp=misp)
        assert f"/eventReports/view/{OTX_UUIDS[ref]}" not in misp.paths("GET")
        assert sync.stats["report_records_rejected"]["alienvault_otx"] == {"rejected/event_id": 1}
        assert sync.stats["report_records"]["alienvault_otx"]["listed"] == 1 and sync.stats["report_relink"]["due"] == 0

    @pytest.mark.parametrize("why", ["retry", "pending", "rules"])
    def test_a_due_record_whose_row_no_longer_binds_is_read_once_and_held(self, why, caplog):
        """2026-11-28 (review): a due node whose row read again does not bind is kept, counted once and held out of
        the pass (``relink_held_at``): the next runs that do not list its event neither read nor count it again, as
        main's counter says (a row in an event the next incremental run does not list is not counted again until a
        full sync or a change to the event). Nothing clears its due state otherwise (only a link write does)."""
        graph = _linked_graph()
        ref, other = OTX_REFS
        if why == "retry":
            _due_now(graph, ref)
        elif why == "pending":
            graph.nodes[ref]["links_pending"] = True
        else:
            graph.nodes[ref]["link_rules"] = "an-older-rule-set"
        events = _events(201, 302)
        events[OTX_EVENT]["info"] = "Not an EdgeGuard event"  # the row now fails binding (rejected/event_name)
        view = f"/eventReports/view/{OTX_UUIDS[ref]}"
        with caplog.at_level(logging.WARNING):
            first = _phase(_events(201), graph, "incremental", misp=ReportMisp(events))
        assert first.stats["report_records_rejected"]["alienvault_otx"] == {"rejected/event_name": 1}
        assert first.stats["report_relink_held"] == 1 and first.stats["report_errors"] == 0
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None and rn.RELINK_HELD_AT not in graph.nodes[other]
        assert f"[REPORT-SYNC-UNBOUND] event={OTX_EVENT}: 1 row(s)" in caplog.text
        assert any(
            line.startswith("[REPORT-SYNC-UNBOUND] 1 row(s)") and "1 node(s) newly held" in line
            for line in first._report_summary_extra_lines()
        )
        held_at = graph.nodes[ref][rn.RELINK_HELD_AT]
        for _run in range(2):
            misp = ReportMisp(events)
            again = _phase(_events(201), graph, "incremental", misp=misp)
            assert view not in misp.paths("GET"), "its event is not listed and nothing changed: not read again"
            assert again.stats["report_records_rejected"].get("alienvault_otx", {}) == {}, "not counted again"
            assert again.stats["report_relink"]["due"] == 0 and again.stats["report_relink_held"] == 0
            assert graph.nodes[ref][rn.RELINK_HELD_AT] == held_at, "the first hold stays"
        assert ref in graph.nodes, "the node is kept"

    def test_a_held_node_is_released_by_the_write_of_its_row_once_it_binds_again(self):
        """The event of a held node is listed again (a change to the event) and its row binds, its state otherwise
        unchanged: the node is written (not ``unchanged``: the hold is part of its state) and the write removes the
        hold, so the re-link pass reads it again the next time it is due."""
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        events = _events(201, 302)
        events[OTX_EVENT]["info"] = "Not an EdgeGuard event"
        _phase(_events(201), graph, "incremental", misp=ReportMisp(events))
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None
        sync = _phase(_events(201, 302), graph, "incremental")
        assert rn.RELINK_HELD_AT not in graph.nodes[ref]
        counts = sync.stats["report_records"]["alienvault_otx"]
        assert (counts["written"], counts["unchanged"]) == (1, 1), "the held node is written, the other unchanged"
        _due_now(graph, ref)
        misp = ReportMisp(_events(201, 302))
        _phase(_events(201), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{OTX_UUIDS[ref]}" in misp.paths("GET"), "due again: read again"

    def test_a_listed_row_that_stops_binding_holds_its_node(self):
        """The hold is set wherever a row that does not bind keeps its node, a listed row too: a node whose listed row
        stopped binding is not read and counted again by the re-link pass on the next run that does not list its
        event."""
        graph = _linked_graph()
        events = _events(201, 302)
        events[OTX_EVENT]["info"] = "Not an EdgeGuard event"
        listed = _phase(events, graph, "incremental")
        assert listed.stats["report_records_rejected"]["alienvault_otx"] == {"rejected/event_name": 2}
        assert all(graph.nodes[ref][rn.RELINK_HELD_AT] is not None for ref in OTX_REFS)
        for ref in OTX_REFS:
            _due_now(graph, ref)
        misp = ReportMisp(events)
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert not [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        assert sync.stats["report_records_rejected"].get("alienvault_otx", {}) == {}

    def test_a_due_record_read_again_soft_deleted_in_misp_is_held_until_its_event_is_listed(self, caplog):
        """The re-link pass runs no reconcile: a due record whose row read again is soft-deleted keeps its node
        (counted ``deleted_in_misp`` once) and is held, so it is not read again on every run; the reconcile of its
        event deletes the node once the event is listed again."""
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        events = _events(201, 302)
        for row in events[OTX_EVENT]["EventReport"]:
            if row["uuid"] == OTX_UUIDS[ref]:
                row["deleted"] = True
        with caplog.at_level(logging.WARNING):
            first = _phase(_events(201), graph, "incremental", misp=ReportMisp(events))
        assert first.stats["report_records"]["alienvault_otx"]["deleted_in_misp"] == 1
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None and first.stats["report_relink_held"] == 1
        assert "[REPORT-RELINK] 1 record(s) read again for their links are soft-deleted in MISP" in caplog.text
        assert first.stats["report_errors"] == 0
        misp = ReportMisp(events)
        again = _phase(_events(201), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{OTX_UUIDS[ref]}" not in misp.paths("GET")
        assert again.stats["report_records"]["alienvault_otx"]["deleted_in_misp"] == 0
        _phase(events, graph, "incremental")
        assert ref not in graph.nodes, "the reconcile of its listed event deletes it"

    def test_a_hold_that_cannot_be_written_is_a_report_error_and_the_record_is_read_again(self):
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        graph.fail_hold = True
        events = _events(201, 302)
        events[OTX_EVENT]["info"] = "Not an EdgeGuard event"
        sync = _phase(_events(201), graph, "incremental", misp=ReportMisp(events))
        assert sync.stats["report_errors"] == 1 and sync.stats["report_relink_held"] == 0
        assert rn.RELINK_HELD_AT not in graph.nodes[ref]
        graph.fail_hold = False
        misp = ReportMisp(events)
        _phase(_events(201), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{OTX_UUIDS[ref]}" in misp.paths("GET"), "not held: read again"

    @pytest.mark.parametrize("view_max", [None, "0"])
    @pytest.mark.parametrize("how", ["item", "no_uuid"])
    def test_a_due_record_hidden_by_an_unreadable_part_of_its_listed_event_is_read_again(
        self, how, view_max, monkeypatch, caplog
    ):
        """2026-11-28 (review): the run lists the event of a pending node completely, but the listing holds an item
        that is no report row (``EventReports.skipped``) or a row without a canonical uuid where the node's record
        is. The reconcile keeps the node (``[REPORT-SYNC-RECONCILE]``) and no row of the run names it, so the event
        does not count as listed for the re-link pass: the record is read again (by its uuid, or per event above the
        view bound) and linked, so its links do not stay pending (17i)."""
        if view_max is not None:
            monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", view_max)
        graph = _linked_graph()
        ref = OTX_REFS[0]
        graph.nodes[ref]["links_pending"] = True
        listed = _events(201, 302)
        hidden = []
        for row in listed[OTX_EVENT]["EventReport"]:
            if row["uuid"] != OTX_UUIDS[ref]:
                hidden.append(row)
            elif how == "item":
                hidden.append(None)  # an item that is no report row
            else:
                hidden.append({**row, "uuid": "not-a-uuid"})  # a row without a canonical uuid
        listed[OTX_EVENT]["EventReport"] = hidden
        misp = ReportMisp(_events(201, 302))  # MISP answers the record by its uuid and in its event's index
        with caplog.at_level(logging.WARNING):
            sync = _phase(listed, graph, "incremental", misp=misp)
        reads = [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        if view_max is None:
            assert reads == [f"/eventReports/view/{OTX_UUIDS[ref]}"]
        else:
            assert reads == [f"/eventReports/index/event_id:{OTX_EVENT}/context:all"]
        assert sync.stats["report_relink"]["due"] == 1 and sync.stats["report_relink"]["read"] == 1
        assert graph.nodes[ref]["links_pending"] is False, "linked"
        assert f"[REPORT-SYNC-RECONCILE] event={OTX_EVENT}" in caplog.text and ref in graph.nodes
        assert sync.stats["report_errors"] == 0
        assert sync.stats["report_items_unreadable"]["alienvault_otx"] == (1 if how == "item" else 0)

    def test_the_items_of_a_listed_event_read_again_per_event_are_counted_once(self, monkeypatch):
        """A due record of a listed event whose listing held an unreadable item is read again per event: the items
        of that event's index answer were counted by the run's binding of its listing, and are not counted again."""
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", "0")
        graph = _linked_graph()
        ref = OTX_REFS[0]
        graph.nodes[ref]["links_pending"] = True
        listed = _events(201, 302)
        listed[OTX_EVENT]["EventReport"] = [
            None if row["uuid"] == OTX_UUIDS[ref] else row for row in listed[OTX_EVENT]["EventReport"]
        ]
        misp = ReportMisp(_events(201, 302))
        misp.index_answer[OTX_EVENT] = lambda _attempt: Response(200, misp.index_body(OTX_EVENT) + [None])
        sync = _phase(listed, graph, "incremental", misp=misp)
        assert sync.stats["report_relink"]["read"] == 1 and graph.nodes[ref]["links_pending"] is False
        assert sync.stats["report_items_unreadable"]["alienvault_otx"] == 1, "the listing's item, once"
        assert sync.stats["report_records_rejected"]["alienvault_otx"] == {"invalid/item": 1}

    def test_nothing_listed_but_a_record_due_runs_the_pass(self):
        graph = _linked_graph()
        _due_now(graph, OTX_REFS[1])
        misp = ReportMisp(_events(201, 302))
        sync = _syncer(misp, graph)
        sync._run_report_phase("incremental")
        assert f"/eventReports/view/{OTX_UUIDS[OTX_REFS[1]]}" in misp.paths("GET")
        assert sync.stats["report_relink"]["read"] == 1 and _written_plans(graph) == {
            OTX_REFS[1]: tuple(t for t in rl.THREAT_REPORT_LINK_TYPES if graph.nodes[OTX_REFS[1]][rl.unresolved_key(t)])
        }


# --------------------------------------------------------------------------- T5-17: after the deferred events


def test_t5_17_links_are_written_after_the_deferred_large_event(monkeypatch, caplog):
    """The reports-only companion event (no attribute) sorts first; the event holding the records' indicators has
    more attributes than ``EDGEGUARD_MAX_EVENT_ATTRIBUTES`` and is deferred to the end of the run. The link pass runs
    after every event loop, so every member whose indicator the deferred event wrote is linked."""
    monkeypatch.setenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", "10")
    events = _events(302)
    companion = copy.deepcopy(events[OTX_EVENT])
    companion.update(id="137", info="EdgeGuard-alienvault_otx-2026-11-24-reports", Attribute=[])
    companion["EventReport"] = [dict(row, event_id="137") for row in companion["EventReport"]]
    events[OTX_EVENT]["EventReport"] = []
    events["137"] = companion
    rows = [dict(index_row(302), id="137", info=companion["info"], attribute_count="0"), index_row(302)]
    graph = ReportGraph()
    sync = _syncer(ReportMisp(events), graph)
    order: List[str] = []
    graph.on_call = order.append
    write = sync.sync_to_neo4j
    sync.sync_to_neo4j = lambda items: (order.append(f"items {len(items)}"), write(items))[1]

    def written_key(rel_type: str, key: Tuple[Any, ...]) -> bool:
        keys = set()
        for item in sync.written:
            if item.get("indicator_type") and isinstance(item.get("value"), str):
                k = canonicalize_merge_key(
                    "Indicator", {"indicator_type": item["indicator_type"], "value": item["value"]}
                )
                keys.add((k["indicator_type"], k["value"]))
        return rel_type == RI and key in keys

    graph.target_exists = written_key
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(rows))
    with caplog.at_level(logging.WARNING):
        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
    assert "Deferring event 302" in caplog.text
    assert order.index("write_report_links") > order.index("items 34"), "linked after the deferred event's items"
    linked = {key for (ref, t), keys in graph.links.items() if t == RI for key in keys}
    plans, _rebuild = graph.link_writes[0]
    listed = {(row["indicator_type"], row["value"]) for p in plans for row in p.types[RI].rows}
    assert linked == {key for key in listed if written_key(RI, key)} and len(linked) >= 30
    assert sync.stats["report_links_created"] == sum(len(keys) for keys in graph.links.values())


# --------------------------------------------------------------------------- the upgrade path


def _pr4_graph(monkeypatch) -> ReportGraph:
    """A graph a sync before report links left: every node written (``links_pending`` true), none linked."""
    graph = ReportGraph()
    with monkeypatch.context() as m:
        m.setattr(
            rm.MISPToNeo4jSync,
            "_run_report_link_pass",
            lambda self, accepted, mode: {"rows_written": 0, "created": 0, "deleted": 0, "deferred": 0, "errors": 0},
        )
        sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_errors"] == 0 and graph.link_writes == []
    assert all(node["links_pending"] is True and node.get("link_rules") is None for node in graph.nodes.values())
    return graph


def test_upgrade_the_bound_would_take_runs_and_the_full_sync_links_every_record_at_once(monkeypatch):
    """After deploying the link writer over a graph whose report nodes have no link: an incremental run links only
    the records of the events it lists and at most ``EDGEGUARD_REPORT_RELINK_MAX`` of the others; the first run after
    the deploy is therefore a full sync (the state file's ``report_nodes`` marker, ``tests/test_report_sync_dag.py``),
    which links every type of every record in that run whatever the bound."""
    graph = _pr4_graph(monkeypatch)
    monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "1")
    sync = _phase(_events(201), graph, "incremental", misp=ReportMisp(_events(201, 302)))
    assert sorted(_written_plans(graph)) == sorted(ICS_REFS + [OTX_REFS[0]])
    assert sync.stats["report_relink_deferred"] == 1 and graph.nodes[OTX_REFS[1]]["links_pending"] is True

    graph = _pr4_graph(monkeypatch)
    sync = _phase(_events(201, 302), graph, "full")
    rebuild = _written_plans(graph)
    assert sorted(rebuild) == sorted(OTX_REFS + ICS_REFS)
    assert all(rebuild[ref] == rl.THREAT_REPORT_LINK_TYPES for ref in OTX_REFS)
    assert sync.stats["report_relink_deferred"] == 0 and sync.stats["report_errors"] == 0
    assert all(node["links_pending"] is False and node["link_rules"] is not None for node in graph.nodes.values())


def test_the_relink_settings(monkeypatch, caplog):
    import config

    assert (config.report_relink_max(), config.report_relink_view_max(), config.report_link_batch_rows()) == (
        500,
        200,
        20000,
    )
    monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "0")
    monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", "7")
    assert (config.report_relink_max(), config.report_relink_view_max()) == (0, 7)
    for bad in ("-1", "many", "2.5"):
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", bad)
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", bad)
        with caplog.at_level(logging.WARNING):
            assert (config.report_relink_max(), config.report_relink_view_max()) == (500, 200)
    assert "EDGEGUARD_REPORT_RELINK_MAX='many' is not a whole number of at least 0; using 500" in caplog.text


# --------------------------------------------------------------------------- review fixes 2026-11-28 (the re-link pass)


def _seed_due(graph: ReportGraph, n: int) -> List[str]:
    """*n* constructed EdgeGuard ThreatReport nodes of event 302 whose links are pending (MISP holds no such record),
    with canonical uuids; returns their uuids in record_ref order."""
    uuids = []
    for i in range(n):
        uuid = f"00000000-0000-4000-8000-{i:012d}"
        graph.seed(
            f"alienvault_otx:{i:024x}",
            uuid=uuid,
            label=TR,
            misp_event_ids=[OTX_EVENT],
            links_pending=True,
        )
        uuids.append(uuid)
    return uuids


class TestRelinkReview:
    def test_the_bound_reads_pending_records_before_retry_due_ones(self, monkeypatch):
        """Deviation 45: pending first, then record_ref. The earlier record_ref is only retry-due, the later one
        pending: with a bound of 1 the pending one is read (by its uuid) and the other waits."""
        graph = _linked_graph()
        early, late = OTX_REFS
        assert early < late
        _due_now(graph, early)
        graph.nodes[early]["links_pending"] = False
        graph.nodes[late]["links_pending"] = True
        graph.nodes[late]["links_retry_after"] = datetime.now(timezone.utc) + timedelta(days=3)
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_MAX", "1")
        misp = ReportMisp(_events(201, 302))
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        views = [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        assert views == [f"/eventReports/view/{OTX_UUIDS[late]}"], "the pending record first"
        assert sync.stats["report_relink"]["deferred"] == 1

    def test_a_read_that_fails_logs_a_relink_warning_and_no_report_error_line(self, caplog):
        """Review fix 2026-11-28: a re-link read that fails is no report error (deviation 47), so it is logged
        ``WARNING [REPORT-RELINK] ...``, never with the ``[REPORT-SYNC-FAILED]`` token the RUNBOOK lists as failing
        the run; the listing's own failures keep it."""
        graph = _linked_graph()
        ref = OTX_REFS[0]
        _due_now(graph, ref)
        misp = ReportMisp(_events(201))  # no such report any more: 404
        with caplog.at_level(logging.INFO):
            sync = _phase(_events(201), graph, "incremental", misp=misp)
        assert sync.stats["report_relink"]["failed"] == 1 and sync.stats["report_errors"] == 0
        assert "[REPORT-SYNC-FAILED]" not in caplog.text
        (line,) = [r for r in caplog.records if f"uuid={OTX_UUIDS[ref]} stage=report_view" in r.getMessage()]
        assert line.levelno == logging.WARNING
        assert line.getMessage() == f"[REPORT-RELINK] uuid={OTX_UUIDS[ref]} stage=report_view HTTP 404"

        # the event metadata (view path) and the per-event index (more than the view bound)
        for env, setup, expected in (
            (None, lambda m: m.meta_status.update({OTX_EVENT: 503}), f"event={OTX_EVENT} stage=event_meta HTTP 503"),
            ("0", lambda m: m.index_answer.update({OTX_EVENT: 403}), f"event={OTX_EVENT} stage=listing HTTP 403"),
        ):
            caplog.clear()
            graph = _linked_graph()
            _due_now(graph, ref)
            misp = ReportMisp(_events(201, 302))
            setup(misp)
            mp = pytest.MonkeyPatch()
            if env is not None:
                mp.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", env)
            try:
                with caplog.at_level(logging.INFO):
                    sync = _phase(_events(201), graph, "incremental", misp=misp)
            finally:
                mp.undo()
            assert sync.stats["report_relink"]["failed"] == 1 and sync.stats["report_errors"] == 0
            assert "[REPORT-SYNC-FAILED]" not in caplog.text, expected
            (line,) = [r for r in caplog.records if expected in r.getMessage()]
            assert line.levelno == logging.WARNING and line.getMessage() == f"[REPORT-RELINK] {expected}"

    def test_the_listing_s_failures_keep_the_report_error_token(self, caplog):
        """The default (not the re-link pass) still logs ``ERROR [REPORT-SYNC-FAILED]``."""
        sync = _syncer(ReportMisp(_events(201)), ReportGraph())
        with caplog.at_level(logging.WARNING):
            assert sync.fetch_event_report(OTX_UUIDS[OTX_REFS[0]]) is None
            assert sync.fetch_event_meta("5x") is None
        lines = [(r.levelno, r.getMessage()) for r in caplog.records if "REPORT-" in r.getMessage()]
        assert lines == [
            (logging.ERROR, f"[REPORT-SYNC-FAILED] uuid={OTX_UUIDS[OTX_REFS[0]]} stage=report_view HTTP 404"),
            (logging.ERROR, "[REPORT-SYNC-FAILED] event=? stage=event_meta the event id is not a number"),
        ]

    def test_misp_failing_as_a_whole_stops_the_pass_after_three_requests(self, caplog):
        """Review fix 2026-11-28: each view request spends its retries (150 s of back-off live); MISP answering every
        request with a server error must not hold the link pass for hours, so after
        ``REPORT_RELINK_MAX_TRANSIENT_FAILURES`` (3) failed requests in a row no further request is sent; the records
        not read count as failed and stay due, and the listed records are still linked."""
        assert rm.REPORT_RELINK_MAX_TRANSIENT_FAILURES == 3
        graph = _linked_graph()
        uuids = _seed_due(graph, 5)
        misp = ReportMisp(_events(201, 302))
        real_get = misp.get

        def failing(url, params=None, **kw):
            if "/eventReports/view/" in url:
                misp.calls.append(("GET", misp._path(url), params))
                return Response(503, {"message": "Service unavailable"})
            return real_get(url, params, **kw)

        misp.get = failing  # type: ignore[method-assign]
        with caplog.at_level(logging.WARNING):
            sync = _phase(_events(201), graph, "incremental", misp=misp)
        views = [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        attempts = rm.MAX_RETRIES + 1
        assert views == [f"/eventReports/view/{u}" for u in uuids[:3] for _ in range(attempts)]
        assert sync.stats["report_relink"]["failed"] == 5 and sync.stats["report_errors"] == 0
        assert "MISP failed 3 requests in a row" in caplog.text
        assert len(graph.link_writes) == 1, "the records of the run are still linked"

    def test_a_record_misp_answers_for_does_not_count_toward_the_stop(self):
        """A 404 (no such report) is MISP answering for one record: five of them in a row are all read."""
        graph = _linked_graph()
        uuids = _seed_due(graph, 5)
        misp = ReportMisp(_events(201, 302))
        sync = _phase(_events(201), graph, "incremental", misp=misp)
        views = [p for p in misp.paths("GET") if p.startswith("/eventReports/view/")]
        assert views == [f"/eventReports/view/{u}" for u in uuids]
        assert sync.stats["report_relink"]["failed"] == 5


# ------------------------------------------------------------------------- advisories in the re-link pass (2026-11-28)

ICS_UUIDS = {rr.record_from_content(r["content"])["record_ref"]: r["uuid"] for r in view_event(201)["EventReport"]}


class TestAdvisoryRelink:
    """2026-11-28 (the advisory links on the reviewed report links): a ``VulnerabilityAdvisory`` takes the re-link
    pass's rules as a ``ThreatReport`` does. It is due for its unresolved CVEs and deployment sectors once its retry
    time has passed, for pending links or for changed link rules; a due advisory whose row read again no longer binds,
    or is soft-deleted in MISP, is counted once and held out of the pass (``relink_held_at``) until its event is listed
    again; a due advisory of a listed event whose listing holds an item that is no report row or a row without a
    canonical uuid is read again; the items of an event's reports index that are no report rows count under
    ``cisa_ics``. Event 201 holds the five CISA ICS advisories; the stand-in graph holds no target, so every
    advisory keeps its CVEs and its energy sector unresolved."""

    def test_a_held_advisory_is_never_due(self):
        ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
        rules = {VA: ctx.link_rules(VA)}
        past = NOW - timedelta(minutes=1)
        retry = {"label": VA, "link_rules": rules[VA], "links_pending": False, "unresolved_total": 2}
        retry["links_retry_after"] = past
        for state in (retry, {**retry, "links_pending": True}, {**retry, "link_rules": "an-older-rule-set"}):
            assert rl.relink_due(state, rules, NOW) is True
            assert rl.relink_due({**state, rn.RELINK_HELD_AT: past}, rules, NOW) is False

    @pytest.mark.parametrize("why", ["retry", "pending", "rules"])
    def test_a_due_advisory_whose_row_no_longer_binds_is_read_once_and_held(self, why, caplog):
        graph = _linked_graph()
        ref, *others = ICS_REFS
        assert graph.nodes[ref]["unresolved_cves"] > 0 and graph.nodes[ref]["label"] == VA
        if why == "retry":
            _due_now(graph, ref)
        elif why == "pending":
            graph.nodes[ref]["links_pending"] = True
        else:
            graph.nodes[ref]["link_rules"] = "an-older-rule-set"
        events = _events(201, 302)
        events[ICS_EVENT]["info"] = "Not an EdgeGuard event"  # the row now fails binding (rejected/event_name)
        view = f"/eventReports/view/{ICS_UUIDS[ref]}"
        misp = ReportMisp(events)
        with caplog.at_level(logging.WARNING):
            first = _phase(_events(302), graph, "incremental", misp=misp)
        assert view in misp.paths("GET"), "due: read again by its uuid"
        assert first.stats["report_records_rejected"]["cisa_ics"] == {"rejected/event_name": 1}
        assert first.stats["report_relink_held"] == 1 and first.stats["report_errors"] == 0
        assert graph.holds == [(VA, [ref])], "the advisory label's hold statement"
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None
        assert all(rn.RELINK_HELD_AT not in graph.nodes[other] for other in others + OTX_REFS)
        assert f"[REPORT-SYNC-UNBOUND] event={ICS_EVENT}: 1 row(s)" in caplog.text
        held_at = graph.nodes[ref][rn.RELINK_HELD_AT]
        for _run in range(2):
            misp = ReportMisp(events)
            again = _phase(_events(302), graph, "incremental", misp=misp)
            assert view not in misp.paths("GET"), "its event is not listed and nothing changed: not read again"
            assert again.stats["report_records_rejected"].get("cisa_ics", {}) == {}, "not counted again"
            assert again.stats["report_relink"]["due"] == 0 and again.stats["report_relink_held"] == 0
            assert graph.nodes[ref][rn.RELINK_HELD_AT] == held_at, "the first hold stays"
        assert ref in graph.nodes, "the node is kept"

    def test_a_held_advisory_is_released_by_the_write_of_its_row_once_it_binds_again(self):
        graph = _linked_graph()
        ref = ICS_REFS[0]
        _due_now(graph, ref)
        events = _events(201, 302)
        events[ICS_EVENT]["info"] = "Not an EdgeGuard event"
        _phase(_events(302), graph, "incremental", misp=ReportMisp(events))
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None
        sync = _phase(_events(201, 302), graph, "incremental")
        assert rn.RELINK_HELD_AT not in graph.nodes[ref]
        counts = sync.stats["report_records"]["cisa_ics"]
        assert (counts["written"], counts["unchanged"]) == (1, len(ICS_REFS) - 1), "the held node is written"
        _due_now(graph, ref)
        misp = ReportMisp(_events(201, 302))
        _phase(_events(302), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{ICS_UUIDS[ref]}" in misp.paths("GET"), "due again: read again"

    def test_a_due_advisory_read_again_soft_deleted_in_misp_is_held_until_its_event_is_listed(self, caplog):
        graph = _linked_graph()
        ref = ICS_REFS[0]
        _due_now(graph, ref)
        events = _events(201, 302)
        for row in events[ICS_EVENT]["EventReport"]:
            if row["uuid"] == ICS_UUIDS[ref]:
                row["deleted"] = True
        with caplog.at_level(logging.WARNING):
            first = _phase(_events(302), graph, "incremental", misp=ReportMisp(events))
        assert first.stats["report_records"]["cisa_ics"]["deleted_in_misp"] == 1
        assert graph.nodes[ref][rn.RELINK_HELD_AT] is not None and first.stats["report_relink_held"] == 1
        assert "[REPORT-RELINK] 1 record(s) read again for their links are soft-deleted in MISP" in caplog.text
        misp = ReportMisp(events)
        again = _phase(_events(302), graph, "incremental", misp=misp)
        assert f"/eventReports/view/{ICS_UUIDS[ref]}" not in misp.paths("GET")
        assert again.stats["report_records"]["cisa_ics"]["deleted_in_misp"] == 0
        _phase(events, graph, "incremental")
        assert ref not in graph.nodes, "the reconcile of its listed event deletes it"

    @pytest.mark.parametrize("view_max", [None, "0"])
    @pytest.mark.parametrize("how", ["item", "no_uuid"])
    def test_a_due_advisory_hidden_by_an_unreadable_part_of_its_listed_event_is_read_again(
        self, how, view_max, monkeypatch, caplog
    ):
        if view_max is not None:
            monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", view_max)
        graph = _linked_graph()
        ref = ICS_REFS[0]
        graph.nodes[ref]["links_pending"] = True
        listed = _events(201, 302)
        hidden = []
        for row in listed[ICS_EVENT]["EventReport"]:
            if row["uuid"] != ICS_UUIDS[ref]:
                hidden.append(row)
            elif how == "item":
                hidden.append(None)  # an item that is no report row
            else:
                hidden.append({**row, "uuid": "not-a-uuid"})  # a row without a canonical uuid
        listed[ICS_EVENT]["EventReport"] = hidden
        misp = ReportMisp(_events(201, 302))
        with caplog.at_level(logging.WARNING):
            sync = _phase(listed, graph, "incremental", misp=misp)
        reads = [p for p in misp.paths("GET") if p.startswith("/eventReports/")]
        if view_max is None:
            assert reads == [f"/eventReports/view/{ICS_UUIDS[ref]}"]
        else:
            assert reads == [f"/eventReports/index/event_id:{ICS_EVENT}/context:all"]
        assert sync.stats["report_relink"]["due"] == 1 and sync.stats["report_relink"]["read"] == 1
        assert graph.nodes[ref]["links_pending"] is False, "linked"
        assert _written_plans(graph)[ref] == rl.VULNERABILITY_ADVISORY_LINK_TYPES
        assert f"[REPORT-SYNC-RECONCILE] event={ICS_EVENT}" in caplog.text and ref in graph.nodes
        assert sync.stats["report_errors"] == 0
        assert sync.stats["report_items_unreadable"]["cisa_ics"] == (1 if how == "item" else 0)

    def test_items_of_an_advisory_events_index_that_are_no_report_rows_count_under_cisa_ics(self, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_REPORT_RELINK_VIEW_MAX", "0")
        graph = _linked_graph()
        ref = ICS_REFS[0]
        _due_now(graph, ref)
        misp = ReportMisp(_events(201, 302))
        misp.index_answer[ICS_EVENT] = lambda _attempt: Response(200, misp.index_body(ICS_EVENT) + [None])
        sync = _phase(_events(302), graph, "incremental", misp=misp)
        stats = sync.stats
        assert stats["report_relink"]["by_index"] == 1 and stats["report_relink"]["read"] == 1
        assert stats["report_items_unreadable"]["cisa_ics"] == 1
        assert stats["report_records_rejected"]["cisa_ics"] == {"invalid/item": 1}
        assert stats["report_items_unreadable"]["alienvault_otx"] == 0
        assert _written_plans(graph)[ref] == tuple(
            t for t in rl.VULNERABILITY_ADVISORY_LINK_TYPES if graph.nodes[ref][rl.unresolved_key(t)]
        )
