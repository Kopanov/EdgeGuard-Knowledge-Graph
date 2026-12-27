"""The report phase of the MISP -> Neo4j sync (2026-11-28; build spec PR4-2 to PR4-5, PR4-10, PR4-14, §3.1-§3.8;
tests T4-6 to T4-24).

The sync reads an event's reports right after its fetch (the view's ``EventReport`` list, or the named reports index
for an answer without one), keeps them in the run's inbox, and after every event loop binds each row, writes the
report nodes, hands the records to the link pass and deletes the nodes of records deleted or gone in MISP.

The MISP answers are the test instance's of 2026-11-27 (``tests/fixtures/report_records_live_2026_11_27``, see its
PROVENANCE.md): the views of event 201 (CISA ICS, 3 attributes, 5 reports) and 302 (OTX, 34 attributes, 2 reports;
its report descriptions derived), the events' metadata rows and the writer organisation. ``tests/report_sync_doubles``
answers with them and stands in for the Neo4j client's report methods. These tests run the sync's real report reads
(``@pytest.mark.report_fetch``: ``tests/conftest.py`` stubs them for every other test).
"""

from __future__ import annotations

import copy
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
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

from report_sync_doubles import (  # noqa: E402
    MISP_URL,
    ReportGraph,
    ReportMisp,
    Response,
    index_row,
    rebuilt,
    record_row,
    view_event,
)

import neo4j_client as nc  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402

pytestmark = pytest.mark.report_fetch

OTX_EVENT, ICS_EVENT = "302", "201"


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    monkeypatch.delenv("EDGEGUARD_REPORT_SYNC_MAX_DELETIONS", raising=False)
    monkeypatch.setattr(rm.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    yield
    rm.INDEX_FETCH_STATE["truncated"] = False


def _syncer(misp: ReportMisp, graph: Any = None) -> rm.MISPToNeo4jSync:
    """A sync over *misp* whose item writes are recorded (``written``) and whose report methods use *graph*."""
    sync = rm.MISPToNeo4jSync(neo4j_client=graph if graph is not None else ReportGraph())
    sync.misp_url = MISP_URL
    sync.session = misp
    sync.written = []
    sync.sync_to_neo4j = lambda items: (sync.written.extend(items), (len(items), 0))[1]
    return sync


def _runner(monkeypatch, misp: ReportMisp, graph: ReportGraph, rows: List[Dict[str, Any]]) -> rm.MISPToNeo4jSync:
    """A sync whose ``run()`` lists *rows* (event index rows) and reads everything else from *misp*."""
    sync = _syncer(misp, graph)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(rows))
    return sync


def _events(*numbers: int) -> Dict[str, Dict[str, Any]]:
    return {str(n): view_event(n) for n in numbers}


def _records(stats: Dict[str, Any], outcome: str) -> int:
    return sum(counts.get(outcome, 0) for counts in stats["report_records"].values())


# --------------------------------------------------------------------------- T4-7 .. T4-11: collection


class TestCollection:
    def test_t4_7_an_incremental_run_without_changed_attributes_keeps_the_reports(self):
        """View 302: no attribute changed since the window start, so nothing is written, and the rows are in the
        inbox (the view's ``EventReport``, popped from the event before the attributes are parsed)."""
        misp = ReportMisp(_events(302))
        sync = _syncer(misp)
        newest = max(int(a["timestamp"]) for a in misp.events[OTX_EVENT]["Attribute"])
        sync._attr_since = datetime.fromtimestamp(newest + 1, tz=timezone.utc)
        seen: List[Dict[str, Any]] = []
        fetch = sync.fetch_event_details
        sync.fetch_event_details = lambda event_id: seen.append(fetch(event_id)) or seen[-1]
        sync.sync_to_neo4j = MagicMock()

        assert sync._process_single_event(OTX_EVENT, "EdgeGuard-alienvault_otx-2026-11-24", 34) == (0, 0)

        sync.sync_to_neo4j.assert_not_called()
        entry = sync._report_inbox[OTX_EVENT]
        assert (entry.path, entry.tags_known, entry.listing_complete) == ("view", True, True)
        assert [r.uuid for r in entry.rows] == [r["uuid"] for r in view_event(302)["EventReport"]]
        assert all(r.content is None for r in entry.rows), "the content is read once and not kept"
        assert all(read.sentinel == "v1" and read.record is not None for read in entry.reads)
        assert "EventReport" not in seen[0], "the reports leave the event before parse_attribute"
        assert misp.paths() == [f"/events/view/{OTX_EVENT}/excludeGalaxy:1"], "no index call for a view with reports"

    @pytest.mark.parametrize("incremental", [False, True])
    def test_t4_8_an_event_with_reports_and_no_attribute_is_processed_once(self, incremental):
        """View 201 with its attributes removed (the shape of the OTX companion event 137: no attribute, many
        reports): processed and counted once, the 5 rows in the inbox, on a full and an incremental run."""
        events = _events(201)
        events[ICS_EVENT]["Attribute"] = []
        sync = _syncer(ReportMisp(events))
        if incremental:
            sync._attr_since = datetime(2026, 1, 1, tzinfo=timezone.utc)
        assert sync._process_single_event(ICS_EVENT, "EdgeGuard-cisa_ics-2026-11-13", 0) == (0, 0)
        assert sync.stats["events_processed"] == 1 and sync.stats["events_failed"] == 0
        entry = sync._report_inbox[ICS_EVENT]
        assert len(entry.rows) == 5 and entry.listing_complete and entry.path == "view"

    def test_t4_9_a_paged_event_reads_its_reports_from_the_named_index(self):
        """Above EDGEGUARD_MISP_PAGED_FETCH_ABOVE (20,000) attributes the event comes from restSearch, which carries
        no reports: the rows come from ``GET /eventReports/index/event_id:<id>/context:all`` (no query string)."""
        misp = ReportMisp(_events(302))
        sync = _syncer(misp)
        paged = sync.fetch_event_details_paged(OTX_EVENT, 34)
        assert "EventReport" not in paged, "the paged fetch is unchanged: no reports"

        sync._process_single_event(OTX_EVENT, "EdgeGuard-alienvault_otx-2026-11-24", 25000)

        gets = [c for c in misp.calls if c[0] == "GET"]
        assert gets == [("GET", f"/eventReports/index/event_id:{OTX_EVENT}/context:all", None)]
        entry = sync._report_inbox[OTX_EVENT]
        assert (entry.path, entry.tags_known, entry.listing_complete) == ("index", False, True)
        assert [r.uuid for r in entry.rows] == [r["uuid"] for r in view_event(302)["EventReport"]]
        assert all(r.tags is None for r in entry.rows), "index rows carry no tags"
        assert len(sync.written) > 0, "the attributes are processed as before"

    def test_t4_10_a_view_failing_with_5xx_falls_back_to_pages_and_the_index(self):
        misp = ReportMisp(_events(302))
        misp.view_status[OTX_EVENT] = 503
        sync = _syncer(misp)
        sync._process_single_event(OTX_EVENT, "EdgeGuard-alienvault_otx-2026-11-24", 34)
        views = [p for p in misp.paths("GET") if p.startswith("/events/view/")]
        assert len(views) == rm.MAX_RETRIES + 1, "the view is retried, then the event is read in pages"
        assert "/events/restSearch" in misp.paths("POST")
        entry = sync._report_inbox[OTX_EVENT]
        assert entry.path == "index" and entry.listing_complete and len(entry.rows) == 2

    def test_t4_11_the_index_is_read_only_for_an_answer_without_the_list(self):
        sync = _syncer(ReportMisp(_events(302)))
        calls: List[str] = []
        sync.fetch_event_reports = lambda event_id: calls.append(event_id) or rr.ReportRowList()
        sync._collect_event_reports("7", "EdgeGuard-alienvault_otx-2026-11-24", {"id": "7", "Attribute": []}, None)
        assert calls == ["7"], "a dict without EventReport reads the index"
        sync._collect_event_reports("8", "EdgeGuard-alienvault_otx-2026-11-24", {"id": "8", "EventReport": []}, None)
        assert calls == ["7"], "an empty EventReport list is a complete listing"
        assert sync._report_inbox["8"].listing_complete and sync._report_inbox["8"].rows == ()

    def test_the_index_row_gives_the_creator_organisation(self):
        """The events index row's ``Orgc`` (with its uuid) binds the event's reports; the view's completes it."""
        sync = _syncer(ReportMisp(_events(302)))
        event = view_event(302)
        event.pop("Orgc")
        sync._collect_event_reports(OTX_EVENT, event["info"], event, index_row(302))
        assert sync._report_inbox[OTX_EVENT].orgc["uuid"] == "fcdb77ee-81ac-4884-864d-c97a6f1a07b7"
        assert sync._report_inbox[OTX_EVENT].event_tags == ["EdgeGuard"]

    def test_a_collection_error_is_kept_as_an_incomplete_listing(self, caplog):
        sync = _syncer(ReportMisp(_events(302)))

        def broken(_event_id):
            raise RuntimeError("secret body text")

        sync.fetch_event_reports = broken
        caplog.set_level(
            logging.INFO, logger="neo4j_error_text"
        )  # at DEBUG this module prints the texts, as documented
        with caplog.at_level(logging.DEBUG):
            sync._collect_event_reports("9", "x", {"id": "9"}, None)
        entry = sync._report_inbox["9"]
        assert not entry.listing_complete and entry.rows == ()
        assert "[REPORT-SYNC-FAILED] event=9 stage=listing RuntimeError" in caplog.text
        assert "secret body text" not in caplog.text


# --------------------------------------------------------------------------- the MISP reads (PR4-2)


class TestMispReads:
    def test_the_index_is_always_the_named_form(self):
        misp = ReportMisp(_events(201))
        rows = _syncer(misp).fetch_event_reports(ICS_EVENT)
        assert len(rows) == 5 and misp.calls == [("GET", f"/eventReports/index/event_id:{ICS_EVENT}/context:all", None)]

    @pytest.mark.parametrize(
        ("answer", "detail"),
        [
            (403, "HTTP 403"),
            (lambda _attempt: Response(200, {"EventReport": []}), "a body that is not a list (dict)"),
            (503, "HTTP 503"),
            (lambda _attempt: Response(200, "not json"), "a body that is not a list (str)"),
        ],
    )
    def test_a_failed_listing_is_none_and_never_logs_the_body(self, caplog, answer, detail):
        misp = ReportMisp(_events(201))
        marker = "BODY-MARKER-4a1f"
        if answer in (403, 503):
            status = answer
            answer = lambda _attempt: Response(status, {"message": marker})  # noqa: E731
        misp.index_answer[ICS_EVENT] = answer
        with caplog.at_level(logging.DEBUG):
            assert _syncer(misp).fetch_event_reports(ICS_EVENT) is None
        assert f"[REPORT-SYNC-FAILED] event={ICS_EVENT} stage=listing {detail}" in caplog.text
        assert marker not in caplog.text, "retry_with_backoff logs the message: path and status only"

    def test_a_body_that_is_not_json_names_the_path_only(self, caplog):
        misp = ReportMisp(_events(201))

        class _NotJson(Response):
            def json(self):
                raise ValueError("Expecting value: BODY-MARKER-77")

        misp.index_answer[ICS_EVENT] = lambda _attempt: _NotJson(200, None)
        with caplog.at_level(logging.DEBUG):
            assert _syncer(misp).fetch_event_reports(ICS_EVENT) is None
        assert "MispAnswerNotJson" in caplog.text and "BODY-MARKER-77" not in caplog.text

    def test_a_non_numeric_event_id_is_never_put_in_a_path(self):
        misp = ReportMisp(_events(201))
        assert _syncer(misp).fetch_event_reports("1/../../users") is None and misp.calls == []

    def test_one_report_by_its_uuid(self):
        misp = ReportMisp(_events(201))
        uuid = view_event(201)["EventReport"][0]["uuid"]
        row = _syncer(misp).fetch_event_report(uuid.upper())
        assert row.uuid == uuid and row.tags is None and misp.paths() == [f"/eventReports/view/{uuid}"]
        assert _syncer(misp).fetch_event_report("not-a-uuid") is None

    def test_event_meta_tells_gone_from_failed(self):
        misp = ReportMisp(_events(201))
        sync = _syncer(misp)
        assert sync.fetch_event_meta(ICS_EVENT)["info"] == "EdgeGuard-cisa_ics-2026-11-13"
        misp.gone.add(ICS_EVENT)
        assert sync.fetch_event_meta(ICS_EVENT) == {}, "no row: the event is gone"
        misp.meta_status["5"] = 403
        assert sync.fetch_event_meta("5") is None, "a failed request confirms nothing"
        assert misp.calls[0] == (
            "POST",
            "/events/restSearch",
            {"eventid": ICS_EVENT, "metadata": True, "returnFormat": "json"},
        )

    def test_the_writer_organisation_from_users_view_me(self):
        misp = ReportMisp({})
        sync = _syncer(misp)
        assert sync._read_writer_org() == ("1", "fcdb77ee-81ac-4884-864d-c97a6f1a07b7")
        misp.user_answer = (403, {"message": "Forbidden"})
        assert sync._read_writer_org() is None and sync._writer_org_failure == "HTTP 403"
        misp.user_answer = (200, {"User": {"id": "3"}})
        assert sync._read_writer_org() is None and sync._writer_org_failure == "the answer names no organisation"


# --------------------------------------------------------------------------- helpers of the phase tests

GREEN_OTX = rr.record_from_content(
    __import__("report_sync_doubles").load("records/alienvault_otx_otx_tlp_green.json")["event_report_index_row"][
        "EventReport"
    ]["content"]
)
ICS_ROWS = view_event(201)["EventReport"]
ICS_REFS = sorted(rr.record_from_content(r["content"])["record_ref"] for r in ICS_ROWS)


def _collect(sync: rm.MISPToNeo4jSync, events: Dict[str, Dict[str, Any]], *, via_index=()) -> None:
    """Fill the inbox as the event loops do: the view's rows, or the index's for the events in *via_index*."""
    for event_id, event in events.items():
        full = copy.deepcopy(event)
        if event_id in via_index:
            full.pop("EventReport", None)
        sync._collect_event_reports(event_id, event["info"], full, None)


def _phase(events, graph, mode, *, via_index=(), misp=None, stats=None) -> rm.MISPToNeo4jSync:
    """One report phase over *events* (id -> view ``Event``) against *graph*."""
    sync = _syncer(misp or ReportMisp(events), graph)
    sync.stats.update(stats or {})
    _collect(sync, events, via_index=via_index)
    sync._run_report_phase(mode)
    return sync


def _seeded_graph(*numbers: int) -> ReportGraph:
    """A graph as a full sync of the events left it."""
    graph = ReportGraph()
    sync = _phase(_events(*numbers), graph, "full")
    assert sync.stats["report_errors"] == 0
    return graph


def _ref_of(row: Dict[str, Any]) -> str:
    return rr.record_from_content(row["content"])["record_ref"]


def _broken_block(row: Dict[str, Any]) -> Dict[str, Any]:
    """*row* with one character of its record block changed (``invalid/block``)."""
    out = copy.deepcopy(row)
    at = out["content"].index('"digest": "') + len('"digest": "')
    out["content"] = out["content"][:at] + ("0" if out["content"][at] != "0" else "1") + out["content"][at + 1 :]
    assert rr.record_from_content(out["content"]) is None
    return out


# --------------------------------------------------------------------------- T4-12 .. T4-14: run() verdicts


class TestRunVerdict:
    @pytest.mark.parametrize("answer", [503, 403, "dict"])
    def test_t4_12_a_failed_listing_fails_the_run_and_keeps_the_events_nodes(self, monkeypatch, answer):
        misp = ReportMisp(_events(302))
        misp.view_without_reports.add(OTX_EVENT)
        misp.index_answer[OTX_EVENT] = (
            (lambda _attempt: Response(200, {"EventReport": []})) if answer == "dict" else answer
        )
        graph = ReportGraph()
        graph.seed(
            "alienvault_otx:000000000000000000000001",
            uuid="00000000-0000-5000-8000-000000000001",
            label="ThreatReport",
            misp_event_ids=[OTX_EVENT],
        )
        sync = _runner(monkeypatch, misp, graph, [index_row(302)])

        assert sync.run(incremental=False) is False

        assert sync.stats["report_errors"] == 1
        assert sync.stats["events_failed"] == 0 and sync.stats["events_processed"] == 1
        assert sync.written, "the event's attributes are synced"
        assert "1 report record step(s) failed" in sync._last_sync_failure_reason
        assert "merge/load" not in sync._last_sync_failure_reason, "nothing is added to total_errors"
        assert "alienvault_otx:000000000000000000000001" in graph.nodes and graph.deletes == []

    def test_t4_13_a_listing_that_recovers_on_the_retry_pass_is_no_error(self, monkeypatch):
        misp = ReportMisp(_events(302))
        misp.view_without_reports.add(OTX_EVENT)
        misp.index_answer[OTX_EVENT] = lambda attempt: (
            Response(403, {"message": "no"}) if attempt == 1 else Response(200, misp.index_body(OTX_EVENT))
        )
        graph = ReportGraph()
        sync = _runner(monkeypatch, misp, graph, [index_row(302)])
        calls: List[int] = []

        def flaky(items):
            calls.append(len(items))
            if len(calls) == 1:
                raise RuntimeError("transient write error")
            sync.written.extend(items)
            return len(items), 0

        sync.sync_to_neo4j = flaky

        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
        assert sync.stats["report_errors"] == 0 and _records(sync.stats, "written") == 2
        assert len(misp.paths()) and misp.paths().count(f"/eventReports/index/event_id:{OTX_EVENT}/context:all") == 2

    def test_t4_14_a_full_sync_writes_every_record_and_an_incremental_one_only_changes(self, monkeypatch):
        rows = [index_row(201), index_row(302)]
        graph = ReportGraph()
        for _ in range(2):
            sync = _runner(monkeypatch, ReportMisp(_events(201, 302)), graph, rows)
            assert sync.run(incremental=False) is True
            assert _records(sync.stats, "written") == 7 and _records(sync.stats, "unchanged") == 0
        sync = _runner(monkeypatch, ReportMisp(_events(201, 302)), graph, rows)
        assert sync.run(incremental=True, since=datetime(2026, 1, 1, tzinfo=timezone.utc)) is True
        assert _records(sync.stats, "written") == 0 and _records(sync.stats, "unchanged") == 7
        assert sync.stats["report_phase_mode"] == "incremental"

    def test_a_sector_run_writes_every_record_it_lists(self, monkeypatch):
        graph = _seeded_graph(201)
        sync = _runner(monkeypatch, ReportMisp(_events(201)), graph, [index_row(201)])
        assert sync.run(sector="energy") is True
        assert sync.stats["report_phase_mode"] == "listed" and _records(sync.stats, "written") == 5


# --------------------------------------------------------------------------- T4-15 / T4-16: the state key


def _move_row(events, index: int, to_event: str) -> None:
    row = events[ICS_EVENT]["EventReport"].pop(index)
    other = copy.deepcopy(events[ICS_EVENT])
    other.update(id=to_event, info="EdgeGuard-cisa_ics-2026-11-14", EventReport=[dict(row, event_id=to_event)])
    other["Attribute"] = []
    events[to_event] = other


def _change(case: str, events, graph, monkeypatch) -> int:
    """Apply *case* to the second run's inputs; returns how many records it should select."""
    rows = events[ICS_EVENT]["EventReport"]
    if case == "timestamp moved":
        rows[0]["timestamp"] = str(int(rows[0]["timestamp"]) + 60)
        return 1
    if case == "digest changed":
        record = rr.record_from_content(rows[0]["content"])
        rows[0]["content"] = rr.render_content(rebuilt(record, title=record["title"] + " (revised)"))
        return 1
    if case == "report tag tightened":
        rows[0]["Tag"] = [t for t in rows[0]["Tag"] if not t["name"].startswith("tlp:")] + [{"name": "tlp:amber"}]
        return 1
    if case == "event tag tightened":
        events[ICS_EVENT]["Tag"].append({"name": "tlp:amber"})
        return 5
    if case == "report tag removed":
        # the gating TLP stays white (the block's), only report_tag_tlp moves (white -> None)
        rows[0]["Tag"] = [t for t in rows[0]["Tag"] if not t["name"].startswith("tlp:")]
        return 1
    if case == "node absent":
        del graph.nodes[_ref_of(rows[0])]
        return 1
    if case == "event moved":
        _move_row(events, 0, "250")
        return 1
    if case == "rule version changed":
        monkeypatch.setattr(rn, "node_rules_version", lambda: "nodes-v1|000000000000")
        return 5
    assert case == "equal"
    return 0


class TestIncrementalSelection:
    @pytest.mark.parametrize(
        "case",
        [
            "timestamp moved",
            "digest changed",
            "report tag tightened",
            "report tag removed",
            "event tag tightened",
            "node absent",
            "event moved",
            "rule version changed",
            "equal",
        ],
    )
    def test_t4_15_a_record_is_written_when_its_state_key_differs(self, monkeypatch, case):
        graph = _seeded_graph(201)
        events = _events(201)
        expected = _change(case, events, graph, monkeypatch)
        sync = _phase(events, graph, "incremental")
        assert sync.stats["report_errors"] == 0
        assert _records(sync.stats, "written") == expected
        assert _records(sync.stats, "unchanged") == 5 - expected
        if case == "event tag tightened":
            assert {n["tlp"] for n in graph.nodes.values()} == {"amber"}
            assert all(n["title"] is None for n in graph.nodes.values()), "restricted: no title"
        if case == "event moved":
            moved = _ref_of(events["250"]["EventReport"][0])
            assert graph.nodes[moved]["misp_event_ids"] == ["250"] and graph.deletes == []
        if case == "report tag removed":
            node = graph.nodes[_ref_of(events[ICS_EVENT]["EventReport"][0])]
            assert (node["tlp"], node["report_tag_tlp"]) == ("white", None), "only report_tag_tlp changed"

    def test_t4_16_the_view_and_the_index_give_the_same_state(self):
        """A record read through the index (no report tags) keeps the report-tag level the view stored."""
        graph = _seeded_graph(201)
        assert {n["report_tag_tlp"] for n in graph.nodes.values()} == {"white"}
        sync = _phase(_events(201), graph, "incremental", via_index={ICS_EVENT})
        assert sync._report_inbox[ICS_EVENT].path == "index"
        assert _records(sync.stats, "unchanged") == 5 and _records(sync.stats, "written") == 0
        assert {n["report_tag_tlp"] for n in graph.nodes.values()} == {"white"}


# --------------------------------------------------------------------------- T4-17 .. T4-21: reconcile


class TestReconcile:
    def test_t4_17_soft_delete_then_restore(self):
        """Run 1 lists a row soft-deleted (``deleted: true``, the view's shape after L7): its node goes. Run 2 lists
        it live again with the same timestamp (a restore keeps it, L7b): the node is written again. The rows are
        view 201's with the flag changed."""
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0]["deleted"] = True
        sync = _phase(events, graph, "incremental")
        assert ref not in graph.nodes and len(graph.nodes) == 4
        assert sync._report_nodes_changed == {ref}, "2026-12-23: the settle visits the records that cite it"
        assert graph.deletes[-1][2:4] == ("row_deleted", ICS_EVENT)
        assert sync.stats["report_records"]["cisa_ics"]["deleted_in_misp"] == 1
        assert sync.stats["report_nodes_deleted"]["cisa_ics"]["row_deleted"] == 1
        assert sync.stats["report_rows_seen_deleted"] == 0, "its node existed: a deletion, not a row seen deleted"
        assert sync._report_inbox[ICS_EVENT].reads[0].sentinel == "unread", "a deleted row's content is not parsed"

        sync = _phase(_events(201), graph, "incremental")
        assert ref in graph.nodes and sync.stats["report_records"]["cisa_ics"]["written"] == 1
        assert sync._report_nodes_changed == {ref}, "2026-12-23: a new node, as for a record listed for the first time"

    def test_a_deleted_row_without_a_node_is_seen_not_deleted(self):
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0]["deleted"] = True
        graph = ReportGraph()
        sync = _phase(events, graph, "incremental")
        assert graph.deletes == [] and sync.stats["report_rows_seen_deleted"] == 1

    def test_t4_18_a_node_absent_from_a_complete_listing_goes(self):
        graph = _seeded_graph(201)
        events = _events(201)
        dropped = events[ICS_EVENT]["EventReport"].pop(2)
        _phase(events, graph, "incremental")
        assert _ref_of(dropped) not in graph.nodes
        assert graph.deletes[-1][1:4] == ((_ref_of(dropped),), "absent_in_event", ICS_EVENT)

    def test_t4_18_nothing_goes_when_the_listing_failed(self):
        graph = _seeded_graph(201)
        misp = ReportMisp(_events(201))
        misp.index_answer[ICS_EVENT] = 403
        sync = _phase(_events(201), graph, "incremental", via_index={ICS_EVENT}, misp=misp)
        assert sync.stats["report_errors"] == 1 and graph.deletes == [] and len(graph.nodes) == 5

    def test_t4_18_an_invalid_row_keeps_its_node(self):
        graph = _seeded_graph(201)
        events = _events(201)
        events[ICS_EVENT]["EventReport"][1] = _broken_block(events[ICS_EVENT]["EventReport"][1])
        sync = _phase(events, graph, "incremental")
        assert sync.stats["report_records"]["cisa_ics"]["invalid"] == 1
        assert len(graph.nodes) == 5 and graph.deletes == []

    @pytest.mark.parametrize("order", ["moved event last", "moved event first"])
    def test_t4_19_a_record_moved_to_another_event_survives(self, order):
        graph = _seeded_graph(201)
        events = _events(201)
        _move_row(events, 0, "250")
        if order == "moved event first":
            events = {"250": events["250"], ICS_EVENT: events[ICS_EVENT]}
        _phase(events, graph, "incremental")
        moved = _ref_of(events["250"]["EventReport"][0])
        assert moved in graph.nodes and graph.nodes[moved]["misp_event_ids"] == ["250"]
        assert graph.deletes == []


GONE_REF = "cisa_ics:ICSA-20-001-01"


def _graph_with_gone_event() -> ReportGraph:
    graph = _seeded_graph(201)
    graph.seed(
        GONE_REF, uuid="11111111-1111-5111-8111-111111111111", label="VulnerabilityAdvisory", misp_event_ids=["555"]
    )
    return graph


class TestGlobalSweep:
    def test_t4_20_a_full_sync_deletes_the_nodes_of_an_event_confirmed_gone(self):
        graph = _graph_with_gone_event()
        misp = ReportMisp(_events(201))
        misp.gone.add("555")
        sync = _phase(_events(201), graph, "full", misp=misp)
        assert GONE_REF not in graph.nodes
        assert graph.deletes == [("VulnerabilityAdvisory", (GONE_REF,), "event_gone", "555", (GONE_REF,))]
        assert sync.stats["report_nodes_deleted"]["cisa_ics"]["event_gone"] == 1 and sync.stats["report_errors"] == 0
        assert (
            "POST",
            "/events/restSearch",
            {"eventid": "555", "metadata": True, "returnFormat": "json"},
        ) in misp.calls

    @pytest.mark.parametrize(
        "case",
        ["index truncated", "an event failed", "a listing failed", "sector run", "incremental run", "event exists"],
    )
    def test_t4_20_no_sweep_unless_every_condition_holds(self, case):
        graph = _graph_with_gone_event()
        events = _events(201)
        misp = ReportMisp(events)
        misp.gone.add("555")
        stats: Dict[str, Any] = {}
        mode, via_index = "full", ()
        if case == "index truncated":
            stats["events_index_truncated"] = True
        elif case == "an event failed":
            stats["events_failed"] = 1
        elif case == "a listing failed":
            events["260"] = dict(copy.deepcopy(events[ICS_EVENT]), id="260", EventReport=[])
            misp = ReportMisp(events)
            misp.gone.add("555")
            misp.index_answer["260"] = 403
            via_index = {"260"}
        elif case == "sector run":
            mode = "listed"
        elif case == "incremental run":
            mode = "incremental"
        else:
            misp.gone.discard("555")
            misp.events["555"] = dict(copy.deepcopy(events[ICS_EVENT]), id="555")
        _phase(events, graph, mode, misp=misp, stats=stats, via_index=via_index)
        assert GONE_REF in graph.nodes and graph.deletes == []

    def test_t4_20_the_sweep_itself_needs_every_listing_complete(self):
        """The phase counts a failed listing as a report error before the reconcile, which stops the sweep too; the
        reconcile does not rely on that: an incomplete listing alone stops it."""
        graph = _graph_with_gone_event()
        events = _events(201)
        misp = ReportMisp(events)
        misp.gone.add("555")
        sync = _syncer(misp, graph)
        _collect(sync, events)
        incomplete = sync._report_inbox[ICS_EVENT]._replace(listing_complete=False)
        inbox = {**sync._report_inbox, "260": incomplete._replace(event_id="260", rows=(), reads=())}
        sync._reconcile_reports(inbox, graph.report_node_states(), "full")
        assert GONE_REF in graph.nodes and graph.deletes == [] and sync.stats["report_errors"] == 0

    def test_t4_20_a_failed_confirmation_keeps_the_nodes_and_counts(self, caplog):
        graph = _graph_with_gone_event()
        misp = ReportMisp(_events(201))
        misp.meta_status["555"] = 403
        with caplog.at_level(logging.ERROR):
            sync = _phase(_events(201), graph, "full", misp=misp)
        assert GONE_REF in graph.nodes and graph.deletes == []
        assert sync.stats["report_errors"] == 1
        assert "[REPORT-SYNC-FAILED] stage=reconcile event 555: could not confirm that it is gone" in caplog.text


def _many_absent(graph: ReportGraph, n: int, *, managed: bool = True) -> None:
    for i in range(n):
        graph.seed(
            f"cisa_ics:ICSA-99-{i:03d}-01",
            uuid=f"22222222-2222-5222-8222-{i:012d}",
            label="VulnerabilityAdvisory",
            misp_event_ids=[ICS_EVENT],
            edgeguard_managed=managed,
        )


class TestDeletionCap:
    def test_t4_21_more_candidates_than_the_cap_deletes_none_and_fails_the_run(self, monkeypatch, caplog):
        graph = _seeded_graph(201)
        _many_absent(graph, 101)
        sync = _runner(monkeypatch, ReportMisp(_events(201)), graph, [index_row(201)])
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=True, since=datetime(2026, 1, 1, tzinfo=timezone.utc)) is False
        assert graph.deletes == [] and len(graph.nodes) == 106
        refused = [r for r in caplog.records if "[REPORT-SYNC-RECONCILE-REFUSED]" in r.getMessage()]
        assert len(refused) == 1
        assert (
            refused[0]
            .getMessage()
            .startswith("[REPORT-SYNC-RECONCILE-REFUSED] 101 + 0 nodes would be deleted, limit 100")
        )
        assert sync.stats["report_deletions_refused"] == 101 and sync.stats["report_errors"] == 1
        assert "report record step(s) failed" in sync._last_sync_failure_reason

    def test_t4_21_the_cap_counts_only_edgeguard_nodes(self):
        graph = _seeded_graph(201)
        _many_absent(graph, 100)
        graph.seed(
            "cisa_ics:ICSA-98-000-01",
            uuid="33333333-3333-5333-8333-333333333333",
            label="VulnerabilityAdvisory",
            misp_event_ids=[ICS_EVENT],
            edgeguard_managed=None,
        )
        sync = _phase(_events(201), graph, "incremental")
        assert sync.stats["report_errors"] == 0
        assert sum(len(d[4]) for d in graph.deletes) == 100
        assert "cisa_ics:ICSA-98-000-01" in graph.nodes, "a partner's node is neither counted nor deleted"

    def test_t4_21_zero_disables_deletion(self, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_REPORT_SYNC_MAX_DELETIONS", "0")
        graph = _seeded_graph(201)
        _many_absent(graph, 3)
        sync = _phase(_events(201), graph, "incremental")
        assert graph.deletes == [] and sync.stats["report_errors"] == 0
        assert sync.stats["report_deletions_refused"] == 3

    @pytest.mark.parametrize(("value", "limit"), [("", 100), ("abc", 100), ("-4", 100), ("7", 7), ("0", 0)])
    def test_the_cap_setting(self, monkeypatch, value, limit):
        import config

        monkeypatch.setenv("EDGEGUARD_REPORT_SYNC_MAX_DELETIONS", value)
        assert config.report_sync_max_deletions() == limit


# --------------------------------------------------------------------------- T4-22 / T4-23: binding outcomes


def _otx_row(record, report_id: str, **overrides) -> Dict[str, Any]:
    return record_row(record, OTX_EVENT, report_id=report_id, **overrides)


class TestBindingOutcomes:
    def test_t4_22_rejected_and_invalid_rows_are_counted_and_the_run_stays_green(self, monkeypatch):
        from prometheus_client import REGISTRY

        def counter(source, reason):
            return (
                REGISTRY.get_sample_value(
                    "edgeguard_sync_report_records_rejected_total", {"source": source, "reason": reason}
                )
                or 0.0
            )

        before = counter("cisa_ics", "rejected/event_name")
        events = _events(201, 302)
        ics_record = rr.record_from_content(ICS_ROWS[0]["content"])
        events[OTX_EVENT]["EventReport"] += [
            record_row(ics_record, OTX_EVENT, report_id="9101"),  # an advisory in an OTX event: event_name
            _broken_block(_otx_row(GREEN_OTX, "9102")),
        ]
        sync = _runner(monkeypatch, ReportMisp(events), ReportGraph(), [index_row(201), index_row(302)])
        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
        records = sync.stats["report_records"]
        assert records["cisa_ics"]["rejected"] == 1 and records["alienvault_otx"]["invalid"] == 1
        assert records["alienvault_otx"]["written"] == 2 and records["cisa_ics"]["written"] == 5
        for counts in records.values():
            assert counts["listed"] == sum(v for k, v in counts.items() if k != "listed")
        assert sync.stats["report_records_rejected"]["cisa_ics"] == {"rejected/event_name": 1}
        gauge = REGISTRY.get_sample_value(
            "edgeguard_sync_report_records", {"source": "cisa_ics", "outcome": "rejected"}
        )
        assert gauge == 1.0
        assert REGISTRY.get_sample_value("edgeguard_sync_report_errors") == 0.0
        assert counter("cisa_ics", "rejected/event_name") == before + 1

    def test_t4_22_a_source_whose_rows_all_fail_the_organisation_fails_the_run(self, monkeypatch, caplog):
        events = _events(201, 302)
        events[OTX_EVENT]["Orgc"] = {"id": "9", "name": "Elsewhere", "uuid": "99999999-9999-4999-8999-999999999999"}
        rows = [index_row(201), dict(index_row(302), Orgc=events[OTX_EVENT]["Orgc"])]
        sync = _runner(monkeypatch, ReportMisp(events), ReportGraph(), rows)
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=False) is False
        assert sync.stats["report_errors"] == 1
        assert sync.stats["report_records"]["alienvault_otx"]["rejected"] == 2
        assert sync.stats["report_records"]["cisa_ics"]["written"] == 5
        assert "[REPORT-BINDING-ORG] alienvault_otx: 2 report row(s) rejected" in caplog.text

    def test_a_single_foreign_row_next_to_accepted_ones_does_not_fail_the_run(self, monkeypatch):
        events = _events(302)
        events["303"] = dict(
            copy.deepcopy(events[OTX_EVENT]),
            id="303",
            Attribute=[],
            Orgc={"id": "9", "uuid": "99999999-9999-4999-8999-999999999999"},
        )
        events["303"]["EventReport"] = [
            record_row(rebuilt(GREEN_OTX, record_id="5f0000000000000000000303"), "303", report_id="9201")
        ]
        rows = [index_row(302), dict(index_row(302), id="303", Orgc=events["303"]["Orgc"])]
        sync = _runner(monkeypatch, ReportMisp(events), ReportGraph(), rows)
        assert sync.run(incremental=False) is True
        assert sync.stats["report_records"]["alienvault_otx"]["rejected"] == 1

    @pytest.mark.parametrize("answer", [(403, {"message": "Forbidden"}), (200, {"User": {"id": "2"}})])
    def test_t4_23_an_unreadable_writer_organisation_writes_and_deletes_nothing(self, monkeypatch, caplog, answer):
        """The answer of ``/users/view/me`` has the recorded keys (``User``, ``Organisation``) or lacks them."""
        graph = _seeded_graph(201)
        _many_absent(graph, 1)
        misp = ReportMisp(_events(201))
        misp.user_answer = answer
        sync = _runner(monkeypatch, misp, graph, [index_row(201)])
        writes = len(graph.writes)
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=False) is False
        assert len(graph.writes) == writes and graph.deletes == [] and len(graph.nodes) == 6
        assert sync.stats["report_errors"] == 1
        assert sync.stats["report_records"]["cisa_ics"]["failed"] == 5
        assert "[REPORT-SYNC-FAILED] stage=org" in caplog.text
        assert misp.paths().count("/users/view/me") == 1, "read once per run"

    def test_the_organisation_is_read_only_when_a_row_reaches_that_step(self, monkeypatch):
        events = _events(201)
        events[ICS_EVENT]["EventReport"] = [dict(r, deleted=True) for r in events[ICS_EVENT]["EventReport"]]
        misp = ReportMisp(events)
        _phase(events, ReportGraph(), "incremental", misp=misp)
        assert "/users/view/me" not in misp.paths()

    def test_a_description_edited_in_misp_is_accepted_and_counted(self, caplog):
        events = _events(302)
        row = events[OTX_EVENT]["EventReport"][0]
        record = rr.record_from_content(row["content"])
        row["content"] = row["content"].replace(record["description"], record["description"] + " Edited.", 1)
        with caplog.at_level(logging.INFO):
            sync = _phase(events, ReportGraph(), "full")
        assert sync.stats["report_records_description_edited"] == 1
        assert f"[REPORT-SYNC-EDITED] uuid={row['uuid']} record_ref={record['record_ref']}" in caplog.text

    def test_a_record_listed_twice_is_written_once(self, caplog):
        events = _events(201)
        _move_row(events, 0, "250")
        events[ICS_EVENT]["EventReport"].insert(
            0, dict(events["250"]["EventReport"][0], event_id=ICS_EVENT, timestamp="1")
        )
        graph = ReportGraph()
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, "full")
        moved = _ref_of(events["250"]["EventReport"][0])
        assert graph.nodes[moved]["misp_event_ids"] == ["250"], "the newer report timestamp wins"
        assert (
            f"[REPORT-SYNC-DUPLICATE] {moved} is listed in events 201 and 250; the row of event 250 is kept, the other "
            "counts duplicate"
        ) in caplog.text
        counts = sync.stats["report_records"]["cisa_ics"]
        assert (counts["listed"], counts["written"], counts["unchanged"], counts["duplicate"]) == (6, 5, 0, 1)
        assert counts["listed"] == sum(v for k, v in counts.items() if k != "listed")

    @pytest.mark.parametrize("mode", ["full", "incremental"])
    def test_a_record_listed_twice_counts_one_row_duplicate_and_its_node_once(self, caplog, mode):
        """INV-7 compares written + unchanged with the nodes: the row not bound is no node, so it counts
        ``duplicate``, never ``unchanged``. On a full run the one node is written; on an incremental run over a graph
        that holds it with the same state it is unchanged. One ``[REPORT-SYNC-DUPLICATE]`` line per duplicate row."""
        events = _events(201)
        _move_row(events, 0, "250")
        events[ICS_EVENT]["EventReport"].insert(
            0, dict(events["250"]["EventReport"][0], event_id=ICS_EVENT, timestamp="1")
        )
        graph = ReportGraph()
        if mode == "incremental":
            _phase(copy.deepcopy(events), graph, "full")
            caplog.clear()
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, mode)
        counts = sync.stats["report_records"]["cisa_ics"]
        assert counts["written"] + counts["unchanged"] == len(graph.nodes) == 5
        assert counts["duplicate"] == 1
        assert counts["listed"] == sum(v for k, v in counts.items() if k != "listed") == 6
        lines = [r for r in caplog.records if r.getMessage().startswith("[REPORT-SYNC-DUPLICATE]")]
        assert len(lines) == counts["duplicate"]


# --------------------------------------------------------------------------- T4-24: order


class TestOrder:
    def test_t4_24_the_report_phase_runs_after_every_event_loop_and_before_the_sector_labels(self, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", "10")  # event 302 (34 attributes) is deferred
        graph = ReportGraph()
        events = _events(201, 302)
        events["150"] = dict(
            copy.deepcopy(events[ICS_EVENT]), id="150", info="EdgeGuard-cisa_ics-2026-11-12", EventReport=[]
        )
        rows = [index_row(201), index_row(302), dict(index_row(201), id="150", info="EdgeGuard-cisa_ics-2026-11-12")]
        sync = _runner(monkeypatch, ReportMisp(events), graph, rows)
        order: List[str] = []
        graph.on_call = order.append
        process = sync._process_single_event
        attempts: Dict[str, int] = {}

        def processing(event_id, info, count=0):
            attempts[event_id] = attempts.get(event_id, 0) + 1
            order.append(f"event {event_id}")
            if event_id == "150" and attempts[event_id] == 1:
                raise RuntimeError("first pass failure")
            return process(event_id, info, count)

        monkeypatch.setattr(sync, "_process_single_event", processing)
        phase = sync._run_report_phase
        monkeypatch.setattr(sync, "_run_report_phase", lambda mode: (order.append("report phase"), phase(mode)))

        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
        # smallest first (201 and 150 hold 3 attributes), 302 deferred, then the retry of 150
        assert order[:4] == [f"event {ICS_EVENT}", "event 150", f"event {OTX_EVENT}", "event 150"]
        # 2026-11-28: the link pass after the node writes (one context read, one link write over every record),
        # before the sector labels (build spec §3.1)
        assert order[4:] == [
            "report phase",
            "report_node_states",
            "merge_reports_batch",
            "merge_reports_batch",
            "report_link_context_rows",
            "write_report_links",
            "apply_sector_labels",
        ]

    def test_t4_24_the_phase_is_skipped_and_counted_with_neo4j_down(self):
        graph = ReportGraph()
        sync = _syncer(ReportMisp(_events(201)), graph)
        _collect(sync, _events(201))
        sync._consecutive_conn_failures = 3
        sync._run_report_phase("full")
        assert sync.stats["report_errors"] == 1 and graph.calls == []

    def test_a_failed_state_read_writes_nothing(self):
        graph = ReportGraph()
        graph.fail_states = True
        sync = _phase(_events(201), graph, "full")
        assert sync.stats["report_errors"] == 1 and graph.writes == []

    def test_nothing_listed_on_an_incremental_run_reads_only_the_node_states(self):
        """2026-11-28 (PR5-7): with nothing listed, the phase reads the node states once to see whether a record is
        due for re-linking; none is, so nothing else is read or written."""
        graph = ReportGraph()
        sync = _syncer(ReportMisp({}), graph)
        sync._run_report_phase("incremental")
        assert graph.calls == ["report_node_states"] and sync.stats["report_errors"] == 0

    def test_nothing_listed_and_a_failed_state_read_is_a_report_error(self):
        graph = ReportGraph()
        graph.fail_states = True
        sync = _syncer(ReportMisp({}), graph)
        sync._run_report_phase("incremental")
        assert graph.calls == ["report_node_states"] and sync.stats["report_errors"] == 1

    def test_a_failed_node_write_is_a_report_error(self):
        graph = ReportGraph()
        graph.fail_write.add(ICS_REFS[0])
        sync = _phase(_events(201), graph, "full")
        assert sync.stats["report_errors"] == 1
        assert sync.stats["report_records"]["cisa_ics"]["failed"] == 1
        assert sync.stats["report_records"]["cisa_ics"]["written"] == 4

    def test_a_raising_node_write_fails_every_row_of_the_label(self, caplog):
        graph = ReportGraph()

        def broken(*_a, **_k):
            raise KeyError("SECRET-TEXT")

        graph.merge_reports_batch = broken
        with caplog.at_level(logging.ERROR):
            sync = _phase(_events(201), graph, "full")
        assert sync.stats["report_errors"] == 5, "every record of the label counts as failed"
        assert "[REPORT-SYNC-FAILED] stage=node_write VulnerabilityAdvisory: KeyError" in caplog.text
        assert "SECRET-TEXT" not in caplog.text

    @pytest.mark.parametrize("step", ["_reconcile_reports", "_bind_report_rows", "delete_report_nodes"])
    def test_an_exception_in_the_phase_is_one_report_error_with_its_type_only(self, monkeypatch, caplog, step):
        """The phase-level handler: an exception from a step that has no handler of its own stops the phase as one
        report error (``stage=phase``, its type only) and fails the run."""
        graph = ReportGraph()

        def broken(*_a, **_k):
            raise KeyError("SECRET-TEXT")

        if step == "delete_report_nodes":
            graph.seed(
                "cisa_ics:ICSA-99-999-01",
                uuid="55555555-5555-5555-8555-555555555555",
                label="VulnerabilityAdvisory",
                misp_event_ids=[ICS_EVENT],
            )
            graph.delete_report_nodes = broken
        sync = _runner(monkeypatch, ReportMisp(_events(201, 302)), graph, [index_row(201), index_row(302)])
        if step != "delete_report_nodes":
            monkeypatch.setattr(sync, step, broken)
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=False) is False
        assert sync.stats["report_errors"] == 1
        failed = r"\[REPORT-SYNC-FAILED\] stage=phase KeyError at \w+\.py:\d+: the report phase stopped"
        assert re.search(failed, caplog.text)
        assert "SECRET-TEXT" not in caplog.text
        assert "report record step(s) failed" in sync._last_sync_failure_reason

    def test_every_incomplete_listing_is_one_report_error(self):
        """Two events whose reports could not be listed: two report errors (one per event), nothing deleted."""
        graph = _seeded_graph(201)
        sync = _syncer(ReportMisp(_events(201)), graph)
        _collect(sync, _events(201))
        entry = sync._report_inbox[ICS_EVENT]._replace(listing_complete=False, rows=(), reads=())
        sync._report_inbox = {ICS_EVENT: entry, "260": entry._replace(event_id="260")}
        sync._run_report_phase("incremental")
        assert sync.stats["report_errors"] == 2 and graph.deletes == []

    def test_the_link_pass_gets_every_accepted_record(self, monkeypatch):
        seen: List[Any] = []
        graph = _seeded_graph(201)
        monkeypatch.setattr(
            rm.MISPToNeo4jSync,
            "_run_report_link_pass",
            lambda self, accepted, mode: seen.append((mode, accepted)) or {"errors": 2, "created": 3},
        )
        sync = _phase(_events(201), graph, "incremental")
        mode, accepted = seen[-1]
        assert mode == "incremental" and sorted(a.record_ref for a in accepted) == ICS_REFS
        assert not any(a.selected for a in accepted), "selected or not, every accepted record is handed on"
        assert sync.stats["report_errors"] == 2 and sync.stats["report_links_created"] == 3

    def test_the_default_link_pass_writes_nothing(self):
        sync = _syncer(ReportMisp({}))
        out = sync._run_report_link_pass([], "full")
        assert (out["created"], out["deleted"], out["errors"], out["deferred"]) == (0, 0, 0, 0)
        assert out["unresolved"] == {
            "alienvault_otx": dict.fromkeys(rm.REPORT_MEMBER_KINDS["alienvault_otx"], 0),
            "cisa_ics": {"cves": 0, "sectors": 0},
        }


# --------------------------------------------------------------------------- the summary line


def test_the_summary_line_counts_every_outcome(monkeypatch, caplog):
    events = _events(201, 302)
    events[OTX_EVENT]["EventReport"].append(_broken_block(_otx_row(GREEN_OTX, "9102")))
    graph = ReportGraph()
    sync = _runner(monkeypatch, ReportMisp(events), graph, [index_row(201), index_row(302)])
    with caplog.at_level(logging.INFO):
        assert sync.run(incremental=False) is True
    lines = [r for r in caplog.records if r.getMessage().startswith("[REPORT-SYNC] mode=")]
    assert len(lines) == 1 and lines[0].levelno == logging.WARNING
    # 2026-11-28: the stand-in graph holds no target, so every member the plans state is unresolved; the total comes
    # from the plans the writer got (it follows the shipped actor reference, revoked map and key rules: 87 of the OTX
    # records and 9 of the 5 advisories on 2026-11-28), so a reference update does not break this test of the summary
    # line
    plans = [plan for written, _rebuild in graph.link_writes for plan in written]
    unresolved = sum(links.members for plan in plans for links in plan.types.values())
    advisories = [plan for plan in plans if plan.label == "VulnerabilityAdvisory"]
    assert len(plans) == 7 and unresolved > 0
    assert len(advisories) == 5 and sum(links.members for plan in advisories for links in plan.types.values()) == 9, (
        "the advisories' members count too: 7 CVEs, 2 deployment sectors"
    )
    assert lines[0].getMessage() == (
        "[REPORT-SYNC] mode=full: 8 report rows in 2 events (alienvault_otx 3, cisa_ics 5); 7 written, 0 unchanged, "
        "0 duplicates, 0 deleted in MISP, 0 rejected, 1 invalid, 0 not records, 0 failed; 0 unreadable items; "
        f"0 deletions refused; links: 0 created, 0 deleted, {unresolved} unresolved; 0 re-links deferred"
    )


def test_the_summary_line_counts_a_duplicate_row_and_an_unreadable_item_apart(monkeypatch, caplog):
    """A record listed in two events and an item that is no report row: the rows still sum (6 CISA ICS rows: 5
    written, 1 duplicate), the item is no row, and either makes the line a WARNING."""
    events = _events(201)
    _move_row(events, 0, "250")
    events[ICS_EVENT]["EventReport"].insert(0, dict(events["250"]["EventReport"][0], event_id=ICS_EVENT, timestamp="1"))
    events[ICS_EVENT]["EventReport"].append(None)
    rows = [index_row(201), dict(index_row(201), id="250", info="EdgeGuard-cisa_ics-2026-11-14")]
    sync = _runner(monkeypatch, ReportMisp(events), ReportGraph(), rows)
    with caplog.at_level(logging.INFO):
        assert sync.run(incremental=False) is True
    lines = [r for r in caplog.records if r.getMessage().startswith("[REPORT-SYNC] mode=")]
    assert len(lines) == 1 and lines[0].levelno == logging.WARNING
    assert (
        lines[0]
        .getMessage()
        .startswith(
            "[REPORT-SYNC] mode=full: 6 report rows in 2 events (alienvault_otx 0, cisa_ics 6); 5 written, 0 unchanged, "
            "1 duplicates, 0 deleted in MISP, 0 rejected, 0 invalid, 0 not records, 0 failed; 1 unreadable items; "
        )
    )
    assert sync.stats["report_items_unreadable"] == {"alienvault_otx": 0, "cisa_ics": 1, "other": 0}


@pytest.mark.parametrize(
    "outcome, warn",
    [(o, True) for o in ("duplicate", "rejected", "invalid", "failed", "unreadable item", "refused deletion")]
    + [(o, False) for o in ("listed", "written", "unchanged", "deleted_in_misp", "not_record")],
)
def test_any_loss_alone_makes_the_summary_line_a_warning(outcome, warn):
    """A record that did not reach the graph must not pass as plain information: nobody reads those lines. A record
    MISP no longer holds, or a report of another kind, is no loss."""
    sync = _syncer(ReportMisp({}))
    assert sync._report_summary_line()[0] is False
    if outcome == "unreadable item":
        sync.stats["report_items_unreadable"]["cisa_ics"] = 1
    elif outcome == "refused deletion":
        sync.stats["report_deletions_refused"] = 1
    else:
        assert outcome in sync.stats["report_records"]["cisa_ics"]
        sync.stats["report_records"]["cisa_ics"][outcome] = 1
    assert sync._report_summary_line()[0] is warn


# --------------------------------------------------------------------------- T4-6: what the logs may hold

MARK = "MKR7c41"


def test_t4_6_no_log_line_holds_report_text_an_answer_body_or_a_rejected_ref(monkeypatch, caplog):
    """An amber record, a rejected record (copied under another uuid), an advisory in an OTX event (rejected) and an
    invalid block, each with a marker in its title, description, report name and block, and an event whose report
    listing answers 403 with a marker in its body: no log line of the run holds a marker (so no text, no body and no
    record_ref of a rejected block)."""
    events = _events(201, 302)
    amber = rebuilt(
        GREEN_OTX,
        record_id="5f00000000000000000a0001",
        tlp="amber",
        title=f"{MARK} amber title",
        description=f"{MARK} amber description " * 30,
        targeted_countries=[f"{MARK}land"],
        tags=[f"{MARK}-tag"],
    )
    copied = rebuilt(
        GREEN_OTX,
        record_id=f"{MARK}0000000000000000002",
        title=f"{MARK} rejected title",
        description=f"{MARK} rejected description",
    )
    ics_record = rebuilt(
        rr.record_from_content(ICS_ROWS[0]["content"]),
        title=f"{MARK} advisory title",
        description=f"{MARK} advisory description",
    )
    invalid = rebuilt(
        GREEN_OTX,
        record_id=f"{MARK}0000000000000000004",
        title=f"{MARK} invalid title",
        description=f"{MARK} invalid description",
    )
    events[OTX_EVENT]["EventReport"] += [
        _otx_row(amber, "9301", name=f"{MARK} name", Tag=[{"name": "tlp:amber"}]),
        _otx_row(copied, "9302", name=f"{MARK} name", uuid="44444444-4444-5444-8444-444444444444"),
        record_row(ics_record, OTX_EVENT, report_id="9303", name=f"{MARK} name"),
        _broken_block(_otx_row(invalid, "9304", name=f"{MARK} name")),
    ]
    misp = ReportMisp(events)
    misp.view_without_reports.add(ICS_EVENT)
    misp.index_answer[ICS_EVENT] = lambda _attempt: Response(403, {"message": f"{MARK} body of the answer"})
    graph = ReportGraph()
    sync = _runner(monkeypatch, misp, graph, [index_row(201), index_row(302)])

    with caplog.at_level(logging.DEBUG):
        sync.run(incremental=False)

    assert sync.stats["report_records"]["alienvault_otx"]["rejected"] == 1
    assert sync.stats["report_records"]["cisa_ics"]["rejected"] == 1
    assert sync.stats["report_records"]["alienvault_otx"]["invalid"] == 1
    node = graph.nodes[amber["record_ref"]]
    assert node["tlp"] == "amber" and node["title"] is None and node["summary"] is None
    assert any("[REPORT-SYNC-REJECTED]" in r.getMessage() for r in caplog.records)
    leaking = [r.getMessage() for r in caplog.records if MARK in r.getMessage()]
    assert leaking == []
    assert MARK not in caplog.text


# --------------------------------------------------------------------------- the content read once


def test_classify_reads_the_same_from_a_kept_content_read():
    """``classify_report`` gives the same answer from ``read_content`` as from the row's content, for every row of
    both views and for the rows the phase tests build."""
    rows = [*view_event(201)["EventReport"], *view_event(302)["EventReport"]]
    rows += [_broken_block(rows[0]), dict(rows[1], content="no record here"), dict(rows[2], deleted=True)]
    rows.append(dict(rows[3], content=rows[3]["content"].replace(rr.SENTINEL, "<!-- edgeguard:report-meta v2 -->")))
    for raw in rows:
        row = rr.report_rows([raw])[0]
        event = view_event(201) if raw["event_id"] == ICS_EVENT else view_event(302)
        kwargs = dict(
            event_id=raw["event_id"],
            event_info=event["info"],
            event_orgc=event["Orgc"],
            writer_org=("1", "fcdb77ee-81ac-4884-864d-c97a6f1a07b7"),
            trusted=True,
        )
        direct = rr.classify_report(row, **kwargs)
        kept = rr.classify_report(
            row._replace(content=None),
            content_read=rr.read_content(row.content, parse=row.deleted is False),
            **kwargs,
        )
        assert kept == direct
    with pytest.raises(ValueError):
        live = rr.report_rows([rows[0]])[0]
        rr.classify_report(
            live._replace(content=None), content_read=rr.read_content(live.content, parse=False), **kwargs
        )


# --------------------------------------------------------------------------- once-per-run lines


def test_a_report_tag_level_other_than_the_block_is_counted_with_the_record_ref(caplog):
    events = _events(201)
    row = events[ICS_EVENT]["EventReport"][0]
    row["Tag"] = [t for t in row["Tag"] if not t["name"].startswith("tlp:")] + [{"name": "tlp:green"}]
    with caplog.at_level(logging.WARNING):
        sync = _phase(events, ReportGraph(), "full")
    assert sync.stats["report_tlp_tag_mismatch"] == 1
    assert "[REPORT-TLP-TAG-MISMATCH] 1 record(s) whose report tags state another TLP than their block" in caplog.text
    assert _ref_of(row) in caplog.text


def test_unmapped_countries_and_unknown_sectors_are_logged_once_per_run(caplog):
    events = _events(201, 302)
    otx_row = events[OTX_EVENT]["EventReport"][0]
    record = rr.record_from_content(otx_row["content"])
    otx_row["content"] = rr.render_content(rebuilt(record, targeted_countries=["Atlantis", "Germany"]))
    ics_row = events[ICS_EVENT]["EventReport"][0]
    advisory = rr.record_from_content(ics_row["content"])
    ics_row["content"] = rr.render_content(rebuilt(advisory, deployment_sectors=["Space Systems", "Energy"]))
    with caplog.at_level(logging.WARNING):
        sync = _phase(events, ReportGraph(), "full")
    countries = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[REPORT-COUNTRY-UNMAPPED]")]
    sectors = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[ICS-SECTOR-UNKNOWN]")]
    assert countries == ["[REPORT-COUNTRY-UNMAPPED] 1 distinct: Atlantis"]
    assert sectors == [f"[ICS-SECTOR-UNKNOWN] {advisory['record_ref']} Space Systems"]
    assert sync.stats["report_countries_unmapped"] == 1 and sync.stats["ics_sector_values_unknown"] == 1


# --------------------------------------------------------------------------- 2026-11-28 review: the rule tables


class TestRuleTables:
    def test_a_country_table_that_cannot_be_read_fails_the_run_before_any_read_or_write(
        self, monkeypatch, caplog, tmp_path
    ):
        """PR6b-2: the table loads at the run's start; a broken one gives one clear line and no MISP read, no item or
        report write, instead of one ``stage=node_row`` line per record after the whole attribute pass."""
        import country_codes as cc

        monkeypatch.setattr(cc, "TABLE_PATH", tmp_path / "missing.json")
        monkeypatch.setattr(cc, "_table", None)
        graph = ReportGraph()
        misp = ReportMisp(_events(201, 302))
        sync = _runner(monkeypatch, misp, graph, [index_row(201), index_row(302)])
        listed: List[int] = []
        monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: listed.append(1) or [])
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=False) is False
        assert listed == [] and misp.calls == [], "no MISP read"
        assert sync.written == [] and graph.calls == [], "no item or report write"
        lines = [r.getMessage() for r in caplog.records if "stage=country_table" in r.getMessage()]
        assert len(lines) == 1 and lines[0].startswith("[REPORT-SYNC-FAILED] stage=country_table")
        assert "CountryTableError" in lines[0]
        assert "stage=node_row" not in caplog.text
        assert "country_codes.json" in sync._last_sync_failure_reason
        assert sync.stats["report_errors"] == 1

    @pytest.mark.parametrize("content", [None, "{not json"], ids=["missing", "unreadable"])
    @pytest.mark.parametrize("incremental", [True, False], ids=["daily", "baseline"])
    def test_an_unavailable_actor_reference_fails_the_run_before_any_read_or_write(
        self, monkeypatch, caplog, tmp_path, content, incremental
    ):
        """2026-12-21: without the reference the settle would close the ATTRIBUTED_TO links of the nodes the run wrote
        and fail it at its end; the run now ends at its start, before it connects."""
        path = tmp_path / "reference.json"
        if content is not None:
            path.write_text(content)
        monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(path))
        graph = ReportGraph()
        misp = ReportMisp(_events(201, 302))
        sync = _runner(monkeypatch, misp, graph, [index_row(201), index_row(302)])
        reached: List[str] = []
        monkeypatch.setattr(sync, "connect", lambda: reached.append("connect") or True)
        monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: reached.append("list"))
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=incremental) is False
        assert reached == [] and misp.calls == [], "no schema setup and no MISP read"
        assert sync.written == [] and graph.calls == [], "no item or report write"
        lines = [r.getMessage() for r in caplog.records if "[REPORT-SYNC-FAILED]" in r.getMessage()]
        assert len(lines) == 1 and "stage=actor_reference" in lines[0] and str(path) in lines[0]
        assert "nothing was read or written" in sync._last_sync_failure_reason

    def test_the_next_run_of_the_instance_reads_the_restored_reference(self, monkeypatch, tmp_path):
        monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(tmp_path / "missing.json"))
        sync = _runner(monkeypatch, ReportMisp(_events(201)), ReportGraph(), [index_row(201)])
        assert sync.run(incremental=False) is False
        monkeypatch.delenv("EDGEGUARD_CANONICAL_THREAT_ACTORS")
        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
        assert sync._report_actor_reference().is_not_actor("ClickFix")


# --------------------------------------------------------------------------- 2026-11-28 review: reconcile guards


class TestReconcileGuards:
    def test_an_item_that_is_no_row_keeps_every_node_of_its_event(self, caplog):
        """The item is no row: it is in no row outcome (they sum to the 4 rows), counted apart and as
        ``invalid/item``, and logged under its own tag, so ``[REPORT-SYNC-INVALID]`` lines count invalid rows only."""
        graph = _seeded_graph(201)
        events = _events(201)
        ref = _ref_of(events[ICS_EVENT]["EventReport"][2])
        events[ICS_EVENT]["EventReport"][2] = None
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, "incremental")
        assert ref in graph.nodes and graph.deletes == []
        counts = sync.stats["report_records"]["cisa_ics"]
        assert (counts["listed"], counts["unchanged"], counts["invalid"]) == (4, 4, 0)
        assert counts["listed"] == sum(v for k, v in counts.items() if k != "listed")
        assert sync.stats["report_items_unreadable"]["cisa_ics"] == 1
        assert sync.stats["report_records_rejected"]["cisa_ics"] == {"invalid/item": 1}
        assert (
            "[REPORT-SYNC-ITEM] event=201: 1 item(s) of the report answer are no report rows (not read, no row "
            "outcome; counted invalid/item)"
        ) in caplog.text
        assert (
            "[REPORT-SYNC-RECONCILE] event=201: 1 item(s) that are no report rows and 0 row(s) without a canonical "
            "uuid; no report node of this event deleted as absent (1 kept)"
        ) in caplog.text
        assert "[REPORT-SYNC-INVALID]" not in caplog.text
        assert sync.stats["report_errors"] == 0

    def test_a_garbled_index_item_keeps_every_node_of_its_event(self):
        graph = _seeded_graph(201)
        events = _events(201)
        misp = ReportMisp(events)
        body = misp.index_body(ICS_EVENT)
        ref = _ref_of(events[ICS_EVENT]["EventReport"][1])
        body[1] = {"EventReport": "garbled"}
        misp.index_answer[ICS_EVENT] = lambda _attempt: Response(200, body)
        sync = _phase(events, graph, "incremental", via_index={ICS_EVENT}, misp=misp)
        assert sync._report_inbox[ICS_EVENT].skipped == 1
        assert ref in graph.nodes and graph.deletes == []
        assert sync.stats["report_records"]["cisa_ics"]["invalid"] == 0
        assert sync.stats["report_records"]["cisa_ics"]["listed"] == 4
        assert sync.stats["report_items_unreadable"]["cisa_ics"] == 1

    def test_a_row_without_a_uuid_keeps_every_node_of_its_event(self, caplog):
        graph = _seeded_graph(201)
        events = _events(201)
        ref = _ref_of(events[ICS_EVENT]["EventReport"][0])
        del events[ICS_EVENT]["EventReport"][0]["uuid"]
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, "incremental")
        assert ref in graph.nodes and graph.deletes == []
        assert sync.stats["report_records_rejected"]["cisa_ics"] == {"invalid/uuid": 1}
        assert sync.stats["report_records"]["cisa_ics"]["invalid"] == 1
        assert sync.stats["report_items_unreadable"]["cisa_ics"] == 0
        assert (
            "[REPORT-SYNC-RECONCILE] event=201: 0 item(s) that are no report rows and 1 row(s) without a canonical "
            "uuid; no report node of this event deleted as absent (1 kept)"
        ) in caplog.text

    def test_control_a_row_gone_from_a_readable_listing_still_deletes_its_node(self):
        graph = _seeded_graph(201)
        events = _events(201)
        dropped = events[ICS_EVENT]["EventReport"].pop(0)
        _phase(events, graph, "incremental")
        assert _ref_of(dropped) not in graph.nodes
        assert graph.deletes[-1][2:4] == ("absent_in_event", ICS_EVENT)

    def test_a_soft_deleted_row_with_a_readable_uuid_still_goes_beside_an_unreadable_item(self):
        graph = _seeded_graph(201)
        events = _events(201)
        ref = _ref_of(events[ICS_EVENT]["EventReport"][0])
        events[ICS_EVENT]["EventReport"][0]["deleted"] = True
        events[ICS_EVENT]["EventReport"][3] = None
        _phase(events, graph, "incremental")
        assert ref not in graph.nodes and graph.deletes[-1][2] == "row_deleted"
        assert len(graph.nodes) == 4

    def test_a_soft_deleted_row_naming_another_event_keeps_the_node(self):
        graph = _seeded_graph(201)
        events = _events(201)
        ref = _ref_of(events[ICS_EVENT]["EventReport"][0])
        events[ICS_EVENT]["EventReport"][0].update(deleted=True, event_id="999")
        sync = _phase(events, graph, "incremental")
        assert ref in graph.nodes and graph.deletes == []
        assert sync.stats["report_records"]["cisa_ics"]["rejected"] == 1
        assert sync.stats["report_nodes_deleted"]["cisa_ics"]["row_deleted"] == 0
        assert sync.stats["report_rows_seen_deleted"] == 0

    def test_a_soft_deleted_row_naming_another_event_is_not_seen_deleted(self):
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0].update(deleted=True, event_id="999")
        sync = _phase(events, ReportGraph(), "incremental")
        assert sync.stats["report_rows_seen_deleted"] == 0

    def test_a_failed_delete_counts_no_row_as_seen_deleted(self):
        graph = _seeded_graph(201)
        events = _events(201)
        for row in events[ICS_EVENT]["EventReport"][:3]:
            row["deleted"] = True
        graph.delete_report_nodes = lambda label, refs, reason, *, event_id=None: nc.ReportDeleteResult((), False)
        sync = _phase(events, graph, "incremental")
        assert sync.stats["report_rows_seen_deleted"] == 0
        assert sync.stats["report_errors"] == 1 and len(graph.nodes) == 5

    def test_a_partly_failed_delete_counts_only_what_it_deleted(self):
        graph = _seeded_graph(201)
        events = _events(201)
        for row in events[ICS_EVENT]["EventReport"][:3]:
            row["deleted"] = True
        graph.fail_delete = True
        sync = _phase(events, graph, "incremental")
        assert sync.stats["report_nodes_deleted"]["cisa_ics"]["row_deleted"] == 1
        assert sync.stats["report_rows_seen_deleted"] == 0
        assert sync.stats["report_errors"] == 1 and len(graph.nodes) == 4

    def test_t4_24_a_failed_delete_statement_fails_the_run(self, monkeypatch, caplog):
        graph = _seeded_graph(201)
        events = _events(201)
        dropped = [events[ICS_EVENT]["EventReport"].pop(3), events[ICS_EVENT]["EventReport"].pop(3)]
        graph.fail_delete = True
        sync = _runner(monkeypatch, ReportMisp(events), graph, [index_row(201)])
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=True, since=datetime(2026, 1, 1, tzinfo=timezone.utc)) is False
        assert "report record step(s) failed" in sync._last_sync_failure_reason
        assert sync.stats["report_errors"] == 1
        assert (
            "[REPORT-SYNC-FAILED] stage=reconcile VulnerabilityAdvisory absent_in_event event 201: a delete "
            "statement failed"
        ) in caplog.text
        assert sync.stats["report_nodes_deleted"]["cisa_ics"]["absent_in_event"] == 1
        assert sum(_ref_of(row) in graph.nodes for row in dropped) == 1
        assert sync.stats["report_rows_seen_deleted"] == 0


def _many_gone(graph: ReportGraph, n: int, *, event: str = "555") -> None:
    for i in range(n):
        graph.seed(
            f"cisa_ics:ICSA-97-{i:03d}-01",
            uuid=f"66666666-6666-5666-8666-{i:012d}",
            label="VulnerabilityAdvisory",
            misp_event_ids=[event],
        )


class TestDeletionCapWithTheSweep:
    """B8: after ``edgeguard clear misp`` without a Neo4j wipe the candidates come from the global sweep alone."""

    def test_a_misp_emptied_without_a_neo4j_wipe_deletes_nothing(self, monkeypatch, caplog):
        graph = _seeded_graph(201)
        _many_gone(graph, 101)
        misp = ReportMisp(_events(201))
        misp.gone.add("555")
        sync = _runner(monkeypatch, misp, graph, [index_row(201)])
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=False) is False
        assert graph.deletes == []
        refused = [r.getMessage() for r in caplog.records if "[REPORT-SYNC-RECONCILE-REFUSED]" in r.getMessage()]
        assert len(refused) == 1
        assert refused[0].startswith("[REPORT-SYNC-RECONCILE-REFUSED] 0 + 101 nodes would be deleted, limit 100")
        assert sync.stats["report_deletions_refused"] == 101 and sync.stats["report_errors"] == 1

    def test_per_event_and_sweep_candidates_add_up(self):
        graph = _seeded_graph(201)
        _many_absent(graph, 60)
        _many_gone(graph, 41)
        misp = ReportMisp(_events(201))
        misp.gone.add("555")
        sync = _phase(_events(201), graph, "full", misp=misp)
        assert graph.deletes == [] and sync.stats["report_deletions_refused"] == 101

    def test_over_the_cap_already_the_sweep_asks_no_confirmation_and_counts_every_candidate(self):
        graph = _seeded_graph(201)
        _many_absent(graph, 101)
        _many_gone(graph, 5)
        misp = ReportMisp(_events(201))
        misp.gone.add("555")
        sync = _phase(_events(201), graph, "full", misp=misp)
        assert graph.deletes == []
        assert not any(c[1] == "/events/restSearch" for c in misp.calls), "no confirmation once over the cap"
        assert sync.stats["report_deletions_refused"] == 106


class TestSweepGuards:
    def test_t4_20_a_record_moved_out_of_a_gone_event_survives_the_sweep(self):
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        graph.nodes[ref]["misp_event_ids"] = ["555"]  # an earlier run left it in event 555, now gone
        misp = ReportMisp(_events(201))
        misp.gone.add("555")
        sync = _phase(_events(201), graph, "full", misp=misp)
        assert ref in graph.nodes and graph.nodes[ref]["misp_event_ids"] == ["201"]
        assert graph.deletes == [] and sync.stats["report_errors"] == 0
        assert not any(c[1] == "/events/restSearch" for c in misp.calls), "a live uuid is never a sweep candidate"

    @pytest.mark.parametrize("case", ["node write failed", "a source all rejected for its organisation"])
    def test_t4_20_a_report_error_so_far_stops_the_sweep(self, case):
        graph = _graph_with_gone_event()
        if case == "node write failed":
            events = _events(201)
            graph.fail_write.add(ICS_REFS[0])
        else:
            events = _events(201, 302)
            events[OTX_EVENT]["Orgc"] = {"id": "9", "name": "Elsewhere", "uuid": "99999999-9999-4999-8999-999999999999"}
        misp = ReportMisp(events)
        misp.gone.add("555")
        sync = _phase(events, graph, "full", misp=misp)
        assert sync.stats["report_errors"] == 1
        assert GONE_REF in graph.nodes and graph.deletes == []
        assert not any(c[1] == "/events/restSearch" for c in misp.calls)


# --------------------------------------------------------------------------- 2026-11-28 review: organisation rule


FOREIGN_ORGC = {"id": "9", "name": "Elsewhere", "uuid": "99999999-9999-4999-8999-999999999999"}


class TestOrganisationRuleByMode:
    def test_an_incremental_window_holding_only_a_foreign_copy_does_not_fail_the_run(self, monkeypatch, caplog):
        graph = _seeded_graph(201, 302)
        events = _events(201)
        foreign = view_event(302)
        foreign.update(id="303", Attribute=[], Orgc=FOREIGN_ORGC)
        foreign["EventReport"] = [
            record_row(rebuilt(GREEN_OTX, record_id="5f0000000000000000000303"), "303", report_id="9201")
        ]
        events["303"] = foreign
        rows = [index_row(201), dict(index_row(302), id="303", Orgc=FOREIGN_ORGC)]
        sync = _runner(monkeypatch, ReportMisp(events), graph, rows)
        with caplog.at_level(logging.WARNING):
            assert sync.run(incremental=True, since=datetime(2026, 1, 1, tzinfo=timezone.utc)) is True
        assert sync.stats["report_errors"] == 0
        assert sync.stats["report_records"]["alienvault_otx"]["rejected"] == 1
        lines = [r for r in caplog.records if r.getMessage().startswith("[REPORT-BINDING-ORG] alienvault_otx")]
        assert len(lines) == 1 and lines[0].levelno == logging.WARNING

    def test_an_incremental_run_fails_when_a_record_edgeguard_wrote_is_under_another_organisation(
        self, monkeypatch, caplog
    ):
        graph = _seeded_graph(201, 302)
        events = _events(201, 302)
        events[OTX_EVENT]["Orgc"] = FOREIGN_ORGC
        rows = [index_row(201), dict(index_row(302), Orgc=FOREIGN_ORGC)]
        sync = _runner(monkeypatch, ReportMisp(events), graph, rows)
        with caplog.at_level(logging.ERROR):
            assert sync.run(incremental=True, since=datetime(2026, 1, 1, tzinfo=timezone.utc)) is False
        assert sync.stats["report_errors"] == 1
        assert "[REPORT-BINDING-ORG] alienvault_otx: 2 report row(s) rejected" in caplog.text
        assert "2 of them records EdgeGuard wrote before" in caplog.text
        assert len(graph.nodes) == 7 and graph.deletes == [], "the nodes are kept"


# --------------------------------------------------------------------------- 2026-11-28 review: report tags unread


class TestReportTagsUnread:
    def test_a_record_read_through_the_index_without_a_carried_level_is_counted(self, caplog):
        with caplog.at_level(logging.WARNING):
            sync = _phase(_events(201), ReportGraph(), "full", via_index={ICS_EVENT})
        assert sync.stats["report_tags_unread"] == {"alienvault_otx": 0, "cisa_ics": 5}
        assert "[REPORT-TAGS-UNREAD] event=201: 5 record(s) gated without their report tags" in caplog.text
        assert any(line.startswith("[REPORT-TAGS-UNREAD] 5 record(s)") for line in sync._report_summary_extra_lines())

    def test_a_paged_event_counts_its_records(self, caplog):
        misp = ReportMisp(_events(302))
        sync = _syncer(misp, ReportGraph())
        sync._process_single_event(OTX_EVENT, "EdgeGuard-alienvault_otx-2026-11-24", 25000)
        with caplog.at_level(logging.WARNING):
            sync._run_report_phase("full")
        assert sync._report_inbox[OTX_EVENT].path == "index"
        assert sync.stats["report_tags_unread"]["alienvault_otx"] == 2
        assert f"[REPORT-TAGS-UNREAD] event={OTX_EVENT}: 2 record(s)" in caplog.text

    def test_a_carried_level_gates_and_is_not_counted(self):
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        graph.nodes[ref]["report_tag_tlp"] = "amber"
        sync = _phase(_events(201), graph, "incremental", via_index={ICS_EVENT})
        assert graph.nodes[ref]["tlp"] == "amber" and graph.nodes[ref]["title"] is None
        assert sync.stats["report_tags_unread"]["cisa_ics"] == 0
        assert sync._report_summary_extra_lines() == []

    def test_a_view_read_is_never_counted(self):
        sync = _phase(_events(201, 302), ReportGraph(), "full")
        assert sync.stats["report_tags_unread"] == {"alienvault_otx": 0, "cisa_ics": 0}


# --------------------------------------------------------------------------- 2026-11-28 review: node rule versions


def test_nodes_left_on_another_rule_version_are_counted(caplog):
    graph = _seeded_graph(201, 302)
    for node in graph.nodes.values():
        node["node_rules_version"] = "nodes-v1|000000000000"
    with caplog.at_level(logging.WARNING):
        sync = _phase(_events(201), graph, "incremental")
    assert _records(sync.stats, "written") == 5, "the listed event's records are written again"
    assert sync.stats["report_nodes_other_rules"] == 2, "the OTX event was not listed"
    assert (
        "[REPORT-SYNC-RULES] 2 report node(s) were written under another node rule version (ThreatReport 2)"
        in caplog.text
    )
    assert any(line.startswith("[REPORT-SYNC-RULES] 2 report node(s)") for line in sync._report_summary_extra_lines())
    sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_nodes_other_rules"] == 0


# --------------------------------------------------------------------------- 2026-11-28 review: rows that do not bind


def _amber_tags() -> List[Dict[str, str]]:
    return [{"name": "EdgeGuard"}, {"name": "tlp:amber"}]


class TestUnboundRowsWithANode:
    @pytest.mark.parametrize("mode", ["incremental", "full"])
    def test_a_report_tagged_amber_whose_block_broke_is_restricted(self, mode, caplog):
        graph = _seeded_graph(201)
        events = _events(201)
        row = events[ICS_EVENT]["EventReport"][0]
        ref = _ref_of(row)
        row["Tag"] = _amber_tags()
        events[ICS_EVENT]["EventReport"][0] = _broken_block(row)
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, mode)
        node = graph.nodes[ref]
        assert node["tlp"] == "amber" and node.get("title") is None and node.get("summary") is None
        assert set(node) - {"label"} <= rn.RESTRICTED_KEEP["VulnerabilityAdvisory"]
        assert graph.deletes == [] and sync.stats["report_errors"] == 0
        assert sync.stats["report_nodes_restricted_unbound"] == 1
        assert "[REPORT-SYNC-TLP-TIGHTENED] event=201: 1 report node(s)" in caplog.text
        assert f"{row['uuid']}={ref} (amber)" in caplog.text
        assert graph.nodes[_ref_of(ICS_ROWS[1])]["tlp"] == "white", "the other records are untouched"

    def test_a_report_tagged_amber_whose_content_holds_no_record_is_restricted(self, caplog):
        graph = _seeded_graph(201)
        events = _events(201)
        row = events[ICS_EVENT]["EventReport"][0]
        ref = _ref_of(row)
        row.update(Tag=_amber_tags(), content="A report edited by hand, without its record.")
        with caplog.at_level(logging.WARNING):
            sync = _phase(events, graph, "incremental")
        assert sync.stats["report_records"]["cisa_ics"]["not_record"] == 1
        node = graph.nodes[ref]
        assert node["tlp"] == "amber" and node.get("title") is None
        assert sync.stats["report_unbound_rows_with_node"] == 1
        assert "[REPORT-SYNC-UNBOUND] event=201: 1 row(s) that do not bind still have a report node" in caplog.text
        assert "edited by hand" not in caplog.text

    def test_an_event_tagged_amber_and_renamed_restricts_every_node(self):
        graph = _seeded_graph(201)
        events = _events(201)
        events[ICS_EVENT]["Tag"].append({"name": "tlp:amber"})
        events[ICS_EVENT]["info"] = "Renamed by a MISP user"
        sync = _phase(events, graph, "incremental")
        assert sync.stats["report_records"]["cisa_ics"]["rejected"] == 5
        assert {n["tlp"] for n in graph.nodes.values()} == {"amber"}
        assert all(n.get("title") is None and n.get("summary") is None for n in graph.nodes.values())
        assert graph.deletes == [] and sync.stats["report_nodes_restricted_unbound"] == 5

    def test_an_unbound_row_never_loosens_or_rewrites_a_node_already_as_strict(self):
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        graph.nodes[ref]["tlp"] = "red"
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0]["Tag"] = _amber_tags()
        events[ICS_EVENT]["EventReport"][0] = _broken_block(events[ICS_EVENT]["EventReport"][0])
        sync = _phase(events, graph, "incremental")
        assert graph.nodes[ref]["tlp"] == "red" and graph.restricts == []
        assert sync.stats["report_nodes_restricted_unbound"] == 0 and sync.stats["report_unbound_rows_with_node"] == 1

    def test_an_unbound_row_of_a_public_record_is_counted_and_left_as_it_is(self):
        """2026-11-28: the node is only held out of the re-link pass (``relink_held_at``), nothing else changes."""
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        before = copy.deepcopy(graph.nodes[ref])
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0] = _broken_block(events[ICS_EVENT]["EventReport"][0])
        sync = _phase(events, graph, "incremental")
        held = graph.nodes[ref].pop(rn.RELINK_HELD_AT)
        assert held is not None and graph.nodes[ref] == before and graph.restricts == []
        assert graph.holds == [("VulnerabilityAdvisory", [ref])]
        assert sync.stats["report_unbound_rows_with_node"] == 1 and sync.stats["report_relink_held"] == 1

    def test_a_carried_report_level_counts_for_a_row_read_through_the_index(self):
        graph = _seeded_graph(201)
        ref = _ref_of(ICS_ROWS[0])
        graph.nodes[ref]["report_tag_tlp"] = "red"
        events = _events(201)
        events[ICS_EVENT]["EventReport"][0] = _broken_block(events[ICS_EVENT]["EventReport"][0])
        _phase(events, graph, "incremental", via_index={ICS_EVENT})
        assert graph.nodes[ref]["tlp"] == "red" and graph.nodes[ref]["report_tag_tlp"] == "red"

    def test_a_failed_restrict_is_a_report_error(self, caplog):
        graph = _seeded_graph(201)
        graph.fail_restrict = True
        events = _events(201)
        events[ICS_EVENT]["Tag"].append({"name": "tlp:amber"})
        events[ICS_EVENT]["info"] = "Renamed by a MISP user"
        with caplog.at_level(logging.ERROR):
            sync = _phase(events, graph, "incremental")
        assert sync.stats["report_errors"] == 1
        assert "[REPORT-SYNC-FAILED] stage=restrict VulnerabilityAdvisory: 5 report node(s) not restricted" in (
            caplog.text
        )
