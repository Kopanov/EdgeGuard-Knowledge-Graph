"""The report phase's result per report feed (2026-12-19, build spec slice S2a: S2-15, O-C9).

At the end of the sync's report phase the sync keeps, per report feed, whether the phase failed for it
(``MISPToNeo4jSync.report_phase_failed_feeds``, read by the settle of the same run) and stores it as
``Source.report_phase_failed_at`` (``Neo4jClient.write_report_phase_result``; now when it failed, null when it
succeeded), which the build reads (``Neo4jClient.read_report_phase_failed``). An error named for one feed (a listing of
its event, its records' organisation, a write of its records) fails that feed only; any other report error fails every
report feed. The statements run on a real Neo4j in ``tests/test_report_phase_result_neo4j.py``.
"""

from __future__ import annotations

import logging
import re
import sys
from pathlib import Path
from typing import Any, List

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from report_sync_doubles import ReportGraph, ReportMisp  # noqa: E402
from test_report_sync import ICS_EVENT, ICS_REFS, OTX_EVENT, _events, _phase, _quiet, _syncer  # noqa: E402,F401

import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402

BOTH_OK = {"alienvault_otx": False, "cisa_ics": False}


def _graph(calls: List[Any]) -> ReportGraph:
    graph = ReportGraph()
    graph.write_report_phase_result = lambda failed: calls.append(list(failed)) or 2  # type: ignore[attr-defined]
    return graph


def test_a_clean_phase_succeeds_for_every_feed():
    calls: List[Any] = []
    sync = _phase(_events(201, 302), _graph(calls), "full")
    assert sync.stats["report_errors"] == 0
    assert sync.report_phase_failed_feeds() == BOTH_OK
    assert calls == [[]], "stored: null on both feeds"


def test_no_result_before_the_phase():
    assert _syncer(ReportMisp({})).report_phase_failed_feeds() is None


def test_a_failed_write_of_one_feeds_records_fails_that_feed_only():
    calls: List[Any] = []
    graph = _graph(calls)
    graph.fail_write.add(ICS_REFS[0])
    sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_errors"] == 1
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": False, "cisa_ics": True}
    assert calls == [["cisa_ics"]]


def test_the_organisation_of_one_feeds_records_fails_that_feed_only():
    calls: List[Any] = []
    events = _events(201, 302)
    events[OTX_EVENT]["Orgc"] = {"id": "9", "name": "Elsewhere", "uuid": "99999999-9999-4999-8999-999999999999"}
    sync = _phase(events, _graph(calls), "full")
    assert sync.stats["report_errors"] == 1
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": True, "cisa_ics": False}
    assert calls == [["alienvault_otx"]]


def test_a_listing_of_one_feeds_event_fails_that_feed_only():
    calls: List[Any] = []
    events = _events(201, 302)
    sync = _syncer(ReportMisp(events), _graph(calls))
    sync._collect_event_reports(OTX_EVENT, events[OTX_EVENT]["info"], dict(events[OTX_EVENT]), None)

    def broken(_event_id):
        raise RuntimeError("listing")

    sync.fetch_event_reports = broken
    info = events[ICS_EVENT]["info"]
    sync._collect_event_reports(ICS_EVENT, info, {"id": ICS_EVENT, "info": info}, None)
    sync._run_report_phase("full")
    assert sync.stats["report_errors"] == 1
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": False, "cisa_ics": True}


def test_a_listing_of_an_event_of_no_report_feed_fails_every_feed():
    calls: List[Any] = []
    sync = _syncer(ReportMisp(_events(302)), _graph(calls))

    def broken(_event_id):
        raise RuntimeError("listing")

    sync.fetch_event_reports = broken
    sync._collect_event_reports("9", "not an EdgeGuard report event", {"id": "9"}, None)
    sync._run_report_phase("full")
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": True, "cisa_ics": True}


@pytest.mark.parametrize("step", ["_reconcile_reports", "_bind_report_rows"])
def test_an_error_named_for_no_feed_fails_every_feed(monkeypatch, step):
    calls: List[Any] = []
    graph = _graph(calls)

    def broken(*_a, **_k):
        raise KeyError("x")

    sync = _syncer(ReportMisp(_events(201, 302)), graph)
    monkeypatch.setattr(sync, step, broken)
    for event_id, event in _events(201, 302).items():
        sync._collect_event_reports(event_id, event["info"], dict(event), None)
    sync._run_report_phase("full")
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": True, "cisa_ics": True}
    assert calls == [["alienvault_otx", "cisa_ics"]]


def test_a_feed_error_beside_an_unnamed_one_fails_every_feed():
    # One write of a cisa_ics record fails (named); then one more report error is counted by hand, named for no feed
    # (the arithmetic only: errors above the named ones fail every feed). The unnamed stages that raise for real are
    # in the parametrized test above.
    calls: List[Any] = []
    graph = _graph(calls)
    graph.fail_write.add(ICS_REFS[0])
    sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_errors"] == 1 and sync._report_feed_errors == {"alienvault_otx": 0, "cisa_ics": 1}
    sync.stats["report_errors"] += 1  # one more error, named for no feed
    sync._record_report_phase_result(0)
    assert sync.report_phase_failed_feeds() == {"alienvault_otx": True, "cisa_ics": True}
    assert calls[-1] == ["alienvault_otx", "cisa_ics"]


def test_an_error_named_outside_the_phase_is_not_counted():
    sync = _syncer(ReportMisp({}))
    sync._count_report_feed_error("cisa_ics")  # no table before the phase: nothing to count
    sync._report_feed_errors = {"alienvault_otx": 0, "cisa_ics": 0}
    sync._count_report_feed_error("threatfox")
    sync._count_report_feed_error("cisa_ics", 0)
    assert sync._report_feed_errors == {"alienvault_otx": 0, "cisa_ics": 0}


def test_a_result_that_cannot_be_stored_is_one_more_report_error(caplog):
    graph = ReportGraph()

    def broken(_failed):
        raise RuntimeError("SECRET-TEXT")

    graph.write_report_phase_result = broken  # type: ignore[attr-defined]
    with caplog.at_level(logging.ERROR):
        sync = _phase(_events(201, 302), graph, "full")
    assert sync.stats["report_errors"] == 1
    failed = r"\[REPORT-SYNC-FAILED\] stage=result RuntimeError at \w+\.py:\d+: the report phase result was not stored"
    assert re.search(failed, caplog.text)
    assert "SECRET-TEXT" not in caplog.text
    assert sync.report_phase_failed_feeds() == BOTH_OK, "the run's own result is still known to its settle"


def test_a_client_without_the_writer_logs_a_warning(caplog):
    with caplog.at_level(logging.INFO):
        sync = _phase(_events(201, 302), ReportGraph(), "full")
    assert sync.stats["report_errors"] == 0
    assert "[REPORT-SYNC] the Neo4j client cannot store the report phase result: not stored" in caplog.text
    assert "[REPORT-SYNC] phase result: failed for no feed; succeeded for alienvault_otx, cisa_ics" in caplog.text


# --------------------------------------------------------------------------- the statements
def test_the_rows_name_every_report_feed():
    assert link_tlp.report_phase_result_rows(["cisa_ics"]) == [
        {"feed": "alienvault_otx", "failed": False},
        {"feed": "cisa_ics", "failed": True},
    ]
    with pytest.raises(ValueError):
        link_tlp.report_phase_result_rows(["threatfox"])


def test_the_statements():
    write, read = link_tlp.REPORT_PHASE_RESULT_WRITE, link_tlp.REPORT_PHASE_FAILED_QUERY
    assert write.startswith("UNWIND $rows AS row MATCH (s:Source {source_id: row.feed}) ")
    assert "MERGE" not in write and "CREATE" not in write, "a feed without its Source node stores nothing"
    assert "SET s.report_phase_failed_at = CASE WHEN row.failed = true THEN datetime() ELSE null END" in write
    assert read == (
        'MATCH (s:Source) WHERE s.source_id IN ["alienvault_otx", "cisa_ics"] '
        "RETURN s.source_id AS feed, s.report_phase_failed_at IS NOT NULL AS failed"
    )
    assert "'" not in write + read


def test_the_reader():
    rows = [{"feed": "cisa_ics", "failed": True}, {"feed": "alienvault_otx", "failed": False}, {"feed": "x"}]
    assert link_tlp.read_report_phase_failed(lambda q, p: rows) == {"alienvault_otx": False, "cisa_ics": True}
    assert link_tlp.read_report_phase_failed(lambda q, p: []) == BOTH_OK, "never recorded reads as not failed"


def test_the_client_raises_without_a_connection():
    client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
    client.driver = None
    with pytest.raises(RuntimeError):
        client.read_report_phase_failed()
    with pytest.raises(RuntimeError):
        client.write_report_phase_result([])
