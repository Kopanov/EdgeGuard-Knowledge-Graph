"""The MISP report reader of the acceptance checks (2026-11-28, ``src/misp_report_reader.py``; checks 17o / 17p and
``scripts/verify_report_links.py``).

On a fake ``urlopen``: the settings (a browser's User-Agent unless ``MISP_HTTP_USER_AGENT``, the ``Host`` header, TLS
verification by the services' rule), the requests (the paged ``/events/index``, then the named report index of each
report event only, never the instance-wide index), a failure on any answer other than HTTP 200 with JSON (naming the
request and status, never the body), and the binding of the rows as the sync binds them.

Real data: the Event Report index rows of ``tests/fixtures/report_records_live_2026_11_27/records`` (TLP:WHITE and
GREEN; the iMac's test MISP of 2026-11-27), the Organisation of its ``/users/view/me`` and the ``/events/index`` row
shape of ``tests/fixtures/misp_events_index_2026_11_01.json``.
"""

from __future__ import annotations

import copy
import io
import json
import ssl
import sys
import urllib.error
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import misp_report_reader as mrr  # noqa: E402
import report_records as rr  # noqa: E402
from neo4j_http_endpoint import BROWSER_USER_AGENT  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
META = json.loads((LIVE / "misp_event_meta_2026_11_27.json").read_text(encoding="utf-8"))
WRITER_ORG_UUID = META["users_view_me"]["Organisation"]["uuid"]
INDEX_ROW = json.loads((TESTS / "fixtures" / "misp_events_index_2026_11_01.json").read_text(encoding="utf-8"))[0]
ENERGY, GREEN, ICS = (
    "alienvault_otx_otx_actor_malware_energy",
    "alienvault_otx_otx_tlp_green",
    "cisa_ics_ics_medical_kind",
)


def _report_row(name: str) -> Dict[str, Any]:
    return json.loads((LIVE / "records" / f"{name}.json").read_text(encoding="utf-8"))["event_report_index_row"]


def _event(event_id: str, info: str, *, tags=("EdgeGuard",), orgc_uuid: str = WRITER_ORG_UUID) -> Dict[str, Any]:
    """An ``/events/index`` row of the recorded shape with another id, name, creator and tags."""
    row = copy.deepcopy(INDEX_ROW)
    row.update(id=event_id, info=info)
    row["Orgc"] = dict(row["Orgc"], uuid=orgc_uuid)
    row["EventTag"] = [{"Tag": {"id": str(i), "name": name}} for i, name in enumerate(tags)]
    return row


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def getcode(self) -> int:
        return self.status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeMisp:
    """Answers by path; records every request (method, path, headers, ssl context)."""

    def __init__(self, answers: Dict[str, Any]) -> None:
        self.answers = answers
        self.requests: List[Dict[str, Any]] = []

    def __call__(self, request, timeout, context):
        path = request.full_url.split("https://misp.test", 1)[1]
        self.requests.append(
            {"method": request.get_method(), "path": path, "headers": dict(request.header_items()), "context": context}
        )
        answer = self.answers.get(path)
        if answer is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b"SECRET BODY"))
        if isinstance(answer, tuple):
            return _Response(answer[0], answer[1])
        return _Response(200, json.dumps(answer).encode())

    def paths(self) -> List[str]:
        return [r["path"] for r in self.requests]


def _settings(**kw) -> mrr.MispSettings:
    return mrr.MispSettings(url="https://misp.test", api_key="k-123", **kw)


def _misp(events: List[Dict[str, Any]], reports: Dict[str, List[Dict[str, Any]]], **extra) -> FakeMisp:
    answers: Dict[str, Any] = {
        "/users/view/me": META["users_view_me"],
        f"/events/index/limit:{mrr.INDEX_PAGE_SIZE}/page:1": events,
    }
    for event_id, rows in reports.items():
        answers[f"/eventReports/index/event_id:{event_id}/context:all"] = rows
    answers.update(extra)
    return FakeMisp(answers)


# ---------------------------------------------------------------------------------------------------- settings


def test_the_settings_follow_the_services(monkeypatch):
    env = {"MISP_URL": "https://misp.example:8443/", "MISP_API_KEY": "key"}
    s = mrr.settings_from_env(env)
    assert (s.url, s.api_key, s.user_agent, s.verify, s.host) == (
        "https://misp.example:8443",
        "key",
        BROWSER_USER_AGENT,
        True,
        "",
    )
    s = mrr.settings_from_env(
        {
            **env,
            "MISP_HTTP_USER_AGENT": "EdgeGuard-check",
            "EDGEGUARD_MISP_HTTP_HOST": "misp-edgeguard",
            "EDGEGUARD_SSL_VERIFY": "false",
        }
    )
    assert (s.user_agent, s.host, s.verify) == ("EdgeGuard-check", "misp-edgeguard", False)
    assert mrr.settings_from_env({"MISP_API_KEY": "key"}).url == mrr.DEFAULT_MISP_URL
    with pytest.raises(mrr.MispReadError, match="MISP_API_KEY"):
        mrr.settings_from_env({"MISP_URL": "https://misp.test"})
    with pytest.raises(mrr.MispReadError, match="MISP_URL"):
        mrr.settings_from_env({"MISP_URL": "misp.test", "MISP_API_KEY": "key"})


def test_every_request_carries_the_key_the_agent_and_the_host():
    fake = _misp([], {})
    reader = mrr.MispReportReader(_settings(host="misp-edgeguard"), opener=fake)
    reader.writer_org()
    headers = {k.lower(): v for k, v in fake.requests[0]["headers"].items()}
    assert headers["authorization"] == "k-123" and headers["user-agent"] == BROWSER_USER_AGENT
    assert headers["host"] == "misp-edgeguard" and headers["accept"] == "application/json"
    assert fake.requests[0]["context"] is None, "verified with the default context"
    unverified = mrr.MispReportReader(_settings(verify=False), opener=fake)
    unverified.writer_org()
    context = fake.requests[-1]["context"]
    assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_NONE


@pytest.mark.parametrize(
    "answer, expected",
    [
        ((403, b"<html>Cloudflare 1010 SECRET BODY</html>"), "GET /users/view/me: HTTP 403"),
        (None, "GET /users/view/me: HTTP 404"),
        ((200, b"not json SECRET BODY"), "GET /users/view/me: a body that is not JSON"),
        ({"User": {}}, "names no organisation"),
    ],
)
def test_an_answer_other_than_200_json_raises_naming_the_request_never_the_body(answer, expected):
    fake = FakeMisp({"/users/view/me": answer} if answer is not None else {})
    with pytest.raises(mrr.MispReadError) as exc:
        mrr.MispReportReader(_settings(), opener=fake).writer_org()
    assert expected in str(exc.value) and "SECRET" not in str(exc.value)


def test_an_unreachable_misp_raises_with_the_error_type():
    def refused(request, timeout, context):
        raise urllib.error.URLError(ConnectionRefusedError("SECRET"))

    with pytest.raises(mrr.MispReadError) as exc:
        mrr.MispReportReader(_settings(), opener=refused).get("/users/view/me")
    assert str(exc.value) == "GET /users/view/me: URLError"


# ---------------------------------------------------------------------------------------------------- the events


def test_only_the_report_events_are_read_each_by_its_named_index(monkeypatch):
    monkeypatch.setattr(mrr, "INDEX_PAGE_SIZE", 2)
    page1 = [
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports"),
        _event("53", "EdgeGuard-cisa_kev-2026-11-01"),
    ]
    page2 = [
        _event("152", "EdgeGuard-cisa_ics-2026-11-08"),
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports"),
    ]
    page3 = [{"Event": _event("302", "EdgeGuard-alienvault_otx-2026-11-24")}]
    fake = FakeMisp(
        {
            "/events/index/limit:2/page:1": page1,
            "/events/index/limit:2/page:2": page2,
            "/events/index/limit:2/page:3": page3,
        }
    )
    reader = mrr.MispReportReader(_settings(), opener=fake)
    assert reader.listed_event_ids is None
    events = reader.report_events()
    assert reader.listed_event_ids == {
        str(row["Event"]["id"]) if "Event" in row else str(row["id"]) for row in (*page1, *page2, *page3)
    }
    assert len(reader.listed_event_ids) > len({e.id for e in events}), "events of other sources are listed too"
    assert [(e.id, e.source) for e in events] == [
        ("137", "alienvault_otx"),
        ("152", "cisa_ics"),
        ("302", "alienvault_otx"),
    ], "the KEV event holds no report; event 137 once"
    assert fake.paths() == [
        "/events/index/limit:2/page:1",
        "/events/index/limit:2/page:2",
        "/events/index/limit:2/page:3",
    ]
    assert events[0].orgc["uuid"] == WRITER_ORG_UUID and events[0].tags == ["EdgeGuard"]


def test_a_server_that_ignores_the_paging_is_read_once(monkeypatch):
    monkeypatch.setattr(mrr, "INDEX_PAGE_SIZE", 2)
    rows = [_event(str(i), f"EdgeGuard-alienvault_otx-2026-11-0{i}") for i in range(1, 4)]
    fake = FakeMisp({"/events/index/limit:2/page:1": rows})
    assert len(mrr.MispReportReader(_settings(), opener=fake).report_events()) == 3
    assert len(fake.requests) == 1, "more rows than asked for: the whole listing"
    fake = FakeMisp({"/events/index/limit:2/page:1": rows[:2], "/events/index/limit:2/page:2": rows[:2]})
    assert len(mrr.MispReportReader(_settings(), opener=fake).report_events()) == 2
    assert len(fake.requests) == 2, "a page with no new id ends the listing"


def test_a_listing_still_full_at_the_page_cap_raises(monkeypatch):
    monkeypatch.setattr(mrr, "INDEX_PAGE_SIZE", 1)
    monkeypatch.setattr(mrr, "INDEX_MAX_PAGES", 2)
    fake = FakeMisp(
        {
            "/events/index/limit:1/page:1": [_event("1", "EdgeGuard-alienvault_otx-2026-11-01")],
            "/events/index/limit:1/page:2": [_event("2", "EdgeGuard-alienvault_otx-2026-11-02")],
        }
    )
    with pytest.raises(mrr.MispReadError, match="incomplete"):
        mrr.MispReportReader(_settings(), opener=fake).report_events()
    with pytest.raises(mrr.MispReadError, match="not an event listing"):
        mrr.MispReportReader(
            _settings(), opener=FakeMisp({"/events/index/limit:1/page:1": {"errors": "x"}})
        ).report_events()


# ---------------------------------------------------------------------------------------------------- the binding


def test_the_records_bind_as_the_sync_binds_them():
    events = [
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports"),
        _event("152", "EdgeGuard-cisa_ics-2026-11-08", tags=("EdgeGuard", "tlp:amber")),
        _event("53", "EdgeGuard-cisa_kev-2026-11-01"),
    ]
    deleted = copy.deepcopy(_report_row(GREEN))
    deleted["EventReport"].update(deleted=True, uuid="00000000-0000-4000-8000-000000000001")
    fake = _misp(events, {"137": [_report_row(ENERGY), deleted], "152": [_report_row(ICS)]})
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert sorted(out.records) == sorted(
        rr.record_from_content(_report_row(n)["EventReport"]["content"])["record_ref"] for n in (ENERGY, ICS)
    )
    assert "/eventReports/index/event_id:53/context:all" not in fake.paths()
    assert not any(p.startswith("/eventReports/index") and "event_id:" not in p for p in fake.paths())
    assert not any("?event_id=" in p for p in fake.paths())
    energy = next(r for r in out.records.values() if r.source == "alienvault_otx")
    assert (energy.uuid, energy.event_id, energy.event_ids, energy.tlp) == (
        _report_row(ENERGY)["EventReport"]["uuid"],
        "137",
        ("137",),
        "white",
    )
    assert energy.timestamp == int(_report_row(ENERGY)["EventReport"]["timestamp"])
    ics = next(r for r in out.records.values() if r.source == "cisa_ics")
    assert ics.tlp == "amber", "the event's tlp tag gates the record"
    assert out.unbound["alienvault_otx"] == [
        {"uuid": "00000000-0000-4000-8000-000000000001", "kind": "deleted", "reason": None, "event_id": "137"}
    ]
    assert out.rows == {"alienvault_otx": {"record": 1, "deleted": 1}, "cisa_ics": {"record": 1}}
    assert out.events == {"alienvault_otx": ["137"], "cisa_ics": ["152"]}
    by_source = out.by_source()
    assert by_source["alienvault_otx"][energy.record_ref] == {
        "uuid": energy.uuid,
        "timestamp": energy.timestamp,
        "digest": energy.record["digest"],
        "tlp": "white",
    }


def test_an_item_that_is_no_report_row_is_counted_apart_never_as_a_row():
    """2026-11-28, as the sync counts it (``report_items_unreadable``, ``[REPORT-SYNC-ITEM]``): an item of a report
    answer that is no report row (not an object, or an index item whose ``EventReport`` is no object) is no row: it
    counts in ``items_unreadable`` under the event's source and in no kind of ``rows`` (not ``invalid``); the event's
    readable rows still bind."""
    events = [
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports"),
        _event("152", "EdgeGuard-cisa_ics-2026-11-08"),
    ]
    fake = _misp(events, {"137": [_report_row(ENERGY), "not a row", {"EventReport": None}], "152": [_report_row(ICS)]})
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert out.items_unreadable == {"alienvault_otx": 2, "cisa_ics": 0}
    assert out.rows == {"alienvault_otx": {"record": 1}, "cisa_ics": {"record": 1}}
    assert all("invalid" not in kinds for kinds in out.rows.values())
    assert out.unbound == {"alienvault_otx": [], "cisa_ics": []} and len(out.records) == 2
    clean = mrr.read_report_records(
        mrr.MispReportReader(_settings(), opener=_misp(events, {"137": [_report_row(ENERGY)], "152": []}))
    )
    assert clean.items_unreadable == {"alienvault_otx": 0, "cisa_ics": 0}


def test_a_foreign_event_rejects_its_rows():
    events = [
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports", orgc_uuid="11111111-1111-4111-8111-111111111111")
    ]
    out = mrr.read_report_records(
        mrr.MispReportReader(_settings(), opener=_misp(events, {"137": [_report_row(ENERGY)]}))
    )
    assert out.records == {}
    assert (
        out.unbound["alienvault_otx"][0]["kind"] == "rejected" and out.unbound["alienvault_otx"][0]["reason"] == "org"
    )
    # an allowlist that refuses the creator
    events = [_event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports")]
    out = mrr.read_report_records(
        mrr.MispReportReader(_settings(), opener=_misp(events, {"137": [_report_row(ENERGY)]})), trusted=lambda e: False
    )
    assert out.unbound["alienvault_otx"][0]["reason"] == "org_untrusted"


def test_a_record_listed_in_two_events_is_the_newer_row():
    older = copy.deepcopy(_report_row(ENERGY))
    newer = copy.deepcopy(_report_row(ENERGY))
    newer["EventReport"].update(event_id="302", timestamp=str(int(older["EventReport"]["timestamp"]) + 60))
    events = [
        _event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports"),
        _event("302", "EdgeGuard-alienvault_otx-2026-11-24"),
    ]
    out = mrr.read_report_records(
        mrr.MispReportReader(_settings(), opener=_misp(events, {"137": [older], "302": [newer]}))
    )
    (record,) = out.records.values()
    assert (record.event_id, record.event_ids) == ("302", ("137", "302"))
    reader = mrr.MispReportReader(_settings(), opener=_misp(events, {"137": [older], "302": [newer]}))
    later_first = sorted(reader.report_events(), key=lambda e: -int(e.id))
    (record,) = mrr.read_report_records(reader, events=later_first).records.values()
    assert (record.event_id, set(record.event_ids)) == ("302", {"137", "302"}), "the newer row wins in any order"


def test_a_failed_report_index_stops_the_read():
    events = [_event("137", "EdgeGuard-alienvault_otx-2026-11-08-reports")]
    fake = _misp(events, {}, **{"/eventReports/index/event_id:137/context:all": (500, b"SECRET")})
    with pytest.raises(mrr.MispReadError) as exc:
        mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert str(exc.value) == "GET /eventReports/index/event_id:137/context:all: HTTP 500"


# ---------------------------------------------------------------------------------------------------- 17o's clause
# 2026-11-30 (build spec L2-12, L2-T6): an Event Report newer than its event's index timestamp would be missed by an
# incremental sync. The shape of the 2026-11-29 probe of the test MISP (ids and timestamps only): the OTX reports
# event's rows were written between 05:02 and 05:22 UTC, one row was edited at 16:30:58, and the event's own
# timestamp moved to 16:30:58 with it.
EVENT_TS = 1795969858  # 2026-11-29 16:30:58 UTC
ROW_TS = 1795928520  # 2026-11-29 05:02:00 UTC


def _timed_rows(edited_ts: int) -> List[Dict[str, Any]]:
    energy, green = copy.deepcopy(_report_row(ENERGY)), copy.deepcopy(_report_row(GREEN))
    energy["EventReport"]["timestamp"] = str(ROW_TS)
    green["EventReport"]["timestamp"] = str(edited_ts)
    return [energy, green]


def _timed_event(ts: Any) -> Dict[str, Any]:
    event = _event("362", "EdgeGuard-alienvault_otx-2026-11-29-reports")
    event["timestamp"] = ts
    return event


def test_the_event_timestamp_is_read_from_the_index():
    events = mrr.MispReportReader(_settings(), opener=_misp([_timed_event(str(EVENT_TS))], {})).report_events()
    assert [(e.id, e.timestamp) for e in events] == [("362", EVENT_TS)]
    events = mrr.MispReportReader(_settings(), opener=_misp([_timed_event(None)], {})).report_events()
    assert events[0].timestamp is None
    # a ReportEvent built without it (the callers before 2026-11-30) has none
    assert mrr.ReportEvent("1", "x", "alienvault_otx", None, []).timestamp is None


def test_a_report_at_its_events_timestamp_passes_and_a_newer_one_fails():
    import report_graph_checks as rgc

    fake = _misp([_timed_event(str(EVENT_TS))], {"362": _timed_rows(EVENT_TS)})
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert out.rows_timed["alienvault_otx"] == 2 and out.rows_newer_than_event["alienvault_otx"] == []
    ok, detail = rgc.report_event_timestamps_verdict(out.rows_timed, out.rows_newer_than_event, out.rows_untimed)
    assert ok is True and detail["alienvault_otx"]["rows_compared"] == 2

    fake = _misp([_timed_event(str(EVENT_TS))], {"362": _timed_rows(EVENT_TS + 1)})
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    green_uuid = _report_row(GREEN)["EventReport"]["uuid"]
    assert out.rows_newer_than_event["alienvault_otx"] == [{"event_id": "362", "uuid": green_uuid}]
    ok, detail = rgc.report_event_timestamps_verdict(out.rows_timed, out.rows_newer_than_event, out.rows_untimed)
    assert ok is False and detail["alienvault_otx"]["rows_newer_than_event"] == 1
    assert detail["alienvault_otx"]["examples"] == [{"event_id": "362", "uuid": green_uuid}]

    # an event without a timestamp: its rows are counted, not judged
    fake = _misp([_timed_event(None)], {"362": _timed_rows(EVENT_TS + 1)})
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert (out.rows_timed["alienvault_otx"], out.rows_untimed["alienvault_otx"]) == (0, 2)
    ok, detail = rgc.report_event_timestamps_verdict(out.rows_timed, out.rows_newer_than_event, out.rows_untimed)
    assert ok is None and detail["note"].startswith("not exercised")


class _WritingMisp(FakeMisp):
    """A MISP a collector writes to during the read: each ``/events/index`` answer is the next of *listings* (the
    last one repeats), so the event's timestamp moves between the first listing and the second."""

    def __init__(self, answers: Dict[str, Any], listings: List[List[Dict[str, Any]]]) -> None:
        super().__init__(answers)
        self.listings = list(listings)

    def __call__(self, request, timeout, context):
        if request.full_url.endswith(f"/events/index/limit:{mrr.INDEX_PAGE_SIZE}/page:1"):
            self.answers[f"/events/index/limit:{mrr.INDEX_PAGE_SIZE}/page:1"] = (
                self.listings.pop(0) if len(self.listings) > 1 else self.listings[0]
            )
        return super().__call__(request, timeout, context)


def test_a_report_written_during_the_read_is_judged_against_its_moved_event():
    """A push adds or edits an Event Report after the listing and before the event's rows are read: MISP stamps the
    row and its event with the write time. The row is newer than the listing's stale value, not than its event, so
    the events are listed again and the row is judged against the second listing (no false failure). A row newer
    than its event in both listings still fails, and a read without such a row lists the events once."""
    import report_graph_checks as rgc

    index = f"/events/index/limit:{mrr.INDEX_PAGE_SIZE}/page:1"
    written = EVENT_TS + 30
    fake = _WritingMisp(
        {"/users/view/me": META["users_view_me"], "/eventReports/index/event_id:362/context:all": _timed_rows(written)},
        [[_timed_event(str(EVENT_TS))], [_timed_event(str(written))]],
    )
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert out.rows_newer_than_event["alienvault_otx"] == []
    assert fake.paths().count(index) == 2, "listed again after the rows"
    ok, _detail = rgc.report_event_timestamps_verdict(out.rows_timed, out.rows_newer_than_event, out.rows_untimed)
    assert ok is True

    # The event did not move: the row is newer than its event in the second listing too.
    fake = _WritingMisp(
        {"/users/view/me": META["users_view_me"], "/eventReports/index/event_id:362/context:all": _timed_rows(written)},
        [[_timed_event(str(EVENT_TS))], [_timed_event(str(EVENT_TS))]],
    )
    out = mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    green_uuid = _report_row(GREEN)["EventReport"]["uuid"]
    assert out.rows_newer_than_event["alienvault_otx"] == [{"event_id": "362", "uuid": green_uuid}]

    # No row newer than its listed event: one listing.
    fake = _misp([_timed_event(str(EVENT_TS))], {"362": _timed_rows(EVENT_TS)})
    mrr.read_report_records(mrr.MispReportReader(_settings(), opener=fake))
    assert fake.paths().count(index) == 1
