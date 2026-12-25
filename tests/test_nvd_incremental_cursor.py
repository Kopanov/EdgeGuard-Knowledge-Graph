"""NVD incremental runs read every CVE modified since a stored cursor and keep MISP in step (2026-10).

Before, an incremental run took the newest N records of the 14-day lastMod window by publication
date (N = ``EDGEGUARD_INCREMENTAL_LIMIT``, 200). Measured on 2026-10-14: a 30-day replay of the
8-hourly schedule missed 37% of new CVEs; on the hosted instance 1,930 of the 2,130 CVEs published
after the 730-day baseline were never collected; and MISPWriter dropped every update to a CVE MISP
already held (cross-event duplicate check), so all 1,500 baseline CVEs NVD changed afterwards kept
their old version in MISP and Neo4j.

The tests drive the real ``NVDCollector`` and the real ``MISPWriter`` against two fakes fed with
real payloads (``tests/fixtures/nvd_incremental_2026_10_14.json``, see its ``_provenance``):

- ``FakeNvd`` answers lastMod requests as NVD CVE API 2.0 does: zone-less timestamps, results in
  publication order and evaluated again for every page, the envelope of a real page;
- ``FakeMisp`` (``tests/misp_fakes.py``, shared with the KEV update path since 2026-10) answers
  MISPWriter as MISP 2.5 does: the attribute listing by tag, event lookup and creation, the event
  edit that adds attributes, and the attribute edit (``AttributesController::edit``: new comment and
  timestamps; tags attached, or detached when marked ``deleted``).
"""

from __future__ import annotations

import copy
import functools
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from misp_fakes import FakeMisp as SharedFakeMisp  # noqa: E402
from misp_fakes import Response as _Response  # noqa: E402
from nvd_pages import one_page  # noqa: E402

from collectors import misp_writer, nvd_collector  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from collectors.nvd_collector import NVD_CURSOR_KEY, NVDCollector, iter_nvd_lastmod_spans  # noqa: E402

FIXTURES = json.loads((Path(__file__).resolve().parent / "fixtures" / "nvd_incremental_2026_10_14.json").read_text())
NOW = datetime(2026, 10, 14, 18, 30, tzinfo=timezone.utc)
# The UTC day, read once at import; the writer's event day is pinned to it (``_event_day_is_today``).
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")

# The real records (published, lastModified, status as NVD returned them on 2026-10-14).
REJECTED = "CVE-2026-22314"  # in MISP as active (high), rejected by NVD on 2026-10-13 14:17 UTC
ANALYSED = "CVE-2026-83540"  # in MISP with CVSS 4.0 only; NVD added CVSS 3.1 and CPE on 2026-10-13 17:33
UNCHANGED = ("CVE-2025-0237", "CVE-2025-0238")  # in MISP as NVD has them now, but for CISA's SSVC (see below)
NEW = "CVE-2026-93637"  # published 2026-10-14 17:20, not in MISP
OLD = "CVE-1999-0024"  # published 1997, modified 2026-10-09, not on KEV, not in MISP
KEV_OLD = "CVE-2021-44228"  # published 2021, on KEV, modified 2026-08-11, not in MISP


def _ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def nvd_record(cve_id: str, **cve_changes) -> dict:
    record = copy.deepcopy(FIXTURES["nvd"][cve_id])
    record["cve"].update(cve_changes)
    return record


def stored_attribute(cve_id: str) -> dict:
    return copy.deepcopy(FIXTURES["misp"][cve_id])


def with_source_text_keys(attr: dict, cve_id: str) -> dict:
    """``attr`` with the ``NVD_META`` keys added on 2026-11-07 (``misp_writer.NVD_META_SOURCE_TEXT_KEYS``) as the
    current writer writes them from NVD's record: the hosted baseline of 2026-10-13 predates them."""
    collector = NVDCollector.__new__(NVDCollector)
    collector.tag = "nvd"
    rebuilt = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(
        collector._vulnerability_item(nvd_record(cve_id))
    )
    current = json.loads(rebuilt["comment"][len("NVD_META:") :])
    meta = json.loads(attr["comment"][len("NVD_META:") :])
    meta.update({k: current[k] for k in misp_writer.NVD_META_SOURCE_TEXT_KEYS if k in current})
    return dict(attr, comment="NVD_META:" + json.dumps(meta))


def stored_attribute_with_ssvc(cve_id: str) -> dict:
    """The stored copy as a baseline written since 2026-11-07 holds it: ``NVD_META`` also carries CISA's
    SSVC decision from NVD's record and the source facts added on 2026-11-07 (``with_source_text_keys``). The
    hosted baseline of 2026-10-13 predates the ``ssvc`` key and those facts."""
    attr = stored_attribute(cve_id)
    meta = json.loads(attr["comment"][len("NVD_META:") :])
    meta["ssvc"] = nvd_collector.cisa_ssvc(nvd_record(cve_id)["cve"].get("metrics"))
    attr["comment"] = "NVD_META:" + json.dumps(meta)
    return with_source_text_keys(attr, cve_id)


class FakeNvd:
    """lastMod requests answered from a list of real NVD records (see the module docstring)."""

    def __init__(self, records):
        # A test moves a record by its own fields (``lastModified``); what the fields hold is only read.
        self.records = [{**r, "cve": dict(r["cve"])} for r in records]
        self.requests: list = []
        self.before_request = None  # hook(request_number) to change ``records`` between requests
        self.status = 200  # HTTP status of every answer (503: NVD unavailable)
        self.empty_pages: set = set()  # startIndex values answered with no record before totalResults is reached
        self.nothing: set = set()  # numbers of the requests answered "0 records"
        self.overcount = 0  # added to totalResults (an answer that counts records it does not return)

    def __call__(self, method, url, *, params=None, **_kwargs):
        params = dict(params or {})
        self.requests.append(params)
        if self.before_request is not None:
            self.before_request(len(self.requests))
        if self.status != 200:
            return _Response(self.status, {"message": "Service unavailable"})
        if len(self.requests) in self.nothing:
            return _Response(200, {**FIXTURES["nvd_page_envelope"], "totalResults": 0, "vulnerabilities": []})
        start, end = _ts(params["lastModStartDate"]), _ts(params["lastModEndDate"])
        rows = sorted(
            (
                r
                for r in self.records
                if "lastModified" not in r["cve"] or start <= _ts(r["cve"]["lastModified"]) <= end
            ),
            key=lambda r: (
                _ts(r["cve"].get("published") or r["cve"].get("lastModified") or "1970-01-01T00:00:00"),
                r["cve"]["id"],
            ),
        )
        first, count = int(params.get("startIndex", 0)), int(params.get("resultsPerPage", 2000))
        page = rows[first : first + count]
        if first in self.empty_pages:
            page = []
        body = dict(FIXTURES["nvd_page_envelope"])
        body.update(
            resultsPerPage=len(page), startIndex=first, totalResults=len(rows) + self.overcount, vulnerabilities=page
        )
        return _Response(200, body)


class FakeMisp(SharedFakeMisp):
    """MISP 2.5 REST answers over an in-memory attribute store (``tests/misp_fakes.py``): the stored
    copies sit in the NVD baseline's event, and MISP stamps writes at ``NOW``."""

    def __init__(self, attributes=()):
        super().__init__(attributes, event_info="EdgeGuard-nvd-2026-10-13", clock=NOW.timestamp)


class CursorStore:
    """In-memory ``checkpoints[nvd].incremental``."""

    def __init__(self, cursor: str | None = None):
        self.data = {} if cursor is None else {NVD_CURSOR_KEY: cursor}
        self.writes: list = []

    def get(self, source: str) -> dict:
        assert source == "nvd"
        return dict(self.data)

    def update(self, source: str, **values) -> None:
        assert source == "nvd"
        self.writes.append(values)
        self.data.update(values)


@pytest.fixture(autouse=True)
def _event_day_is_today(monkeypatch):
    """The writer names and dates its events by ``_event_date``: pinned to ``TODAY``, so that a run collected
    before midnight UTC and executed after it compares the same day."""
    monkeypatch.setattr(misp_writer, "_event_date", lambda: TODAY)


@pytest.fixture
def env(monkeypatch, tmp_path):
    for name in (
        "EDGEGUARD_NVD_INCREMENTAL_DAYS",
        "EDGEGUARD_NVD_CURSOR_OVERLAP_SEC",
        "EDGEGUARD_NVD_MAX_PER_RUN",
        "EDGEGUARD_NVD_UPDATE_EXISTING",
        "EDGEGUARD_NVD_EXTRA_CVE_IDS",
        "EDGEGUARD_BASELINE_DAYS",
        "EDGEGUARD_MISP_PUSH_BATCH_SIZE",
        "EDGEGUARD_MAX_ENTRIES",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EDGEGUARD_MISP_BATCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_LOCK_PATH", str(tmp_path / "event.lock"))
    monkeypatch.setattr(nvd_collector, "_utc_now", lambda: NOW)
    # The sectors of a text, worked out once: thousands of copies of one record have the same.
    detect = nvd_collector.detect_zones_from_item
    zones = functools.lru_cache(maxsize=None)(lambda texts: detect(dict(texts)))
    monkeypatch.setattr(nvd_collector, "detect_zones_from_item", lambda item: list(zones(tuple(item.items()))))
    monkeypatch.setattr(nvd_collector.time, "sleep", lambda _s: None)
    monkeypatch.setattr(misp_writer.time, "sleep", lambda _s: None)
    monkeypatch.setattr(misp_writer, "MISP_PREFETCH_EXISTING_ATTRS", True)
    monkeypatch.setattr(misp_writer, "MISP_CROSS_EVENT_DEDUP", True)
    import config

    # Other test modules reload ``config`` with their own EDGEGUARD_MAX_ENTRIES; the global override
    # would lower NVD's per-run cap here.
    monkeypatch.setattr(config, "MAX_ENTRIES_PER_SOURCE", 0)
    return monkeypatch


def run(env, nvd: FakeNvd, misp: FakeMisp, store: CursorStore, *, limit=None, push_to_misp=True):
    env.setattr(nvd_collector, "request_with_rate_limit_retries", nvd)
    env.setattr(nvd_collector, "get_source_incremental", store.get)
    env.setattr(nvd_collector, "update_source_incremental", store.update)
    writer = MISPWriter(url="https://misp.test", api_key="test", verify_ssl=True)
    writer.session = misp
    collector = NVDCollector(misp_writer=writer)
    collector.check_service_available = lambda: True
    collector.circuit_breaker = MagicMock()
    return collector.collect(limit=limit, push_to_misp=push_to_misp, baseline=False)


ALL = (REJECTED, ANALYSED, *UNCHANGED, NEW, OLD, KEV_OLD)
KNOWN = (REJECTED, ANALYSED, *UNCHANGED)


# --------------------------------------------------------------------------- window and cursor
class TestWindow:
    def _start(self, env, cursor):
        store = CursorStore(cursor)
        env.setattr(nvd_collector, "get_source_incremental", store.get)
        c = NVDCollector.__new__(NVDCollector)
        return c._incremental_start(NOW)

    def test_cursor_minus_overlap(self, env):
        start, cursor = self._start(env, "2026-10-14T10:00:00+00:00")
        assert cursor == datetime(2026, 10, 14, 10, tzinfo=timezone.utc)
        assert start == cursor - timedelta(hours=1), "default overlap 3600 s"

    def test_without_cursor_reads_the_lookback(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "20")
        assert self._start(env, None) == (NOW - timedelta(days=20), None)

    @pytest.mark.parametrize("bad", ["not a time", "2026-10-15T00:00:00+00:00"], ids=["unreadable", "in-the-future"])
    def test_unusable_cursor_falls_back_to_the_lookback(self, env, bad):
        assert self._start(env, bad) == (NOW - timedelta(days=14), None)

    def test_zone_less_nvd_and_zoned_misp_times_are_the_same_instant(self):
        assert nvd_collector._parse_nvd_time("2026-10-13T17:33:17.707") == nvd_collector._parse_nvd_time(
            "2026-10-13T17:33:17.707000+00:00"
        )
        assert nvd_collector._parse_nvd_time("garbage") is None and nvd_collector._parse_nvd_time(None) is None

    def test_spans_are_contiguous_oldest_first_and_at_most_120_days(self):
        spans = iter_nvd_lastmod_spans(NOW - timedelta(days=250), NOW)
        assert spans[0][0] == NOW - timedelta(days=250) and spans[-1][1] == NOW
        assert all(a[1] == b[0] for a, b in zip(spans, spans[1:], strict=False))
        assert all(timedelta(0) < e - s <= timedelta(days=120) for s, e in spans)


# --------------------------------------------------------------------------- reading the window
def _many(count: int, *, same_second: bool = False) -> list:
    """*count* copies of the real new record, published one second apart (or within one second),
    all modified in the window."""
    base = FIXTURES["nvd"][NEW]
    out = []
    for n in range(count):
        record = {**base, "cve": dict(base["cve"])}
        offset = timedelta(milliseconds=n % 1000) if same_second else timedelta(seconds=n)
        stamp = (datetime(2026, 10, 14, 6, tzinfo=timezone.utc) + offset).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        record["cve"].update(id=f"CVE-2026-{900000 + n}", published=stamp, lastModified=stamp)
        out.append(record)
    return out


class TestReadingTheWindow:
    def _read(self, env, nvd):
        env.setattr(nvd_collector, "request_with_rate_limit_retries", nvd)
        c = NVDCollector.__new__(NVDCollector)
        c.api_key = None
        c.base_url = "https://nvd.test"
        return c._fetch_modified_cves(NOW - timedelta(days=1), NOW)

    def test_a_window_larger_than_one_answer_is_read_in_slices_of_one_request_each(self, env):
        nvd = FakeNvd(_many(4100))
        records, complete = self._read(env, nvd)
        assert complete and len(records) == 4100
        assert {r["startIndex"] for r in nvd.requests} == {0}, "no paging: each slice is one answer"
        sizes = [r["resultsPerPage"] for r in nvd.requests]
        assert sizes[-3:] == [1] * 3 and set(sizes[:-3]) == {2000}, (
            "then the counts: before the changes, after them, all"
        )

    def test_records_modified_again_while_the_window_is_read_are_not_lost(self, env):
        # Between requests NVD modifies records again (their new lastModified is after the window):
        # they leave it, and every record that stays in it is still read.
        nvd = FakeNvd(_many(4100))

        def modify_again(request_number):
            for record in nvd.records[100 * request_number : 100 * request_number + 7]:
                record["cve"]["lastModified"] = "2026-10-14T19:00:00.000"

        nvd.before_request = modify_again
        records, complete = self._read(env, nvd)
        ids = {r["cve"]["id"] for r in records}
        still_in_window = {r["cve"]["id"] for r in nvd.records if _ts(r["cve"]["lastModified"]) <= NOW}
        assert complete and still_in_window <= ids

    def test_a_slice_too_narrow_to_split_is_paged_and_records_that_moved_down_are_read_again(self, env):
        # 2,500 records modified within one second cannot be split by time; that slice is paged.
        nvd = FakeNvd(_many(2500, same_second=True))
        moved_down = [r["cve"]["id"] for r in sorted(nvd.records, key=lambda r: r["cve"]["published"])[2000:2007]]

        def modify_again(request_number):
            if nvd.requests[-1].get("startIndex") == 2000:
                for record in nvd.records[100:107]:
                    record["cve"]["lastModified"] = "2026-10-14T19:00:00.000"

        nvd.before_request = modify_again
        records, complete = self._read(env, nvd)
        assert complete and set(moved_down) <= {r["cve"]["id"] for r in records}
        assert any(r.get("startIndex") == 1993 and r.get("resultsPerPage") == 7 for r in nvd.requests)

    def test_a_paged_slice_that_cannot_be_read_again_completely_is_incomplete(self, env):
        nvd = FakeNvd(_many(2500, same_second=True))

        def modify_again(request_number):
            if nvd.requests[-1].get("startIndex") in (2000, 1997):
                for record in nvd.records[100 + request_number : 103 + request_number]:
                    record["cve"]["lastModified"] = "2026-10-14T19:00:00.000"

        nvd.before_request = modify_again
        _records, complete = self._read(env, nvd)
        assert complete is False

    def test_an_answer_that_counts_records_it_does_not_return_is_not_split(self, env):
        # NVD says 5 more records than it returns although the answer had room: splitting would turn
        # this into thousands of requests (an empty answer counting records splits down to 2 s).
        nvd = FakeNvd(_many(30))
        nvd.overcount = 5
        records, complete = self._read(env, nvd)
        assert complete is False and len(records) == 30 and len(nvd.requests) == 1

    @staticmethod
    def _spread() -> list:
        """4,100 changes, one every 20 s, so each of the three slices of the window has some."""
        changes = _many(4100)
        for n, record in enumerate(changes):
            at = NOW - timedelta(hours=23) + timedelta(seconds=20 * n)
            record["cve"]["lastModified"] = at.strftime("%Y-%m-%dT%H:%M:%S.000")
        return changes

    @pytest.mark.parametrize(
        "nothing, complete, all_read",
        [
            ((), True, True),
            ((3, 4), True, True),  # the second slice, twice: asked again
            ((3, 4, 5), False, False),  # three times: it looks like a slice without changes
            ((5, 6), True, True),  # the closing count, twice
            ((5, 6, 7), False, True),  # three times: no proof, so the next run reads again
            (range(3, 300), False, False),
        ],
        ids=["none", "short", "a slice", "short at the end", "the count", "to the end"],
    )
    def test_a_spell_of_no_records_while_slices_are_read(self, env, nothing, complete, all_read):
        nvd = FakeNvd(self._spread())
        nvd.nothing = set(nothing)  # request 1 is the window, 2 to 4 its slices, 5 the count
        records, read_whole = self._read(env, nvd)
        assert read_whole is complete and (len(records) == 4100) is all_read and records

    def test_the_count_takes_nvds_whole_seconds_into_account(self, env):
        """NVD is asked from the full second on: a record between it and the start of the span is no missing one."""
        c = NVDCollector.__new__(NVDCollector)
        env.setattr(c, "_fetch_lastmod_page", lambda *_a: {"vulnerabilities": [], "totalResults": 1}, raising=False)
        start = NOW - timedelta(hours=8)
        for at, whole in ((start + timedelta(milliseconds=200), True), (start - timedelta(seconds=1), False)):
            read = nvd_collector._LastmodRead(slices=2, times={NEW: at})
            assert c._slices_gave_all(read, start + timedelta(milliseconds=600), NOW, 0) is whole

    def test_empty_slices_in_a_row_are_one_span_of_at_most_120_days(self):
        read, day = nvd_collector._LastmodRead(), timedelta(days=1)
        for first, last in ((0, 50), (50, 120), (120, 121), (130, 131)):
            read.note_empty(NOW + first * day, NOW + last * day)
        assert read.empty == [(NOW + a * day, NOW + b * day) for a, b in ((0, 120), (120, 121), (130, 131))]

    def test_an_empty_slice_is_asked_for_again_when_the_counts_agree(self, env):
        """As many records leave the window during the read as the slice held that NVD answered with 0 records."""
        nvd = FakeNvd(self._spread())
        nvd.nothing = {3, 4, 5}  # the second slice

        def leave(number):
            if number == 7:  # after the last slice
                for record in nvd.records[:1500]:
                    record["cve"]["lastModified"] = (NOW + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.000")

        nvd.before_request = leave
        records, complete = self._read(env, nvd)
        assert 0 < len(records) < 4100 and not complete

    def test_a_span_of_the_window_that_came_in_one_answer_is_checked_too(self, env):
        """130 days are read as 10 and 120: the older span, answered with 0 records, holds a change."""
        old = nvd_record(NEW, lastModified=(NOW - timedelta(days=125)).strftime("%Y-%m-%dT%H:%M:%S.000"))
        nvd = FakeNvd([old, nvd_record(KEV_OLD, lastModified="2026-10-14T06:00:00.000")])
        nvd.nothing = {1, 2, 3}
        env.setattr(nvd_collector, "request_with_rate_limit_retries", nvd)
        c = NVDCollector.__new__(NVDCollector)
        c.api_key, c.base_url = None, "https://nvd.test"
        records, complete = c._fetch_modified_cves(NOW - timedelta(days=130), NOW)
        assert [r["cve"]["id"] for r in records] == [KEV_OLD] and not complete

    def test_a_change_nvd_lists_late_makes_no_read_incomplete(self, env):
        """It lies within the overlap, which the next run reads again; one from before it does."""
        for minutes, complete in ((30, True), (90, False)):
            nvd = FakeNvd(self._spread())
            late = _many(1)[0]
            late["cve"].update(
                id="CVE-2026-1", lastModified=(NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000")
            )
            nvd.before_request = lambda number, nvd=nvd, late=late: nvd.records.append(late) if number == 5 else None
            assert self._read(env, nvd)[1] is complete

    def test_a_slice_to_page_that_gives_no_record_is_incomplete(self, env):
        env.setattr(nvd_collector, "NVD_MIN_SLICE_SECONDS", 86400)
        nvd = FakeNvd(_many(2100, same_second=True))
        nvd.nothing = set(range(2, 300))  # counted 2,100, then nothing when it is paged
        records, complete = self._read(env, nvd)
        assert records == [] and not complete

    def test_a_record_read_twice_counts_once(self, env):
        c = NVDCollector.__new__(NVDCollector)
        c.api_key = None
        record = nvd_record(NEW)
        env.setattr(NVDCollector, "_iter_lastmod_slices", lambda self, *_a: iter([([record], True), ([record], True)]))
        records, _ = c._fetch_modified_cves(NOW - timedelta(days=1), NOW)
        assert [r["cve"]["id"] for r in records] == [NEW]

    def test_a_page_that_ends_early_makes_the_read_incomplete(self, env):
        nvd = FakeNvd(_many(2500, same_second=True))
        nvd.empty_pages = {2000}
        _records, complete = self._read(env, nvd)
        assert complete is False


# --------------------------------------------------------------------------- one run, end to end
class TestIncrementalRun:
    def _fakes(self, cursor=None, ssvc_in_stored_copies=True):
        nvd = FakeNvd([nvd_record(c) for c in ALL])
        stored = (
            stored_attribute_with_ssvc
            if ssvc_in_stored_copies
            else (lambda cve_id: with_source_text_keys(stored_attribute(cve_id), cve_id))
        )
        misp = FakeMisp([stored(c) for c in KNOWN])
        return nvd, misp, CursorStore(cursor)

    def test_copies_written_before_ssvc_are_edited_once_to_add_it(self, env):
        # The hosted MISP of 2026-10-14: NVD has CISA's decision for both CVEs it did not change, and the
        # copies predate the ``ssvc`` key, so each is edited once, with nothing but ``ssvc`` added (the copies
        # are given the source facts of 2026-11-07, which tests/test_cve_source_text.py covers).
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        nvd, misp, store = self._fakes(ssvc_in_stored_copies=False)
        status = run(env, nvd, misp, store)
        edits = dict(misp.edits())
        for cve_id in UNCHANGED:
            before = json.loads(with_source_text_keys(stored_attribute(cve_id), cve_id)["comment"][len("NVD_META:") :])
            after = json.loads(edits[stored_attribute(cve_id)["uuid"]]["comment"][len("NVD_META:") :])
            assert after["ssvc"]["exploitation"] == "none"
            assert misp_writer.nvd_meta_digest(dict(after, ssvc=None)) == misp_writer.nvd_meta_digest(before)
        assert status["nvd_incremental"]["updated"] == 4 and status["nvd_incremental"]["unchanged"] == 0
        store.data.clear()
        assert run(env, nvd, misp, store)["nvd_incremental"]["unchanged"] == 6, "once"

    def test_new_changed_unchanged_and_out_of_scope_cves(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")  # first run without a cursor; reaches Log4Shell
        nvd, misp, store = self._fakes()
        status = run(env, nvd, misp, store)

        edits = dict(misp.edits())
        assert set(edits) == {stored_attribute(REJECTED)["uuid"], stored_attribute(ANALYSED)["uuid"]}
        assert sorted(misp.added_values()) == [KEV_OLD, NEW], "new in-scope CVEs added; 1997 non-KEV CVE left out"

        rejected = edits[stored_attribute(REJECTED)["uuid"]]
        meta = json.loads(rejected["comment"][len("NVD_META:") :])
        assert meta["status"] == ["rejected"] and meta["cvss_v31_data"] is None
        assert rejected["last_seen"] == "2026-10-13T14:17:38.270000+00:00", "NVD's zone-less lastModified, as UTC"
        assert {t["name"] for t in rejected["Tag"] if t.get("deleted")} == {"severity:high", "cvss:high"}
        assert {t["name"] for t in rejected["Tag"] if not t.get("deleted")} == {"severity:unknown"}, (
            "no CVSS, no cvss: tag"
        )

        analysed = json.loads(edits[stored_attribute(ANALYSED)["uuid"]]["comment"][len("NVD_META:") :])
        assert analysed["cvss_v31_data"]["base_score"] == 8.8, "NVD's CVSS 3.1 score from its analysis"
        assert analysed["affected_products"], "NVD's CPE configuration reaches MISP"

        stored = json.loads(misp.by_value(REJECTED)["comment"][len("NVD_META:") :])
        assert stored["status"] == ["rejected"], "MISP holds NVD's current record after the run"
        assert store.data[NVD_CURSOR_KEY] == NOW.isoformat()
        assert status["success"] is True
        assert {k: status["nvd_incremental"][k] for k in ("added", "updated", "unchanged", "out_of_scope")} == {
            "added": 2,
            "updated": 2,
            "unchanged": 2,
            "out_of_scope": 1,
        }

    def test_a_second_run_over_the_same_changes_writes_nothing(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        nvd, misp, store = self._fakes()
        run(env, nvd, misp, store)
        store.data.clear()  # read the same window again
        posts_before = len(misp.posts)
        status = run(env, nvd, misp, store)
        writes = [
            p for p, _ in misp.posts[posts_before:] if p.startswith("/attributes/edit/") or p.startswith("/events/2")
        ]
        assert writes == [] and status["nvd_incremental"]["unchanged"] == 6

    @pytest.mark.parametrize(
        "answer, attempts",
        [
            (_Response(403, {"name": "Refused"}), 1),
            (_Response(503, {"name": "Service Unavailable"}), 3),
            (requests.exceptions.ReadTimeout("no answer"), 3),
            (requests.exceptions.ConnectionError("connection reset"), 3),
        ],
        ids=["HTTP 403", "HTTP 503", "read timeout", "connection reset"],
    )
    def test_a_failed_edit_keeps_the_cursor_and_the_next_run_repeats_only_that_edit(self, env, answer, attempts):
        """An edit MISP refuses, or answers none of its attempts, is a failed one: counted as done, the CVE would
        keep its old version in MISP until NVD changes it again."""
        nvd, misp, store = self._fakes(cursor="2026-10-13T12:00:00+00:00")
        real_post, failed = misp.post, []

        def post(url, json=None, **kw):
            if not url.endswith("/attributes/edit/" + stored_attribute(ANALYSED)["uuid"]):
                return real_post(url, json=json, **kw)
            failed.append(url)
            if isinstance(answer, Exception):
                raise answer
            return answer

        misp.post = post
        status = run(env, nvd, misp, store)
        assert len(failed) == attempts
        assert status["success"] is False and status["nvd_incremental"]["failed"] == 1
        assert store.writes == [], "cursor kept after a failed write"

        misp.post = real_post
        posts_before = len(misp.posts)
        status = run(env, nvd, misp, store)
        edited = [p.rsplit("/", 1)[1] for p, _ in misp.posts[posts_before:] if p.startswith("/attributes/edit/")]
        assert edited == [stored_attribute(ANALYSED)["uuid"]], "the edit that succeeded is not repeated"
        assert status["success"] is True and store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_a_push_that_stopped_on_a_failing_misp_skips_the_edits_and_keeps_the_cursor(self, env, caplog):
        """2026-11-03: five new CVEs to add, one a batch, and two stored CVEs to edit. MISP answers the additions
        with HTTP 500 after 50 s each; with a cap on failure time of 40 s the first batch gets no retry and the
        push stops before the second (``[MISP-PUSH-STOPPED]``). The edits have no stop rule of their own, so none
        is attempted after the stop: they count as not written and the cursor stays. Before the change every
        batch was sent five times and both edits were sent to the failing MISP."""
        clock = {"now": 1_000.0}

        def sleep(seconds):
            clock["now"] += max(0.0, float(seconds))

        env.setattr(misp_writer.time, "sleep", sleep)
        env.setattr(misp_writer.time, "monotonic", lambda: clock["now"])
        env.setenv("EDGEGUARD_MISP_PUSH_BATCH_SIZE", "1")
        env.setenv("EDGEGUARD_MISP_PUSH_MAX_FAILING_SEC", "40")
        nvd = FakeNvd([nvd_record(REJECTED), nvd_record(ANALYSED), *_many(5)])
        misp = FakeMisp([stored_attribute_with_ssvc(c) for c in (REJECTED, ANALYSED)])
        stored_events = {a["event_id"] for a in misp.attributes}
        real_post = misp.post
        additions = []

        def post(url, json=None, **kw):
            path = url.split(misp.url, 1)[1]
            if path.startswith("/events/") and path != "/events/restSearch" and path[8:] not in stored_events:
                additions.append(path)
                clock["now"] += 50
                return _Response(500, {"name": "An Internal Error Has Occurred."})
            return real_post(url, json=json, **kw)

        misp.post = post
        store = CursorStore("2026-10-13T12:00:00+00:00")
        with caplog.at_level("ERROR", logger=nvd_collector.logger.name):
            status = run(env, nvd, misp, store)

        assert len(additions) == 1, "one attempt of the first batch; the other four batches are not sent"
        assert misp.edits() == [], "no edit after the stop"
        assert store.writes == [] and status["success"] is False
        assert status["nvd_incremental"]["failed"] == 7 and status["nvd_incremental"]["updated"] == 0
        assert any(
            "the MISP push stopped because MISP kept failing ([MISP-PUSH-STOPPED]); the 2 planned edit(s)"
            in r.getMessage()
            for r in caplog.records
        )
        (line,) = [r.getMessage() for r in caplog.records if "the cursor stays at" in r.getMessage()]
        assert REJECTED in line and ANALYSED in line, "the edits not attempted are named with the writes not confirmed"

    def test_the_edits_run_after_a_push_that_failed_without_stopping(self, env):
        """2026-11-03, a guard (passes before the change too): only a stopped push skips the edits. MISP refuses the
        additions with HTTP 400 (no retry, no stop): both edits of stored CVEs are still made."""
        env.setenv("EDGEGUARD_MISP_PUSH_BATCH_SIZE", "1")
        nvd = FakeNvd([nvd_record(REJECTED), nvd_record(ANALYSED), *_many(2)])
        misp = FakeMisp([stored_attribute_with_ssvc(c) for c in (REJECTED, ANALYSED)])
        stored_events = {a["event_id"] for a in misp.attributes}
        real_post = misp.post

        def post(url, json=None, **kw):
            path = url.split(misp.url, 1)[1]
            if path.startswith("/events/") and path != "/events/restSearch" and path[8:] not in stored_events:
                return _Response(400, {"name": "Refused"})
            return real_post(url, json=json, **kw)

        misp.post = post
        store = CursorStore("2026-10-13T12:00:00+00:00")
        status = run(env, nvd, misp, store)
        assert len(misp.edits()) == 2 and status["nvd_incremental"]["updated"] == 2
        assert store.writes == [], "the refused additions keep the cursor"

    def test_an_edit_misp_does_not_store_counts_as_failed(self, env):
        nvd, misp, store = self._fakes(cursor="2026-10-13T12:00:00+00:00")
        misp.edits_not_stored.add(stored_attribute(REJECTED)["uuid"])
        status = run(env, nvd, misp, store)
        assert status["nvd_incremental"]["failed"] == 1 and store.writes == []

    @pytest.mark.parametrize(
        "throttle, pauses", [("2.5", [2.5, 2.5]), ("0", []), ("not a number", [5.0, 5.0])], ids=["set", "off", "bad"]
    )
    def test_edits_pause_like_push_items_batches(self, env, throttle, pauses):
        # 120 stored CVEs NVD changed: EDGEGUARD_MISP_BATCH_THROTTLE_SEC after every 50 edits, not
        # after the last (Bugbot on #186: the edits had no pause, push_items' batches have one).
        env.setenv("EDGEGUARD_MISP_BATCH_THROTTLE_SEC", throttle)
        sleeps: list = []
        env.setattr(nvd_collector.time, "sleep", sleeps.append)
        records, attributes = [], []
        for n in range(120):
            cve_id = f"CVE-2026-9{n:04d}"
            records.append(nvd_record(REJECTED, id=cve_id))
            attr = stored_attribute(REJECTED)
            attr.update(value=cve_id, uuid=str(uuid.UUID(int=n + 1)), id=str(4000000 + n))
            attributes.append(attr)
        status = run(env, FakeNvd(records), FakeMisp(attributes), CursorStore("2026-10-13T13:00:00+00:00"))
        assert status["nvd_incremental"]["updated"] == 120 and status["success"] is True
        assert sleeps == pauses

    def test_listing_failure_writes_nothing_and_keeps_the_cursor(self, env):
        nvd, misp, store = self._fakes(cursor="2026-10-13T12:00:00+00:00")
        misp.listing_status = 503
        status = run(env, nvd, misp, store)
        assert status["success"] is False
        assert [p for p, _ in misp.posts if p != "/attributes/restSearch"] == []
        assert store.writes == []

    def test_per_run_cap_stops_at_a_record_and_later_runs_continue_without_gaps(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "1")
        nvd, misp, store = self._fakes()
        runs = 0
        while runs < 10:
            runs += 1
            status = run(env, nvd, misp, store)
            assert status["success"] is True
            if not status["nvd_incremental"]["stopped_at_cap"]:
                break
        assert runs == 4, "four writes, one per run; unchanged and out-of-scope records cost none"
        assert sorted(misp.added_values()) == [KEV_OLD, NEW]
        assert sorted(uid for uid, _ in misp.edits()) == sorted(
            {stored_attribute(REJECTED)["uuid"], stored_attribute(ANALYSED)["uuid"]}
        ), "each change written once"
        assert store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_update_switch_off_leaves_stored_cves(self, env):
        env.setenv("EDGEGUARD_NVD_UPDATE_EXISTING", "false")
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        nvd, misp, store = self._fakes()
        status = run(env, nvd, misp, store)
        assert misp.edits() == [] and sorted(misp.added_values()) == [KEV_OLD, NEW]
        assert status["nvd_incremental"]["stored_not_updated"] == 4

    def test_named_ids_and_the_baseline_days_set_the_scope(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        env.setenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", OLD)
        env.setenv("EDGEGUARD_BASELINE_DAYS", "7")
        week_old = nvd_record(NEW, id="CVE-2026-93638", published="2026-10-06T09:00:00.000")
        nvd = FakeNvd([nvd_record(c) for c in (NEW, OLD, KEV_OLD)] + [week_old])
        misp, store = FakeMisp(), CursorStore()
        run(env, nvd, misp, store)
        assert sorted(misp.added_values()) == sorted([NEW, OLD, KEV_OLD]), "8 days old with a 7-day scope: left out"

    def test_without_push_every_record_read_is_returned_and_the_cursor_stays(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        nvd, misp, store = self._fakes()
        items = run(env, nvd, misp, store, push_to_misp=False)
        assert sorted(i["cve_id"] for i in items) == sorted(ALL)
        assert misp.posts == [] and store.writes == []

    def test_a_burst_beyond_the_old_limit_is_taken_whole(self, env):
        # 1,465 CVEs were published in one hour on 2026-10-13; the old selection took 200 per run.
        nvd = FakeNvd(_many(2500))
        misp, store = FakeMisp(), CursorStore("2026-10-14T05:00:00+00:00")
        status = run(env, nvd, misp, store, limit=None)
        assert len(misp.added_values()) == 2500 and status["nvd_incremental"]["added"] == 2500

    def test_records_are_handled_in_order_of_modification_not_of_id(self, env):
        # Ids sort X < Z < Y < W; modification times W (07:00) < X (10:00) < Y (11:00) < Z (12:00).
        # Handled by id with a cap of two, a run would write X and Z, stop at Y and store 11:00; the
        # next run reads from 10:00 (one hour of overlap), so W would never be read again.
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "2")
        records = []
        for cve_id, hour in (
            ("CVE-2026-90001", 10),
            ("CVE-2026-90002", 12),
            ("CVE-2026-90003", 11),
            ("CVE-2026-90004", 7),
        ):
            stamp = f"2026-10-14T{hour:02d}:00:00.000"
            records.append(nvd_record(NEW, id=cve_id, published=stamp, lastModified=stamp))
        nvd, misp, store = FakeNvd(records), FakeMisp(), CursorStore("2026-10-14T06:30:00+00:00")
        for _ in range(4):
            if not run(env, nvd, misp, store)["nvd_incremental"]["stopped_at_cap"]:
                break
        assert sorted(misp.added_values()) == ["CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003", "CVE-2026-90004"]

    def test_an_incomplete_read_keeps_the_cursor(self, env):
        nvd = FakeNvd(_many(2500, same_second=True))
        nvd.empty_pages = {2000}
        misp, store = FakeMisp(), CursorStore("2026-10-14T05:00:00+00:00")
        status = run(env, nvd, misp, store)
        assert status["nvd_incremental"]["read_complete"] is False and store.writes == []
        assert status["success"] is False, "a cursor that cannot move fails the task"

    def test_the_run_limit_lowers_the_cap(self, env):
        nvd, misp, store = FakeNvd([nvd_record(NEW), nvd_record(KEV_OLD)]), FakeMisp(), CursorStore()
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        status = run(env, nvd, misp, store, limit=1)
        assert misp.added_values() == [KEV_OLD] and status["nvd_incremental"]["stopped_at_cap"] is True

    def test_a_record_without_a_publication_date_is_added(self, env):
        undated = nvd_record(NEW, id="CVE-2026-93639")
        del undated["cve"]["published"]
        nvd, misp, store = FakeNvd([undated]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        run(env, nvd, misp, store)
        assert misp.added_values() == ["CVE-2026-93639"]

    def test_an_addition_misp_does_not_store_keeps_the_cursor_and_is_repeated(self, env):
        # MISP answers the batch with HTTP 200 and the event, which holds one of the two attributes.
        other = nvd_record(NEW, id="CVE-2026-93640")
        nvd, misp, store = FakeNvd([nvd_record(NEW), other]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        misp.adds_not_stored.add(NEW)
        status = run(env, nvd, misp, store)
        assert status["nvd_incremental"]["failed"] == 1 and status["nvd_incremental"]["added"] == 1
        assert store.writes == [], "MISP answered HTTP 200 but did not store it"
        misp.adds_not_stored.clear()
        run(env, nvd, misp, store)
        assert NEW in {a["value"] for a in misp.attributes} and store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_an_answer_without_a_list_is_confirmed_by_value(self, env):
        # MISP answered the batch without the event's attribute list but stored the attribute.
        nvd, misp, store = FakeNvd([nvd_record(NEW)]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        misp.adds_without_list = True
        status = run(env, nvd, misp, store)
        assert status["success"] is True and status["nvd_incremental"]["added"] == 1
        assert store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_additions_misp_drops_on_an_empty_event_fail_the_run_and_keep_the_cursor(self, env):
        # MISP 2.5 answers an event edit with HTTP 200 even when every attribute fails validation;
        # on the day's empty event the answer then has no attribute list to check against.
        other = nvd_record(NEW, id="CVE-2026-93640")
        nvd, misp, store = FakeNvd([nvd_record(NEW), other]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        misp.adds_not_stored.update({NEW, "CVE-2026-93640"})
        misp.adds_without_list = True
        status = run(env, nvd, misp, store)
        detail = status["nvd_incremental"]
        assert (detail["added"], detail["failed"]) == (0, 2)
        assert detail["not_written"] == ["CVE-2026-93637", "CVE-2026-93640"]
        assert status["success"] is False and "CVE-2026-93637" in status["error"]
        assert store.writes == []

    def test_slices_are_handled_oldest_first_so_the_cap_loses_nothing(self, env):
        # 3,000 records over three hours make several slices. Newest first, a run that stops at the
        # cap would store the cursor past the older slices it never handled.
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "1000")
        records = _many(3000)
        for n, record in enumerate(records):
            stamp = (datetime(2026, 10, 14, 12, tzinfo=timezone.utc) + timedelta(seconds=3.6 * n)).strftime(
                "%Y-%m-%dT%H:%M:%S.%f"
            )[:-3]
            record["cve"].update(published=stamp, lastModified=stamp)
        nvd, misp, store = FakeNvd(records), FakeMisp(), CursorStore("2026-10-14T11:00:00+00:00")
        starts = []
        for _ in range(6):
            first_request = len(nvd.requests)
            status = run(env, nvd, misp, store)
            starts.append(
                [r["lastModStartDate"] for r in nvd.requests[first_request:] if r["resultsPerPage"] > 1]  # no counts
            )
            assert status["success"] is True, "a stop at the cap is no incomplete read"
            if not status["nvd_incremental"]["stopped_at_cap"]:
                break
        assert len(set(misp.added_values())) == 3000
        leaf_starts = starts[0][1:]
        assert len(leaf_starts) > 2
        assert leaf_starts == sorted(leaf_starts), "slices are requested oldest first"

    def test_spans_of_a_window_longer_than_120_days_are_handled_oldest_first(self, env):
        # A 250-day lookback is read in three spans. Newest first, a cap reached inside the newest span
        # would store a recent cursor and the record of an older span would never be read.
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "250")
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "1")
        records = []
        for cve_id, days_ago in (("CVE-2026-70001", 200), ("CVE-2026-70002", 10), ("CVE-2026-70003", 9)):
            stamp = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
            records.append(nvd_record(NEW, id=cve_id, published=stamp, lastModified=stamp))
        nvd, misp, store = FakeNvd(records), FakeMisp(), CursorStore()
        for _ in range(5):
            if not run(env, nvd, misp, store)["nvd_incremental"]["stopped_at_cap"]:
                break
        assert sorted(misp.added_values()) == ["CVE-2026-70001", "CVE-2026-70002", "CVE-2026-70003"]

    def test_a_cap_stop_on_a_record_without_last_modified_keeps_the_cursor_at_the_window_start(self, env):
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "1")
        undated = [nvd_record(NEW, id=f"CVE-2026-9365{n}") for n in (1, 2)]
        for record in undated:
            del record["cve"]["lastModified"]
        nvd, misp, store = FakeNvd(undated), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        status = run(env, nvd, misp, store)
        assert status["nvd_incremental"]["stopped_at_cap"] is True
        assert store.data[NVD_CURSOR_KEY] == "2026-10-14T11:00:00+00:00", "the window start, not 1970"

    def test_a_record_in_two_slices_is_written_once(self, env):
        record = nvd_record(NEW)
        env.setattr(NVDCollector, "_iter_lastmod_slices", lambda self, *_a: iter([([record], True), ([record], True)]))
        nvd, misp, store = FakeNvd([]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        status = run(env, nvd, misp, store)
        assert misp.added_values() == [NEW] and status["nvd_incremental"]["records_read"] == 1

    def test_nvd_unavailable_is_transient_writes_nothing_and_keeps_the_cursor(self, env):
        from collector_failure_alerts import is_transient_external_error

        nvd, misp, store = FakeNvd([nvd_record(NEW)]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        nvd.status = 503
        with pytest.raises(nvd_collector.NvdIncrementalUnavailable) as raised:
            run(env, nvd, misp, store)
        assert is_transient_external_error(raised.value), "the DAG skips the task with an alert"
        assert misp.posts == [] and store.writes == []

    def test_an_empty_window_does_not_list_misp(self, env):
        nvd, misp, store = (
            FakeNvd([]),
            FakeMisp([stored_attribute(c) for c in KNOWN]),
            CursorStore("2026-10-14T17:00:00+00:00"),
        )
        status = run(env, nvd, misp, store)
        assert misp.listings() == [] and status["success"] is True
        assert store.data[NVD_CURSOR_KEY] == "2026-10-14T17:00:00+00:00", "nothing read: the next run reads it again"

    @pytest.mark.parametrize("spell", [1, 2, 3, 300], ids=lambda n: f"{n} answers")
    def test_a_spell_of_no_records_loses_no_change(self, env, spell):
        nvd, misp, store = FakeNvd([nvd_record(NEW)]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        nvd.nothing = set(range(1, spell + 1))
        status = run(env, nvd, misp, store)
        read = spell < 3
        assert status["success"] is True and misp.added_values() == ([NEW] if read else [])
        assert store.data[NVD_CURSOR_KEY] == (NOW.isoformat() if read else "2026-10-14T12:00:00+00:00")
        if not read:
            nvd.nothing = set()
            run(env, nvd, misp, store)
            assert misp.added_values() == [NEW] and store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_a_run_that_stops_at_the_cap_passes_no_slice_nvd_gave_wrongly_empty(self, env):
        env.setattr(nvd_collector, "NVD_PAGE_SIZE", 20)
        env.setattr(nvd_collector, "NVD_SLICE_TARGET", 15)
        env.setenv("EDGEGUARD_NVD_MAX_PER_RUN", "50")
        env.setenv("EDGEGUARD_BASELINE_DAYS", "3650")
        changes = _many(90)
        for n, record in enumerate(changes):
            at = NOW - timedelta(hours=22) + timedelta(minutes=14 * n)
            record["cve"]["lastModified"] = at.strftime("%Y-%m-%dT%H:%M:%S.000")
        before = (NOW - timedelta(hours=22)).isoformat()
        nvd, misp, store = FakeNvd(changes), FakeMisp(), CursorStore(before)
        nvd.nothing = {3, 4, 5}  # the second slice
        first = run(env, nvd, misp, store)
        assert first["nvd_incremental"]["stopped_at_cap"] is True and first["nvd_incremental"]["added"] == 50
        assert first["success"] is False and store.data[NVD_CURSOR_KEY] == before
        nvd.nothing = set()
        for _ in range(3):
            assert run(env, nvd, misp, store)["success"] is True
        assert (
            set(misp.added_values()) == {r["cve"]["id"] for r in changes}
            and store.data[NVD_CURSOR_KEY] == NOW.isoformat()
        )

    def test_an_old_span_without_records_is_no_incomplete_read(self, env):
        """Every record of it can have been changed since; only the newest span always has some."""
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "365")
        nvd, misp, store = FakeNvd([nvd_record(NEW)]), FakeMisp(), CursorStore()
        status = run(env, nvd, misp, store)
        assert status["success"] is True and misp.added_values() == [NEW]
        assert store.data[NVD_CURSOR_KEY] == NOW.isoformat()

    def test_no_records_for_a_week_fail_the_run_and_keep_the_cursor(self, env):
        nvd, misp, store = FakeNvd([]), FakeMisp(), CursorStore("2026-10-07T12:00:00+00:00")
        status = run(env, nvd, misp, store)
        assert status["success"] is False and "could not be read completely" in status["error"]
        assert store.writes == []

    def test_the_listing_asks_for_every_tag(self, env):
        nvd, misp, store = FakeNvd([nvd_record(NEW)]), FakeMisp(), CursorStore("2026-10-14T12:00:00+00:00")
        run(env, nvd, misp, store)
        (listing,) = misp.listings()
        assert (
            listing["includeAllTags"] is True
            and listing["tags"] == ["source:NVD"]
            and listing["type"] == "vulnerability"
        )


# --------------------------------------------------------------------------- event parts
class TestEventParts:
    """The event split (``EDGEGUARD_MISP_EVENT_SPLIT_ABOVE``) on the NVD update path: copies held in a
    ``-partN`` event are edited like any other, and the run's listing reaches ``push_items`` as
    ``known_source_keys``, so the additions go to the day's part with room without a further listing."""

    def test_copies_held_in_a_part_are_edited(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        nvd = FakeNvd([nvd_record(c) for c in ALL])
        part3 = "EdgeGuard-nvd-2026-10-13-part3"
        misp = SharedFakeMisp([stored_attribute_with_ssvc(c) for c in KNOWN], event_info=part3, clock=NOW.timestamp)
        status = run(env, nvd, misp, CursorStore())

        edits = dict(misp.edits())
        assert set(edits) == {stored_attribute(REJECTED)["uuid"], stored_attribute(ANALYSED)["uuid"]}
        assert {misp.events[misp.by_value(c)["event_id"]] for c in (REJECTED, ANALYSED)} == {part3}
        assert json.loads(misp.by_value(REJECTED)["comment"][len("NVD_META:") :])["status"] == ["rejected"]
        assert sorted(misp.added_values()) == [KEV_OLD, NEW]
        today = f"EdgeGuard-nvd-{TODAY}"
        assert {misp.events[misp.by_value(c)["event_id"]] for c in (KEV_OLD, NEW)} == {today}
        assert status["success"] is True
        assert {k: status["nvd_incremental"][k] for k in ("added", "updated", "unchanged", "out_of_scope")} == {
            "added": 2,
            "updated": 2,
            "unchanged": 2,
            "out_of_scope": 1,
        }

    def test_with_part1_of_the_day_full_the_new_cves_go_to_part2_with_one_listing(self, env):
        env.setenv("EDGEGUARD_NVD_INCREMENTAL_DAYS", "70")
        env.setenv("EDGEGUARD_MISP_EVENT_SPLIT_ABOVE", "3")
        env.setattr(misp_writer, "_EVENT_SPLIT_MIN", 1)  # small limits keep the fakes small
        today = f"EdgeGuard-nvd-{TODAY}"
        held_today = []  # today's part 1, holding the limit: three CVEs an earlier run of the day added
        for n in range(3):
            attr = stored_attribute(REJECTED)
            attr.update(value=f"CVE-2026-7{n:04d}", uuid=str(uuid.UUID(int=n + 1)), id=str(5000000 + n), event_id="139")
            held_today.append(attr)
        misp = FakeMisp([stored_attribute_with_ssvc(c) for c in KNOWN] + held_today)
        misp.events["139"] = today
        status = run(env, FakeNvd([nvd_record(c) for c in ALL]), misp, CursorStore())

        assert sorted(misp.added_values()) == [KEV_OLD, NEW]
        assert {misp.events[misp.by_value(c)["event_id"]] for c in (KEV_OLD, NEW)} == {f"{today}-part2"}
        assert sum(1 for a in misp.attributes if a["event_id"] == "139") == 3, "part 1 takes nothing more"
        assert len(misp.listings()) == 1, "push_items reuses the run's listing"
        listed_events = [b["eventid"] for p, b in misp.posts if p == "/attributes/restSearch" and "eventid" in b]
        assert listed_events == ["139"], "only part 1 is listed; the part the additions open is not"
        assert len(dict(misp.edits())) == 2 and status["success"] is True


# --------------------------------------------------------------------------- baseline and cursor
class TestBaselineSeedsTheCursor:
    def _baseline(self, env, misp, store, checkpoint=None):
        env.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
        env.setattr(nvd_collector, "get_source_incremental", store.get)
        env.setattr(nvd_collector, "update_source_incremental", store.update)
        env.setattr(nvd_collector, "get_source_checkpoint", lambda _s: dict(checkpoint or {}))
        env.setattr(nvd_collector, "update_source_checkpoint", lambda *_a, **_k: None)

        def windows(self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
            return (
                [nvd_record(NEW)] if start_index == 0 and pub_end_iso and pub_end_iso.startswith("2026-10-14") else []
            )

        env.setattr(NVDCollector, "_fetch_cves_page", one_page(windows))
        writer = MISPWriter(url="https://misp.test", api_key="test", verify_ssl=True)
        writer.session = misp
        collector = NVDCollector(misp_writer=writer)
        collector.check_service_available = lambda: True
        collector.circuit_breaker = MagicMock()
        return collector.collect(push_to_misp=True, baseline=True, baseline_days=30)

    def test_a_clean_baseline_starts_the_cursor_at_its_own_start(self, env):
        store = CursorStore()
        status = self._baseline(env, FakeMisp(), store)
        assert status["success"] is True and store.data == {NVD_CURSOR_KEY: NOW.isoformat()}

    def test_a_resumed_baseline_starts_the_cursor_where_the_first_attempt_began(self, env):
        store = CursorStore()
        self._baseline(
            env, FakeMisp(), store, checkpoint={"completed": False, "started_at": "2026-10-13T09:00:00+00:00"}
        )
        assert store.data == {NVD_CURSOR_KEY: "2026-10-13T09:00:00+00:00"}

    def test_a_stored_cursor_is_kept(self, env):
        store = CursorStore("2026-10-01T00:00:00+00:00")
        self._baseline(env, FakeMisp(), store)
        assert store.writes == []

    def test_a_failed_push_seeds_nothing(self, env):
        misp, store = FakeMisp(), CursorStore()
        with patch.object(MISPWriter, "push_items", return_value=(0, 1)):
            self._baseline(env, misp, store)
        assert store.writes == []


def test_nvd_applies_its_own_per_run_cap_not_the_incremental_limit(monkeypatch):
    import config

    monkeypatch.setattr(config, "MAX_ENTRIES_PER_SOURCE", 0)
    assert config.get_effective_limit("nvd") is None
    monkeypatch.setattr(config, "MAX_ENTRIES_PER_SOURCE", 50)
    assert config.get_effective_limit("nvd") == 50, "EDGEGUARD_MAX_ENTRIES still applies"


@pytest.mark.parametrize(
    "name, raw, function, expected",
    [
        ("EDGEGUARD_NVD_INCREMENTAL_DAYS", "0", "nvd_incremental_days", 1),
        ("EDGEGUARD_NVD_INCREMENTAL_DAYS", "x", "nvd_incremental_days", 14),
        ("EDGEGUARD_NVD_CURSOR_OVERLAP_SEC", "0", "nvd_cursor_overlap_seconds", 60),
        ("EDGEGUARD_NVD_MAX_PER_RUN", "0", "nvd_max_per_run", 1),
        ("EDGEGUARD_NVD_UPDATE_EXISTING", "no", "nvd_update_existing", False),
    ],
)
def test_settings_are_bounded(monkeypatch, name, raw, function, expected):
    import config

    monkeypatch.setenv(name, raw)
    assert getattr(config, function)() == expected
