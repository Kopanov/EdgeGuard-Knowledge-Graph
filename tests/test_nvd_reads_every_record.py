"""The NVD baseline reads a window to the number of records NVD counts in it (2026-12-25).

It ended a window at the first page shorter than asked for, or after three empty pages, so an NVD that answers
with shorter pages, or with none although it counts some, left CVEs out of a baseline that ended as completed.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from collectors import nvd_collector as nc  # noqa: E402

TOTAL = 2500


def _records(start: int, count: int, published: str, total: int = TOTAL) -> List[Dict[str, Any]]:
    return [
        {
            "cve": {
                "id": f"CVE-2026-{start + n:05d}",
                "published": published,
                "lastModified": published,
                "descriptions": [{"lang": "en", "value": "x"}],
            }
        }
        for n in range(max(0, min(count, total - start)))
    ]


class _Run:
    """One baseline over one window, with NVD's pages answered by *page(start_index, limit)*."""

    def __init__(self, monkeypatch, page, days=100):
        monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
        monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
        self.checkpoint: Dict[str, Any] = {}
        self.cursor: List[Any] = []
        self.asked: List[int] = []
        self.pushed: List[str] = []
        self.status: Any = None
        now = nc._utc_now()

        def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
            self.asked.append(start_index)
            found, total = page(start_index, limit, pub_start_iso[:-1])
            return {"vulnerabilities": found, "totalResults": total}

        def update(_source, page=None, items_collected=None, extra=None, completed=None, **_kw):
            self.checkpoint.update(extra or {})
            if completed is not None:
                self.checkpoint["completed"] = completed

        writer = MagicMock()
        writer.push_items.side_effect = lambda items, **_kw: (
            self.pushed.extend(i["cve_id"] for i in items) or (len(items), 0)
        )
        with (
            patch.object(nc, "get_source_checkpoint", lambda _s: dict(self.checkpoint)),
            patch.object(nc, "update_source_checkpoint", update),
            patch.object(nc, "get_source_incremental", lambda _s: {}),
            patch.object(nc, "update_source_incremental", lambda _s, **kw: self.cursor.append(kw)),
            patch.object(nc.time, "sleep", lambda _s: None),
            patch.object(nc, "_utc_now", lambda: now),
            patch.object(nc.NVDCollector, "_fetch_cves_page", fetch),
            patch.object(nc.NVDCollector, "check_service_available", lambda _self: True),
        ):
            assert len(list(nc.iter_nvd_published_windows(now - nc.timedelta(days=days), now))) == 1
            self.status = nc.NVDCollector(misp_writer=writer).collect(baseline=True, baseline_days=days)


@pytest.mark.parametrize("size", [2000, 500, 1], ids=lambda n: f"pages of {n}")
def test_a_window_is_read_to_nvds_own_count(monkeypatch, size):
    total = 3 if size == 1 else TOTAL
    run = _Run(monkeypatch, lambda start, limit, day: (_records(start, min(size, limit), day, total), total))
    assert len(set(run.pushed)) == total == len(run.pushed)
    assert run.asked == list(range(0, total, size)), "no request after the last record"
    assert run.status["success"] is True and run.checkpoint["completed"] is True and run.cursor


def test_a_short_window_without_records_ends_after_three_answers_that_say_so(monkeypatch):
    run = _Run(monkeypatch, lambda _start, _limit, _day: ([], 0), days=6)
    assert run.asked == [0] * 3 and run.pushed == []
    assert run.status["success"] is True and run.checkpoint["completed"] is True


@pytest.mark.parametrize("days", [7, 100])
def test_no_records_for_a_window_that_is_never_empty_fail_the_baseline(monkeypatch, days):
    """NVD publishes CVEs every week: "0 records" for one is an outage, and the baseline ended as completed."""
    asked: List[int] = []
    with pytest.raises(nc.NvdBatchFetchError):
        _Run(monkeypatch, lambda start, _limit, _day: (asked.append(start), ([], 0))[1], days=days)
    assert asked == [0] * 3


def test_no_baseline_of_a_week_or_more_has_a_window_that_could_be_empty():
    """365 days left an oldest window of 5 days, which an outage closed as a window without records."""
    now = nc.datetime(2026, 12, 25, 10, tzinfo=nc.timezone.utc)
    for days in range(7, 1100):
        windows = list(nc.iter_nvd_published_windows(now - nc.timedelta(days=days), now))
        assert windows[0][1] == now and windows[-1][0] == now - nc.timedelta(days=days)
        assert all(newer[0] == older[1] for newer, older in zip(windows, windows[1:], strict=False))
        assert all(nc.timedelta(days=7) <= end - start <= nc.timedelta(days=120) for start, end in windows), days
        assert len(windows) == -(-days // 120), "no more requests than before"


def test_a_named_cve_is_asked_for_again_when_nvd_gives_no_record(monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
    monkeypatch.setenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", "CVE-2017-0144,CVE-2017-0145")
    asked: List[str] = []

    def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        asked.append(extra_params["cveId"])
        if asked.count("CVE-2017-0144") == 3 and asked[-1] == "CVE-2017-0144":
            return {"vulnerabilities": [{"cve": {"id": "CVE-2017-0144"}}], "totalResults": 1}
        return {"vulnerabilities": [], "totalResults": 0}

    with patch.object(nc.NVDCollector, "_fetch_cves_page", fetch), patch.object(nc.time, "sleep"):
        found = nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert [r["cve"]["id"] for r in found] == ["CVE-2017-0144"]
    assert asked == ["CVE-2017-0144"] * 3 + ["CVE-2017-0145"] * 3
    assert "CVE-2017-0145: NVD gives no record (asked 3 times)" in caplog.text


def test_a_span_before_nvds_steady_years_can_be_empty():
    day = nc.datetime(1995, 1, 1, tzinfo=nc.timezone.utc)
    assert not nc.nvd_span_is_never_empty(day, day + nc.timedelta(days=100))
    assert nc.nvd_span_is_never_empty(nc.NVD_NEVER_EMPTY_SINCE, nc.NVD_NEVER_EMPTY_SINCE + nc.timedelta(days=7))


@pytest.mark.parametrize("days", [6, 100])
@pytest.mark.parametrize("first", [0, 1], ids=["counted and empty", "one page read"])
def test_a_window_nvd_counted_records_in_is_never_closed_as_empty(monkeypatch, first, days):
    """A spell of "0 records" that lasts through the second read, in a window of any length."""
    asked: List[int] = []

    def page(start, limit, day):
        asked.append(start)
        if len(asked) == 1:
            return (_records(start, limit, day) if first else []), TOTAL
        return [], 0

    with pytest.raises(nc.NvdBatchFetchError):
        _Run(monkeypatch, page, days=days)
    assert asked[-3:] == [0] * 3 and len(asked) <= 7


@pytest.mark.parametrize("at", [0, 2000], ids=["the first page", "a later page"])
@pytest.mark.parametrize("times", [1, 2])
def test_an_answer_of_no_records_that_is_wrong_loses_no_window(monkeypatch, at, times):
    """NVD answers ``totalResults`` 0 once or twice for a window that has records."""
    wrong = {"left": times}

    def page(start, limit, day):
        if start == at and wrong["left"]:
            wrong["left"] -= 1
            return [], 0
        return _records(start, limit, day), TOTAL

    run = _Run(monkeypatch, page)
    assert len(set(run.pushed)) == TOTAL == len(run.pushed)
    assert run.asked.count(at) == times + 1 and run.checkpoint["completed"] is True


def _wrong_twice_everywhere(wrong=(0, TOTAL)):
    """Two empty answers for every page before the right one, *wrong* being what they count."""
    tries: Dict[int, int] = {}

    def page(start, limit, day):
        tries[start] = tries.get(start, 0) + 1
        return ([], wrong[tries[start] - 1]) if tries[start] < 3 else (_records(start, min(500, limit), day), TOTAL)

    return page


@pytest.mark.parametrize("wrong", [(0, 0), (TOTAL, TOTAL), (0, TOTAL)])
def test_each_page_has_its_own_three_tries(monkeypatch, wrong):
    run = _Run(monkeypatch, _wrong_twice_everywhere(wrong))
    assert run.asked == [start for start in range(0, TOTAL, 500) for _try in range(3)]
    assert len(set(run.pushed)) == TOTAL == len(run.pushed) and run.checkpoint["completed"] is True


def test_a_window_read_again_has_its_three_tries_again(monkeypatch):
    """The count falls with an empty page (its third answer), and the first page of the second read is empty twice."""
    answers = [([], TOTAL), ([], TOTAL), ([], 0), ([], 0), ([], 0)]
    run = _Run(monkeypatch, lambda s, n, day: answers.pop(0) if answers else (_records(s, n, day), TOTAL))
    assert run.asked == [0] * 6 + [2000]
    assert len(set(run.pushed)) == TOTAL and run.checkpoint["completed"] is True


@pytest.mark.parametrize("counts", [(TOTAL, TOTAL, 0), (0, TOTAL, 0)])
def test_a_count_nvd_gave_with_an_empty_page_is_not_forgotten(monkeypatch, counts):
    """Three empty answers, one of which counts records: the window is asked for again, not closed as empty."""
    empty = list(counts)
    run = _Run(monkeypatch, lambda s, n, day: ([], empty.pop(0)) if empty else (_records(s, n, day), TOTAL))
    assert len(set(run.pushed)) == TOTAL == len(run.pushed) and run.checkpoint["completed"] is True


def test_no_records_from_a_window_that_gave_some_fails_the_baseline(monkeypatch, caplog):
    with pytest.raises(nc.NvdBatchFetchError):
        _Run(monkeypatch, lambda start, limit, day: (_records(start, limit, day), TOTAL) if start == 0 else ([], 0))
    assert "NVD's count of the window fell from 2500 to 0 while it was read, 3 times in a row" in caplog.text


class _Leaving:
    """A window of *total* records in pages of at most *size*; before request *at* the *gone* records from
    position *first* on leave it (*again*: and as many before every request after that one)."""

    def __init__(self, gone: int, at: int = 1, size: int = 2000, total: int = TOTAL, first: int = 0, again=False):
        self.gone, self.at, self.size, self.first, self.again = gone, at, size, first, again
        self.ids = list(range(total))
        self.asked: List[int] = []

    def __call__(self, start, limit, day):
        if len(self.asked) == self.at or (self.again and len(self.asked) > self.at):
            del self.ids[self.first : self.first + self.gone]
        self.asked.append(start)
        rows = self.ids[start : start + min(limit, self.size)]
        return [_records(n, 1, day, total=n + 1)[0] for n in rows], len(self.ids)


@pytest.mark.parametrize(
    "window, first_read",
    [
        (_Leaving(1), [0, 2000]),
        (_Leaving(40), [0, 2000]),
        (_Leaving(600, at=3, size=500), [0, 500, 1000, 1500]),  # short pages, more records than one of them
        (_Leaving(40, at=2, size=20, total=200), [0, 20, 40]),
        (_Leaving(1, total=2001), [0, 2000]),  # the count falls to the page boundary
        (_Leaving(1, total=2001, first=2000), [0, 2000]),  # so does it when the last record leaves
    ],
    ids=["one", "forty", "short pages", "very short pages", "to the boundary", "the last one"],
)
def test_records_that_leave_a_window_take_none_of_the_others_with_them(monkeypatch, window, first_read):
    """Those behind them move past the page boundary: the window is read again from its start."""
    run = _Run(monkeypatch, window)
    stayed = {f"CVE-2026-{n:05d}" for n in window.ids}
    assert stayed <= set(run.pushed) and len(set(run.pushed)) == len(run.pushed)
    # the first read ends where the count fell; the second has no gap
    size = min(2000, window.size)
    assert window.asked == first_read + list(range(0, len(stayed), size))
    assert run.status["success"] is True and run.checkpoint["completed"] is True


def test_a_fall_that_an_empty_page_reports_is_not_forgotten(monkeypatch):
    """One record leaves (an empty page counts one fewer), then another enters: the count is the old one again."""
    window = _Leaving(1)

    def page(start, limit, day):
        if len(window.asked) == 1:
            window(start, limit, day)
            window.ids.append(TOTAL)
            return [], TOTAL - 1
        return window(start, limit, day)

    run = _Run(monkeypatch, page)
    assert {f"CVE-2026-{n:05d}" for n in window.ids} <= set(run.pushed)


def test_a_window_that_keeps_losing_records_fails_the_baseline(monkeypatch, caplog):
    window = _Leaving(5, again=True)
    with pytest.raises(nc.NvdBatchFetchError):
        _Run(monkeypatch, window)
    assert window.asked == [0, 2000] * nc.NVD_WINDOW_READS
    assert "[NVD-WINDOW-ABORT]" in caplog.text and "3 times in a row" in caplog.text


@pytest.mark.parametrize("from_index", [0, 2000])
def test_records_nvd_counts_and_does_not_return_fail_the_baseline(monkeypatch, from_index):
    asked: List[int] = []

    def page(start, limit, day):
        asked.append(start)
        return (_records(start, limit, day) if start < from_index else []), TOTAL

    with pytest.raises(nc.NvdBatchFetchError):
        _Run(monkeypatch, page)
    assert asked[-3:] == [from_index] * 3, "asked three times, then given up"


def test_an_empty_page_that_comes_right_on_the_next_try_loses_nothing(monkeypatch):
    tries: Dict[int, int] = {}

    def page(start, limit, day):
        tries[start] = tries.get(start, 0) + 1
        return (_records(start, limit, day) if start == 0 or tries[start] == 3 else []), TOTAL

    run = _Run(monkeypatch, page)
    assert len(set(run.pushed)) == TOTAL and run.checkpoint["completed"] is True


@pytest.mark.parametrize(
    "body",
    [{}, {"error": "x"}, {"vulnerabilities": []}, {"totalResults": 0}, {"vulnerabilities": [], "totalResults": "?"}],
)
def test_an_answer_without_nvds_fields_is_no_empty_page(body):
    response = MagicMock(status_code=200)
    response.json.return_value = body
    with patch.object(nc, "request_with_rate_limit_retries", return_value=response):
        with pytest.raises(nc.NvdBatchFetchError):
            nc.NVDCollector(misp_writer=MagicMock())._fetch_cves_page(start_index=0)


@pytest.mark.parametrize("size", [2000, 500])
def test_the_kev_sweep_reads_every_record_too(monkeypatch, size):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)

    def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        assert extra_params == {"hasKev": ""}
        return {
            "vulnerabilities": _records(start_index, min(size, limit), "2020-01-01T00:00:00.000"),
            "totalResults": TOTAL,
        }

    with patch.object(nc.NVDCollector, "_fetch_cves_page", fetch), patch.object(nc.time, "sleep"):
        found = nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert len({r["cve"]["id"] for r in found}) == TOTAL


def test_a_kev_sweep_without_any_record_is_named(monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
    nothing = {"vulnerabilities": [], "totalResults": 0}
    with (
        patch.object(nc.NVDCollector, "_fetch_cves_page", lambda *_a, **_kw: nothing),
        patch.object(nc.time, "sleep"),
    ):
        assert not nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert "[NVD-KEV-SWEEP] NVD counted 0 KEV records and returned 0" in caplog.text


def test_each_page_of_the_kev_sweep_has_its_own_three_tries(monkeypatch):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
    page = _wrong_twice_everywhere()

    def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        rows, total = page(start_index, limit, "2020-01-01T00:00:00.000")
        return {"vulnerabilities": rows, "totalResults": total}

    with patch.object(nc.NVDCollector, "_fetch_cves_page", fetch), patch.object(nc.time, "sleep"):
        found = nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert len(found) == TOTAL


def test_records_that_leave_the_kev_list_while_it_is_read_are_named(monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
    listed = _Leaving(40)

    def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        rows, total = listed(start_index, limit, "2020-01-01T00:00:00.000")
        return {"vulnerabilities": rows, "totalResults": total}

    with patch.object(nc.NVDCollector, "_fetch_cves_page", fetch), patch.object(nc.time, "sleep"):
        nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert "[NVD-KEV-SWEEP] NVD counted 2500 KEV records and returned 2460" in caplog.text


@pytest.mark.parametrize("wrong, requests, records", [(1, 3, TOTAL), (2, 4, TOTAL), (3, 3, 0)])
def test_the_kev_sweep_asks_for_an_empty_page_again(monkeypatch, caplog, wrong, requests, records):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "true")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
    asked: List[int] = []

    def fetch(_self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        asked.append(start_index)
        rows = _records(start_index, limit, "2020-01-01T00:00:00.000") if len(asked) > wrong else []
        return {"vulnerabilities": rows, "totalResults": TOTAL}

    with patch.object(nc.NVDCollector, "_fetch_cves_page", fetch), patch.object(nc.time, "sleep"):
        found = nc.NVDCollector(misp_writer=MagicMock())._fetch_supplementary_cves(0)
    assert (len(found), len(asked)) == (records, requests)
    assert ("[NVD-KEV-SWEEP]" in caplog.text) is (records == 0)
