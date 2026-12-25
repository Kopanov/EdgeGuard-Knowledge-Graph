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

    def __init__(self, monkeypatch, page):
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
            assert len(list(nc.iter_nvd_published_windows(now - nc.timedelta(days=100), now))) == 1
            self.status = nc.NVDCollector(misp_writer=writer).collect(baseline=True, baseline_days=100)


@pytest.mark.parametrize("size", [2000, 500, 1], ids=lambda n: f"pages of {n}")
def test_a_window_is_read_to_nvds_own_count(monkeypatch, size):
    total = 3 if size == 1 else TOTAL
    run = _Run(monkeypatch, lambda start, limit, day: (_records(start, min(size, limit), day, total), total))
    assert len(set(run.pushed)) == total == len(run.pushed)
    assert run.asked == list(range(0, total, size)), "no request after the last record"
    assert run.status["success"] is True and run.checkpoint["completed"] is True and run.cursor


def test_a_window_without_records_is_one_request(monkeypatch):
    run = _Run(monkeypatch, lambda _start, _limit, _day: ([], 0))
    assert run.asked == [0] and run.pushed == []
    assert run.status["success"] is True and run.checkpoint["completed"] is True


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
