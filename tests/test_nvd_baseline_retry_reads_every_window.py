"""An NVD baseline attempt after a failed one reads every publication window again (2026-10).

The baseline keeps the records of the windows it read in memory and pushes them to MISP after the
last window. When a window fetch failed, the attempt raised with the checkpoint at that window, and
the Airflow retry resumed there: the windows read before the failure (the newest, since the windows
run newest first) were never pushed, and the retry ended in success.
"""

from __future__ import annotations

import gc
import os
import sys
import weakref
from unittest.mock import MagicMock, patch

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-nvd-retry")
os.environ.setdefault("MISP_API_KEY", "test-key-nvd-retry")

from nvd_pages import one_page  # noqa: E402

import baseline_checkpoint  # noqa: E402
from collectors import nvd_collector as nc  # noqa: E402


class _Writer:
    def __init__(self):
        self.pushed: list[str] = []

    def push_items(self, items, **_kw):
        self.pushed.extend(item["cve_id"] for item in items)
        return len(items), 0


_DOWN = MagicMock(status_code=503)


def _answer(body):
    return MagicMock(status_code=200, json=lambda: body)


def _page(monkeypatch, answer):
    """One page of a window, with *answer* (or an error) from NVD."""
    monkeypatch.setattr(nc, "request_with_rate_limit_retries", MagicMock(side_effect=[answer]))
    collector = nc.NVDCollector(misp_writer=_Writer())
    return collector._fetch_cves_batch("2024-01-01T00:00:00.000", "2024-04-30T23:59:59.999")


@pytest.mark.parametrize(
    "answer",
    [
        _DOWN,
        ConnectionError("no route"),
        MagicMock(status_code=200, json=MagicMock(side_effect=ValueError("Expecting value"))),
        *(_answer(body) for body in (["a", "list"], "a text", None, 42, {"vulnerabilities": "a text"})),
    ],
    ids=["HTTP 503", "no connection", "no JSON", "a list", "a text", "null", "a number", "no list of CVEs"],
)
def test_a_page_that_could_not_be_read_is_an_error(monkeypatch, answer):
    """Given back as an empty page it would end the window, and the CVEs of up to 120 days would be missing without
    a word."""
    with pytest.raises(nc.NvdBatchFetchError):
        _page(monkeypatch, answer)


@pytest.mark.parametrize("found", [[], [{"cve": {"id": "CVE-2099-0001", "descriptions": []}}]], ids=["none", "one"])
def test_a_page_that_was_read_gives_its_cves(monkeypatch, found):
    assert _page(monkeypatch, _answer({"vulnerabilities": found, "totalResults": len(found)})) == found


def test_a_retry_after_a_window_abort_pushes_every_window(monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
    monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
    store: dict = {}

    def get_checkpoint(source):
        return dict(store.get(source, {}))

    def update_checkpoint(source, page=None, items_collected=None, extra=None, completed=None, **_kw):
        entry = store.setdefault(source, {})
        if page is not None:
            entry["current_page"] = page
        if extra:
            entry.update(extra)
        if completed is not None:
            entry["completed"] = completed

    now = nc._utc_now()
    windows = list(nc.iter_nvd_published_windows(now - nc.timedelta(days=730), now))
    assert len(windows) > 4
    failing_window = nc._to_nvd_pub_iso(windows[3][0])
    attempt = {"n": 1}

    def fetch_batch(self, pub_start_iso=None, pub_end_iso=None, start_index=0, limit=2000, extra_params=None):
        if attempt["n"] == 1 and pub_start_iso == failing_window:
            raise nc.NvdBatchFetchError("ReadTimeout")
        if start_index > 0:
            return []
        return [
            {
                "cve": {
                    "id": f"CVE-W-{pub_start_iso[:19]}",
                    "published": pub_start_iso[:-1],
                    "lastModified": pub_start_iso[:-1],
                    "descriptions": [{"lang": "en", "value": "x"}],
                }
            }
        ]

    with (
        patch.object(nc, "get_source_checkpoint", get_checkpoint),
        patch.object(nc, "update_source_checkpoint", update_checkpoint),
        patch.object(nc, "get_source_incremental", lambda _s: {}),
        patch.object(nc, "update_source_incremental", lambda _s, **_kw: None),
        patch.object(nc.time, "sleep", lambda _s: None),
        # One clock for the test and both attempts: a later reading on a slow runner names the
        # windows a second apart, and the retry's windows would no longer match the expected ones.
        patch.object(nc, "_utc_now", lambda: now),
        patch.object(nc.NVDCollector, "_fetch_cves_page", one_page(fetch_batch)),
        patch.object(nc.NVDCollector, "check_service_available", lambda self: True),
    ):
        first = _Writer()
        with pytest.raises(nc.NvdBatchFetchError):
            nc.NVDCollector(misp_writer=first).collect(baseline=True, baseline_days=730)
        assert first.pushed == [], "the failed attempt pushes nothing"
        (abort,) = [r.getMessage() for r in caplog.records if "[NVD-WINDOW-ABORT]" in r.getMessage()]
        assert failing_window in abort, "the log line operators search for names the window"
        assert store["nvd"]["nvd_window_idx"] == 3

        attempt["n"] = 2
        second = _Writer()
        status = nc.NVDCollector(misp_writer=second).collect(baseline=True, baseline_days=730)

    assert status.get("success") is True
    expected = {f"CVE-W-{nc._to_nvd_pub_iso(start)[:19]}" for start, _end in windows}
    assert set(second.pushed) == expected, "the retry pushes the windows read before the failure too"


# --------------------------------------------------------------------------- a baseline that stops during its push
class _Killed(BaseException):
    """What the end of the process looks like to the collector: no ``except Exception`` runs."""


class _Record(dict):
    """An NVD record a weak reference can follow (a plain dict cannot be followed)."""

    __slots__ = ("__weakref__",)


class _Baselines:
    """Baselines on the real checkpoint file, one after the other, on a clock the test moves."""

    def __init__(self, monkeypatch):
        self.now = nc._utc_now()
        self.raw: list = []
        self.per_window = 4
        monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
        monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
        monkeypatch.setattr(nc.time, "sleep", lambda _s: None)
        monkeypatch.setattr(nc, "_utc_now", lambda: self.now)
        clock = MagicMock(wraps=baseline_checkpoint.datetime)
        clock.now.side_effect = lambda *_a: self.now
        monkeypatch.setattr(baseline_checkpoint, "datetime", clock)
        monkeypatch.setattr(nc.NVDCollector, "_fetch_cves_page", one_page(self._page))
        monkeypatch.setattr(nc.NVDCollector, "check_service_available", lambda _self: True)

    def _page(self, _collector, start, _end, _index, _limit, _extra):
        found = [
            _Record(cve={"id": f"CVE-{start[:10]}-{n}", "published": start[:-1], "lastModified": start[:-1]})
            for n in range(self.per_window)
        ]
        self.raw.extend(weakref.ref(r) for r in found)
        return found

    def run(self, push):
        writer = MagicMock()
        writer.push_items.side_effect = push
        return nc.NVDCollector(misp_writer=writer).collect(baseline=True, baseline_days=365)

    def killed(self):
        with pytest.raises(_Killed):
            self.run(MagicMock(side_effect=_Killed))

    def later(self, **delta):
        self.now += nc.timedelta(**delta)
        return self.now


def _checkpoint():
    return baseline_checkpoint.get_source_checkpoint("nvd")


def _stored(items, **_kw):
    return len(items), 0


@pytest.mark.parametrize("retries_killed", [1, 2])
def test_after_a_push_that_stopped_the_cursor_starts_at_the_first_attempt(monkeypatch, caplog, retries_killed):
    """2026-12-29: the checkpoint said ``completed`` before the push. The retry took its own start for the cursor, and
    a CVE the first attempt had stored kept its old data when NVD changed it between the two attempts."""
    baselines = _Baselines(monkeypatch)
    first = baselines.now
    for _ in range(retries_killed):
        baselines.killed()
        assert _checkpoint()["completed"] is False and "incremental" not in _checkpoint()
        baselines.later(minutes=40)
    with caplog.at_level("INFO"):
        assert baselines.run(_stored)["success"] is True
    assert _checkpoint()["incremental"] == {nc.NVD_CURSOR_KEY: first.isoformat()}
    assert _checkpoint()["completed"] is True and "nvd_window_idx" not in _checkpoint()
    assert "An earlier attempt did not finish" in caplog.text


def test_completed_without_a_cursor_is_a_push_that_stopped(monkeypatch):
    """The versions until 2026-12-29 wrote ``completed`` before the push; their entry has no cursor. A baseline of the
    new version after it starts the cursor at the first attempt as well."""
    baselines = _Baselines(monkeypatch)
    first = baselines.now
    baselines.killed()
    baseline_checkpoint.update_source_checkpoint("nvd", completed=True)
    baselines.later(hours=20)
    baselines.killed()
    assert _checkpoint()["completed"] is False and _checkpoint()["started_at"] == first.isoformat()
    assert baselines.run(_stored)["success"] is True
    assert _checkpoint()["incremental"] == {nc.NVD_CURSOR_KEY: first.isoformat()}


def test_a_baseline_without_a_push_leaves_the_checkpoint_open(monkeypatch):
    """``push_to_misp=False`` stores nothing, so it does not finish the baseline whose push stopped before it."""
    baselines = _Baselines(monkeypatch)
    first = baselines.now
    baselines.killed()
    baselines.later(hours=10)
    items = nc.NVDCollector(misp_writer=MagicMock()).collect(baseline=True, baseline_days=365, push_to_misp=False)
    assert len(items) > baselines.per_window
    assert _checkpoint()["completed"] is False and _checkpoint()["started_at"] == first.isoformat()


def test_a_later_baseline_does_not_start_at_the_one_before(monkeypatch):
    """A new baseline after a completed one: its own start counts, also for the retry after its push stopped."""
    baselines = _Baselines(monkeypatch)
    assert baselines.run(_stored)["success"] is True
    baseline_checkpoint.update_source_incremental("nvd", other_state="kept")
    entry = dict(_checkpoint()["incremental"])
    second = baselines.later(days=90)
    baselines.killed()
    assert _checkpoint()["completed"] is False and _checkpoint()["started_at"] == second.isoformat()
    assert _checkpoint()["incremental"] == entry, "the state of the incremental runs stays"


def test_a_push_with_failures_does_not_complete_the_baseline(monkeypatch):
    baselines = _Baselines(monkeypatch)
    baselines.run(lambda items, **_kw: (len(items) - 1, 1))
    assert _checkpoint()["completed"] is False and "incremental" not in _checkpoint()


def test_the_raw_records_are_gone_when_the_push_starts(monkeypatch):
    """2026-12-29: 181,470 raw records stayed in memory during the push, 2.7 GB of about 4 GB, and the Airflow
    container was killed at its limit. Only the last page may still be held."""
    baselines = _Baselines(monkeypatch)
    alive = []

    def push(items, **_kw):
        gc.collect()
        alive.append(sum(ref() is not None for ref in baselines.raw))
        return len(items), 0

    assert baselines.run(push)["success"] is True
    assert len(baselines.raw) > 2 * baselines.per_window and alive[0] <= baselines.per_window
