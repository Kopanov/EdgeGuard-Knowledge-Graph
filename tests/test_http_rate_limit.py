"""Tests for HTTP 429/502/503/504 Retry-After handling and the per-minute limiter in collector_utils."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import requests

from collectors import collector_utils
from collectors.collector_utils import RateLimiter, request_with_rate_limit_retries, retry_after_sleep_seconds


@pytest.fixture
def clock(monkeypatch):
    """A clock that moves only when it is read (a millisecond) or slept on; ``slept`` lists the waits."""
    box = SimpleNamespace(now=datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc), slept=[])

    class _Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            box.now += timedelta(milliseconds=1)
            return box.now

    def sleep(seconds):
        box.slept.append(seconds)
        box.now += timedelta(seconds=seconds)

    monkeypatch.setattr(collector_utils, "datetime", _Clock)
    monkeypatch.setattr(collector_utils.time, "sleep", sleep)
    return box


def test_retry_after_numeric_header():
    r = SimpleNamespace(headers={"Retry-After": "42"})
    assert retry_after_sleep_seconds(r, 99.0) == 42.0


def test_retry_after_missing_uses_fallback():
    r = SimpleNamespace(headers={})
    assert retry_after_sleep_seconds(r, 30.0) == 30.0


@pytest.mark.parametrize(
    "header, seconds",
    [
        ("Fri, 25 Dec 2026 12:01:30 GMT", 90),
        ("Fri, 25 Dec 2026 11:59:00 GMT", 0),
        ("Fri, 25 Dec 2026 18:00:00 GMT", 600),
        ("soon", 30),
    ],
    ids=["ahead", "past", "too far ahead", "no date"],
)
def test_retry_after_may_name_a_time(clock, header, seconds):
    """The header is a number of seconds or an HTTP date; a wait never exceeds ten minutes."""
    response = SimpleNamespace(headers={"Retry-After": header})
    assert retry_after_sleep_seconds(response, 30.0) == pytest.approx(seconds, abs=0.01)


def test_the_per_minute_limiter_waits_until_the_oldest_request_is_a_minute_old(clock):
    """VirusTotal allows four lookups a minute and refuses the fifth."""
    limiter = RateLimiter(requests_per_minute=4)
    for _request in range(4):
        limiter.wait_if_needed()
        clock.now += timedelta(seconds=10)
    assert clock.slept == [], "four requests a minute need no wait"
    limiter.wait_if_needed()
    assert clock.slept == [pytest.approx(20, abs=0.1)], "the first request was 40 seconds ago"
    clock.now += timedelta(seconds=61)
    clock.slept.clear()
    for _request in range(4):
        limiter.wait_if_needed()
    assert clock.slept == [], "a minute later the four are free again"


def test_request_429_then_success():
    bad = requests.Response()
    bad.status_code = 429
    bad.headers = {"Retry-After": "0"}

    ok = requests.Response()
    ok.status_code = 200
    ok._content = b"{}"
    ok.headers = {}

    with patch("collectors.collector_utils.requests.request", side_effect=[bad, ok]) as m:
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=3,
            fallback_delay_sec=0.01,
            context="test",
        )
    assert r.status_code == 200
    assert m.call_count == 2


def test_request_429_exhausted_returns_last_response():
    bad = requests.Response()
    bad.status_code = 429
    bad.headers = {}

    with patch("collectors.collector_utils.requests.request", return_value=bad) as m:
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=2,
            fallback_delay_sec=0.01,
            context="test",
        )
    assert r.status_code == 429
    assert m.call_count == 3  # initial + 2 retries


def test_request_504_then_success():
    bad = requests.Response()
    bad.status_code = 504
    bad.headers = {}

    ok = requests.Response()
    ok.status_code = 200
    ok._content = b"{}"
    ok.headers = {}

    with patch("collectors.collector_utils.requests.request", side_effect=[bad, ok]) as m:
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=3,
            fallback_delay_sec=0.01,
            context="test",
        )
    assert r.status_code == 200
    assert m.call_count == 2


def test_request_403_no_retry_by_default():
    forbidden = requests.Response()
    forbidden.status_code = 403
    forbidden.headers = {}

    with patch("collectors.collector_utils.requests.request", return_value=forbidden) as m:
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=3,
            fallback_delay_sec=0.01,
            context="test",
        )
    assert r.status_code == 403
    assert m.call_count == 1


def test_request_429_without_retry_returns_at_once():
    """``retry_on_429=False`` (2026-10): for an endpoint whose 429 is a spent daily quota, the 429 is
    returned without waiting; the default keeps retrying it."""
    bad = requests.Response()
    bad.status_code = 429
    bad.headers = {"Retry-After": "36000"}

    with (
        patch("collectors.collector_utils.requests.request", return_value=bad) as m,
        patch("collectors.collector_utils.time.sleep") as sleep,
    ):
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=3,
            fallback_delay_sec=0.01,
            retry_on_429=False,
            context="test",
        )
    assert r.status_code == 429
    assert m.call_count == 1
    sleep.assert_not_called()


def test_request_503_still_retried_when_429_retry_is_off():
    bad = requests.Response()
    bad.status_code = 503
    bad.headers = {}

    ok = requests.Response()
    ok.status_code = 200
    ok._content = b"{}"
    ok.headers = {}

    with patch("collectors.collector_utils.requests.request", side_effect=[bad, ok]) as m:
        r = request_with_rate_limit_retries(
            "GET",
            "https://example.test/api",
            session=None,
            max_rate_limit_retries=3,
            fallback_delay_sec=0.01,
            retry_on_429=False,
            context="test",
        )
    assert r.status_code == 200
    assert m.call_count == 2
