"""No collector reports an outage as a run that found nothing (2026-12-25).

Every source is asked over the real HTTP helper, with ``requests`` answering what a source answers when it is
down, has moved or serves another page: the run must end as failed, or raise an error the DAG wrapper classifies
as a transient outage. A success with 0 items stamps the source as collected, so nobody is told.

Until 2026-12-25 these answers were a success with 0 items: an HTTP redirect for URLhaus, Feodo Tracker and the
SSL blacklist; a maintenance page (HTTP 200) for them, for MalwareBazaar and for the CISA ICS listing; any refused
request for AbuseIPDB; a JSON body without the list for AbuseIPDB, OTX, CISA KEV and MITRE ATT&CK; a CISA that does
not answer at all (the fourth try met the breaker the third had opened). VirusTotal, which is asked per hash:
``test_virustotal_budget_enrichment.py``.
"""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest.mock import MagicMock

import pytest
import requests

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import collectors  # noqa: E402
import config  # noqa: E402
from collector_failure_alerts import is_transient_external_error  # noqa: E402
from collectors import (  # noqa: E402
    abuseipdb_collector,
    cisa_collector,
    cisa_ics_collector,
    collector_utils,
    finance_feed_collector,
    global_feed_collector,
    mitre_collector,
    nvd_collector,
    otx_collector,
    vt_collector,
)
from resilience import CircuitBreaker  # noqa: E402

KEY = "k" * 48


def _answer(status: int, body: Any = "", headers: Dict[str, str] | None = None) -> requests.Response:
    """A real ``requests.Response``."""
    response = requests.Response()
    response.status_code = status
    response._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    response.encoding = "utf-8"
    response.headers.update(headers or {})
    response.url = "https://feed.example/list"
    return response


def _writer() -> MagicMock:
    """A MISP writer that has nothing to push: a run without items ends as a success, as with the real one. (With
    the answer of a bare ``MagicMock`` the run fails on unpacking it, and the tests here would pass for that.)"""
    writer = MagicMock()
    writer.push_items.return_value = writer.push_indicators.return_value = (0, 0)
    return writer


def _otx() -> Any:
    collector = otx_collector.OTXCollector(misp_writer=_writer())
    collector.api_key = KEY
    return collector


FEEDS: Dict[str, Callable[[], Any]] = {
    "abuseipdb": lambda: abuseipdb_collector.AbuseIPDBCollector(api_key=KEY, misp_writer=_writer()),
    "cisa": lambda: cisa_collector.CISACollector(misp_writer=_writer()),
    "cisa_ics": lambda: cisa_ics_collector.CISAICSCollector(misp_writer=_writer()),
    "feodo": lambda: finance_feed_collector.FeodoCollector(misp_writer=_writer()),
    "malwarebazaar": lambda: global_feed_collector.MalwareBazaarCollector(api_key=KEY, misp_writer=_writer()),
    "mitre": lambda: mitre_collector.MITRECollector(misp_writer=_writer()),
    "otx": _otx,
    "sslbl": lambda: finance_feed_collector.SSLBlacklistCollector(misp_writer=_writer()),
    "threatfox": lambda: global_feed_collector.ThreatFoxCollector(api_key=KEY, misp_writer=_writer()),
    "urlhaus": lambda: global_feed_collector.URLhausCollector(api_key=KEY, misp_writer=_writer()),
}
# The feeds that answer JSON; the others are CSV lists.
JSON_FEEDS = ("abuseipdb", "cisa", "mitre", "otx", "threatfox")

HTML = "<html><body><p>Down for maintenance, back soon</p></body></html>"
# An ordinary page and an error text, with lines that have as many commas as a row of the lists has.
STYLED_HTML = """<!DOCTYPE html>
<html><head><title>Maintenance</title>
<meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
<style>
body { font-family: Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif, monospace }
code { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", "Noto Sans", Arial, x, y }
</style></head><body>We are down, sorry, back soon, thank you, all the best, the team</body></html>
"""
PAGE_WITH_IMAGES = """<!DOCTYPE html>
<html><body><img src="logo.png" srcset="https://www.example.org/logo-300x200.png 300w,
https://a.example/1.png 1x, https://a.example/2.png 2x, https://a.example/3.png 3x, https://a.example/4.png 4x,
1, 2, https, 4, 5"></body></html>
"""
ERROR_TEXT = '{"error":"rate limited","code":1,"retry":60,"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7}'
ERROR_WITH_HTTP = '{"error":"rate limited","code":1,"http_status":429,"retry":60,"a":1,"b":2,"c":3,"d":4,"e":5}'
OUTAGES: Dict[str, Any] = {
    "read timeout": requests.exceptions.ReadTimeout("read timed out"),
    "connection refused": requests.exceptions.ConnectionError("connection refused"),
    "HTTP 500": _answer(500, "error"),
    "HTTP 503": _answer(503, "unavailable"),
    "HTTP 404": _answer(404, "gone"),
    "HTTP 302": _answer(302, "", {"Location": "https://elsewhere.example/"}),
    "a maintenance page": _answer(200, HTML),
    "a page with commas in it": _answer(200, STYLED_HTML),
    "a page with image lists in it": _answer(200, PAGE_WITH_IMAGES),
    "an error with commas in it": _answer(200, ERROR_TEXT),
    "an error that names http": _answer(200, ERROR_WITH_HTTP),
    "an empty body": _answer(200, ""),
}

# What each source answers when it works and has nothing: this stays a run without items.
EMPTY_LISTS: Dict[str, Any] = {
    "abuseipdb": {"meta": {"generatedAt": "2026-12-25T00:00:00+00:00"}, "data": []},
    "cisa_ics": '"2020/icsa-20-001-01.json","2020-01-01T00:00:00.000000Z"\n',
    "cisa": {"catalogVersion": "2026.12.25", "dateReleased": "2026-12-25T00:00:00Z", "count": 0, "vulnerabilities": []},
    "feodo": '# Feodo Tracker\r\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\r\n# END 0 entries\r\n',
    "malwarebazaar": '# MalwareBazaar\r\n# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter"\r\n# Number of entries: 0\r\n',
    "otx": {"count": 0, "next": None, "previous": None, "results": []},
    "sslbl": "# SSLBL\r\n# Listingdate,SHA1,Listingreason\r\n",
    "threatfox": {"query_status": "ok", "data": []},
    "urlhaus": "# URLhaus\r\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n",
}


@pytest.fixture
def web(monkeypatch):
    """``requests`` answers ``web["first"]`` one by one, then ``web["answer"]`` to every request; fresh breakers, no
    waiting, no state files."""
    box: Dict[str, Any] = {"first": [], "answer": None, "calls": 0}

    def request(self, method, url, **_kwargs):
        box["calls"] += 1
        answer = box["first"].pop(0) if box["first"] else box["answer"]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(requests.sessions.Session, "request", request)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(collector_utils.RateLimiter, "wait_if_needed", lambda self: None)
    monkeypatch.setattr(config, "ENABLE_MALWAREBAZAAR", True)
    for module in (
        cisa_collector,
        cisa_ics_collector,
        finance_feed_collector,
        global_feed_collector,
        mitre_collector,
        otx_collector,
    ):
        for name in [n for n in vars(module) if n.endswith("_CIRCUIT_BREAKER")]:
            monkeypatch.setattr(module, name, CircuitBreaker(f"{name}_test", failure_threshold=3))
    for module in (cisa_ics_collector, mitre_collector, otx_collector):
        monkeypatch.setattr(module, "get_source_incremental", lambda _s: {})
        monkeypatch.setattr(module, "update_source_incremental", lambda _s, **_kw: None)
    return box


def _outcome(collector: Any, **kwargs: Any) -> str:
    """The run as the DAG wrapper sees it."""
    try:
        status = collector.collect(push_to_misp=True, **kwargs)
    except Exception as exc:
        assert is_transient_external_error(exc), f"{type(exc).__name__} is no outage to the DAG: {exc}"
        return "outage"
    if status["success"] is not True:
        assert status.get("error"), "a failed run says why"
        return "failed"
    return f"skipped: {status['skip_reason_class']}" if status.get("skipped") else f"success with {status['count']}"


@pytest.mark.parametrize("answer", OUTAGES)
@pytest.mark.parametrize("feed", FEEDS)
def test_an_outage_is_never_a_run_that_found_nothing(web, feed, answer):
    web["answer"] = OUTAGES[answer]
    collector = FEEDS[feed]()
    assert _outcome(collector) in ("failed", "outage")
    assert web["calls"] >= 1, "the source was asked"


@pytest.mark.parametrize("answer", ["read timeout", "connection refused", "HTTP 503", "a maintenance page"])
@pytest.mark.parametrize("feed", FEEDS)
def test_a_caller_that_asks_for_the_items_gets_the_error(web, feed, answer):
    """``push_to_misp=False`` returns the items instead of a status. An empty list, or a status in its place, would
    read as "nothing new today"."""
    web["answer"] = OUTAGES[answer]
    collector = FEEDS[feed]()
    if feed == "otx":
        collector.check_service_available = lambda: True  # the outage starts after the check
    with pytest.raises((requests.exceptions.RequestException, RuntimeError, ValueError)):
        collector.collect(push_to_misp=False)
    assert web["calls"] >= 1, "the source was asked"


# The two sources that are asked window by window and hash by hash: the step that asks, and what it needs before.
STEPS: Dict[str, Any] = {
    "nvd": (nvd_collector.NVDCollector, "_collect_incremental", {"check_service_available": True}),
    "virustotal": (vt_collector.VTCollector, "_lookup_hashes", {"_candidate_hashes": ["a" * 64]}),
}


@pytest.mark.parametrize("feed", STEPS)
def test_a_caller_that_asks_nvd_or_virustotal_for_the_items_gets_the_error(monkeypatch, tmp_path, feed):
    cls, step, before = STEPS[feed]
    monkeypatch.setenv("EDGEGUARD_CHECKPOINT_DIR", str(tmp_path))
    monkeypatch.setattr(nvd_collector, "NVD_CIRCUIT_BREAKER", CircuitBreaker("nvd_test", failure_threshold=3))
    collector = cls(misp_writer=_writer())
    collector.api_key = KEY
    for name, value in before.items():
        monkeypatch.setattr(collector, name, MagicMock(return_value=value))
    asked = MagicMock(side_effect=KeyError("an answer nobody expected"))
    monkeypatch.setattr(collector, step, asked)
    with pytest.raises(KeyError):
        collector.collect(push_to_misp=False)
    assert asked.call_count == 1
    status = collector.collect(push_to_misp=True)
    assert status["success"] is False and "KeyError" in status["error"]


def _collectors() -> set:
    """Every class of ``src/collectors`` with a ``collect`` that can push to MISP."""
    found = set()
    for module in pkgutil.iter_modules(collectors.__path__, "collectors."):
        for _name, cls in inspect.getmembers(importlib.import_module(module.name), inspect.isclass):
            collect = getattr(cls, "collect", None)
            if cls.__module__ == module.name and collect and "push_to_misp" in inspect.signature(collect).parameters:
                found.add(cls)
    return found


def test_every_collector_is_asked_here():
    """A new collector joins ``FEEDS`` (or ``STEPS``), so that an outage of its source is tried as well."""
    asked = {type(build()) for build in FEEDS.values()} | {cls for cls, _step, _before in STEPS.values()}
    # The two placeholders ask no source.
    assert {cls.__name__ for cls in _collectors() - asked} == {
        "EnergyPlaceholderCollector",
        "HealthcarePlaceholderCollector",
    }


@pytest.mark.parametrize("answer", ["read timeout", "connection refused", "HTTP 500", "HTTP 404", "HTTP 302"])
def test_otx_that_answers_the_health_check_and_not_the_list_is_a_failure(web, answer):
    """OTX is asked twice: a run whose health check passes and whose list request fails has collected nothing."""
    web["first"] = [_answer(200, EMPTY_LISTS["otx"])]
    web["answer"] = OUTAGES[answer]
    assert _outcome(FEEDS["otx"]()) in ("failed", "outage")
    assert web["first"] == [] and web["calls"] >= 2, "the list was asked for"


# The breaker of CISA: ``TestCisaBreaker``.
BREAKERS = {
    "feodo": (finance_feed_collector, "FEODO_CIRCUIT_BREAKER"),
    "mitre": (mitre_collector, "MITRE_CIRCUIT_BREAKER"),
    "otx": (otx_collector, "OTX_CIRCUIT_BREAKER"),
    "sslbl": (finance_feed_collector, "SSLBL_CIRCUIT_BREAKER"),
    "threatfox": (global_feed_collector, "THREATFOX_CIRCUIT_BREAKER"),
    "urlhaus": (global_feed_collector, "URLHAUS_CIRCUIT_BREAKER"),
}


@pytest.mark.parametrize("feed", BREAKERS)
def test_an_open_breaker_is_an_error_to_a_caller_that_asks_for_the_items(web, feed):
    collector = FEEDS[feed]()
    for _failure in range(3):
        getattr(*BREAKERS[feed]).record_failure()
    with pytest.raises(requests.exceptions.ConnectionError, match="circuit breaker"):
        collector.collect(push_to_misp=False)
    assert web["calls"] == 0, "no request while the breaker is open"


@pytest.mark.parametrize("answer", ["read timeout", "HTTP 503"])
def test_otx_that_does_not_answer_the_health_check_is_an_error_to_that_caller(web, answer):
    web["answer"] = OUTAGES[answer]
    with pytest.raises(requests.exceptions.ConnectionError, match="OTX service unavailable"):
        FEEDS["otx"]().collect(push_to_misp=False)


@pytest.mark.parametrize("key_rejected, error", [(False, requests.exceptions.ConnectionError), (True, ValueError)])
def test_nvd_that_is_not_available_is_an_error_to_that_caller(monkeypatch, key_rejected, error):
    """A key NVD refuses is no outage: asking again does not help."""
    collector = nvd_collector.NVDCollector(misp_writer=_writer())
    monkeypatch.setattr(collector, "check_service_available", lambda: False)
    monkeypatch.setattr(collector, "_api_key_rejected", key_rejected, raising=False)
    with pytest.raises(error, match="NVD"):
        collector.collect(push_to_misp=False)
    assert collector.collect(push_to_misp=True)["success"] is False


@pytest.mark.parametrize("push", [True, False])
def test_a_refused_threatfox_query_is_one_failure_of_the_breaker(web, push):
    web["answer"] = _answer(200, {"query_status": "illegal_days", "data": "-"})
    collector = FEEDS["threatfox"]()
    if push:
        assert "illegal_days" in collector.collect(push_to_misp=True)["error"]
    else:
        with pytest.raises(requests.exceptions.RequestException, match="illegal_days"):
            collector.collect(push_to_misp=False)
    assert global_feed_collector.THREATFOX_CIRCUIT_BREAKER.get_status()["failure_count"] == 1


# Feodo Tracker and the SSL blacklist answer "skipped" to the DAG: ``test_feed_failure_policy.py``.
@pytest.mark.parametrize("feed", sorted(set(BREAKERS) - {"feodo", "sslbl"}))
def test_an_open_breaker_is_a_failed_run(web, feed):
    """A source that is not asked was not collected: a success would stamp it as collected while it is down."""
    collector = FEEDS[feed]()
    for _failure in range(3):
        getattr(*BREAKERS[feed]).record_failure()
    status = collector.collect(push_to_misp=True)
    assert web["calls"] == 0, "no request while the breaker is open"
    assert status["success"] is False and not status.get("skipped")
    assert "circuit breaker" in status["error"].lower()


@pytest.mark.parametrize("feed", ["feodo", "malwarebazaar", "sslbl", "urlhaus"])
def test_another_page_counts_toward_the_breaker(web, feed):
    """Not as a success of the source, which would keep the breaker closed: after three it is not asked again."""
    web["answer"] = OUTAGES["a page with commas in it"]
    for _run in range(3):
        assert _outcome(FEEDS[feed]()) in ("failed", "outage")
    web["calls"] = 0
    _outcome(FEEDS[feed]())
    assert web["calls"] == 0


@pytest.mark.parametrize("body", [{}, {"error": "try later"}, [], "text", None], ids=repr)
@pytest.mark.parametrize("feed", JSON_FEEDS)
def test_a_json_answer_without_the_list_is_a_failure(web, feed, body):
    if feed == "otx" and body == []:
        pytest.skip("OTX's list may come bare")
    web["answer"] = _answer(200, body if not isinstance(body, str) else json.dumps(body))
    assert _outcome(FEEDS[feed]()) in ("failed", "outage")


@pytest.mark.parametrize("feed", sorted(EMPTY_LISTS))
def test_an_empty_list_is_still_a_run_without_items(web, feed):
    """The control: the answers above fail for what they are, not for holding no items."""
    web["answer"] = _answer(200, EMPTY_LISTS[feed])
    expected = "skipped: cisa_empty_catalogue" if feed == "cisa" else "success with 0"
    assert _outcome(FEEDS[feed]()) == expected


@pytest.mark.parametrize("feed", sorted(set(FEEDS) - {"mitre"}))
def test_the_baseline_reports_an_outage_too(web, feed):
    web["answer"] = OUTAGES["HTTP 302"]
    assert _outcome(FEEDS[feed](), baseline=True, baseline_days=30) in ("failed", "outage")


class TestCisaBreaker:
    def test_an_outage_counts_as_one_failure_of_the_run(self, web):
        web["answer"] = OUTAGES["HTTP 503"]
        collector = FEEDS["cisa"]()
        for run in (1, 2, 3):
            assert _outcome(collector) in ("failed", "outage")
            assert cisa_collector.CISA_CIRCUIT_BREAKER.get_status()["failure_count"] == run
        web["calls"] = 0
        status = collector.collect(push_to_misp=True)
        assert status["success"] is False and "circuit breaker open" in status["error"]
        assert web["calls"] == 0, "no request while the breaker is open"
        with pytest.raises(requests.exceptions.ConnectionError):
            collector.collect(push_to_misp=False)

    def test_an_answer_closes_the_count(self, web):
        collector = FEEDS["cisa"]()
        web["answer"] = OUTAGES["HTTP 503"]
        _outcome(collector)
        web["answer"] = _answer(200, EMPTY_LISTS["cisa"])
        _outcome(collector)
        assert cisa_collector.CISA_CIRCUIT_BREAKER.get_status()["failure_count"] == 0


def test_mitre_keeps_no_etag_of_an_answer_that_is_no_bundle(web, monkeypatch):
    """The stored ETag made the runs after it "not modified": the bundle was never read."""
    stored: List[Dict[str, Any]] = []
    monkeypatch.setattr(mitre_collector, "update_source_incremental", lambda _s, **kw: stored.append(kw))
    web["answer"] = _answer(200, {"type": "bundle"}, {"ETag": '"abc"'})
    assert _outcome(FEEDS["mitre"]()) == "failed"
    assert stored == []


class TestTheReadersOfAnAnswer:
    @pytest.mark.parametrize("status", [201, 204, 301, 302, 304, 307, 400, 404, 500, 503])
    def test_only_http_200_is_the_data(self, status):
        with pytest.raises(requests.exceptions.HTTPError) as error:
            collector_utils.require_http_200(_answer(status), "feed")
        assert error.value.response.status_code == status

    def test_http_200_is_returned(self):
        response = _answer(200, "x")
        assert collector_utils.require_http_200(response, "feed") is response

    @pytest.mark.parametrize(
        "text, found",
        [
            ("# first_seen,ip\n", True),
            ('"first_seen","ip"\n', True),
            ("\ufeffFIRST_SEEN,ip\n", True),
            ('#\n# note, first_seen\n# "first_seen","ip"\n', True),
            ("# note, first_seen\n", False),
            ("first_seen_utc,ip\n", False),
            ("", False),
            (HTML, False),
        ],
    )
    def test_the_header_row(self, text, found):
        assert collector_utils.feed_has_header(text, "first_seen") is found

    @pytest.mark.parametrize(
        "message, denied",
        [
            ("HTTP 401", True),
            ("403 Client Error: Forbidden", True),
            ("HTTP error: 403", True),
            ("answer: 401.", True),
            ("Expecting value: line 1 column 4013 (char 4012)", False),
            ("read 401.5 bytes", False),
            ("took 4030 ms", False),
        ],
    )
    def test_401_and_403_are_read_as_numbers_of_their_own(self, message, denied):
        assert collector_utils.is_auth_or_access_denied(Exception(message)) is denied

    def test_a_body_json_cannot_read_is_no_refused_key(self):
        with pytest.raises(json.JSONDecodeError) as error:
            json.loads(" " * 400 + "<html>")
        assert " 401 " in str(error.value)
        assert collector_utils.is_auth_or_access_denied(error.value) is False
