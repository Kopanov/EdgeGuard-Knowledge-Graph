"""What the MISP check takes for a working MISP (2026-12-25): the API's answer, not any page with HTTP 200, and a
queue whose processes run, not one that is only listed."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
import requests

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import misp_health  # noqa: E402

LOGIN = "<html><body><form action='/users/login'></form></body></html>"
LIVE = {"pid": 12, "alive": True}
DEAD = {"pid": 13, "alive": False}


def _workers(default: Any, cache: Any, email: Any) -> Dict[str, Any]:
    return {"default": default, "cache": cache, "email": email, "scheduler": {"workers": []}}


def _check(monkeypatch, answers: Dict[str, Any]):
    """The check's result with MISP answering by path: ``(status, body)``, 404 for a path not named."""

    def get(_self, url, **_kwargs):
        status, body = next((a for path, a in answers.items() if url.endswith(path)), (404, ""))
        response = requests.Response()
        response.status_code = status
        response._content = (body if isinstance(body, str) else json.dumps(body)).encode()
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    return misp_health.MISPHealthCheck(url="https://misp.invalid", api_key="k").check_health()


ALL_LIVE = _workers({"workers": [LIVE]}, {"workers": [LIVE]}, {"workers": [LIVE]})


def test_a_working_misp_is_healthy(monkeypatch):
    result = _check(monkeypatch, {"/servers/getWorkers": (200, ALL_LIVE), "/events/index": (200, [])})
    assert result.healthy_for_collection is True and result.status == "healthy"


def test_the_login_page_is_no_answer(monkeypatch):
    """A key MISP refuses is redirected to the login page, which ``requests`` follows: HTTP 200 for every path."""
    page = (200, LOGIN)
    paths = ("/servers/healthCheck", "/servers/getWorkers", "/diagnostics", "/events/index", "/tags")
    result = _check(monkeypatch, dict.fromkeys(paths, page))
    assert result.healthy is False and result.healthy_for_collection is False and result.status == "unhealthy"
    assert result.checks == {"api_connectivity": False, "database": False, "worker_status": False}
    assert any("login page" in issue for issue in result.details["issues"])


@pytest.mark.parametrize(
    "answers, api, database",
    [
        ({"/diagnostics": (200, {"version": {}})}, True, False),
        ({"/events/index": (200, [])}, True, True),
        ({"/servers/getWorkers": (200, ALL_LIVE), "/tags": (200, {"Tag": []})}, True, True),
        ({"/servers/getWorkers": (200, ALL_LIVE), "/events/index": (500, "")}, True, False),
        ({}, False, False),
    ],
    ids=["diagnostics", "events", "tags", "no database", "nothing"],
)
def test_the_fallbacks(monkeypatch, answers, api, database):
    result = _check(monkeypatch, answers)
    assert result.checks["api_connectivity"] is api and result.checks["database"] is database
    assert result.healthy_for_collection is (api and database)


@pytest.mark.parametrize(
    "queue, runs",
    [
        ({"workers": [LIVE]}, True),
        ({"workers": [DEAD, LIVE]}, True),
        ({"workers": [DEAD]}, False),
        ({"workers": [DEAD], "alive": True}, False),
        ({"workers": [{"pid": 1, "alive": "N/A"}]}, True),
        ({"workers": [{"pid": 1, "user": "apache", "alive": False, "correct_user": False, "ok": False}]}, True),
        ({"workers": [{"pid": 1, "user": "www-data", "alive": False, "correct_user": True, "ok": False}]}, False),
        ({"workers": [{"pid": 1}]}, True),
        ({"workers": {"0": DEAD}}, False),
        ({"workers": []}, False),
        ({"alive": True}, True),
        ({"alive": False}, False),
        ([LIVE], True),
        ([DEAD], False),
        ([], False),
        (["default"], True),
        (True, True),
        (0, False),
        (None, False),
    ],
)
def test_a_queue_runs_with_a_live_worker(queue, runs):
    assert misp_health._queue_has_a_live_worker(queue) is runs


@pytest.mark.parametrize("dead, ok", [(0, True), (1, True), (2, False), (3, False)])
def test_two_of_the_three_queues_must_run(monkeypatch, dead, ok):
    queues = [{"workers": [DEAD]}] * dead + [{"workers": [LIVE]}] * (3 - dead)
    result = _check(monkeypatch, {"/servers/getWorkers": (200, _workers(*queues)), "/events/index": (200, [])})
    assert result.checks["worker_status"] is ok
    assert result.healthy_for_collection is True, "the queues do not stop a collection"
