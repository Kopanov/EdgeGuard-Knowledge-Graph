"""What the MISP check takes for a working MISP (2026-12-25): the API's answer, not any page with HTTP 200, and a
queue whose processes run, not one that is only listed. The DAGs' preflight stops a run by that answer."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
import requests

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from stub_cleanup import dag_module_import  # noqa: E402

import misp_health  # noqa: E402

LOGIN = "<html><body><form action='/users/login'></form></body></html>"
LIVE = {"pid": 12, "alive": True}
DEAD = {"pid": 13, "alive": False}


def _workers(default: Any, cache: Any, email: Any) -> Dict[str, Any]:
    return {"default": default, "cache": cache, "email": email, "scheduler": {"workers": []}}


def _misp_answers(monkeypatch, answers: Dict[str, Any]) -> None:
    """MISP answers by path: ``(status, body)`` or an error of the request, and 404 for a path not named."""

    def get(_self, url, **_kwargs):
        answer = next((a for path, a in answers.items() if url.endswith(path)), (404, ""))
        if isinstance(answer, Exception):
            raise answer
        status, body = answer
        response = requests.Response()
        response.status_code = status
        response._content = (body if isinstance(body, str) else json.dumps(body)).encode()
        return response

    monkeypatch.setattr(requests.Session, "get", get)


def _check(monkeypatch, answers: Dict[str, Any]):
    """The check's result with MISP answering *answers*."""
    _misp_answers(monkeypatch, answers)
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


@pytest.mark.parametrize("error", [requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError])
@pytest.mark.parametrize("path, failed", [("/servers/healthCheck", "api_connectivity"), ("/events/index", "database")])
def test_a_misp_that_does_not_answer_is_not_healthy(monkeypatch, path, failed, error):
    """One half is enough to stop a collection: without the API or without the database every push fails."""
    answers = {"/servers/getWorkers": (200, ALL_LIVE), "/events/index": (200, []), path: error("no answer")}
    result = _check(monkeypatch, answers)
    assert result.checks == {"api_connectivity": True, "database": True, "worker_status": True, failed: False}
    assert result.healthy_for_collection is False and result.healthy is False and result.status == "unhealthy"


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


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location("_dag_module_misp_health", _ROOT / "dags" / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


WORKING = {"/servers/getWorkers": (200, ALL_LIVE), "/events/index": (200, [])}
QUEUES_DOWN = {**WORKING, "/servers/getWorkers": (200, _workers({"workers": [DEAD]}, [DEAD], [DEAD]))}


class TestTheDagsPreflight:
    @pytest.mark.parametrize(
        "answers, require_workers, runs",
        [
            (WORKING, "", True),
            (WORKING, "true", True),
            (QUEUES_DOWN, "", True),
            (QUEUES_DOWN, "true", False),
            ({**WORKING, "/events/index": (500, "")}, "", False),
            ({**WORKING, "/events/index": requests.exceptions.ReadTimeout("no answer")}, "", False),
            ({}, "", False),
        ],
        ids=[
            "working",
            "working, queues required",
            "queues down",
            "queues down, queues required",
            "no database",
            "timeout",
            "no MISP",
        ],
    )
    def test_a_run_starts_only_with_a_working_misp(self, dag_module, monkeypatch, answers, require_workers, runs):
        """The first task of the collection DAGs: past it, a run asks every source and then loses what it cannot push."""
        monkeypatch.delenv("EDGEGUARD_SKIP_MISP_PREFLIGHT", raising=False)
        monkeypatch.setenv("EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS", require_workers)
        _misp_answers(monkeypatch, answers)
        assert dag_module.check_misp_health() is runs
        if runs:
            dag_module.assert_misp_preflight()
        else:
            with pytest.raises(dag_module.AirflowException, match="MISP preflight failed"):
                dag_module.assert_misp_preflight()

    def test_the_operator_can_switch_it_off(self, dag_module, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_SKIP_MISP_PREFLIGHT", "true")
        _misp_answers(monkeypatch, {})
        dag_module.assert_misp_preflight()
