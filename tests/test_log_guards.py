"""PyMISP's DEBUG lines stay off at a DEBUG root level (``src/log_guards.py``; 2026-11-28).

PyMISP logs at DEBUG every answer it parses, whole (an event with its Event Report contents), and the headers of
every request (the ``Authorization`` API key). The modules that use PyMISP pin its logger to WARNING at import, so
an operator's DEBUG root level does not write either into the logs; ``EDGEGUARD_PYMISP_DEBUG=1`` lifts it.

The end-to-end test runs the sync's real ``fetch_event_details`` through the PyMISP fallback with the HTTP adapter
answering (no request leaves the machine) and a marker in an Event Report's content.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock

import pytest
import requests

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()
if isinstance(sys.modules.get("pymisp"), MagicMock):
    del sys.modules["pymisp"]

import log_guards  # noqa: E402

MARK = "MKR-PYMISP-7d21"
KEY = "test-key-12345678901234567890"


@pytest.fixture()
def pymisp_logger():
    logger = logging.getLogger(log_guards.PYMISP_LOGGER)
    level = logger.level
    yield logger
    logger.setLevel(level)


def test_the_pin_sets_the_pymisp_logger_to_warning(pymisp_logger, monkeypatch):
    monkeypatch.delenv(log_guards.PYMISP_DEBUG_ENV, raising=False)
    pymisp_logger.setLevel(logging.NOTSET)
    log_guards.pin_third_party_loggers()
    assert pymisp_logger.level == logging.WARNING


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_the_opt_in_leaves_it(pymisp_logger, monkeypatch, value):
    monkeypatch.setenv(log_guards.PYMISP_DEBUG_ENV, value)
    pymisp_logger.setLevel(logging.NOTSET)
    log_guards.pin_third_party_loggers()
    assert pymisp_logger.level == logging.NOTSET


@pytest.mark.parametrize("module", ["run_misp_to_neo4j", "run_pipeline", "collectors.misp_writer"])
def test_every_module_that_uses_pymisp_pins_it_at_import(module):
    source = (TESTS.parent / "src" / (module.replace(".", "/") + ".py")).read_text(encoding="utf-8")
    assert "log_guards.pin_third_party_loggers()" in source


def _answering_misp(event):
    def send(self, request, **_kw):
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.headers["Content-Type"] = "application/json"
        if "excludeGalaxy" in request.url:
            response.status_code, response._content = 404, b'{"message": "not here"}'
        elif "getPyMISPVersion" in request.url or "getVersion" in request.url:
            response.status_code, response._content = 200, b'{"version": "2.5.34"}'
        elif "users/view/me" in request.url:
            response.status_code = 200
            response._content = b'{"User": {"id": "1"}, "Role": {"perm_site_admin": false}, "UserSetting": []}'
        elif "/events/view/201" in request.url or "/events/201" in request.url:
            response.status_code, response._content = 200, json.dumps({"Event": event}).encode()
        else:
            response.status_code, response._content = 200, b"{}"
        return response

    return send


@pytest.mark.network  # the HTTP adapter answers below Session.request; no request leaves the machine
def test_a_debug_root_level_logs_no_report_content_or_key_through_the_pymisp_fallback(pymisp_logger, caplog):
    import run_misp_to_neo4j as rm

    event = {
        "id": "201",
        "uuid": "11111111-1111-4111-8111-111111111111",
        "info": "EdgeGuard-cisa_ics-2026-11-13",
        "Attribute": [],
        "Object": [],
        "Tag": [],
        "EventReport": [
            {
                "id": "1",
                "uuid": "22222222-2222-4222-8222-222222222222",
                "event_id": "201",
                "name": "n",
                "content": f"{MARK} amber report content",
                "distribution": "0",
            }
        ],
    }

    def fetch():
        sync = rm.MISPToNeo4jSync.__new__(rm.MISPToNeo4jSync)
        sync.misp_url = "https://misp.test"
        sync.misp_api_key = KEY
        sync.session = requests.Session()
        with mock.patch.object(requests.adapters.HTTPAdapter, "send", _answering_misp(event)):
            return sync.fetch_event_details("201")

    # Control: without the pin the fallback writes the answer and the key at DEBUG.
    pymisp_logger.setLevel(logging.NOTSET)
    with caplog.at_level(logging.DEBUG):
        fetched = fetch()
    assert fetched and fetched.get("EventReport"), "the PyMISP fallback answered"
    assert MARK in caplog.text, "the control shows the path logs the answer at DEBUG"
    caplog.clear()

    log_guards.pin_third_party_loggers()
    with caplog.at_level(logging.DEBUG):
        fetched = fetch()
    assert fetched and fetched.get("EventReport")
    assert MARK not in caplog.text
    assert KEY not in caplog.text
