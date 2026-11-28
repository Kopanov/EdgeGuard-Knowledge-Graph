"""The test seam of the sync's report reads (2026-11-28; build spec T4-32; ``tests/conftest.py``).

Every test that runs the sync gets stand-ins for its report reads: ``fetch_event_reports`` answers no row, the
writer organisation is the test MISP's, the stored report node states are none. Without them about twenty test files
whose stand-in MISP answers only the event paths (or a real session that retries for minutes) would fail their runs
on the report listing. ``@pytest.mark.report_fetch`` opts out of the stand-ins. ``requests.Session.request``, which every
requests call goes through (``requests.get`` / ``post`` / ``request``, ``Session.get`` / ``post`` / ``head`` ...), raises
``NetworkAccessBlocked`` (a ConnectionError) unless a test opts in with ``@pytest.mark.network``.
"""

from __future__ import annotations

import sys
from pathlib import Path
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

from conftest import REPORT_SEAM_WRITER_ORG  # noqa: E402
from misp_fakes import Response  # noqa: E402
from report_sync_doubles import index_row, view_event  # noqa: E402

import run_misp_to_neo4j as rm  # noqa: E402

_REAL = {
    name: rm.MISPToNeo4jSync.__dict__[name]
    for name in ("fetch_event_reports", "_read_writer_org", "_read_report_node_states")
}


def test_the_report_reads_answer_nothing_in_a_test_without_the_marker():
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.session = MagicMock()
    assert sync.fetch_event_reports("5") == []
    assert sync._read_writer_org() == REPORT_SEAM_WRITER_ORG
    assert sync._read_report_node_states() == []
    sync.session.get.assert_not_called()
    for name, function in _REAL.items():
        assert getattr(rm.MISPToNeo4jSync, name) is not function, name


@pytest.mark.report_fetch
def test_the_marker_gives_the_real_reads():
    for name, function in _REAL.items():
        assert rm.MISPToNeo4jSync.__dict__[name] is function, name


_URL = "https://misp.example.invalid/events/index"


@pytest.mark.parametrize(
    "call",
    [
        lambda: requests.Session().get(_URL),
        lambda: requests.Session().post(_URL),
        lambda: requests.Session().head(_URL),
        lambda: requests.Session().request("GET", _URL),
        lambda: requests.get(_URL),
        lambda: requests.post(_URL),
        lambda: requests.request("GET", _URL),
    ],
    ids=["session-get", "session-post", "session-head", "session-request", "get", "post", "request"],
)
def test_every_requests_call_raises_without_the_network_marker(call, monkeypatch):
    """Every requests call ends in ``Session.request``, so none leaves the machine; no socket is even opened."""
    import socket

    def connect(*_a, **_k):
        raise AssertionError("a socket connect in a test without @pytest.mark.network")

    monkeypatch.setattr(socket.socket, "connect", connect)
    with pytest.raises(requests.exceptions.ConnectionError) as raised:
        call()
    assert type(raised.value).__name__ == "NetworkAccessBlocked"
    assert "misp.example.invalid" in str(raised.value)


@pytest.mark.network
def test_the_network_marker_gives_the_real_methods():
    assert requests.Session.request.__qualname__ == "Session.request"
    assert requests.Session.get.__qualname__ == "Session.get"
    assert requests.Session.post.__qualname__ == "Session.post"


def test_a_run_whose_stand_in_misp_answers_only_the_event_needs_nothing_more(monkeypatch):
    """The shape of the existing run() tests: the stand-in session answers the event view without ``EventReport``,
    and a MagicMock stands in for Neo4j. The run is green, the event's (empty) report listing is complete."""
    event = view_event(201)
    event.pop("EventReport")
    session = MagicMock()
    session.get.side_effect = lambda url, **_kw: (
        Response(200, {"Event": event}) if url.endswith("/events/view/201/excludeGalaxy:1") else Response(404, {})
    )
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.session = session
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: [index_row(201)])
    monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: (len(items), 0, []))
    monkeypatch.setattr(sync, "_create_relationships", lambda rels, source: 0)
    monkeypatch.setattr(sync, "_write_cross_item_relationships", lambda rels: 0)
    monkeypatch.setattr(sync, "_count_relationship_writes", lambda written: None)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)

    assert sync.run(incremental=False) is True
    entry = sync._report_inbox["201"]
    assert entry.listing_complete and entry.path == "index" and entry.rows == ()
    assert sync.stats["report_errors"] == 0
