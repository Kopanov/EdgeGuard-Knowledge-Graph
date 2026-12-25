"""The REST and the GraphQL API start without Neo4j and connect when it is there (2026-12-25).

``Neo4jClient.connect`` raises when the server cannot be reached. The REST API's start let that through, after
about a minute of retries, and ended the process; the background reconnect was only reached when ``connect``
returned ``False``. The GraphQL API had no reconnect at all: once started without Neo4j it stayed without.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import graphql_api  # noqa: E402
import neo4j_connection  # noqa: E402
import query_api  # noqa: E402

WAIT_SEC = 10


class Neo4j:
    """A client whose server is down until ``up``; ``connect`` behaves as ``Neo4jClient.connect``."""

    def __init__(self, up: bool = True, down: object = ConnectionError("refused")):
        self.up, self.down = up, down
        self.driver: object = None
        self.attempts = 0
        self.closed = 0
        self.threads: list = []

    def connect(self) -> bool:
        self.attempts += 1
        self.threads.append(threading.current_thread())
        if self.up:
            self.driver = object()
            return True
        if isinstance(self.down, Exception):
            raise self.down
        return bool(self.down)

    def is_connected(self) -> bool:
        return self.driver is not None

    def health_check(self) -> dict:
        return {"healthy": self.is_connected()}

    def close(self) -> None:
        self.closed += 1
        self.driver = None


@pytest.fixture(params=["rest", "graphql"])
def api(request, monkeypatch):
    """``(module, start)``: *start(client)* is a TestClient whose lifespan uses *client*."""
    module, attribute = (query_api, "neo4j_client") if request.param == "rest" else (graphql_api, "_client")
    monkeypatch.setattr(module, attribute, None)
    monkeypatch.setattr(module, "_neo4j", neo4j_connection.ApiNeo4jConnection(logging.getLogger("test")))
    monkeypatch.setattr(query_api, "_API_KEY", None)

    def start(client):
        monkeypatch.setattr(module, "Neo4jClient", lambda: client)
        return TestClient(module.app)

    return module, start


def _health_becomes(client: TestClient, status: int) -> bool:
    end = time.monotonic() + WAIT_SEC
    while time.monotonic() < end:
        if client.get("/health").status_code == status:
            return True
        time.sleep(0.01)
    return False


def test_with_neo4j_the_first_request_is_answered(api):
    _module, start = api
    neo4j = Neo4j()
    with start(neo4j) as client:
        assert client.get("/health").status_code == 200
        assert neo4j.attempts == 1
    assert neo4j.closed == 1


@pytest.mark.parametrize("down", [ConnectionError("refused"), False], ids=["raises", "returns False"])
def test_the_api_starts_without_neo4j_and_finds_it_later(api, monkeypatch, down):
    module, start = api
    monkeypatch.setattr(neo4j_connection, "STARTUP_WAIT_SEC", 0.05)
    held = module._neo4j.held
    monkeypatch.setattr(module._neo4j, "held", lambda client: held(client, startup_wait=0.05))
    until = module._neo4j.until_connected
    monkeypatch.setattr(module._neo4j, "until_connected", lambda client: until(client, interval=0.01))
    neo4j = Neo4j(up=False, down=down)
    with start(neo4j) as client:
        answer = client.get("/health")
        assert answer.status_code == 503 and answer.json()["neo4j_connected"] is False
        neo4j.up = True
        assert _health_becomes(client, 200)
    assert neo4j.closed == 1


def test_the_start_does_not_wait_for_a_server_that_does_not_answer(api, monkeypatch):
    module, start = api
    held = module._neo4j.held
    monkeypatch.setattr(module._neo4j, "held", lambda client: held(client, startup_wait=0.05))
    release = threading.Event()
    neo4j = Neo4j()
    neo4j.connect = lambda: release.wait(WAIT_SEC)  # type: ignore[method-assign]
    started = time.monotonic()
    try:
        with start(neo4j) as client:
            assert client.get("/health").status_code == 503
    finally:
        release.set()
    assert time.monotonic() - started < WAIT_SEC / 2, "neither the start nor the stop waits for the attempt"
    assert neo4j.closed == 0, "a client whose attempt is in flight is not closed under it"


def test_a_graphql_query_without_neo4j_is_an_error_and_not_an_empty_answer(monkeypatch):
    monkeypatch.setattr(graphql_api, "_client", Neo4j(up=False))
    monkeypatch.setattr(graphql_api, "_neo4j", neo4j_connection.ApiNeo4jConnection(logging.getLogger("test")))
    result = graphql_api.schema.execute_sync('{ cve(cveId: "CVE-2021-44228") { cveId } }')
    assert result.errors and "Neo4j not connected" in str(result.errors[0])


class TestTheConnection:
    @pytest.fixture
    def connection(self):
        return neo4j_connection.ApiNeo4jConnection(logging.getLogger("test"))

    def test_every_attempt_runs_in_a_daemon_thread_off_the_loop(self, connection):
        neo4j = Neo4j(up=False)
        seen: list = []

        def connect():
            seen.append((threading.current_thread().daemon, connection.attempt_in_flight, connection.usable(neo4j)))
            neo4j.up = len(seen) == 3
            return Neo4j.connect(neo4j)

        real, neo4j.connect = neo4j.connect, connect  # type: ignore[method-assign]
        asyncio.run(connection.until_connected(neo4j, interval=0))
        assert seen == [(True, True, False)] * 3
        assert threading.main_thread() not in neo4j.threads
        assert connection.attempt_in_flight is False and connection.usable(neo4j) is True

    def test_nothing_uses_the_client_while_an_attempt_is_in_flight(self, connection):
        """``connect`` assigns the driver before it verifies it: the client looks connected then."""
        neo4j = Neo4j()
        neo4j.driver = object()
        assert connection.usable(neo4j) is True
        connection.attempt_in_flight = True
        assert connection.usable(neo4j) is False
        assert connection.usable(None) is False
        assert neo4j.attempts == 0, "reading the state never connects"

    def test_a_cancelled_attempt_keeps_the_client_out_of_use(self, connection):
        release = threading.Event()
        client = MagicMock()
        client.connect.side_effect = lambda: release.wait(WAIT_SEC)

        async def scenario():
            task = asyncio.create_task(connection.until_connected(client))
            await asyncio.sleep(0.05)
            started = time.monotonic()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            return time.monotonic() - started

        try:
            assert asyncio.run(scenario()) < 1
        finally:
            release.set()
        assert connection.attempt_in_flight is True and connection.usable(client) is False
