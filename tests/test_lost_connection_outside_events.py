"""A lost connection in the steps around the events, and a server that cannot be reached (2026-12-26).

The connect, the schema setup, the clears and the sector labels named the errors they try again one by one, without the
driver's ``SessionExpired``: at a ``neo4j://`` address one lost connection ended them, and lost sector labels left a
successful run. ``Neo4jClient.connect`` raises when the server cannot be reached; callers that only know "not connected"
ended with a traceback.
"""

from __future__ import annotations

import ast
import sys
from collections import defaultdict
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from neo4j.exceptions import ClientError, ServiceUnavailable, SessionExpired

_ROOT = Path(__file__).resolve().parent.parent
for _folder in (_ROOT / "src", _ROOT / "scripts"):
    if str(_folder) not in sys.path:
        sys.path.insert(0, str(_folder))

import clear_neo4j  # noqa: E402

import alert_processor  # noqa: E402
import baseline_clean  # noqa: E402
import build_relationships  # noqa: E402
import neo4j_client  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402


class _Server:
    """A driver whose statements answer with zeros, but the first *losses* of them, which raise *error*. Only statements
    that start with *counted* count: the clean-up before the constraints waits for the next schema setup when it fails."""

    def __init__(self, error: Exception, losses: float, counted: str) -> None:
        self.error, self.losses, self.counted, self.statements = error, losses, counted, 0

    def session(self, **_kwargs):
        session = MagicMock(run=self._run)
        session.__enter__.return_value = session
        return session

    def _run(self, statement, *_args, **_kwargs):
        if getattr(statement, "text", statement).startswith(self.counted):
            self.statements += 1
            if self.statements <= self.losses:
                raise self.error
        result = MagicMock()
        result.single.return_value = defaultdict(int)
        return result

    def close(self) -> None:
        pass


STEPS = {
    "connect": lambda c: c.connect(),
    "constraints": lambda c: c.create_constraints()[1] == 0,
    "indexes": lambda c: c.create_indexes()[1] == 0,
    "sources": lambda c: c.ensure_sources(),
    "sectors": lambda c: c.ensure_sectors(),
    "sector labels": lambda c: c.apply_sector_labels() == 0,
    "clear": lambda c: c.clear_all(),
    "clear EdgeGuard's": lambda c: c.clear_edgeguard_managed(),
    "read": lambda c: c.run("RETURN 1") == [],
}


def _client(monkeypatch, step: str, error: Exception, losses: float):
    server = _Server(error, losses, "CREATE CONSTRAINT" if step == "constraints" else "")
    monkeypatch.setattr(neo4j_client.GraphDatabase, "driver", lambda *_args, **_kwargs: server)
    monkeypatch.setattr(neo4j_client.time, "sleep", lambda _s: None)
    monkeypatch.setattr(Neo4jClient, "_drop_obsolete_constraints", staticmethod(lambda _session: 0))
    client = Neo4jClient(uri="neo4j://localhost:7687", user="neo4j", password="test")
    if step != "connect":
        client.driver = neo4j_client._TimeoutDriver(server)
    return client, server


@pytest.mark.parametrize("error", [ServiceUnavailable("gone"), SessionExpired("lost")], ids=lambda e: str(e))
@pytest.mark.parametrize("step", STEPS)
class TestTheStepsAroundTheEvents:
    def test_one_lost_connection_is_tried_again(self, monkeypatch, step, error):
        client, unhurt = _client(monkeypatch, step, error, 0)
        assert STEPS[step](client)
        client, server = _client(monkeypatch, step, error, 1)
        assert STEPS[step](client)
        assert server.statements == unhurt.statements + 1

    def test_an_outage_that_lasts_is_raised(self, monkeypatch, step, error):
        client, server = _client(monkeypatch, step, error, float("inf"))
        with pytest.raises(type(error)):
            STEPS[step](client)
        assert server.statements > 1


def test_the_errors_that_are_tried_again_are_named_once():
    """A second list would miss the next class that is added: seven of eight missed ``SessionExpired``."""
    tree = ast.parse((_ROOT / "src" / "neo4j_client.py").read_text(encoding="utf-8"))
    named = [
        handler.lineno
        for handler in ast.walk(tree)
        if isinstance(handler, ast.ExceptHandler) and handler.type is not None
        for name in ast.walk(handler.type)
        if isinstance(name, ast.Attribute) and name.attr in ("ServiceUnavailable", "SessionExpired", "TransientError")
    ]
    assert named == []


class TestACallerThatOnlyKnowsNotConnected:
    @pytest.fixture(autouse=True)
    def no_server(self, monkeypatch):
        def connect(_self):
            raise ServiceUnavailable("Cannot resolve address neo4j:7687")

        monkeypatch.setattr(Neo4jClient, "connect", connect)

    def test_the_probe_reads_the_other_stores(self, monkeypatch):
        monkeypatch.setattr(baseline_clean, "_probe_misp", lambda *_args: (7, None))
        state = baseline_clean.probe_baseline_state()
        assert (state.neo4j_ok, state.neo4j_error) == (False, "Cannot connect to Neo4j")
        assert (state.misp_ok, state.misp_count) == (True, 7)

    def test_the_wipe_refuses(self):
        with pytest.raises(baseline_clean.BaselineCleanError, match="Cannot connect to Neo4j"):
            baseline_clean.reset_baseline_data()

    def test_the_clear_script_says_so(self):
        assert clear_neo4j.main(["--dry-run"]) == 1

    def test_the_relationship_build_says_so(self):
        assert build_relationships.build_relationships() is False

    def test_the_source_bootstrap_says_so(self):
        assert neo4j_client._cli_bootstrap_sources() is False

    @pytest.mark.parametrize("method", ["process_alert", "enrich_alert_read_only"])
    def test_an_alert_is_answered_without_enrichment(self, method):
        alert = {"alert_id": "a", "source": "test", "threat": {"indicator": "203.0.113.1", "type": "ip"}}
        answer = getattr(alert_processor.AlertProcessor(), method)(alert).to_dict()
        assert answer["enriched"] is False
        assert "Neo4j connection failed" in str(answer)


def test_an_error_of_the_code_is_not_a_missing_connection():
    with pytest.raises(KeyError):
        neo4j_client.connected(MagicMock(connect=MagicMock(side_effect=KeyError("x"))))


@pytest.mark.parametrize("error", [ServiceUnavailable("gone"), ClientError("refused")], ids=lambda e: str(e))
def test_a_lost_batch_leaves_the_breaker_alone(error):
    """The event loops count lost connections in a row. The breaker is closed at the start of a run only, so three
    outages that all recovered left it open after a successful run, with its critical alert until the next one."""
    neo4j = MagicMock(is_reachable=lambda: True)
    neo4j.merge_indicators_batch.side_effect = error
    sync = rm.MISPToNeo4jSync(neo4j_client=neo4j)
    sync.neo4j_circuit = MagicMock()
    item = {"indicator_type": "ipv4", "value": "203.0.113.1", "tag": "urlhaus"}
    if isinstance(error, ServiceUnavailable):
        with pytest.raises(ConnectionError, match="Neo4j connection lost"):
            sync.sync_to_neo4j([item])
    else:
        assert sync.sync_to_neo4j([item]) == (0, 1)
    sync.neo4j_circuit.record_failure.assert_not_called()
