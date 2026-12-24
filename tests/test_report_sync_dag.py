"""The sync tasks' XCom carries the run's report records (2026-11-28; build spec PR4-10 item 5, §3.7, §3.8; T4-22).

``run_neo4j_sync`` and the baseline's ``run_baseline_full_sync`` return ``{"synced": True, "report_records": ...,
"report_items_unreadable": ..., "report_members_unresolved": ...}`` from the run's stats: truthy for the baseline chain check, and logged by
``check_neo4j_quality``. A run with rejected or invalid rows that returns True stamps ``last_sync``; a run whose report
steps failed returns False, so the task fails and keeps ``last_sync``. The baseline's full sync creates the counter
series at 0 before it runs (``ensure_metrics_server``).

The DAG module is imported as Airflow would import it; ``MISPToNeo4jSync`` is a stand-in.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from types import ModuleType, SimpleNamespace

import pytest
from stub_cleanup import dag_module_import

sys.path.insert(0, "src")
sys.path.insert(0, "dags")

DAG_PATH = "dags/edgeguard_pipeline.py"

RECORDS = {
    "alienvault_otx": {
        "listed": 3,
        "written": 2,
        "unchanged": 0,
        "duplicate": 0,
        "deleted_in_misp": 0,
        "rejected": 1,
        "invalid": 0,
        "not_record": 0,
        "failed": 0,
    },
    "cisa_ics": {
        "listed": 5,
        "written": 4,
        "unchanged": 0,
        "duplicate": 0,
        "deleted_in_misp": 0,
        "rejected": 0,
        "invalid": 1,
        "not_record": 0,
        "failed": 0,
    },
}
UNRESOLVED = {"alienvault_otx": {"indicators": 0, "cves": 0}, "cisa_ics": {"cves": 0, "sectors": 0}}
ITEMS = {"alienvault_otx": 0, "cisa_ics": 1, "other": 0}


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location("_dag_module_report_sync_test", DAG_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


class _Sync:
    """``MISPToNeo4jSync`` stand-in: the run's outcome and stats are set per test."""

    outcome = True
    order: list = []

    def __init__(self):
        self.stats = {
            "report_records": RECORDS,
            "report_items_unreadable": ITEMS,
            "report_members_unresolved": UNRESOLVED,
            "report_errors": 0,
        }
        self._last_sync_failure_reason = "1 report record step(s) failed (listing, org, ...)"

    def run(self, incremental=True, since=None, sector=None):
        _Sync.order.append("run")
        return _Sync.outcome


@pytest.fixture()
def env(tmp_path, monkeypatch, dag_module):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    state_file = state_dir / "edgeguard_last_neo4j_sync.json"
    previous = datetime.now(timezone.utc) - timedelta(days=3)
    state_file.write_text(json.dumps({"last_sync": previous.isoformat(), "report_nodes": 3}))
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(state_dir))
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
    fake = ModuleType("run_misp_to_neo4j")
    fake.MISPToNeo4jSync = _Sync
    monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", fake)
    _Sync.outcome, _Sync.order = True, []
    monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: _Sync.order.append("ensure_metrics_server"))
    monkeypatch.setattr(dag_module, "record_neo4j_sync_duration", lambda *_a, **_k: None, raising=False)
    monkeypatch.setattr(dag_module, "record_dag_run", lambda *_a, **_k: None)
    monkeypatch.setattr(dag_module, "record_error", lambda *_a, **_k: None)
    monkeypatch.setattr(dag_module, "METRICS_SERVER_AVAILABLE", False)
    monkeypatch.setattr(dag_module, "_record_successful_sync_metrics", lambda *_a, **_k: None)
    return SimpleNamespace(state_file=state_file, previous=previous)


def _stamp(state_file):
    return datetime.fromisoformat(json.loads(state_file.read_text())["last_sync"])


def test_the_scheduled_sync_returns_the_report_records_and_stamps_last_sync(dag_module, env):
    xcom = dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert xcom == {
        "synced": True,
        "report_records": RECORDS,
        "report_items_unreadable": ITEMS,
        "report_members_unresolved": UNRESOLVED,
    }
    assert json.loads(json.dumps(xcom)) == xcom, "an XCom Airflow can store"
    assert _stamp(env.state_file) > env.previous, "rejected and invalid rows do not keep last_sync"


def test_a_sync_whose_report_steps_failed_keeps_last_sync(dag_module, env):
    _Sync.outcome = False
    with pytest.raises(dag_module.AirflowException, match="report record step"):
        dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert _stamp(env.state_file) == env.previous


def test_the_baseline_full_sync_marker_carries_them_and_stays_truthy(dag_module, env, monkeypatch):
    monkeypatch.setattr(dag_module, "_require_baseline_start", lambda *a, **k: None)
    monkeypatch.setattr(dag_module, "_require_baseline_lock", lambda *a, **k: None)
    marker = dag_module.run_baseline_full_sync()
    assert marker == {
        "synced": True,
        "report_records": RECORDS,
        "report_items_unreadable": ITEMS,
        "report_members_unresolved": UNRESOLVED,
    }
    assert bool(marker)
    assert _Sync.order == ["ensure_metrics_server", "run"], "the counter series exist before the sync runs"


def test_a_stand_in_without_stats_gives_empty_records(dag_module):
    assert dag_module._sync_xcom(object()) == {
        "synced": True,
        "report_records": {},
        "report_items_unreadable": {},
        "report_members_unresolved": {},
    }


def test_check_neo4j_quality_logs_the_report_records(dag_module, monkeypatch, caplog):
    class _Client:
        def connect(self):
            return True

        def count_nodes_by_label(self, labels):
            return dict.fromkeys(labels, 0)

        def close(self):
            return None

    neo = ModuleType("neo4j_client")
    neo.Neo4jClient = _Client
    monkeypatch.setitem(sys.modules, "neo4j_client", neo)
    ti = SimpleNamespace(xcom_pull=lambda task_ids=None: {"synced": True, "report_records": RECORDS})
    with caplog.at_level(logging.INFO):
        dag_module.check_neo4j_quality(ti=ti)
    assert "Report records alienvault_otx: listed 3, written 2, unchanged 0" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.INFO):
        dag_module.check_neo4j_quality(ti=SimpleNamespace(xcom_pull=lambda task_ids=None: None))
    assert "Report records" not in caplog.text, "a skipped sync has no XCom"


# --------------------------------------------------------------------------- the report node marker of the state file


class _ModeSync(_Sync):
    """Records the mode ``run()`` was called with."""

    calls: list = []

    def run(self, incremental=True, since=None, sector=None):
        _ModeSync.calls.append({"incremental": incremental, "since": since})
        return True


@pytest.fixture()
def mode_env(env, monkeypatch, dag_module):
    fake = ModuleType("run_misp_to_neo4j")
    fake.MISPToNeo4jSync = _ModeSync
    monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", fake)
    _ModeSync.calls = []

    class _NoVariables:
        @staticmethod
        def get(name, default=None):
            return default

        @staticmethod
        def set(name, value):
            return None

    monkeypatch.setattr(dag_module, "Variable", _NoVariables)
    return env


@pytest.mark.parametrize(
    "state",
    [
        {"last_sync": "PREVIOUS"},
        {"last_sync": "PREVIOUS", "report_nodes": 0},
        {"last_sync": "PREVIOUS", "report_nodes": True},
        {"last_sync": "PREVIOUS", "report_nodes": "1"},
        # 2026-11-28: a graph synced with report nodes but before report links (generation 1)
        {"last_sync": "PREVIOUS", "report_nodes": 1},
        # 2026-11-28: a graph synced with ThreatReport links but before advisory links (generation 2)
        {"last_sync": "PREVIOUS", "report_nodes": 2},
    ],
    ids=["no-marker", "older-marker", "bool", "text", "nodes-without-links", "reports-without-advisory-links"],
)
def test_a_state_file_from_before_report_nodes_makes_the_run_full(dag_module, mode_env, state, caplog):
    """A graph kept across the upgrade holds no node of the records in events an incremental run would not list:
    the first run after it is full, and its stamp carries the marker, so the next run is incremental."""
    mode_env.state_file.write_text(json.dumps({**state, "last_sync": mode_env.previous.isoformat()}))
    with caplog.at_level(logging.INFO):
        dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert _ModeSync.calls == [{"incremental": False, "since": None}]
    assert "Sync mode: FULL — the state file predates report nodes" in caplog.text
    written = json.loads(mode_env.state_file.read_text())
    assert written["report_nodes"] == dag_module.SYNC_STATE_REPORT_NODES == 3
    assert set(written) == {"last_sync", "report_nodes"}

    dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert _ModeSync.calls[-1]["incremental"] is True, "the marker the full run stamped makes the next one incremental"


def test_a_state_file_with_the_marker_gives_an_incremental_run(dag_module, mode_env):
    mode_env.state_file.write_text(json.dumps({"last_sync": mode_env.previous.isoformat(), "report_nodes": 3}))
    dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    (call,) = _ModeSync.calls
    assert call["incremental"] is True and call["since"] is not None


def test_a_failed_full_run_keeps_the_old_state_so_the_retry_is_full_again(dag_module, mode_env, monkeypatch):
    mode_env.state_file.write_text(json.dumps({"last_sync": mode_env.previous.isoformat()}))
    monkeypatch.setattr(_ModeSync, "run", lambda self, **kw: _ModeSync.calls.append(kw) or False)
    with pytest.raises(dag_module.AirflowException):
        dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert "report_nodes" not in json.loads(mode_env.state_file.read_text())
    assert dag_module.state_predates_report_nodes(str(mode_env.state_file)) is True


def test_an_unreadable_state_file_is_not_taken_for_an_old_one(dag_module, tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{not json")
    assert dag_module.state_predates_report_nodes(str(path)) is False
    path.write_text("[]")
    assert dag_module.state_predates_report_nodes(str(path)) is False
    assert dag_module.state_predates_report_nodes(str(tmp_path / "missing.json")) is False


def test_the_baseline_full_sync_stamps_the_marker(dag_module, env, monkeypatch):
    monkeypatch.setattr(dag_module, "_require_baseline_start", lambda *a, **k: None)
    monkeypatch.setattr(dag_module, "_require_baseline_lock", lambda *a, **k: None)
    env.state_file.write_text(json.dumps({"last_sync": env.previous.isoformat()}))
    dag_module.run_baseline_full_sync()
    written = json.loads(env.state_file.read_text())
    assert written["report_nodes"] == dag_module.SYNC_STATE_REPORT_NODES == 3 and _stamp(env.state_file) > env.previous


# ---- the event tag digests and the read counts of the state file (2026-12-24)


@pytest.mark.parametrize("task", ["scheduled", "baseline"])
def test_the_sync_knows_the_state_file_while_it_runs(dag_module, env, monkeypatch, task):
    """It takes an event's tag digest out of that file before it writes the event otherwise (``sync_state``)."""
    seen = []
    monkeypatch.setattr(_Sync, "run", lambda self, **_kw: seen.append(self.sync_state_file) or True)
    if task == "baseline":
        monkeypatch.setattr(dag_module, "_require_baseline_start", lambda *a, **k: None)
        monkeypatch.setattr(dag_module, "_require_baseline_lock", lambda *a, **k: None)
        dag_module.run_baseline_full_sync()
    else:
        dag_module.run_neo4j_sync(ti=SimpleNamespace(try_number=1))
    assert seen == [str(env.state_file)]


class _SyncDouble:
    def __init__(self, stats=None, digests=None):
        self.stats = stats if stats is not None else {}
        self._digests = digests

    def event_tags_after(self):
        return self._digests


def test_the_state_file_keeps_the_event_tags_and_the_read_counts(dag_module, tmp_path):
    started = datetime(2026, 12, 24, 3, 0, tzinfo=timezone.utc)
    sync = _SyncDouble({"events_index_total": 9, "events_incomplete": 1}, {"52": "d1"})
    payload = dag_module.sync_state_payload(started, sync)
    assert payload["last_sync"] == started.isoformat() and payload["report_nodes"] == dag_module.SYNC_STATE_REPORT_NODES
    assert (payload["event_tags"], payload["event_reads"]) == ({"52": "d1"}, {"read": 9, "incomplete": 1})
    path = tmp_path / "state.json"
    path.write_text(json.dumps(payload))
    assert dag_module.known_event_tags(str(path)) == {"52": "d1"}


def test_a_sync_without_them_writes_a_state_file_the_readers_accept(dag_module, tmp_path):
    started = datetime(2026, 12, 24, 3, 0, tzinfo=timezone.utc)
    payload = dag_module.sync_state_payload(started)
    assert set(payload) == {"last_sync", "report_nodes"}
    path = tmp_path / "state.json"
    path.write_text(json.dumps(payload))
    assert dag_module.known_event_tags(str(path)) == {}


@pytest.mark.parametrize("text", ["", "[]", "{", '{"event_tags": []}', '{"event_tags": null}'])
def test_unreadable_event_tags_read_as_none_known(dag_module, tmp_path, text):
    path = tmp_path / "state.json"
    path.write_text(text)
    assert dag_module.known_event_tags(str(path)) == {}
    assert dag_module.known_event_tags(str(tmp_path / "missing.json")) == {}
