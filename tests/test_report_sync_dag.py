"""The sync tasks' XCom carries the run's report records (2026-11-28; build spec PR4-10 item 5, §3.7, §3.8; T4-22).

``run_neo4j_sync`` and the baseline's ``run_baseline_full_sync`` return ``{"synced": True, "report_records": ...,
"report_members_unresolved": ...}`` from the run's stats: truthy for the baseline chain check, and logged by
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
        "deleted_in_misp": 0,
        "rejected": 0,
        "invalid": 1,
        "not_record": 0,
        "failed": 0,
    },
}
UNRESOLVED = {"alienvault_otx": {"indicators": 0, "cves": 0}, "cisa_ics": {"cves": 0, "sectors": 0}}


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
        self.stats = {"report_records": RECORDS, "report_members_unresolved": UNRESOLVED, "report_errors": 0}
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
    state_file.write_text(json.dumps({"last_sync": previous.isoformat()}))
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
    assert xcom == {"synced": True, "report_records": RECORDS, "report_members_unresolved": UNRESOLVED}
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
    assert marker == {"synced": True, "report_records": RECORDS, "report_members_unresolved": UNRESOLVED}
    assert bool(marker)
    assert _Sync.order == ["ensure_metrics_server", "run"], "the counter series exist before the sync runs"


def test_a_stand_in_without_stats_gives_empty_records(dag_module):
    assert dag_module._sync_xcom(object()) == {"synced": True, "report_records": {}, "report_members_unresolved": {}}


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
