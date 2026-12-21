"""The baseline lock in the sync DAG's later tasks and around ``baseline_clean``'s refusals (2026-10-16).

1. ``edgeguard_neo4j_sync`` checked the baseline lock only in its first task, ``check_sync_needed``.
   ``run_neo4j_sync`` (and its retries), ``build_relationships`` and ``run_enrichment_jobs`` start
   minutes to hours later and wrote to Neo4j even when a baseline had taken the lock in between
   (during its wipe or its collection). Each now skips at its start while another run holds the
   lock; the baseline DAG's own ``build_relationships`` (which calls the same callable) still runs
   under the lock of its run.
2. ``baseline_clean`` refuses before the wipe on a ``fresh_baseline`` typo, an invalid
   ``wipe_scope`` or the backup gate. The run had taken the lock in ``baseline_acquire_lock`` and,
   failed, kept it until the 48 h age cap: the corrected trigger the error message asks for was
   refused, and every scheduled collector and the sync stood down meanwhile, although nothing was
   wiped. A refusal now releases the lock; ``baseline_clean`` (cleared after an environment fix)
   takes it again before the wipe and ``baseline_start`` before the collectors, which also covers
   a ``baseline_clean`` marked success by hand.
3. A ``baseline_start`` marked success by hand after such a refusal takes nothing, and the
   collectors' own check finds no sentinel: the collectors and ``full_neo4j_sync`` now refuse while
   no baseline holds the lock (a verify, not a re-acquire: the tier-2 collectors run in parallel).
4. The same run with another baseline's lock (or a legacy process-held sentinel): the collectors stand
   down in their own check, but ``full_neo4j_sync`` (``trigger_rule=ALL_DONE``) has none and ran a
   full MISP→Neo4j write during that baseline's wipe or refill. ``full_neo4j_sync``, the baseline's
   ``build_relationships`` and its ``run_enrichment_jobs`` now refuse unless the lock names their own
   run; the collectors still stand down rather than fail.

The DAG module is imported as Airflow imports it, and the lock is a real sentinel file; only the
Airflow REST lookup of the run state, the sync, the subprocess, the enrichment and the wipe are
replaced.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock

import pytest
from stub_cleanup import dag_module_import

import airflow_client
import baseline_lock

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT / "dags") not in sys.path:
    sys.path.insert(0, str(_ROOT / "dags"))

BASELINE_A = {"dag_id": "edgeguard_baseline", "run_id": "manual__2026-10-16T08:00:00+00:00"}
BASELINE_B = {"dag_id": "edgeguard_baseline", "run_id": "manual__2026-10-16T08:10:00+00:00"}
SYNC_RUN = {"dag_id": "edgeguard_neo4j_sync", "run_id": "scheduled__2026-10-16T03:00:00+00:00"}


def _load_dag_module():
    spec = importlib.util.spec_from_file_location(
        "_dag_module_baseline_lock_sync_tasks_test", _ROOT / "dags" / "edgeguard_pipeline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def dag():
    return _load_dag_module()


def _context(run: dict, conf: dict | None = None) -> dict:
    return {
        "dag_run": SimpleNamespace(run_id=run["run_id"], dag_id=run["dag_id"], conf=conf or {}),
        "dag": SimpleNamespace(dag_id=run["dag_id"]),
    }


@pytest.fixture
def lock(tmp_path, monkeypatch):
    """A real sentinel path; Airflow reports each DAG run as ``states[run_id]`` (default running); the
    lookups are recorded in ``calls``."""
    path = tmp_path / "baseline_in_progress.lock"
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(path))
    monkeypatch.delenv("EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC", raising=False)
    states: dict = {}
    calls: list = []

    def fake_get_dag_run(dag_id, run_id):
        calls.append((dag_id, run_id))
        return {"dag_id": dag_id, "dag_run_id": run_id, "state": states.get(run_id, "running")}

    monkeypatch.setattr(airflow_client, "get_dag_run", fake_get_dag_run)
    return SimpleNamespace(path=path, states=states, calls=calls)


def test_the_lock_reads_the_run_state_from_the_fake_airflow_lookup(lock):
    """The tests below rely on ``lock.states``: a ``success`` state must prune the sentinel. Without the
    fake (an ``airflow_client`` replaced in ``sys.modules``, 2026-10-25) the lock falls back to the
    sentinel's age and the other tests here still pass, so this one fails instead."""
    assert baseline_lock.acquire_baseline_lock(holder=BASELINE_A) is True
    assert baseline_lock.baseline_skip_reason() is not None
    lock.states[BASELINE_A["run_id"]] = "success"
    assert baseline_lock.baseline_skip_reason() is None
    assert not lock.path.exists()
    assert (BASELINE_A["dag_id"], BASELINE_A["run_id"]) in lock.calls


def _holder_on_disk(path: Path):
    return json.loads(path.read_text())["run_id"] if path.exists() else None


# ---------------------------------------------------------------------------
# 1. The sync DAG's tasks after check_sync_needed
# ---------------------------------------------------------------------------


class _Variables:
    store: dict = {}

    @classmethod
    def get(cls, key, default=None):
        return cls.store.get(key, default)

    @classmethod
    def set(cls, key, value):
        cls.store[key] = value


@pytest.fixture
def sync_tasks(dag, lock, tmp_path, monkeypatch):
    """The three tasks with recording stand-ins for the work they start."""
    ran: list = []
    state_dir = tmp_path / "state"
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(state_dir))
    _Variables.store = {"NEO4J_FULL_SYNC": "true"}
    monkeypatch.setattr(dag, "Variable", _Variables)
    for name in ("ensure_metrics_server", "record_dag_run", "record_error", "record_neo4j_node_counts"):
        monkeypatch.setattr(dag, name, lambda *_a, **_k: None)
    monkeypatch.setattr(dag, "_record_successful_sync_metrics", lambda *_a, **_k: None)
    monkeypatch.setattr(dag, "METRICS_SERVER_AVAILABLE", False)

    class _Sync:
        _last_sync_failure_reason = None

        def run(self, incremental=True, since=None, sector=None):
            ran.append("run_neo4j_sync")
            return True

    fake_sync = ModuleType("run_misp_to_neo4j")
    fake_sync.MISPToNeo4jSync = _Sync
    monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", fake_sync)

    def _stream(cmd, **_kwargs):
        ran.append("build_relationships")
        return 0, []

    fake_stream = ModuleType("subprocess_streaming")
    fake_stream.SubprocessStreamTimeout = TimeoutError
    fake_stream.run_with_streaming_output = _stream
    monkeypatch.setitem(sys.modules, "subprocess_streaming", fake_stream)

    fake_enrichment = ModuleType("enrichment_jobs")
    fake_enrichment.run_all_enrichment_jobs = lambda _client: ran.append("run_enrichment_jobs") or {}
    fake_enrichment.LinkCompileFailed = LookupError
    monkeypatch.setitem(sys.modules, "enrichment_jobs", fake_enrichment)
    fake_client = ModuleType("neo4j_client")
    fake_client.Neo4jClient = MagicMock
    monkeypatch.setitem(sys.modules, "neo4j_client", fake_client)

    tasks = (dag.run_neo4j_sync, dag.run_build_relationships, dag.run_enrichment_jobs)
    return SimpleNamespace(ran=ran, tasks=tasks, state_file=state_dir / "edgeguard_last_neo4j_sync.json")


def test_sync_dag_tasks_skip_while_a_baseline_holds_the_lock(dag, lock, sync_tasks):
    """The regression: the baseline takes the lock after ``check_sync_needed`` passed."""
    assert baseline_lock.acquire_baseline_lock(holder=BASELINE_A)

    for task in sync_tasks.tasks:
        with pytest.raises(dag.AirflowSkipException, match=re.escape(BASELINE_A["run_id"])):
            task(**_context(SYNC_RUN))

    assert sync_tasks.ran == [], f"ran while a baseline held the lock: {sync_tasks.ran}"
    assert not sync_tasks.state_file.exists(), "a skipped sync stamps no state file"
    assert _Variables.store["NEO4J_FULL_SYNC"] == "true", "a skipped sync leaves the full-sync request set"

    # The same tasks run once the lock is released (the stand-ins above are reached).
    baseline_lock.release_baseline_lock(holder=BASELINE_A)
    for task in sync_tasks.tasks:
        task(**_context(SYNC_RUN))
    assert sync_tasks.ran == ["run_neo4j_sync", "build_relationships", "run_enrichment_jobs"]
    assert sync_tasks.state_file.exists() and _Variables.store["NEO4J_FULL_SYNC"] == "false"


def test_the_sync_tasks_proceed_when_the_lock_cannot_be_read(dag, lock, sync_tasks, monkeypatch):
    """Fail-open, as ``check_sync_needed``: a broken lock check must not fail every scheduled sync."""

    def broken(**_kwargs):
        raise RuntimeError("lock check failed")

    monkeypatch.setattr(baseline_lock, "baseline_skip_reason", broken)
    for task in sync_tasks.tasks:
        task(**_context(SYNC_RUN))
    assert sync_tasks.ran == ["run_neo4j_sync", "build_relationships", "run_enrichment_jobs"]


def test_a_process_held_lock_skips_the_sync_tasks_too(dag, lock, sync_tasks):
    """A process-held lock (the holder of the retired in-process baseline) is never the task's own run."""
    assert baseline_lock.acquire_baseline_lock()
    try:
        with pytest.raises(dag.AirflowSkipException):
            dag.run_enrichment_jobs(**_context(SYNC_RUN))
    finally:
        baseline_lock.release_baseline_lock()
    assert sync_tasks.ran == []


def _baseline_task(dag, task_id: str):
    """The callable the baseline DAG runs for *task_id*, as Airflow schedules it."""
    return dag.baseline_dag.get_task(task_id).python_callable


def test_the_baseline_runs_own_build_relationships_still_runs(dag, lock, sync_tasks):
    """``build_relationships`` of the baseline DAG calls the same callable; the lock of its own run is no
    reason to skip."""
    assert baseline_lock.acquire_baseline_lock(holder=BASELINE_A)
    build_relationships = _baseline_task(dag, "build_relationships")
    assert build_relationships is dag.run_baseline_build_relationships

    assert build_relationships(**_context(BASELINE_A)) == {"built": True, "returncode": 0}
    assert sync_tasks.ran == ["build_relationships"]

    # The shared callable still stands down for a lock of another run (the sync DAG's case); the
    # baseline DAG's task refuses instead (section 4 below).
    with pytest.raises(dag.AirflowSkipException):
        dag.run_build_relationships(**_context(BASELINE_B))
    assert sync_tasks.ran == ["build_relationships"], "another baseline run's task still stands down"


# ---------------------------------------------------------------------------
# 2. baseline_clean's refusals before the wipe
# ---------------------------------------------------------------------------


@pytest.fixture
def clean(lock, monkeypatch):
    """The real ``baseline_clean`` module with the backup gate, the probe and the wipe replaced."""
    import baseline_clean

    box = SimpleNamespace(gate_error=None, wipes=[], wipe_error=None)
    monkeypatch.setattr(baseline_clean, "check_recent_backup_timestamp", lambda: box.gate_error)
    monkeypatch.setattr(
        baseline_clean,
        "probe_baseline_state",
        lambda client=None: baseline_clean.BaselineState(
            neo4j_count=350_000, neo4j_ok=True, misp_count=8_000, misp_ok=True, checkpoint_count=3, checkpoint_ok=True
        ),
    )

    def reset_baseline_data(**kwargs):
        if box.wipe_error is not None:
            raise box.wipe_error
        box.wipes.append({"holder": _holder_on_disk(lock.path), **kwargs})
        state = baseline_clean.BaselineState(
            neo4j_count=350_000, neo4j_ok=True, misp_count=8_000, misp_ok=True, checkpoint_count=3, checkpoint_ok=True
        )
        return baseline_clean.CleanResult(
            before=state,
            after=state,
            duration_seconds=0.1,
            verify_attempts=1,
            # What the wipe reported deleting differs from the pre-wipe probe (as on the 730-day run of
            # 2026-11-01: the probe counted 700 MISP events, the wipe deleted 14).
            neo4j_nodes_deleted=350_000,
            misp_events_deleted=14,
        )

    monkeypatch.setattr(baseline_clean, "reset_baseline_data", reset_baseline_data)
    box.module = baseline_clean
    return box


REFUSALS = [
    pytest.param(
        {"fresh": True, "baseline_days": 730}, None, "did you mean 'fresh_baseline'", id="fresh_baseline-typo"
    ),
    pytest.param({"fresh_baseline": True, "wipe_scope": "edgegaurd"}, None, "wipe_scope must be", id="wipe_scope"),
    pytest.param(
        {"fresh_baseline": True}, "EDGEGUARD_LAST_BACKUP_AT is not set", "BASELINE_CLEAN refused", id="backup-gate"
    ),
]


@pytest.mark.parametrize("conf, gate_error, refusal", REFUSALS)
def test_a_refusal_before_the_wipe_releases_the_lock(dag, lock, clean, conf, gate_error, refusal):
    """The regression: nothing was wiped, yet the failed run kept the lock for up to 48 h."""
    clean.gate_error = gate_error
    dag._baseline_acquire_lock(**_context(BASELINE_A, conf))

    with pytest.raises(dag.AirflowException, match=refusal) as refused:
        dag._baseline_clean(**_context(BASELINE_A, conf))
    assert "Nothing was wiped and this run released the baseline lock" in str(refused.value)
    lock.states[BASELINE_A["run_id"]] = "failed"

    assert clean.wipes == []
    assert not lock.path.exists()
    assert baseline_lock.baseline_skip_reason() is None, "the scheduled DAGs do not stand down"
    # The corrected trigger (a new run) takes the lock.
    dag._baseline_acquire_lock(**_context(BASELINE_B, {"fresh_baseline": True, "skip_backup_check": True}))
    assert _holder_on_disk(lock.path) == BASELINE_B["run_id"]


def test_baseline_clean_cleared_after_an_environment_fix_wipes_under_the_lock(dag, lock, clean):
    conf = {"fresh_baseline": True}
    clean.gate_error = "EDGEGUARD_LAST_BACKUP_AT is not set"
    dag._baseline_acquire_lock(**_context(BASELINE_A, conf))
    with pytest.raises(dag.AirflowException, match="BASELINE_CLEAN refused"):
        dag._baseline_clean(**_context(BASELINE_A, conf))
    assert not lock.path.exists()

    clean.gate_error = None  # the backup is recorded and the container recreated; baseline_clean is cleared
    dag._baseline_clean(**_context(BASELINE_A, conf))
    assert clean.wipes == [{"holder": BASELINE_A["run_id"], "wipe_scope": "edgeguard"}]


def test_baseline_clean_logs_what_the_wipe_deleted(dag, lock, clean, caplog):
    """2026-11-02: the line names the wipe's counts, not the pre-wipe probe's (8,000 MISP events here)."""
    conf = {"fresh_baseline": True, "skip_backup_check": True}
    dag._baseline_acquire_lock(**_context(BASELINE_A, conf))
    with caplog.at_level(logging.INFO):
        dag._baseline_clean(**_context(BASELINE_A, conf))
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("BASELINE_CLEAN: deleted")]
    assert lines == ["BASELINE_CLEAN: deleted 350000 Neo4j nodes, 14 MISP events, 3 checkpoint entries (0.1s)"]


def test_baseline_clean_does_not_wipe_while_another_run_holds_the_lock(dag, lock, clean):
    """A cleared ``baseline_clean`` of a run whose lock was released must not wipe under another baseline."""
    dag._baseline_acquire_lock(**_context(BASELINE_B, {"fresh_baseline": True}))
    with pytest.raises(dag.AirflowException, match="another baseline holds the baseline lock"):
        dag._baseline_clean(**_context(BASELINE_A, {"fresh_baseline": True}))
    assert clean.wipes == []
    assert _holder_on_disk(lock.path) == BASELINE_B["run_id"]


def test_a_failed_wipe_keeps_the_lock(dag, lock, clean):
    """Only the refusals before the wipe release the lock; a failed wipe is resumed under it."""
    clean.wipe_error = clean.module.BaselineCleanError("verify poll timed out")
    dag._baseline_acquire_lock(**_context(BASELINE_A, {"fresh_baseline": True}))
    with pytest.raises(dag.AirflowException, match="BASELINE_CLEAN failed") as failed:
        dag._baseline_clean(**_context(BASELINE_A, {"fresh_baseline": True}))
    assert "released the baseline lock" not in str(failed.value)
    assert _holder_on_disk(lock.path) == BASELINE_A["run_id"]


def test_baseline_start_takes_the_lock_again_after_a_refusal(dag, lock, clean, monkeypatch):
    """``baseline_clean`` marked success by hand after a refusal: the collectors must not start without the lock."""
    monkeypatch.setattr(dag, "get_baseline_config", lambda context=None: (0, 730))
    conf = {"fresh_baseline": True}
    clean.gate_error = "EDGEGUARD_LAST_BACKUP_AT is not set"
    dag._baseline_acquire_lock(**_context(BASELINE_A, conf))
    with pytest.raises(dag.AirflowException, match="BASELINE_CLEAN refused"):
        dag._baseline_clean(**_context(BASELINE_A, conf))
    assert not lock.path.exists()

    marker = dag._baseline_start_summary(**_context(BASELINE_A, conf))
    assert marker["started"] is True
    assert _holder_on_disk(lock.path) == BASELINE_A["run_id"]
    # Idempotent while the run holds the lock (the additive path, or a cleared baseline_start).
    assert dag._baseline_start_summary(**_context(BASELINE_A, {}))["started"] is True


def _marked_success(run: dict, conf: dict | None = None) -> dict:
    """A context in which Airflow reports ``baseline_start`` as success, as after marking it success by hand."""
    context = _context(run, conf)
    context["ti"] = SimpleNamespace(
        dag_id=run["dag_id"],
        run_id=run["run_id"],
        get_task_states=lambda dag_id, task_ids, run_ids: {run["run_id"]: dict.fromkeys(task_ids, "success")},
    )
    return context


@pytest.fixture
def collector_spy(dag, monkeypatch):
    """``run_baseline_collector`` up to the collector wrapper, which records the call."""
    reached: list = []
    monkeypatch.setattr(dag, "get_baseline_config", lambda context=None: (None, 730))
    monkeypatch.setattr("collectors.misp_writer.MISPWriter", MagicMock())
    monkeypatch.setattr("parent_dag_liveness.make_liveness_callback", lambda *_a, **_k: None)
    monkeypatch.setattr(
        dag, "run_collector_with_metrics", lambda name, *_a, **kwargs: reached.append((name, kwargs["baseline_holder"]))
    )
    return reached


def test_the_collectors_and_full_sync_refuse_while_no_baseline_holds_the_lock(
    dag, lock, clean, sync_tasks, collector_spy
):
    """The regression: after a refusal released the lock, ``baseline_clean`` and ``baseline_start`` marked
    success by hand let the collectors and ``full_neo4j_sync`` write without any lock."""
    conf = {"fresh_baseline": True}
    clean.gate_error = "EDGEGUARD_LAST_BACKUP_AT is not set"
    dag._baseline_acquire_lock(**_context(BASELINE_A, conf))
    with pytest.raises(dag.AirflowException, match="BASELINE_CLEAN refused"):
        dag._baseline_clean(**_context(BASELINE_A, conf))
    assert not lock.path.exists()

    context = _marked_success(BASELINE_A, conf)
    with pytest.raises(dag.AirflowFailException, match="full_neo4j_sync: no baseline holds the baseline lock"):
        dag.run_baseline_full_sync(**context)
    with pytest.raises(dag.AirflowFailException, match="urlhaus: no baseline holds the baseline lock"):
        dag.run_baseline_collector("urlhaus", object, context=context)
    for task_id in ("build_relationships", "run_enrichment_jobs"):
        with pytest.raises(dag.AirflowFailException, match=f"{task_id}: no baseline holds the baseline lock"):
            _baseline_task(dag, task_id)(**context)
    assert sync_tasks.ran == [] and collector_spy == []
    assert not lock.path.exists(), "the check only verifies; it takes no lock"

    # Clearing baseline_start takes the lock for this run; the same tasks then run under it.
    dag._baseline_start_summary(**_context(BASELINE_A, conf))
    assert dag.run_baseline_full_sync(**context) == {
        "synced": True,
        "report_records": {},
        "report_items_unreadable": {},
        "report_members_unresolved": {},
    }
    dag.run_baseline_collector("urlhaus", object, context=context)
    assert sync_tasks.ran == ["run_neo4j_sync"] and collector_spy == [("urlhaus", BASELINE_A)]


def test_a_lock_held_by_another_run_is_left_to_the_collectors_own_check(dag, lock, collector_spy):
    """The collectors' check refuses only a free lock; another run's lock still stands them down there."""
    dag._baseline_acquire_lock(**_context(BASELINE_B, {}))
    dag.run_baseline_collector("urlhaus", object, context=_marked_success(BASELINE_A))
    assert collector_spy == [("urlhaus", BASELINE_A)]


# ---------------------------------------------------------------------------
# 4. The writers that run whatever the collectors' outcome need this run's own lock
# ---------------------------------------------------------------------------

WRITERS = ("full_neo4j_sync", "build_relationships", "run_enrichment_jobs")
# What each writer starts, as the ``sync_tasks`` stand-ins record it.
WRITES = {
    "full_neo4j_sync": "run_neo4j_sync",
    "build_relationships": "build_relationships",
    "run_enrichment_jobs": "run_enrichment_jobs",
}


@pytest.mark.parametrize("task_id", WRITERS)
def test_a_writer_refuses_while_another_baseline_run_holds_the_lock(dag, lock, sync_tasks, task_id):
    """The regression: ``_require_baseline_lock`` treated any lock as enough. With run B holding it, run A's
    ``full_neo4j_sync`` (``baseline_start`` marked success by hand, ``trigger_rule=ALL_DONE``) wrote the full
    MISP→Neo4j sync during B's wipe or refill."""
    dag._baseline_acquire_lock(**_context(BASELINE_B, {"fresh_baseline": True}))

    with pytest.raises(dag.AirflowFailException) as refused:
        _baseline_task(dag, task_id)(**_marked_success(BASELINE_A))
    message = str(refused.value)
    assert f"[BASELINE] {task_id}: the baseline lock" in message
    assert f"held by Airflow DAG run edgeguard_baseline/{BASELINE_B['run_id']}" in message, "names the live holder"
    assert f"not by this run (edgeguard_baseline/{BASELINE_A['run_id']})" in message
    assert "Let that baseline finish" in message and "clear baseline_start" in message, "says what to do"

    assert sync_tasks.ran == [], f"wrote under another run's lock: {sync_tasks.ran}"
    assert not sync_tasks.state_file.exists(), "a refused full sync stamps no state file"
    assert _holder_on_disk(lock.path) == BASELINE_B["run_id"], "the other run keeps its lock"


@pytest.mark.parametrize("task_id", WRITERS)
def test_a_writer_refuses_while_the_in_process_baseline_holds_the_lock(dag, lock, sync_tasks, task_id):
    """A process sentinel (the holder of the retired in-process baseline) never names a DAG run."""
    assert baseline_lock.acquire_baseline_lock()
    try:
        with pytest.raises(dag.AirflowFailException, match=r"held by pid=\d+ host="):
            _baseline_task(dag, task_id)(**_marked_success(BASELINE_A))
    finally:
        baseline_lock.release_baseline_lock()
    assert sync_tasks.ran == []


def test_the_writers_run_under_this_runs_own_lock(dag, lock, sync_tasks):
    dag._baseline_acquire_lock(**_context(BASELINE_A, {"fresh_baseline": True}))
    context = _marked_success(BASELINE_A)

    assert _baseline_task(dag, "full_neo4j_sync")(**context) == {
        "synced": True,
        "report_records": {},
        "report_items_unreadable": {},
        "report_members_unresolved": {},
    }
    assert _baseline_task(dag, "build_relationships")(**context) == {"built": True, "returncode": 0}
    assert _baseline_task(dag, "run_enrichment_jobs")(**context) == {"enriched": True}
    assert sync_tasks.ran == [WRITES[task_id] for task_id in WRITERS]
    assert sync_tasks.state_file.exists()
    assert _holder_on_disk(lock.path) == BASELINE_A["run_id"], "the check only verifies; the lock stays"


def test_the_writers_proceed_when_the_lock_cannot_be_read(dag, lock, sync_tasks, monkeypatch):
    """Fail-open, as the collectors' own check."""

    def broken():
        raise RuntimeError("lock check failed")

    monkeypatch.setattr(baseline_lock, "is_baseline_running", broken)
    monkeypatch.setattr(dag, "_skip_while_baseline_holds_lock", lambda *_a, **_k: None)
    context = _marked_success(BASELINE_A)
    for task_id in WRITERS:
        _baseline_task(dag, task_id)(**context)
    assert sync_tasks.ran == [WRITES[task_id] for task_id in WRITERS]


def test_the_collectors_still_stand_down_for_another_runs_lock(dag, lock, monkeypatch):
    """No skip turns into a failure: run A's collector, with run B holding the lock, returns the
    ``baseline_in_progress`` skip from the collector wrapper and writes nothing."""
    built: list = []

    class _Collector:
        def __init__(self, *_a, **_k):
            built.append("built")

    monkeypatch.setattr(dag, "get_baseline_config", lambda context=None: (None, 730))
    monkeypatch.setattr("collectors.misp_writer.MISPWriter", MagicMock())
    monkeypatch.setattr("parent_dag_liveness.make_liveness_callback", lambda *_a, **_k: None)
    dag._baseline_acquire_lock(**_context(BASELINE_B, {}))

    result = dag.run_baseline_collector("urlhaus", _Collector, context=_marked_success(BASELINE_A))
    assert result.get("skipped") is True and result["skip_reason_class"] == "baseline_in_progress"
    assert built == []


def test_the_collectors_proceed_when_the_lock_cannot_be_read(dag, lock, collector_spy, monkeypatch):
    """Fail-open, as the collectors' own check: a broken lock module must not fail every baseline collector."""

    def broken():
        raise RuntimeError("lock check failed")

    monkeypatch.setattr(baseline_lock, "is_baseline_running", broken)
    dag.run_baseline_collector("urlhaus", object, context=_marked_success(BASELINE_A))
    assert collector_spy == [("urlhaus", BASELINE_A)]


def test_baseline_start_refuses_while_another_run_holds_the_lock(dag, lock, monkeypatch):
    monkeypatch.setattr(dag, "get_baseline_config", lambda context=None: (0, 730))
    dag._baseline_acquire_lock(**_context(BASELINE_B, {}))
    with pytest.raises(dag.AirflowException, match="baseline_start: another baseline holds the baseline lock"):
        dag._baseline_start_summary(**_context(BASELINE_A, {}))
    assert _holder_on_disk(lock.path) == BASELINE_B["run_id"]


def test_the_suite_keeps_the_lock_sentinel_outside_the_checkout():
    """``tests/conftest.py`` points the lock at a temporary path: a test calling ``baseline_start`` with a
    ``MagicMock`` DAG run would otherwise write ``checkpoints/baseline_in_progress.lock`` in the checkout."""
    path = Path(baseline_lock.baseline_lock_path()).resolve()
    assert not path.is_relative_to(_ROOT.resolve()), path
