"""The tasks other tasks rely on fail when what they check or run has failed, and what follows them does not run.

A gate that lets a failure through starts hours of work on a broken service. A relationship build that ends green
after an error leaves a graph without its links that looks complete. A baseline that collects after a failed wipe
mixes the old data with the new.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from stub_cleanup import dag_module_import

_ROOT = Path(__file__).resolve().parent.parent
for _p in (_ROOT / "dags", _ROOT / "src"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import misp_health  # noqa: E402
import subprocess_streaming  # noqa: E402

RUN_ID = "manual__2026-12-01T08:00:00+00:00"


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location("_dag_module_task_gates", _ROOT / "dags" / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# The gates
# ---------------------------------------------------------------------------


def _misp(monkeypatch, answer, asked=None):
    """The MISP check answers with *answer*: ``(api, database, workers)`` or an exception."""

    class _Check:
        def check_health(self):
            if asked is not None:
                asked.append(True)
            if isinstance(answer, Exception):
                raise answer
            api, database, workers = answer
            return misp_health.MISPHealthCheckResult(
                healthy=api and database and workers,
                status="healthy" if all(answer) else "degraded" if api and database else "unhealthy",
                checks={"api_connectivity": api, "database": database, "worker_status": workers},
                details={"issues": []},
                timestamp="2026-12-01T08:00:00+00:00",
                healthy_for_collection=api and database,
            )

    monkeypatch.setitem(sys.modules, "misp_health", SimpleNamespace(MISPHealthCheck=_Check))


class TestMispGate:
    @pytest.fixture(autouse=True)
    def _default_policy(self, monkeypatch):
        monkeypatch.delenv("EDGEGUARD_SKIP_MISP_PREFLIGHT", raising=False)
        monkeypatch.delenv("EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS", raising=False)

    @pytest.mark.parametrize(
        "answer, require_workers",
        [
            ((False, False, False), "false"),
            ((True, False, True), "false"),
            ((True, True, False), "true"),
            (RuntimeError("connection reset"), "false"),
        ],
        ids=["down", "no database", "workers required", "check raises"],
    )
    def test_it_fails_the_task(self, dag_module, monkeypatch, answer, require_workers):
        """With an unhealthy MISP every collector would spend its API quota and fail at its own push."""
        monkeypatch.setenv("EDGEGUARD_MISP_HEALTH_REQUIRE_WORKERS", require_workers)
        _misp(monkeypatch, answer)
        with pytest.raises(dag_module.AirflowException, match="MISP preflight failed"):
            dag_module.assert_misp_preflight()

    @pytest.mark.parametrize("answer", [(True, True, True), (True, True, False)], ids=["healthy", "workers down"])
    def test_it_lets_a_working_misp_through(self, dag_module, monkeypatch, answer):
        _misp(monkeypatch, answer)
        dag_module.assert_misp_preflight()

    def test_the_operator_can_switch_it_off(self, dag_module, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_SKIP_MISP_PREFLIGHT", "true")
        asked: list = []
        _misp(monkeypatch, (False, False, False), asked)
        dag_module.assert_misp_preflight()
        assert asked == []


class TestNeo4jGate:
    @staticmethod
    def _client(monkeypatch, connect, answer):
        def give(value):
            if isinstance(value, Exception):
                raise value
            return value

        closed: list = []
        client = SimpleNamespace(
            connect=lambda: give(connect), run=lambda query: give(answer), close=lambda: closed.append(True)
        )
        monkeypatch.setitem(sys.modules, "neo4j_client", SimpleNamespace(Neo4jClient=lambda: client))
        return closed

    @pytest.mark.parametrize(
        "connect, answer, reason",
        [
            (False, [{"ok": 1}], "cannot connect"),
            (RuntimeError("no route to host"), [{"ok": 1}], "connect raised after retries: no route to host"),
            (True, RuntimeError("database is read only"), "health query raised: database is read only"),
            (True, [], "query returned empty"),
        ],
        ids=["refused", "unreachable", "query raises", "no answer"],
    )
    def test_it_fails_the_task_with_the_reason(self, dag_module, monkeypatch, connect, answer, reason):
        closed = self._client(monkeypatch, connect, answer)
        with pytest.raises(dag_module.AirflowException, match=reason):
            dag_module.assert_neo4j_preflight()
        assert closed == [True]

    def test_it_lets_a_working_neo4j_through(self, dag_module, monkeypatch):
        closed = self._client(monkeypatch, True, [{"ok": 1}])
        dag_module.assert_neo4j_preflight()
        assert closed == [True]


# ---------------------------------------------------------------------------
# The relationship build
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "end, reason",
    [
        ((1, ["Neo4j: MemoryLimitExceededException"]), "exited with code 1"),
        ((-9, []), "exited with code -9"),
        (subprocess_streaming.SubprocessStreamTimeout("no exit within 18000 s"), "exceeded deadline"),
    ],
    ids=["error", "killed", "deadline"],
)
def test_a_relationship_build_that_did_not_finish_fails_its_task(dag_module, monkeypatch, end, reason):
    """The build runs in a child process: nothing but its exit code and the deadline says that links are missing."""

    def child(*_args, **_kwargs):
        if isinstance(end, Exception):
            raise end
        return end

    monkeypatch.setattr(subprocess_streaming, "run_with_streaming_output", child)
    monkeypatch.setitem(sys.modules, "subprocess_streaming", subprocess_streaming)
    with pytest.raises(dag_module.AirflowException, match=reason):
        dag_module.run_build_relationships()


# ---------------------------------------------------------------------------
# What runs after a task failed
# ---------------------------------------------------------------------------


def _states_of_a_run(dag, failed, execute=lambda task, states: "success"):
    """The final task states of a run of *dag* in which *failed* fails, by the trigger rules of its tasks.

    ``execute(task, states)`` gives the state of every other task whose trigger rule lets it start.
    """
    assert failed in dag.task_dict
    states: dict = {}
    for task in dag.topological_sort():
        upstream = [states[task_id] for task_id in task.upstream_task_ids]
        rule = getattr(task.trigger_rule, "value", task.trigger_rule)
        none_failed = not {"failed", "upstream_failed"} & set(upstream)
        starts = {
            "all_success": all(state == "success" for state in upstream),
            "all_done": True,
            "none_failed_min_one_success": none_failed and "success" in upstream,
        }[rule]
        if not starts:
            states[task.task_id] = "upstream_failed"
        else:
            states[task.task_id] = "failed" if task.task_id == failed else execute(task, states)
    return states


class TestBaselineAfterAFailedTask:
    @pytest.fixture()
    def baseline(self, dag_module, monkeypatch):
        """Runs the baseline DAG with one failing task; the collectors, the full sync and the postcheck are the
        product's own callables, which see the states of the run as Airflow reports them. ``wrote`` lists what they
        started."""
        wrote: list = []
        monkeypatch.setattr("config.ENABLE_CISA_ICS", True)
        monkeypatch.setattr("config.ENABLE_MALWAREBAZAAR", True)
        monkeypatch.setattr("collectors.misp_writer.MISPWriter", lambda **_kwargs: None)
        monkeypatch.setattr(dag_module, "run_collector_with_metrics", lambda name, *_a, **_k: wrote.append(name))
        monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(dag_module, "Variable", SimpleNamespace(get=lambda key, default=None: default))

        class _Sync:
            def run(self, incremental=True):
                wrote.append("full sync")
                return True

        monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", SimpleNamespace(MISPToNeo4jSync=_Sync))
        monkeypatch.setitem(sys.modules, "neo4j_client", SimpleNamespace(Neo4jClient=None))  # not reached

        def execute(task, states):
            name = task.task_id.split(".")[-1]
            runs = name.startswith("collect_") or name == "full_neo4j_sync"
            # After a complete chain the postcheck reads the graph, which has its own tests.
            runs = runs or (name == "baseline_postcheck" and states["run_enrichment_jobs"] != "success")
            if not runs:
                return "success"
            ti = SimpleNamespace(
                dag_id="edgeguard_baseline",
                run_id=RUN_ID,
                get_task_states=lambda dag_id, task_ids, run_ids: {RUN_ID: {t: states.get(t) for t in task_ids}},
            )
            try:
                task.python_callable(ti=ti, task_instance=ti, dag_run=SimpleNamespace(conf={}))
            except dag_module.AirflowException:
                return "failed"
            return "success"

        def run(failed):
            return _states_of_a_run(dag_module.baseline_dag, failed, execute), wrote

        return run

    @pytest.mark.parametrize(
        "failed", ["misp_health_check", "source_key_check", "baseline_acquire_lock", "baseline_clean", "baseline_start"]
    )
    def test_nothing_is_wiped_collected_or_synced_after_a_failed_step_before_the_collection(self, baseline, failed):
        """The collectors start whatever happened before them, so that one failed source does not stop the others.
        They and the full sync must still refuse when the wipe, or a step before it, did not succeed."""
        states, wrote = baseline(failed)
        assert wrote == []
        if failed != "baseline_start":
            assert states["baseline_clean"] != "success"
            assert states["baseline_start"] == "upstream_failed"
        assert states["full_neo4j_sync"] == "failed"
        assert states["build_relationships"] == states["run_enrichment_jobs"] == "upstream_failed"
        assert states["baseline_complete"] == states["baseline_release_lock"] == "upstream_failed"

    def test_one_failed_source_stops_neither_the_others_nor_the_sync(self, dag_module, baseline):
        states, wrote = baseline("tier1_core.collect_cisa")
        assert wrote[-1] == "full sync"
        assert set(wrote[:-1]) == set(dag_module._BASELINE_COLLECTOR_TASKS) - {"cisa"}
        assert states["baseline_complete"] == states["baseline_release_lock"] == "success"


@pytest.mark.parametrize("name", ["dag", "medium_freq_dag", "low_freq_dag", "daily_dag"])
def test_no_scheduled_collector_starts_after_a_failed_misp_gate(dag_module, name):
    dag = getattr(dag_module, name)
    collectors = [task_id for task_id in dag.task_dict if task_id.split(".")[-1].startswith("collect_")]
    states = _states_of_a_run(dag, "misp_health_check")
    assert collectors and {states[task_id] for task_id in collectors} == {"upstream_failed"}


@pytest.mark.parametrize("failed", ["neo4j_health_check", "run_neo4j_sync", "build_relationships"])
def test_the_daily_sync_stops_at_its_failed_task(dag_module, failed):
    order = ["neo4j_health_check", "run_neo4j_sync", "build_relationships", "run_enrichment_jobs"]
    states = _states_of_a_run(dag_module.neo4j_sync_dag, failed)
    after = order[order.index(failed) + 1 :]
    assert {states[task_id] for task_id in after} == {"upstream_failed"}
    assert states["check_neo4j_quality"] == "upstream_failed"


def test_the_last_lines_of_a_baseline_name_the_schedules_the_dags_have(dag_module):
    """The operator unpauses the scheduled DAGs by this text; it once said that they were running already."""
    done = subprocess.run(
        ["bash", "-c", dag_module.baseline_complete.bash_command],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    said = dict(re.findall(r"- (edgeguard_\w+)\s+runs (every \d+\w+|at \d\d:\d\d UTC)", done.stdout))
    words = {
        "*/30 * * * *": "every 30min",
        "0 */4 * * *": "every 4h",
        "0 */8 * * *": "every 8h",
        "0 2 * * *": "at 02:00 UTC",
        "0 3 * * *": "at 03:00 UTC",
    }
    scheduled = {
        dag.dag_id: words[str(dag.schedule)]
        for dag in (value for value in vars(dag_module).values() if isinstance(value, dag_module.DAG))
        if dag.schedule
    }
    assert len(scheduled) == 5 and said == scheduled
    assert "Unpause the scheduled DAGs" in done.stdout and "now active" not in done.stdout
