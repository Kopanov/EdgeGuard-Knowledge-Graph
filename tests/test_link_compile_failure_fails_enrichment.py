"""A failed link compile after a merge ends the enrichment task FAILED, without its retries (2026-12-21).

A merge job commits its merges, then compiles the links of the merged nodes. When that compile fails, the links its
close closed stay closed until the next ``build_relationships``. The job counted the failure and the task succeeded, so
nothing alerted; an ordinary failure would not have either, since the retry finds no pair to merge, compiles nothing and
succeeds. ``run_all_enrichment_jobs`` now raises ``LinkCompileFailed``, and both DAG tasks turn it into
``AirflowFailException``: Airflow marks the task failed at once and calls its failure callback.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from stub_cleanup import dag_module_import

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "dags"))

import enrichment_jobs  # noqa: E402
from enrichment_jobs import LinkCompileFailed  # noqa: E402

JOBS = {
    "bridge": "bridge_vulnerability_cve",
    "actor_alias_merge": "merge_alias_duplicate_actors",
    "malware_twin_merge": "merge_malware_attack_twins",
    "decay": "decay_ioc_confidence",
    "campaigns": "build_campaign_nodes",
    "epss": "enrich_cve_epss",
}
MERGE_JOBS = ("actor_alias_merge", "malware_twin_merge")


class _TaskTimeout(BaseException):
    """As Airflow's ``AirflowTaskTimeout``: no ``Exception``."""


@pytest.fixture
def jobs(monkeypatch):
    """The six jobs as stand-ins: ``results[job]`` is what a job returns, or raises; ``ran`` lists the calls."""
    results = {job: {"errors": 0} for job in JOBS}
    ran = []

    def _job(name):
        def _run(_client):
            ran.append(name)
            if isinstance(results[name], BaseException):
                raise results[name]
            return results[name]

        return _run

    for job, function in JOBS.items():
        monkeypatch.setattr(enrichment_jobs, function, _job(job))
    monkeypatch.setattr(enrichment_jobs.config, "ENABLE_EPSS", True)
    return SimpleNamespace(results=results, ran=ran)


class TestRunner:
    @pytest.mark.parametrize("job", MERGE_JOBS)
    def test_a_failed_compile_raises_after_every_job_ran(self, jobs, caplog, job):
        jobs.results[job] = {"merged": 1, "errors": 2, "link_compile_failed": 2}
        with caplog.at_level(logging.INFO), pytest.raises(LinkCompileFailed) as failure:
            enrichment_jobs.run_all_enrichment_jobs(object())
        assert jobs.ran == list(JOBS), "the jobs after the merge still run"
        assert f"{job}: 2 kind(s)" in str(failure.value) and "build_relationships" in str(failure.value)
        assert "[ENRICHMENT SUMMARY]" in caplog.text and "All enrichment jobs complete" not in caplog.text

    def test_a_compile_without_a_failure_raises_nothing(self, jobs):
        jobs.results["actor_alias_merge"] = {"merged": 1, "errors": 0, "link_compile_failed": 0}
        assert enrichment_jobs.run_all_enrichment_jobs(object())["actor_alias_merge"]["merged"] == 1

    @pytest.mark.parametrize("later", [RuntimeError("no database"), _TaskTimeout()], ids=["error", "task-timeout"])
    def test_a_later_job_that_raises_does_not_hide_the_failed_compile(self, jobs, later):
        """The retry an ordinary failure gets would merge nothing, compile nothing and succeed."""
        jobs.results["actor_alias_merge"] = {"merged": 1, "errors": 1, "link_compile_failed": 1}
        jobs.results["campaigns"] = later
        with pytest.raises(LinkCompileFailed) as failure:
            enrichment_jobs.run_all_enrichment_jobs(object())
        assert failure.value.__cause__ is later and type(later).__name__ in str(failure.value)

    @pytest.mark.parametrize("error", [RuntimeError("no database"), _TaskTimeout()], ids=["error", "task-timeout"])
    def test_an_error_without_a_failed_compile_stays_what_it_is(self, jobs, error):
        jobs.results["campaigns"] = error
        with pytest.raises(type(error)) as failure:
            enrichment_jobs.run_all_enrichment_jobs(object())
        assert failure.value is error

    @pytest.mark.parametrize("error", [TypeError("odd row"), _TaskTimeout()], ids=["error", "task-timeout"])
    def test_a_compile_that_is_cut_short_is_a_failed_compile(self, monkeypatch, error):
        def cut_short(*_args):
            raise error

        monkeypatch.setattr(enrichment_jobs.link_compiler, "compile_after_merge", cut_short)
        client = SimpleNamespace(run_strict=lambda *_a: [], read_link_levels=lambda: None)
        with pytest.raises(LinkCompileFailed, match=type(error).__name__) as failure:
            enrichment_jobs._compile_after_merge(client, "Malware", {"canonicals": {"4:x:1"}}, {"errors": 0}, "TEST")
        assert failure.value.__cause__ is error


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location(
        "_dag_module_link_compile_failure_test", ROOT / "dags" / "edgeguard_pipeline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


TASKS = [("neo4j_sync_dag", "run_enrichment_jobs"), ("baseline_dag", "run_baseline_enrichment")]


@pytest.mark.parametrize("dag_name, function", TASKS, ids=[d for d, _ in TASKS])
class TestDagTasks:
    @pytest.fixture
    def task(self, dag_module, monkeypatch, tmp_path, dag_name, function):
        """The task's callable as Airflow calls it, without a baseline lock, a database or a metrics server."""
        operator = getattr(dag_module, dag_name).get_task("run_enrichment_jobs")
        assert operator.python_callable.__name__ == function
        monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
        monkeypatch.setattr(dag_module, "_require_baseline_lock", lambda *_a, **_k: None)
        counted = []
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: counted.append(1))
        client = SimpleNamespace(connect=lambda: True, close=lambda: None)
        monkeypatch.setitem(sys.modules, "neo4j_client", SimpleNamespace(Neo4jClient=lambda: client))
        monkeypatch.setitem(sys.modules, "enrichment_jobs", enrichment_jobs)
        return SimpleNamespace(operator=operator, run=operator.python_callable, counted=counted)

    def test_a_failed_compile_fails_the_task_without_a_retry(self, dag_module, jobs, task):
        jobs.results["actor_alias_merge"] = {"merged": 1, "errors": 1, "link_compile_failed": 1}
        with pytest.raises(dag_module.AirflowFailException, match="link compile after a merge failed") as failure:
            task.run()
        assert isinstance(failure.value.__cause__, LinkCompileFailed)
        assert task.counted == []

    def test_any_other_failure_keeps_its_retries(self, dag_module, jobs, task):
        jobs.results["campaigns"] = RuntimeError("no database")
        with pytest.raises(dag_module.AirflowException, match="no database") as failure:
            task.run()
        assert not isinstance(failure.value, dag_module.AirflowFailException)

    def test_the_failure_reaches_the_common_failure_callback(self, dag_module, monkeypatch, caplog, task):
        """The callback Airflow calls for a task that failed for good is the one every task has: the ``[ALERT]`` line,
        Slack and the counter EdgeGuardNeo4jSyncRunFailed reads."""
        callback = task.operator.on_failure_callback
        (callback,) = callback if isinstance(callback, (list, tuple)) else (callback,)
        assert callback is dag_module._on_task_failure
        sent, counted = [], []
        monkeypatch.setattr(dag_module, "ENABLE_SLACK_ALERTS", True)
        monkeypatch.setattr(dag_module, "send_slack_alert", sent.append)
        monkeypatch.setattr(dag_module, "ENABLE_PROMETHEUS_METRICS", True)
        monkeypatch.setattr(dag_module, "PROMETHEUS_AVAILABLE", True)
        counter = SimpleNamespace(labels=lambda **labels: SimpleNamespace(inc=lambda: counted.append(labels)))
        monkeypatch.setattr(dag_module, "PIPELINE_ERRORS", counter, raising=False)
        context = {
            "dag": task.operator.dag,
            "task_instance": SimpleNamespace(task_id=task.operator.task_id),
            "exception": dag_module.AirflowFailException("Enrichment failed: the link compile after a merge failed"),
        }
        with caplog.at_level(logging.ERROR):
            callback(context)
        name = f"{task.operator.dag.dag_id}.run_enrichment_jobs"
        assert f"[ALERT] Task FAILED: {name}" in caplog.text
        assert len(sent) == 1 and name in sent[0] and "link compile after a merge failed" in sent[0]
        assert counted == [
            {"task": "run_enrichment_jobs", "error_type": "task_failure", "source": task.operator.dag.dag_id}
        ]
