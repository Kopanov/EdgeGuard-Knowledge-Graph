"""The limits of the long baseline tasks leave room for a 730-day graph.

A limit below the real duration kills a healthy task: the relationship build of a full graph runs for hours. The build
script has its own deadline inside the task, so both must be long enough.
"""

from __future__ import annotations

import importlib.util
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from stub_cleanup import dag_module_import

_ROOT = Path(__file__).resolve().parent.parent
for _p in (_ROOT / "dags", _ROOT / "src"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import subprocess_streaming  # noqa: E402

FOUR_HOURS = timedelta(hours=4)


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location("_dag_module_timeouts", _ROOT / "dags" / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as environment, dag_module_import():
        environment.delenv("EDGEGUARD_BASELINE_SYNC_TIMEOUT_HOURS", raising=False)  # judge the default
        spec.loader.exec_module(module)
    return module


def _limit(dag, task_id) -> timedelta:
    return dag.task_dict[task_id].execution_timeout


def test_baseline_build_relationships_has_at_least_four_hour_timeout(dag_module):
    assert _limit(dag_module.baseline_dag, "build_relationships") >= FOUR_HOURS


def test_baseline_build_relationships_timeout_matches_or_exceeds_incremental(dag_module):
    """Both build the links of the whole graph, and the baseline's graph is the larger one."""
    daily = _limit(dag_module.neo4j_sync_dag, "build_relationships")
    assert _limit(dag_module.baseline_dag, "build_relationships") >= daily


def test_the_build_script_may_run_for_four_hours_and_ends_before_its_task_is_killed(dag_module, monkeypatch):
    """The deadline inside the task stops the script itself: too short, it kills a healthy build; as long as the
    task's own limit, whose clock starts first, Airflow kills the task and the script goes on writing beside the next
    attempt. Stopping the script takes up to two graces (asked, then killed)."""
    deadlines: list = []

    def child(command, timeout, **_kwargs):
        deadlines.append(timedelta(seconds=timeout))
        return 0, []

    monkeypatch.setattr(subprocess_streaming, "run_with_streaming_output", child)
    monkeypatch.setitem(sys.modules, "subprocess_streaming", subprocess_streaming)
    dag_module.run_build_relationships()
    (deadline,) = deadlines
    limits = [_limit(dag, "build_relationships") for dag in (dag_module.baseline_dag, dag_module.neo4j_sync_dag)]
    assert FOUR_HOURS <= deadline
    assert deadline + timedelta(seconds=2 * subprocess_streaming.SIGTERM_GRACE_SECONDS) <= min(limits)


def test_baseline_full_neo4j_sync_has_at_least_four_hour_timeout(dag_module):
    assert _limit(dag_module.baseline_dag, "full_neo4j_sync") >= FOUR_HOURS


def test_baseline_enrichment_has_at_least_four_hour_timeout(dag_module):
    assert _limit(dag_module.baseline_dag, "run_enrichment_jobs") >= FOUR_HOURS


def test_baseline_otx_collection_has_at_least_four_hour_timeout(dag_module):
    """OTX is the slowest source: more than three hours for 730 days."""
    assert _limit(dag_module.baseline_dag, "tier1_core.collect_otx") >= FOUR_HOURS


def test_no_baseline_task_that_moves_data_has_less_than_thirty_minutes(dag_module):
    """A new task of these kinds is judged by its name, without a test of its own."""
    kinds = ("collect_", "sync", "build", "enrich", "clean")
    limits = {
        t: _limit(dag_module.baseline_dag, t) for t in dag_module.baseline_dag.task_dict if any(k in t for k in kinds)
    }
    assert len(limits) >= 15
    assert {t: limit for t, limit in limits.items() if limit is None or limit < timedelta(minutes=30)} == {}
