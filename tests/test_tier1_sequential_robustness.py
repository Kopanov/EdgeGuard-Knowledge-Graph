"""What keeps the writes to MISP one at a time within a process.

The order of the baseline's collectors is checked on the loaded DAG in ``test_dag_non_blocking_collectors.py``; how
many collector tasks run at once in the scheduled DAGs is bounded by the collector pool
(``test_collector_pool.py``). This file checks the rest:

1. The collection run of ``run_pipeline.py`` is a plain loop over the collectors.
2. ``MISPWriter`` has no concurrency of its own and keeps its pause between batches.
3. The baseline DAG takes and releases the baseline lock, and the scheduled DAGs read it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DAG_PATH = REPO_ROOT / "dags" / "edgeguard_pipeline.py"
CLI_PATH = REPO_ROOT / "src" / "run_pipeline.py"
MISP_WRITER_PATH = REPO_ROOT / "src" / "collectors" / "misp_writer.py"


def _read(path: Path) -> str:
    return path.read_text()


# ---------------------------------------------------------------------------
# 1. The collection loop of run_pipeline.py stays sequential (no ThreadPool / asyncio concurrency)
# ---------------------------------------------------------------------------


class TestRunPipelineCollectionLoopStaysSequential:
    """``run_pipeline.py`` runs the collectors into MISP. The
    collector iteration MUST stay a plain synchronous ``for`` loop
    so a CLI run can't re-introduce concurrent MISP writes.

    A future "optimization" that adds ``concurrent.futures.ThreadPoolExecutor``
    or ``asyncio.gather`` to speed up the collector dispatch would
    silently recreate the 2026-04-19 failure mode. These tests pin
    against that class of regression."""

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return _read(CLI_PATH)

    def test_run_pipeline_has_no_threadpool_executor(self, source: str) -> None:
        """``ThreadPoolExecutor`` / ``ProcessPoolExecutor`` / bare
        ``Thread`` imports would indicate a future refactor has
        added concurrency to the collection loop."""
        # Strip comments so a cautionary mention in a docstring doesn't
        # trigger the pin. We only reject ACTIVE use.
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        assert "ThreadPoolExecutor" not in code, (
            "run_pipeline.py must not use ThreadPoolExecutor — its collection "
            "loop MUST stay single-threaded to preserve PR-F4's MISP concurrency "
            "guarantee (cuts 4 concurrent writers to 1)."
        )
        assert "ProcessPoolExecutor" not in code
        assert "concurrent.futures" not in code

    def test_run_pipeline_has_no_asyncio_gather(self, source: str) -> None:
        """``asyncio.gather`` / ``asyncio.TaskGroup`` would spawn
        concurrent awaitables; pin against their introduction."""
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        assert "asyncio.gather" not in code
        assert "asyncio.TaskGroup" not in code

    def test_run_pipeline_has_no_bare_threading_thread(self, source: str) -> None:
        """Raw ``Thread(target=...)`` would also break the guarantee."""
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        # Match ``threading.Thread(`` and ``from threading import Thread``.
        assert "threading.Thread" not in code, "run_pipeline.py must not spawn raw threads for collector dispatch"
        assert not re.search(r"\bfrom\s+threading\s+import\s+Thread\b", code)


# ---------------------------------------------------------------------------
# 2. MISPWriter.push_items has no internal concurrency
# ---------------------------------------------------------------------------


class TestPushItemsHasNoInternalConcurrency:
    """The MISP write fan-out in ``push_items`` is the exact code path
    PR-F4 sequenced. Internal re-parallelism here would defeat the
    entire mitigation — the TaskGroup chain would schedule one
    collector at a time, but that one collector would then fan out
    concurrent writes internally, reproducing the original failure.
    """

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return _read(MISP_WRITER_PATH)

    def test_push_items_has_no_threadpool(self, source: str) -> None:
        """No concurrent-execution primitive may appear in the MISP
        write module."""
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        for forbidden in (
            "ThreadPoolExecutor",
            "ProcessPoolExecutor",
            "concurrent.futures",
            "asyncio.gather",
            "asyncio.TaskGroup",
            "threading.Thread",
        ):
            assert forbidden not in code, (
                f"misp_writer.py must not introduce {forbidden} — doing so would "
                "reintroduce concurrent MISP writes and defeat PR-F4's tier-1 "
                "sequential mitigation."
            )

    def test_push_items_retains_inter_batch_throttle(self, source: str) -> None:
        """The ``EDGEGUARD_MISP_BATCH_THROTTLE_SEC`` sleep between
        batches MUST remain — it's the second layer of MISP protection
        (first layer = tier-1 serial, second layer = per-batch pause)."""
        assert "EDGEGUARD_MISP_BATCH_THROTTLE_SEC" in source, "the inter-batch throttle env var must stay in place"


# ---------------------------------------------------------------------------
# 3. The baseline lock
# ---------------------------------------------------------------------------


class TestBaselineLockSentinelCoverage:
    """The baseline DAG holds the lock while it runs, and the scheduled DAGs skip their collection meanwhile."""

    @pytest.fixture(scope="class")
    def dag_source(self) -> str:
        return _read(DAG_PATH)

    def test_incremental_dags_check_baseline_skip_reason(self, dag_source: str) -> None:
        """Every incremental DAG task body MUST call
        ``baseline_skip_reason()`` so the sentinel coverage has a
        reader. This is what makes the CLI-path sentinel acquisition
        effective in the first place.

        The function itself is defined in ``src/baseline_lock.py``;
        the DAG imports + calls it. Verify the USAGE in the DAG,
        and verify the DEFINITION lives in the expected module."""
        assert "baseline_skip_reason" in dag_source, (
            "at least one DAG task must read baseline_skip_reason() "
            "for the CLI-path sentinel mechanism to actually skip "
            "incrementals"
        )
        # Verify the function is defined in the canonical location so
        # the import resolves correctly. `baseline_skip_reason` lives
        # in `src/baseline_lock.py`.
        lock_module = REPO_ROOT / "src" / "baseline_lock.py"
        assert lock_module.exists(), "src/baseline_lock.py must exist"
        lock_src = lock_module.read_text()
        assert "def baseline_skip_reason" in lock_src, (
            "baseline_skip_reason must remain defined in src/baseline_lock.py"
        )

    def test_baseline_dag_acquires_sentinel(self, dag_source: str) -> None:
        """Issue #57 (closed 2026-10): the ``edgeguard_baseline`` DAG has a
        task that calls ``acquire_baseline_lock(holder=...)`` so the scheduled
        DAGs skip during a DAG-triggered baseline.

        Comment-stripping is critical: the DAG currently has a
        comment block that literally includes the string
        ``acquire_baseline_lock()`` while explaining what was
        de-scoped. We must check ONLY live code, not prose."""
        # Scope: ONLY the edgeguard_baseline DAG body.
        baseline_idx = dag_source.find('DAG(\n    "edgeguard_baseline"')
        if baseline_idx < 0:
            baseline_idx = dag_source.find('DAG("edgeguard_baseline"')
        assert baseline_idx > 0, "edgeguard_baseline DAG declaration not found"
        tail = dag_source[baseline_idx:]
        # Strip comment lines so the de-scope note doesn't satisfy the
        # check. The code must have an ACTIVE call to acquire_baseline_lock().
        code_only = "\n".join(line for line in tail.splitlines() if not line.lstrip().startswith("#"))
        assert "acquire_baseline_lock(holder=" in code_only, (
            "Issue #57 fix: the baseline DAG must have a task calling "
            "acquire_baseline_lock(holder=...) so incremental DAGs skip correctly "
            "during a DAG-triggered 730-day baseline. Comment-only "
            "mentions don't count — need an actual call."
        )
        assert "release_baseline_lock(holder=" in code_only, "the DAG must also release the lock (ALL_DONE task)"


# ---------------------------------------------------------------------------
# 4. Documentation cross-reference
# ---------------------------------------------------------------------------


class TestDocumentationCrossReference:
    """Meta-test: the operator-facing docs must mention how to safely
    run a 730-day baseline given the known gaps. If the docs drift,
    operators won't know whether to use CLI or pre-pause DAGs."""

    def test_flow_audit_index_lists_tier1_findings(self) -> None:
        """The flow-audit index must call out the incremental-DAG
        parallel-tier-1 gap so operators see it alongside the other
        baseline risks."""
        index_path = REPO_ROOT / "docs" / "flow_audits" / "README.md"
        if not index_path.exists():
            pytest.skip("flow audit index not yet present; will land with PR-K")
        content = index_path.read_text()
        # It should mention the lock-missing issue (§1-1) by either Issue
        # number or by the finding ID.
        assert "#57" in content or "§1-1" in content, (
            "flow audit index should reference Issue #57 or finding §1-1 so operators see the baseline-lock gap"
        )
