"""A comment of the baseline DAG that must not come back.

The order of the collectors and their trigger rules are checked on the loaded DAG, in
``test_dag_non_blocking_collectors.py``.
"""

from __future__ import annotations

from pathlib import Path

DAG_PATH = Path(__file__).resolve().parent.parent / "dags" / "edgeguard_pipeline.py"


class TestAllDoneTriggerRulePreserved:
    def test_no_overclaiming_fast_failure_signal_in_comments(self):
        """The DAG file once said that the chain ends early when CISA or MITRE fails. It does not: every collector
        of the chain runs, whatever became of the one before it."""
        assert "before sinking ~3-5 hours" not in DAG_PATH.read_text()
