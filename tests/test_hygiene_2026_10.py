"""Pins for the 2026-10 hygiene PR: nothing hidden, nothing stale.

* ``conftest.py`` has no ``collect_ignore`` — every ``tests/test_*.py`` is collected, so a test
  that fails is seen (three files were ignored for months; two were dead and deleted, one was
  repaired and un-ignored).
* The DAG imports ``TriggerRule`` from ``airflow.task.trigger_rule`` and the Airflow exceptions
  from ``airflow.sdk.exceptions`` (Airflow 3.3) with ``ImportError`` fallbacks to the old paths
  (2.x / 3.2) — no ``DeprecatedImportWarning`` on DAG parse.
* ``Dockerfile.airflow`` no longer carries the GitPython override: the base ships a fixed
  GitPython, so the line was a no-op.
* The DAG parse step of ``scripts/preflight_ci.sh`` loads every DAG without an import error (it called
  ``DagBag`` with an argument Airflow 3.3 removed, and nothing ran it).
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def test_no_test_file_is_hidden_from_collection():
    conftest = (_ROOT / "tests" / "conftest.py").read_text()
    assert "collect_ignore" not in conftest
    for dead in ("test_otx_collector.py", "test_enrichment.py"):
        assert not (_ROOT / "tests" / dead).exists(), f"{dead} was dead code behind collect_ignore"
    assert (_ROOT / "tests" / "test_resilmesh_schema.py").exists(), "the salvaged contract tests stay"


def test_dag_imports_trigger_rule_from_the_3_3_path_with_fallback():
    src = (_ROOT / "dags" / "edgeguard_pipeline.py").read_text()
    new = src.index("from airflow.task.trigger_rule import TriggerRule")
    old = src.index("from airflow.utils.trigger_rule import TriggerRule")
    assert new < old, "new path first, old path only in the ImportError fallback"
    assert "except ImportError" in src[new:old]


def test_dag_imports_exceptions_from_the_task_sdk_with_fallback():
    src = (_ROOT / "dags" / "edgeguard_pipeline.py").read_text()
    names = "AirflowException, AirflowFailException, AirflowSkipException"
    new = src.index(f"from airflow.sdk.exceptions import {names}")
    old = src.index(f"from airflow.exceptions import {names}")
    assert new < old and "except ImportError" in src[new:old]


def test_dockerfile_has_no_redundant_gitpython_override():
    df = (_ROOT / "Dockerfile.airflow").read_text()
    assert "GitPython" not in df
    assert "FROM apache/airflow:3.4.1-python3.12" in df


def test_the_preflight_loads_every_dag(tmp_path):
    """The step as the script runs it: a fresh ``AIRFLOW_HOME``, no database and no credentials in the environment."""
    script = (_ROOT / "scripts" / "preflight_ci.sh").read_text()
    step = "set -euo pipefail\n" + script[script.index('echo "== DagBag') :]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    (bin_dir / "python3").chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "HOME": str(tmp_path),
        "PYTHONPATH": str(_ROOT / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "AIRFLOW_HOME": str(tmp_path / "airflow"),
    }
    done = subprocess.run(["bash", "-c", step], cwd=_ROOT, env=env, capture_output=True, text=True, timeout=240)
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-3000:]
    loaded = ast.literal_eval(re.search(r"^DagBag OK: (\[.*\])$", done.stdout, re.M).group(1))
    assert {
        "edgeguard_baseline",
        "edgeguard_daily",
        "edgeguard_low_freq",
        "edgeguard_medium_freq",
        "edgeguard_neo4j_sync",
        "edgeguard_pipeline",
    } <= set(loaded)
