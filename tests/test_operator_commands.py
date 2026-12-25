"""What the ``edgeguard`` commands answer the operator who acts on them: the typed confirmations, the dry run, and
the exit codes and lines of ``doctor``, ``preflight``, ``validate`` and ``clear all``.

Every test starts the command by its command line. MISP, Neo4j, Airflow and the trigger of the baseline DAG are
stand-ins that record what reaches them, so a command that goes on without its confirmation shows up as a recorded
call and never as a wipe.
"""

from __future__ import annotations

import builtins
import os
import subprocess
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import List
from unittest.mock import MagicMock

import neo4j
import pytest

import airflow_client
import baseline_checkpoint
import baseline_clean
import edgeguard
import health_check
import misp_health
import neo4j_client
import resilience
import source_key_check
import version_compatibility
from misp_health import MISPHealthCheckResult

RUN = {
    "dag_id": "edgeguard_daily",
    "dag_run_id": "manual__2026-12-25T08:00:00+00:00",
    "state": "running",
    "start_date": "2026-12-25T08:00:05+00:00",
}
AIRFLOW_HEALTHY = {name: {"status": "healthy"} for name in ("metadatabase", "scheduler", "triggerer", "dag_processor")}


_STAND_IN_MODULES = (
    airflow_client,
    baseline_checkpoint,
    baseline_clean,
    health_check,
    misp_health,
    neo4j,
    neo4j_client,
    resilience,
    source_key_check,
    version_compatibility,
)


def _misp_answers(healthy: bool, issue: str = "") -> MISPHealthCheckResult:
    return MISPHealthCheckResult(
        healthy=healthy,
        status="healthy" if healthy else "unhealthy",
        checks={"api_connectivity": healthy, "database": healthy, "worker_status": healthy},
        details={"version": "2.5.17", "version_compatible": True, "issues": [issue] if issue else []},
        timestamp="2026-12-25T08:00:00+00:00",
        healthy_for_collection=healthy,
    )


class _Neo4j:
    """The ``Neo4jClient`` of the clear commands and of ``validate``. ``connects`` and ``clears`` are its answers."""

    connects = True
    clears = True
    done: List[str] = []

    def connect(self) -> bool:
        return self.connects

    def clear_all(self) -> bool:
        self.done.append("neo4j wiped")
        return self.clears

    def run(self, *_a, **_kw) -> list:
        return []

    def close(self) -> None:
        pass


def _raises(exc: Exception):
    def fail(*_a, **_kw):
        raise exc

    return fail


@pytest.fixture(autouse=True)
def done(monkeypatch) -> List[str]:
    """What the commands changed, in order. Everything they read answers well: MISP, Neo4j with APOC, a healthy
    Airflow with one running DAG run, stores with data and a recent backup. Any other command fails the test."""
    edgeguard._ensure_runtime_imports()
    changed: List[str] = []
    monkeypatch.setattr(subprocess, "run", _raises(AssertionError("a command left the test")))
    for module in _STAND_IN_MODULES:  # the commands import them when they run: they must get the patched ones
        monkeypatch.setitem(sys.modules, module.__name__, module)

    # what the commands change
    monkeypatch.setattr(_Neo4j, "done", changed)
    monkeypatch.setattr(neo4j_client, "Neo4jClient", _Neo4j)
    monkeypatch.setattr(
        baseline_clean,
        "clear_misp_edgeguard_events",
        lambda *a, **kw: changed.append("misp wiped") or baseline_clean.MispEventClear(max_rounds=1),
    )
    monkeypatch.setattr(baseline_checkpoint, "clear_checkpoint", lambda *a, **kw: changed.append("checkpoints wiped"))
    monkeypatch.setattr(
        edgeguard,
        "_trigger_baseline_dag",
        lambda conf: changed.append("baseline triggered") or (0, "manual__2026-12-25T09:00:00+00:00"),
    )
    monkeypatch.setattr(airflow_client, "airflow_health", lambda *a, **kw: dict(AIRFLOW_HEALTHY))
    monkeypatch.setattr(airflow_client, "get_registered_dags", lambda: [{"dag_id": "edgeguard_daily"}])
    monkeypatch.setattr(airflow_client, "list_all_active_dag_runs", lambda dag_ids=None: [dict(RUN)])
    monkeypatch.setattr(
        airflow_client,
        "patch_dag_run_state",
        lambda dag_id, run_id, state: changed.append(f"{run_id} set to {state}") or {"state": state},
    )

    # what they read
    monkeypatch.setattr(edgeguard, "_baseline_trigger_gate", lambda **kw: None)
    monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", datetime.now(timezone.utc).isoformat())
    monkeypatch.setattr(
        baseline_clean,
        "probe_baseline_state",
        lambda *a, **kw: baseline_clean.BaselineState(
            neo4j_count=350_000, neo4j_ok=True, misp_count=8_000, misp_ok=True, checkpoint_count=7, checkpoint_ok=True
        ),
    )
    for name, value in (
        ("NEO4J_URI", "bolt://neo4j.example.com:7687"),
        ("NEO4J_USER", "neo4j"),
        ("NEO4J_PASSWORD", "test-password"),
        ("MISP_URL", "https://misp.example.com"),
        ("MISP_API_KEY", "test-key-12345678901234567890"),
        ("SSL_VERIFY", True),
    ):
        monkeypatch.setattr(edgeguard, name, value, raising=False)
    for name in ("NATS_URL", "EDGEGUARD_SSL_VERIFY", "SSL_VERIFY", "EDGEGUARD_BASELINE_REQUIRED_SOURCES"):
        monkeypatch.delenv(name, raising=False)
    _misp(monkeypatch, lambda: _misp_answers(healthy=True))
    monkeypatch.setattr(neo4j.GraphDatabase, "driver", lambda *a, **kw: MagicMock())
    monkeypatch.setattr(health_check, "health_check_neo4j", lambda: {"healthy": True, "apoc_available": True})
    monkeypatch.setattr(source_key_check, "check_source_keys", lambda sources=None: [])
    monkeypatch.setattr(version_compatibility, "compare_pinned_vs_running", lambda **kw: [])
    monkeypatch.setattr(resilience, "_circuit_breakers", {})
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_bavail=100 * 2**18, f_frsize=4096))  # 100 GB
    monkeypatch.setattr(edgeguard, "check_last_sync", lambda: (True, "Last sync: today"))
    monkeypatch.setattr(edgeguard, "load_sources", lambda: {})
    return changed


def _misp(monkeypatch, check_health) -> None:
    """``MISPHealthCheck`` with this answer, for ``doctor`` (a name of the module) and ``preflight`` (an import)."""
    for module in (edgeguard, misp_health):
        monkeypatch.setattr(
            module, "MISPHealthCheck", lambda **kw: SimpleNamespace(check_health=check_health), raising=False
        )


@pytest.fixture
def run(monkeypatch, capsys):
    """Start ``edgeguard <words>``; ``answer`` is what the operator types (None: a closed stdin). Returns the exit
    code and the output."""

    def _run(*words: str, answer=AssertionError("the command asked a question")):
        def typed(prompt=""):
            if isinstance(answer, Exception):
                raise answer
            if answer is None:
                raise EOFError
            return answer

        monkeypatch.setattr(builtins, "input", typed)
        monkeypatch.setattr(sys, "argv", ["edgeguard", *words])
        code = edgeguard.main()
        return code, capsys.readouterr().out

    return _run


def _line(out: str, text: str) -> str:
    lines = [line for line in out.splitlines() if text in line]
    assert lines, f"no output line contains {text!r}:\n{out}"
    return lines[0]


# ---------------------------------------------------------------------------
# Confirmations and the dry run
# ---------------------------------------------------------------------------

_KILLED = f"{RUN['dag_run_id']} set to failed"


@pytest.mark.parametrize(
    "words, right, refused, wrong, changes",
    [
        (
            ["fresh-baseline"],
            "FRESH-BASELINE",
            1,
            ["", "y", "yes", "fresh-baseline", "FRESH-BASELINE!", "BASELINE", None],
            ["baseline triggered"],
        ),
        (["clear", "neo4j"], "DELETE", 0, ["", "y", "yes", "delete", "DELETE!"], ["neo4j wiped"]),
        (["clear", "misp"], "DELETE", 0, ["", "y", "yes", "delete", "DELETE!"], ["misp wiped"]),
        (
            ["clear", "all"],
            "DELETE",
            0,
            ["", "y", "yes", "delete", "DELETE!"],
            ["neo4j wiped", "misp wiped", "checkpoints wiped"],
        ),
        (["dag", "kill"], "y", 0, ["", "n", "no", "kill"], [_KILLED]),
    ],
    ids=["fresh-baseline", "clear-neo4j", "clear-misp", "clear-all", "dag-kill"],
)
def test_only_the_typed_confirmation_goes_on(run, done, words, right, refused, wrong, changes):
    """A slip at the prompt changes nothing: another key, another word or the word in small letters is a no."""
    for answer in wrong:
        code, out = run(*words, answer=answer)
        assert done == [], f"the answer {answer!r} went on"
        assert code == refused and "Aborted" in out
    code, out = run(*words, answer=right)
    assert (code, done) == (0, changes), out


def test_dag_kill_dry_run_changes_no_run(run, done):
    """``--dry-run`` lists the runs it would stop and stops none, also with ``--force``."""
    code, out = run("dag", "kill", "--dry-run", "--force")
    assert done == []
    assert code == 0 and RUN["dag_id"] in out and "Dry run" in out


@pytest.mark.parametrize("answers", [{"connects": False}, {"clears": False}], ids=["no-connection", "clear-fails"])
def test_clear_all_reports_a_neo4j_that_was_not_cleared(run, monkeypatch, answers):
    """A graph that kept its nodes is no full reset: exit code 1, and Neo4j is named."""
    for name, value in answers.items():
        monkeypatch.setattr(_Neo4j, name, value)
    code, out = run("clear", "all", "--force")
    assert code == 1
    assert "Partial reset — not cleared: Neo4j;" in out and "Full reset complete" not in out


# ---------------------------------------------------------------------------
# Exit codes of the checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "down, line",
    [
        (None, "EdgeGuard is healthy"),
        ("misp", "MISP unreachable: Cannot reach MISP"),
        ("neo4j", "Neo4j error: Couldn't connect"),
        ("disk", "Low disk space: 0.0GB free"),
    ],
)
def test_doctor_fails_when_a_store_is_down(run, monkeypatch, down, line):
    """Scripts and operators go by the exit code: it is 0 only when MISP and Neo4j answer and the disk has room."""
    if down == "misp":
        _misp(monkeypatch, lambda: _misp_answers(healthy=False, issue="Cannot reach MISP"))
    elif down == "neo4j":
        unavailable = neo4j.exceptions.ServiceUnavailable("Couldn't connect to neo4j.example.com:7687")
        monkeypatch.setattr(neo4j.GraphDatabase, "driver", _raises(unavailable))
    elif down == "disk":
        monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_bavail=1, f_frsize=4096))
    code, out = run("doctor")
    assert _line(out, line)
    assert code == (0 if down is None else 1)
    assert ("EdgeGuard is healthy" in out) is (down is None)


_APOC_MISSING = {
    "healthy": False,
    "error": "Neo4j APOC plugin is missing or not allowed. EdgeGuard requires APOC",
    "apoc_available": False,
}


def _unset(name):
    return lambda mp: mp.setattr(edgeguard, name, "")


def _neo4j_health(answer):
    if isinstance(answer, Exception):
        return lambda mp: mp.setattr(health_check, "health_check_neo4j", _raises(answer))
    return lambda mp: mp.setattr(health_check, "health_check_neo4j", lambda: answer)


def _open_breaker(mp):
    breaker = resilience.CircuitBreaker("misp")
    breaker._state = resilience.CircuitState.OPEN
    mp.setattr(resilience, "_circuit_breakers", {"misp": breaker})


@pytest.mark.parametrize(
    "break_it, line",
    [
        (_unset("NEO4J_PASSWORD"), "NEO4J_PASSWORD: NOT SET"),
        (_unset("MISP_API_KEY"), "MISP_API_KEY: NOT SET"),
        (_unset("MISP_URL"), "MISP_URL: NOT SET"),
        (_neo4j_health({"healthy": False, "error": "Failed to connect to Neo4j"}), "Neo4j: Failed to connect"),
        (_neo4j_health(RuntimeError("probe broke")), "Neo4j: probe broke"),
        (_neo4j_health(_APOC_MISSING), "APOC plugin is missing"),
        (_neo4j_health({"healthy": True, "apoc_available": False}), "APOC plugin: NOT available"),
        (lambda mp: _misp(mp, lambda: _misp_answers(healthy=False, issue="Cannot reach MISP")), "MISP: unhealthy"),
        (lambda mp: _misp(mp, _raises(RuntimeError("probe broke"))), "MISP: probe broke"),
        (lambda mp: mp.setattr(os, "statvfs", lambda path: SimpleNamespace(f_bavail=1, f_frsize=4096)), "Disk: 0.0 GB"),
        (_open_breaker, "OPEN circuit breakers: misp"),
    ],
    ids=[
        "no-neo4j-password",
        "no-misp-key",
        "no-misp-url",
        "neo4j-down",
        "neo4j-check-fails",
        "no-apoc",
        "apoc-not-reported",
        "misp-unhealthy",
        "misp-check-fails",
        "disk-full",
        "breaker-open",
    ],
)
def test_preflight_is_not_ready_when_one_requirement_is_missing(run, monkeypatch, break_it, line):
    """A baseline starts on this answer: each missing requirement alone gives one error, its line and exit code 1."""
    break_it(monkeypatch)
    code, out = run("preflight")
    assert "✗" in _line(out, line)
    assert "NOT READY — 1 error(s)" in out
    assert code == 1


def test_preflight_is_ready_when_nothing_is_missing(run):
    """The healthy ``MISPHealthCheckResult`` is read as healthy, and exit code 0 is reachable."""
    code, out = run("preflight")
    assert code == 0, out
    assert "✓" in _line(out, "MISP: healthy") and "✓" in _line(out, "APOC plugin: available")
    assert "READY — 7/7 checks passed, 0 warning(s)" in out


@pytest.mark.parametrize("command", ["doctor", "validate"])
def test_a_version_that_drifted_from_its_pin_is_shown(run, monkeypatch, command):
    """The comparison's rows reach the operator with their status; a drift alone does not fail the command."""
    rows = [
        ("neo4j_server", "warn", "Neo4j server 2026.03.1 runs, 5.26 is pinned"),
        ("pymisp", "ok", "PyMISP 2.5.17 matches its pin"),
        ("airflow", "unknown", "Airflow version not found"),
    ]
    monkeypatch.setattr(version_compatibility, "compare_pinned_vs_running", lambda **kw: rows)
    code, out = run(command)
    assert "⚠" in _line(out, "Neo4j server 2026.03.1 runs, 5.26 is pinned")
    assert "✓" in _line(out, "PyMISP 2.5.17 matches its pin")
    assert "ℹ" in _line(out, "Airflow version not found")
    assert code == 0, out


def test_validate_fails_on_a_missing_field(run, monkeypatch):
    monkeypatch.setattr(edgeguard, "MISP_URL", "")
    code, out = run("validate")
    assert code == 1 and "✗" in _line(out, "Missing required fields: MISP_URL")
