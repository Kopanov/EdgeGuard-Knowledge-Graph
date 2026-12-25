"""
Regression tests for PR-F6 — parent-DAG liveness check (Issue #65).

Background
----------

Bravo's 2026-04-19 / 2026-04-20 baseline investigation surfaced the
**deepest production-readiness gap** uncovered to date: a failed
``edgeguard_baseline`` DAG run kept its ``collect_nvd`` Python
subprocess alive for 12+ hours after Airflow marked the run failed.
The orphan eventually pushed 78,313 attributes to MISP **after** the
next manual run's ``baseline_clean`` had wiped MISP. This was the
root cause of Event 19 + the 72,479-CVE duplication.

PR-F6 closes the gap with a **collector-side liveness check**: the
collector polls the Airflow REST API between MISP push batches and
exits cleanly if its parent ``dag_run`` is no longer in a runnable
state. Fail-OPEN on probe errors so transient API blips don't
false-kill in-flight collectors.

What these tests pin
--------------------

  - ``_probe_dag_run_state`` returns the raw state string on success,
    None on any probe failure (fail-OPEN — caller treats None as alive)
  - ``make_liveness_callback`` returns None when disabled by env flag
    OR when dag_id/run_id are empty (degrades gracefully)
  - The returned callback raises ``AbortedByDagFailureException`` when
    the parent is dead
  - The callback is rate-limited (throttle window) so high-frequency
    batch pushes don't hammer the Airflow API
  - A baseline collector whose DAG run ended stops before its next batch,
    also while the writer waits for a failing MISP
"""

from __future__ import annotations

import importlib
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "dags"))

from misp_fakes import FakeMisp  # noqa: E402
from stub_cleanup import dag_module_import  # noqa: E402

# ---------------------------------------------------------------------------
# make_liveness_callback — the closure factory
# ---------------------------------------------------------------------------
# (The previous TestIsDagRunAlive class was deleted in the Bugbot LOW fix
# — ``is_dag_run_alive`` had no production callers after the single-probe
# refactor and was removed per YAGNI. The probe-result matrix is now
# tested via ``TestBugbotLOWRegressions::test_probe_dag_run_state_*``.)


class TestMakeLivenessCallback:
    def test_returns_none_when_disabled_by_env(self, monkeypatch):
        """The master switch ``EDGEGUARD_PARENT_DAG_LIVENESS_CHECK=false``
        must completely disable the callback (returns None). Used for
        offline tests + direct CLI runs that bypass Airflow."""
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "false")
        assert make_liveness_callback("dag_x", "run_y") is None

    def test_returns_none_when_dag_id_or_run_id_empty(self, monkeypatch):
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        assert make_liveness_callback("", "run_y") is None
        assert make_liveness_callback("dag_x", "") is None

    def test_returns_callable_when_enabled(self, monkeypatch):
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        cb = make_liveness_callback("dag_x", "run_y")
        assert cb is not None
        assert callable(cb)

    def test_default_enabled_when_env_unset(self, monkeypatch):
        """Safe default: ON. If you forget to set the env var, you get
        protected anyway. Operators must explicitly disable."""
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.delenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", raising=False)
        assert make_liveness_callback("dag_x", "run_y") is not None

    def test_callback_is_noop_when_parent_alive(self, monkeypatch):
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        # Throttle 0 so the probe fires on first call
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=0)
        with patch("airflow_client._get", return_value={"state": "running"}):
            cb()  # must not raise

    def test_callback_raises_when_parent_dead(self, monkeypatch, caplog):
        """The whole point: when the parent DAG is dead, the callback
        raises ``AbortedByDagFailureException`` so the caller exits
        cleanly between batches."""
        from parent_dag_liveness import AbortedByDagFailureException, make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=0)

        with (
            patch("airflow_client._get", return_value={"state": "failed"}),
            caplog.at_level(logging.WARNING),
        ):
            with pytest.raises(AbortedByDagFailureException) as excinfo:
                cb()

        assert excinfo.value.dag_id == "dag_x"
        assert excinfo.value.run_id == "run_y"
        assert excinfo.value.state == "failed"
        # Operator-facing log line MUST carry the grep marker
        msg = " ".join(r.message for r in caplog.records if r.levelno >= logging.WARNING)
        assert "[PARENT_DAG_DEAD]" in msg
        assert "dag_x" in msg and "run_y" in msg

    def test_callback_throttles_actual_api_calls(self, monkeypatch):
        """The callback is called every batch (every ~5s), but the
        actual API probe must respect the throttle interval. Pin this
        contract — without it, a fast collector would generate
        thousands of API calls per hour."""
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        # 60-second throttle
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=60)

        call_count = {"n": 0}

        def fake_get(*args, **kwargs):
            call_count["n"] += 1
            return {"state": "running"}

        with patch("airflow_client._get", side_effect=fake_get):
            # Fire the callback 100 times in quick succession
            for _ in range(100):
                cb()

        # First call probes; subsequent calls within the 60s window do not.
        assert call_count["n"] == 1, f"expected 1 actual probe in the throttle window; got {call_count['n']}"

    def test_callback_re_probes_after_throttle_expires(self, monkeypatch):
        """After the throttle interval elapses, the next callback call
        triggers a fresh probe. Use throttle_sec=0 + monotonic mock to
        simulate elapsed time deterministically."""
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=0)

        call_count = {"n": 0}

        def fake_get(*args, **kwargs):
            call_count["n"] += 1
            return {"state": "running"}

        with patch("airflow_client._get", side_effect=fake_get):
            cb()
            cb()
            cb()

        # throttle=0 means every call probes
        assert call_count["n"] == 3


# ---------------------------------------------------------------------------
# AbortedByDagFailureException — message structure
# ---------------------------------------------------------------------------


class TestExceptionMessage:
    def test_exception_carries_diagnostic_fields(self):
        from parent_dag_liveness import AbortedByDagFailureException

        exc = AbortedByDagFailureException("d", "r", "failed")
        assert exc.dag_id == "d"
        assert exc.run_id == "r"
        assert exc.state == "failed"
        # Operator-facing message must reference the design doc so
        # an operator who hits this in a log can find the rationale
        assert "AIRFLOW_DAG_DESIGN.md" in str(exc)
        assert "PR-F6" in str(exc)


# ---------------------------------------------------------------------------
# Bugbot LOW fixes (commit 2159292) — pin the regressions so they don't
# come back: (a) first probe must fire on freshly-booted hosts, (b) the
# callback must NOT make a redundant second API call on parent-death.
# ---------------------------------------------------------------------------


class TestBugbotLOWRegressions:
    """Pin the three Bugbot LOW findings on PR-F6 commit 2159292:
    1. First probe skipped on hosts where time.monotonic() < throttle
       (boot-time bug — initialize last_probe_at to -inf, not 0.0).
    2. Silent ``except Exception: pass`` — eliminated by single-probe
       refactor (no second API call → no second except block to mishandle).
    3. Redundant API re-fetch on death — eliminated by single-probe
       refactor; ``_probe_dag_run_state`` returns state once.
    """

    def test_first_probe_fires_on_freshly_booted_host(self, monkeypatch):
        """``last_probe_at`` initializer MUST be -inf (or equivalent),
        not 0.0. On Linux ``time.monotonic()`` returns seconds-since-boot;
        with init=0.0 and a 60s throttle, the first probe was skipped
        for the first 60s of system uptime — leaving the safeguard
        inactive on early boot."""
        from parent_dag_liveness import make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        # Big throttle so a buggy 0.0 initializer would skip the first probe
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=10_000)

        call_count = {"n": 0}

        def fake_get(*args, **kwargs):
            call_count["n"] += 1
            return {"state": "running"}

        with patch("airflow_client._get", side_effect=fake_get):
            cb()  # MUST probe on first call regardless of system uptime

        assert call_count["n"] == 1, (
            "first callback invocation must always probe (Bugbot LOW: "
            "init=0.0 + monotonic-since-boot caused first-N-seconds skip)"
        )

    def test_no_redundant_api_call_on_parent_death(self, monkeypatch):
        """The pre-fix design called Airflow twice on death: once via
        ``is_dag_run_alive`` for the bool, then again from the callback
        to fetch the state for the exception message. The refactor uses
        a single ``_probe_dag_run_state`` call. Pin one-call-per-death."""
        from parent_dag_liveness import AbortedByDagFailureException, make_liveness_callback

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
        cb = make_liveness_callback("dag_x", "run_y", throttle_sec=0)

        call_count = {"n": 0}

        def fake_get(*args, **kwargs):
            call_count["n"] += 1
            return {"state": "failed"}

        with patch("airflow_client._get", side_effect=fake_get):
            with pytest.raises(AbortedByDagFailureException) as excinfo:
                cb()

        # CRITICAL: exactly ONE API call per probe-and-die, not two.
        # Doubling the API load on every death detection — and the
        # TOCTOU gap that came with it — was the third Bugbot LOW.
        assert call_count["n"] == 1, f"callback must make exactly ONE API call per probe-and-die; got {call_count['n']}"
        # Exception's observed state matches the single-probe result
        assert excinfo.value.state == "failed"

    def test_probe_dag_run_state_returns_state_string(self, monkeypatch):
        """``_probe_dag_run_state`` is the new single-probe primitive.
        Returns the raw state string on success, None on any failure."""
        from parent_dag_liveness import _probe_dag_run_state

        with patch("airflow_client._get", return_value={"state": "failed"}):
            assert _probe_dag_run_state("d", "r") == "failed"

        with patch("airflow_client._get", return_value={"state": "running"}):
            assert _probe_dag_run_state("d", "r") == "running"

    def test_probe_dag_run_state_returns_none_on_failure(self, monkeypatch):
        """Probe failure → None (callers MUST treat as fail-OPEN)."""
        from parent_dag_liveness import _probe_dag_run_state

        # Empty identifiers
        assert _probe_dag_run_state("", "r") is None
        assert _probe_dag_run_state("d", "") is None
        # API error envelope
        with patch("airflow_client._get", return_value={"error": "Cannot connect"}):
            assert _probe_dag_run_state("d", "r") is None
        # Unexpected exception
        with patch("airflow_client._get", side_effect=RuntimeError("boom")):
            assert _probe_dag_run_state("d", "r") is None
        # Non-dict response
        with patch("airflow_client._get", return_value="not-a-dict"):
            assert _probe_dag_run_state("d", "r") is None
        # Missing state field
        with patch("airflow_client._get", return_value={"other": "data"}):
            assert _probe_dag_run_state("d", "r") is None


# ---------------------------------------------------------------------------
# A baseline run that ended stops its collectors
# ---------------------------------------------------------------------------

RUN = {"dag_id": "edgeguard_baseline", "run_id": "manual__2026-12-25T08:00:00+00:00"}


def _items(n):
    return [
        {"indicator_type": "ipv4", "value": f"192.0.2.{i}", "tag": "urlhaus", "zone": ["global"]}
        for i in range(1, n + 1)
    ]


@pytest.fixture
def airflow_run(monkeypatch):
    """The state Airflow reports for ``RUN``; every request for another run is an error."""
    state = {"state": "running"}

    def get(path, *_args, **_kwargs):
        assert path == "/dags/edgeguard_baseline/dagRuns/manual__2026-12-25T08%3A00%3A00%2B00%3A00", path
        return dict(state)

    monkeypatch.setattr("airflow_client._get", get)
    monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", "true")
    monkeypatch.setenv("EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC", "0")  # ask before every batch
    return state


@pytest.fixture
def quick_push(monkeypatch, tmp_path):
    """No throttle pause; the sleeps are recorded instead of slept."""
    from collectors import misp_writer

    slept = []
    monkeypatch.setenv("EDGEGUARD_MISP_BATCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_LOCK_PATH", str(tmp_path / "event.lock"))
    for name in ("EDGEGUARD_MISP_BACKOFF_THRESHOLD", "EDGEGUARD_MISP_BACKOFF_COOLDOWN_SEC"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(misp_writer.time, "sleep", slept.append)
    return slept


class TestARunThatEndedStopsItsCollector:
    """Airflow does not end the process of a failed or cancelled run: without the check the collector writes to
    MISP for hours, also after the next run has wiped it."""

    @pytest.fixture
    def dag(self, monkeypatch):
        with dag_module_import():
            module = importlib.import_module("edgeguard_pipeline")
        monkeypatch.setattr(module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(module, "is_collector_enabled_by_allowlist", lambda _name: True)
        return module

    @pytest.mark.parametrize("ended", [True, False])
    def test_a_baseline_collector_stops_before_its_next_batch(self, dag, airflow_run, quick_push, monkeypatch, ended):
        """The collector ends as skipped, without the alert of a crash; while the run is alive it pushes everything."""
        import baseline_lock
        from collectors.collector_utils import make_status

        assert baseline_lock.acquire_baseline_lock(holder=RUN) is True
        alerts = []
        monkeypatch.setattr(dag, "send_slack_alert", lambda message, *_a, **_k: alerts.append(message))
        misp = FakeMisp()
        store = misp._add

        def add(event_id, attributes):
            if ended:
                airflow_run["state"] = "failed"  # another task fails the run while the first batch is written
            return store(event_id, attributes)

        misp._add = add

        class Collector:
            def __init__(self, misp_writer):
                self.writer = misp_writer
                self.writer.session, self.writer.url = misp, "https://misp.test"

            def collect(self, limit=None, push_to_misp=True, baseline=False, baseline_days=365):
                stored, failed = self.writer.push_items(_items(6), batch_size=2)
                return make_status("urlhaus", True, count=stored, failed=failed)

        context = {
            "dag": SimpleNamespace(dag_id=RUN["dag_id"]),
            "dag_run": SimpleNamespace(run_id=RUN["run_id"], dag_id=RUN["dag_id"], conf={}),
        }
        result = dag.run_baseline_collector("urlhaus", Collector, context=context)

        every = [item["value"] for item in _items(6)]
        assert misp.added_values() == (every[:2] if ended else every)
        assert result.get("skip_reason_class") == ("parent_dag_aborted" if ended else None)
        assert result["success"] is True, "a failed task would block the tasks after it for no fault of its own"
        assert alerts == [], "a clean stop is no crash of the collector"

    def test_the_wait_for_a_failing_misp_ends_with_the_run(self, airflow_run, quick_push):
        """After three failed batches the writer waits five minutes; it asks for the run every 30 seconds."""
        from collectors.misp_writer import MispTransientError, MISPWriter
        from parent_dag_liveness import AbortedByDagFailureException, make_liveness_callback

        misp = FakeMisp()
        writer = MISPWriter(
            url="https://misp.test",
            api_key="test",
            verify_ssl=True,
            liveness_callback=make_liveness_callback(RUN["dag_id"], RUN["run_id"]),
        )
        writer.session = misp
        sent = []

        def fail(event_id, batch):
            sent.append(batch)
            misp.event_lookup_status = 500  # MISP answers nothing any more, the light request of the wait included
            if len(sent) == 3:
                airflow_run["state"] = "failed"
            raise MispTransientError("HTTP 500")

        writer._push_batch = fail
        with pytest.raises(AbortedByDagFailureException):
            writer.push_items(_items(5), batch_size=1)
        assert len(sent) == 3
        assert quick_push == [30.0], "one step of the wait, not the whole five minutes"


class TestMISPWriterCallbackIntegration:
    def test_push_items_uses_defensive_getattr_for_callback(self):
        """Pin the defensive ``getattr`` (not ``self.``) access pattern.

        ``tests/test_incremental_dedup.py`` constructs MISPWriter via
        ``MISPWriter.__new__(MISPWriter)`` to bypass __init__ for
        test-isolation. Without ``getattr``'s default-None fallback,
        push_items crashes with AttributeError on those instances.
        This test pins that we don't quietly regress to
        ``self.liveness_callback`` and re-break the legacy pattern.
        """
        src = (ROOT / "src/collectors/misp_writer.py").read_text()
        idx = src.find("def push_items(")
        assert idx > 0
        end = src.find("\n    def ", idx + 1)
        body = src[idx:end]
        assert 'getattr(self, "liveness_callback"' in body, (
            "push_items must use ``getattr(self, 'liveness_callback', None)`` so "
            "instances created via ``MISPWriter.__new__`` (test-isolation "
            "pattern in test_incremental_dedup.py) don't crash on missing attribute"
        )


class TestDagWiring:
    def test_run_baseline_collector_handles_missing_module_gracefully(self):
        """If parent_dag_liveness is missing (e.g., partial deploy),
        run_baseline_collector must NOT crash — degrade to legacy
        behavior with a WARNING log."""
        src = (ROOT / "dags/edgeguard_pipeline.py").read_text()
        idx = src.find("def run_baseline_collector(")
        assert idx > 0
        end = src.find("\ndef ", idx + 1)
        body = src[idx:end]
        assert "ImportError" in body, (
            "run_baseline_collector must catch ImportError so a missing "
            "parent_dag_liveness module doesn't crash the DAG"
        )


# ---------------------------------------------------------------------------
# Env-flag plumbing
# ---------------------------------------------------------------------------


class TestEnvFlags:
    @pytest.mark.parametrize("val", ["true", "1", "yes", "on", "TRUE", "True"])
    def test_enabled_truthy_values(self, monkeypatch, val):
        from parent_dag_liveness import _is_enabled

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", val)
        assert _is_enabled() is True

    @pytest.mark.parametrize("val", ["false", "0", "no", "off", "FALSE"])
    def test_enabled_falsy_values(self, monkeypatch, val):
        from parent_dag_liveness import _is_enabled

        monkeypatch.setenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", val)
        assert _is_enabled() is False

    def test_enabled_default_is_true(self, monkeypatch):
        """Safe default — operators must opt OUT, not opt IN."""
        from parent_dag_liveness import _is_enabled

        monkeypatch.delenv("EDGEGUARD_PARENT_DAG_LIVENESS_CHECK", raising=False)
        assert _is_enabled() is True

    def test_throttle_default_is_60(self, monkeypatch):
        from parent_dag_liveness import _throttle_seconds

        monkeypatch.delenv("EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC", raising=False)
        assert _throttle_seconds() == 60.0

    def test_throttle_respects_env(self, monkeypatch):
        from parent_dag_liveness import _throttle_seconds

        monkeypatch.setenv("EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC", "30")
        assert _throttle_seconds() == 30.0

    def test_throttle_falls_back_on_invalid(self, monkeypatch):
        from parent_dag_liveness import _throttle_seconds

        monkeypatch.setenv("EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC", "not-a-number")
        assert _throttle_seconds() == 60.0

    def test_throttle_negative_falls_back(self, monkeypatch):
        from parent_dag_liveness import _throttle_seconds

        monkeypatch.setenv("EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC", "-5")
        assert _throttle_seconds() == 60.0


# ---------------------------------------------------------------------------
# Documentation traceability
# ---------------------------------------------------------------------------


class TestDocsExist:
    def test_env_example_documents_both_flags(self):
        content = (ROOT / ".env.example").read_text()
        assert "EDGEGUARD_PARENT_DAG_LIVENESS_CHECK" in content
        assert "EDGEGUARD_LIVENESS_CHECK_INTERVAL_SEC" in content
        # Operator-facing rationale must name the check and the incident it guards against
        assert "Parent-DAG liveness check" in content
        assert "Event 19" in content or "orphan" in content.lower()

    def test_design_doc_documents_the_liveness_check(self):
        content = (ROOT / "docs/AIRFLOW_DAG_DESIGN.md").read_text()
        assert "### Parent-DAG liveness check" in content, (
            "AIRFLOW_DAG_DESIGN.md must document the parent-DAG liveness "
            "check so operators see WHY collectors may exit early on a "
            "sibling-task failure"
        )
        section = content.split("### Parent-DAG liveness check", 1)[1].split("\n### ", 1)[0]
        assert "**Why it is needed:**" in section and "PARENT_DAG_DEAD" in section
