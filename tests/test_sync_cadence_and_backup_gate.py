"""2026-06 ops-hardening bundle — sync cadence + DAG backup gate + drift pins.

Pins the four fixes shipped together after the 2026-06-11 production-readiness
audit (multi-agent, adversarially challenged):

1. **Deterministic every-other-run sync skip.** ``edgeguard_neo4j_sync``'s
   cron (``0 3 */3 * *``) fires exactly 72h apart, but ``last_sync`` was
   stamped at sync COMPLETION — so at the next fire ``elapsed`` was always
   ``72h − sync_duration < 72h`` and the ShortCircuit skipped every other
   scheduled run. Effective cadence 144h against a fixed 96h (3d+1d overlap)
   incremental fetch window = ~48h of MISP events silently dropped per cycle.
   Fix: stamp the sync START time + subtract a tolerance
   (``EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN``, default 60) in
   ``should_run_neo4j_sync``, and derive the incremental ``since`` from the
   state file (minus ``EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS``, default 1 h,
   at least 60 s, at most 720 h; 2026-10, was 1 day) so coverage survives
   skips/pauses/outages.
   2026-10: the DAG ran every 72 h (a timedelta schedule) and the guard
   skipped a run only when the last sync started less than 24 h ago: the
   tolerance and the ``NEO4J_SYNC_INTERVAL`` Variable are no longer read.
   2026-11-28: the DAG runs daily at 03:00 UTC (``NEO4J_SYNC_SCHEDULE``) and
   the guard skips a run only when the last sync started at or after the
   latest 02:00 UTC daily collection (``sync_needed_since``); a stamp later
   than now is treated as an unreadable state file by the guard and the
   window. The tests pin the clock (``_utcnow``).

2. **Backup gate on the DAG wipe path.** The PR-F2 backup-timestamp gate ran
   only inside ``edgeguard fresh-baseline`` (CLI). A UI/API trigger with
   ``{"fresh_baseline": true}`` bypassed it entirely. Fix: shared
   ``baseline_clean.check_recent_backup_timestamp`` enforced by
   ``_enforce_dag_backup_gate`` inside ``_baseline_clean``, honoring
   ``backup_check_passed_cli`` (CLI already gated) and ``skip_backup_check``
   (audited bypass), with PR-F3 clean-install auto-skip parity.

3. **preflight_baseline.sh compose drift.** The script targeted a nonexistent
   ``airflow-worker`` service / ``edgeguard-airflow-worker`` container and
   probed a lock path (``/tmp/edgeguard/baseline_lock.sentinel``) that appears
   nowhere in the code — checks [5], [6], and [8] could never do their job.
   (PR-N35 fixed the prose in RUNBOOK.md but not the executable.)

4. **Slack alert flag.** ``EDGEGUARD_ENABLE_SLACK_ALERTS`` has been documented
   in .env.example since PR #35, but the DAG hardcoded
   ``ENABLE_SLACK_ALERTS = False`` and silently ignored it.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
import time as _time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from stub_cleanup import dag_module_import

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "dags"))

DAG_PATH = str(ROOT / "dags" / "edgeguard_pipeline.py")
PREFLIGHT_PATH = str(ROOT / "scripts" / "preflight_baseline.sh")
CLI_PATH = str(ROOT / "src" / "edgeguard.py")


def _read(path: str) -> str:
    with open(path) as fh:
        return fh.read()


def _load_dag_module():
    """Load the DAG file as an isolated module (same pattern as
    test_pr_f5_dag_conf_validation.py). Skips only where Airflow is not installed."""
    spec = importlib.util.spec_from_file_location("_dag_module_cadence_test", DAG_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def dag_module():
    return _load_dag_module()


class _StubVariable:
    """Airflow Variable stand-in: get() returns the caller's default."""

    @staticmethod
    def get(key, default=None):
        return default

    @staticmethod
    def set(key, value):
        return None


@pytest.fixture()
def isolated_state(tmp_path, monkeypatch, dag_module):
    """Fresh state dir + no baseline lock + stubbed Airflow Variable."""
    state_dir = tmp_path / "state"
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(state_dir))
    # Point the baseline-lock probe at a path that cannot exist so the
    # mutex short-circuit inside should_run_neo4j_sync never triggers.
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
    monkeypatch.setattr(dag_module, "Variable", _StubVariable)
    return state_dir


def _write_state(state_dir, last_sync: datetime, **more) -> str:
    state_dir.mkdir(mode=0o700, exist_ok=True)
    state_file = state_dir / "edgeguard_last_neo4j_sync.json"
    # 2026-11-28: with the report node marker a sync writes (a file without it makes the next run full).
    state_file.write_text(json.dumps({"last_sync": last_sync.isoformat(), "report_nodes": 3, **more}))
    return str(state_file)


# ---------------------------------------------------------------------------
# Fix 1a — should_run_neo4j_sync guard (the deterministic-skip regression; 2026-11-28: anchored to the daily
# collection, the sync runs daily at 03:00 UTC)
# ---------------------------------------------------------------------------

# A fixed day: no assertion depends on the hour the suite runs at (the guard reads the clock through ``_utcnow``).
_DAY = datetime(2026, 11, 20, tzinfo=timezone.utc)


def _at(day: int, hour: int, minute: int = 0, second: int = 0) -> datetime:
    return _DAY + timedelta(days=day, hours=hour, minutes=minute, seconds=second)


@pytest.fixture()
def clock(dag_module, monkeypatch):
    """The DAG's wall clock pinned (``_utcnow``); set ``clock.now``. Starts at 03:00 UTC of the fixed day."""
    state = SimpleNamespace(now=_at(0, 3))
    monkeypatch.setattr(dag_module, "_utcnow", lambda: state.now)
    return state


class TestLastDailyCollectionDue:
    def test_the_latest_02_00_utc_at_or_before_now(self, dag_module):
        due = dag_module.last_daily_collection_due
        assert due(_at(0, 2)) == _at(0, 2), "at 02:00:00 the collection of that day is due"
        assert due(_at(0, 1, 59, 59)) == _at(-1, 2), "before 02:00 it is the day before's"
        assert due(_at(0, 23, 59, 59)) == _at(0, 2)
        assert due(_at(0, 3)) == _at(0, 2)

    def test_a_time_in_another_zone_is_read_in_utc(self, dag_module):
        sofia = timezone(timedelta(hours=2))
        # 03:30 in UTC+2 is 01:30 UTC: the collection due is the day before's.
        assert dag_module.last_daily_collection_due(datetime(2026, 11, 20, 3, 30, tzinfo=sofia)) == _at(-1, 2)

    def test_the_rule(self, dag_module):
        needed = dag_module.sync_needed_since
        assert needed(_at(0, 1, 59, 59), _at(0, 3)) is True
        assert needed(_at(0, 2), _at(0, 3)) is False


class TestShouldRunNeo4jSyncCadence:
    def test_the_regular_run_after_yesterdays_sync_syncs(self, dag_module, isolated_state, clock):
        """THE 2026-06 regression, daily: the previous sync started a minute after its run was due; the next run
        is due 24 h after that run and sees 23 h 59 min. It syncs."""
        _write_state(isolated_state, _at(-1, 3, 1))
        assert dag_module.should_run_neo4j_sync() is True

    def test_a_regular_run_after_a_sync_that_started_on_its_third_attempt_syncs(
        self, dag_module, isolated_state, clock
    ):
        """The previous sync may start 16 h 42 min after its run was due (32 min of check_sync_needed /
        neo4j_health_check attempts, two failed 8 h attempts and two retry delays): 19:42 UTC. A 24 h time guard
        measured from that start would skip the next 03:00 UTC run; the collection of 02:00 came after it."""
        _write_state(isolated_state, _at(-1, 19, 42))
        assert dag_module.should_run_neo4j_sync() is True

    def test_the_boundary_is_the_daily_collection_due_time(self, dag_module, isolated_state, clock):
        _write_state(isolated_state, _at(0, 2))
        assert dag_module.should_run_neo4j_sync() is False, "a sync that started at 02:00:00 skips the 03:00 run"
        _write_state(isolated_state, _at(0, 1, 59, 59))
        assert dag_module.should_run_neo4j_sync() is True

    def test_before_02_00_the_due_time_is_the_day_before(self, dag_module, isolated_state, clock):
        clock.now = _at(0, 1, 30)
        _write_state(isolated_state, _at(-1, 2, 30))
        assert dag_module.should_run_neo4j_sync() is False
        _write_state(isolated_state, _at(-1, 1, 59))
        assert dag_module.should_run_neo4j_sync() is True

    def test_a_forced_sync_in_the_afternoon_does_not_skip_the_next_run(self, dag_module, isolated_state, clock):
        """The test instance on 11 Nov 2026: a forced sync started at 23:57 UTC the evening before, and the 24 h guard
        skipped the next scheduled run. The 02:00 UTC collection came after it, so the 03:00 UTC run syncs."""
        _write_state(isolated_state, _at(-1, 23, 57))
        assert dag_module.should_run_neo4j_sync() is True

    def test_a_sync_started_after_the_collection_was_due_skips_that_days_run(
        self, dag_module, isolated_state, clock, caplog
    ):
        """A forced sync at 02:30 UTC: the 03:00 UTC run skips with a line that names the next run, and the next day's
        run syncs."""
        _write_state(isolated_state, _at(0, 2, 30))
        with caplog.at_level(logging.INFO):
            assert dag_module.should_run_neo4j_sync() is False
        line = next(r.getMessage() for r in caplog.records if r.getMessage().startswith("Skipping Neo4j sync"))
        assert _at(0, 2, 30).isoformat() in line and _at(0, 2).isoformat() in line, line
        assert "records written after it started are read by the next 03:00 UTC run" in line, line
        clock.now = _at(1, 3)
        assert dag_module.should_run_neo4j_sync() is True

    def test_the_run_after_a_baseline(self, dag_module, isolated_state, clock):
        """The baseline's full sync started at 20:00 UTC; the DAGs are unpaused at 21:30 and the run due at 03:00 that
        day starts at once: skipped. The next 03:00 UTC run syncs. A full sync that started at 01:30 UTC, unpaused at
        05:00: the catch-up run syncs (the guard cannot see that the collectors were paused; accepted)."""
        _write_state(isolated_state, _at(0, 20))
        clock.now = _at(0, 21, 30)
        assert dag_module.should_run_neo4j_sync() is False
        clock.now = _at(1, 3)
        assert dag_module.should_run_neo4j_sync() is True
        _write_state(isolated_state, _at(0, 1, 30))
        clock.now = _at(0, 5)
        assert dag_module.should_run_neo4j_sync() is True

    def test_the_guard_reads_the_wall_clock_not_the_runs_date(self, dag_module, isolated_state, clock):
        """The run due at 03:00 UTC waited behind a long run and starts at 02:30 UTC the next day: the sync of the run
        before started at 03:05 UTC, before that day's collection, so it syncs whatever date the run carries."""
        _write_state(isolated_state, _at(0, 3, 5))
        clock.now = _at(1, 2, 30)
        due = _at(0, 3)
        context = {"logical_date": due, "data_interval_start": due, "data_interval_end": due}
        assert dag_module.should_run_neo4j_sync(**context) is True
        clock.now = _at(1, 1, 30)
        assert dag_module.should_run_neo4j_sync(**context) is False, "before the next collection was due it skips"

    def test_a_stamp_later_than_now_syncs_with_a_warning(self, dag_module, isolated_state, clock, caplog):
        """A clock that moved back: the 24 h guard skipped every run until the clock caught up. The stamp is treated
        as an unreadable state file: a warning, and the run syncs (its window falls back to the fixed window, see
        TestRunNeo4jSyncWindowAndStamp)."""
        _write_state(isolated_state, clock.now + timedelta(hours=2))
        with caplog.at_level(logging.WARNING):
            assert dag_module.should_run_neo4j_sync() is True
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert any(
            "is later than now" in r.getMessage() and "treated as unreadable" in r.getMessage() for r in warnings
        ), [r.getMessage() for r in warnings]
        caplog.clear()
        _write_state(isolated_state, clock.now)
        with caplog.at_level(logging.WARNING):
            assert dag_module.should_run_neo4j_sync() is False, "a stamp at now is no future stamp"
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]

    def test_the_former_settings_are_not_read(self, dag_module, isolated_state, monkeypatch, clock):
        """``NEO4J_SYNC_INTERVAL`` (Airflow Variable) and ``EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN`` set the
        former guard; the rule is now fixed (the alert thresholds are derived from it), and the 24 h guard is gone."""

        class _Interval(_StubVariable):
            @staticmethod
            def get(key, default=None):
                return "144" if key == "NEO4J_SYNC_INTERVAL" else default

        monkeypatch.setattr(dag_module, "Variable", _Interval)
        monkeypatch.setenv("EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN", "0")
        _write_state(isolated_state, _at(-1, 3, 1))
        assert dag_module.should_run_neo4j_sync() is True
        assert not hasattr(dag_module, "NEO4J_SYNC_MIN_GAP")

    def test_runs_when_no_state_file(self, dag_module, isolated_state, clock):
        assert dag_module.should_run_neo4j_sync() is True

    def test_runs_when_the_state_file_is_unreadable(self, dag_module, isolated_state, clock):
        isolated_state.mkdir(mode=0o700, exist_ok=True)
        (isolated_state / "edgeguard_last_neo4j_sync.json").write_text("{not json")
        assert dag_module.should_run_neo4j_sync() is True

    def test_runs_when_last_sync_is_not_a_time(self, dag_module, isolated_state, clock, caplog):
        """2026-11-28: a ``last_sync`` that is no string (a hand-edited or damaged file that is still JSON) counts as an
        unreadable state file: an error line, and the run syncs. It raised TypeError, which failed every attempt of
        every daily run (2026-11-29 review: no test wrote such a file)."""
        isolated_state.mkdir(mode=0o700, exist_ok=True)
        for value in (None, 1732838400, ["2026-11-20T03:00:00+00:00"]):
            (isolated_state / "edgeguard_last_neo4j_sync.json").write_text(json.dumps({"last_sync": value}))
            caplog.clear()
            with caplog.at_level(logging.ERROR):
                assert dag_module.should_run_neo4j_sync() is True, value
            assert any("last_sync is not a time" in r.getMessage() for r in caplog.records), value

    def test_the_first_sync_after_a_baseline_can_come_minutes_after_it_ends(
        self, dag_module, isolated_state, clock, monkeypatch
    ):
        """2026-11-29 review: the docs said the first daily sync can come an hour after the baseline ends. The
        baseline's full sync started at 01:59 UTC and its lock was released at 02:58 UTC (59 min from the full sync to
        the release on the test instance's 730-day baselines): while the lock is held the guard skips, and the 03:00
        UTC run, two minutes after the end, syncs. Nothing holds a sync back after the lock is released."""
        import baseline_lock

        monkeypatch.delenv("EDGEGUARD_BASELINE_LOCK_MAX_AGE_SEC", raising=False)
        _write_state(isolated_state, _at(0, 1, 59))
        assert baseline_lock.acquire_baseline_lock()
        try:
            clock.now = _at(0, 2, 30)
            assert dag_module.should_run_neo4j_sync() is False, "the lock is held"
        finally:
            baseline_lock.release_baseline_lock()
        baseline_end = _at(0, 2, 58)
        clock.now = _at(0, dag_module.NEO4J_SYNC_HOUR_UTC)
        assert dag_module.should_run_neo4j_sync() is True
        assert clock.now - baseline_end == timedelta(minutes=2)
        for path in ("README.md", "docs/RUNBOOK.md", "docs/BASELINE_LAUNCH_CHECKLIST.md"):
            flat = " ".join(_read(path).split("\n## History", 1)[0].split())
            assert "an hour after the baseline ends" not in flat, path
            assert "which can be minutes after the baseline ends" in flat, path


# ---------------------------------------------------------------------------
# Fix 1b — run_neo4j_sync stamps START time and derives `since` from state
# ---------------------------------------------------------------------------


class _FakeSync:
    """Captures what the task hands the sync: the run() arguments and the attributes set before it."""

    captured: dict = {}
    init_args: tuple | None = None

    def __init__(self, *args, **kwargs):
        self._last_sync_failure_reason = None
        _FakeSync.init_args = (args, kwargs)

    def run(self, incremental=True, since=None, sector=None):
        _FakeSync.captured = {
            "incremental": incremental,
            "since": since,
            "known_event_tags": getattr(self, "known_event_tags", None),
            "sync_state_file": getattr(self, "sync_state_file", None),
        }
        return True


class _ClockMovingSync(_FakeSync):
    """A sync of two hours by the DAG's clock (``_Clock``)."""

    def run(self, **kwargs):
        _Clock.current += timedelta(hours=2)
        return super().run(**kwargs)


class _Clock(datetime):
    """Stands in for ``datetime`` in the DAG module: ``now()`` is ``current``."""

    current: datetime

    @classmethod
    def now(cls, tz=None):
        return cls.current


@pytest.fixture()
def fake_sync_module(monkeypatch):
    fake = ModuleType("run_misp_to_neo4j")
    fake.MISPToNeo4jSync = _FakeSync
    monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", fake)
    _FakeSync.captured = {}
    return fake


class TestRunNeo4jSyncWindowAndStamp:
    def _run(self, dag_module, monkeypatch, task="run_neo4j_sync"):
        monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(dag_module, "record_neo4j_sync_duration", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "record_dag_run", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "METRICS_SERVER_AVAILABLE", False)
        getattr(dag_module, task)()

    def test_since_derived_from_state_file_with_overlap(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch
    ):
        last_sync = datetime.now(timezone.utc) - timedelta(hours=200)  # paused-DAG scenario
        _write_state(isolated_state, last_sync)

        self._run(dag_module, monkeypatch)

        captured = _FakeSync.captured
        assert captured["incremental"] is True
        assert captured["since"] is not None, (
            "run_neo4j_sync must derive `since` from the state file so the fetch "
            "window covers everything since the last successful sync — the fixed "
            "3d+1d window silently drops the excess after skips/pauses/outages"
        )
        assert captured["since"] == last_sync - timedelta(hours=1), "window must be last_sync − 1h default overlap"

    def test_overlap_env_override(self, dag_module, isolated_state, fake_sync_module, monkeypatch):
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", "6")

        self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(hours=6)

    @pytest.mark.parametrize("raw", ["abc", "-2", "nan", "inf"])
    def test_invalid_overlap_env_falls_back_to_default(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog, raw
    ):
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", raw)

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(hours=1)
        assert any(
            "Invalid EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS" in r.getMessage() and raw in r.getMessage()
            for r in caplog.records
        )

    @pytest.mark.parametrize("raw", ["", "   "])
    def test_empty_overlap_env_is_silent_default(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog, raw
    ):
        """Set but empty (a deployment outside docker-compose.yml, which itself sets ``1``)
        behaves like unset: the 1 h default, without an invalid-value warning on every run."""
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", raw)

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(hours=1)
        assert not any("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS" in r.getMessage() for r in caplog.records), (
            "an empty value must not emit a spurious invalid-value warning"
        )

    @pytest.mark.parametrize("raw", ["721", "2e7", "1e400"])
    def test_overlap_above_bound_warns_and_does_not_fail_the_run(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog, raw
    ):
        """A huge value (2e7 h) used to raise OverflowError on ``last_sync − overlap`` and
        fail every run; above 720 h it is invalid, logged and replaced by the default."""
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", raw)

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(hours=1)
        assert any(
            "Invalid EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS" in r.getMessage() and raw in r.getMessage()
            for r in caplog.records
        )

    def test_overlap_at_bound_is_used(self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog):
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", "720")

        with caplog.at_level(logging.INFO):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(hours=720)
        # The log states whole seconds, not exponent form ("2.592e+06 s").
        assert any("− 2592000 s overlap" in r.getMessage() for r in caplog.records)

    @pytest.mark.parametrize("raw", ["0", "0.0", "-0", "0.01", "1e-9"])
    def test_overlap_below_floor_is_raised_to_60_seconds(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog, raw
    ):
        """0 (or anything under 60 s) removed the margin: MISP timestamps are whole seconds, so
        an attribute stamped in the second the previous sync started was never read."""
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", raw)

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(seconds=60)
        assert any("below the minimum of 60 s" in r.getMessage() for r in caplog.records)

    def test_overlap_of_exactly_60_seconds_is_kept_without_warning(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog
    ):
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        _write_state(isolated_state, last_sync)
        monkeypatch.setenv("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", str(1 / 60))

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == last_sync - timedelta(seconds=60)
        assert not any("EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS" in r.getMessage() for r in caplog.records)

    def test_state_date_at_datetime_minimum_falls_back_to_fixed_window(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch
    ):
        """``last_sync − overlap`` below ``datetime.min`` raises OverflowError; the run falls
        back to the fixed window like any unreadable state file instead of failing."""
        _write_state(isolated_state, datetime(1, 1, 1, 0, 30, tzinfo=timezone.utc))

        self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["incremental"] is True
        assert _FakeSync.captured["since"] is None

    def test_a_stamp_later_than_now_falls_back_to_the_fixed_window(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, caplog
    ):
        """2026-11-28: ``since`` would be ``last_sync − 1 h``, in the future; MISP then lists no event and
        EDGEGUARD_SYNC_MIN_EVENTS fails every attempt of every daily run until the clock catches up. The stamp is
        treated as unreadable: the fixed window, a warning, and the run stamps its own start."""
        future = datetime.now(timezone.utc) + timedelta(hours=3)
        _write_state(isolated_state, future)
        t_before = datetime.now(timezone.utc)

        with caplog.at_level(logging.WARNING):
            self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["incremental"] is True
        assert _FakeSync.captured["since"] is None, "the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window"
        assert any(
            "falling back to the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window" in r.getMessage()
            and "is later than now" in r.getMessage()
            for r in caplog.records
        ), [r.getMessage() for r in caplog.records]
        state_file = isolated_state / "edgeguard_last_neo4j_sync.json"
        stamped = datetime.fromisoformat(json.loads(state_file.read_text())["last_sync"])
        assert t_before - timedelta(seconds=1) <= stamped < future, "the next run reads a window from this start"

    def test_a_stamp_at_the_start_of_the_run_is_used(self, dag_module, isolated_state, fake_sync_module, monkeypatch):
        """The bound is the run's own start (``_utcnow``): a stamp at that instant gives the normal window."""
        start = datetime(2026, 11, 20, 3, 0, 5, tzinfo=timezone.utc)
        monkeypatch.setattr(dag_module, "_utcnow", lambda: start)
        _write_state(isolated_state, start)

        self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["since"] == start - timedelta(hours=1)
        state_file = isolated_state / "edgeguard_last_neo4j_sync.json"
        assert json.loads(state_file.read_text())["last_sync"] == start.isoformat(), "stamped from the same clock"

    @pytest.mark.parametrize("task", ["run_neo4j_sync", "run_baseline_full_sync"])
    def test_state_file_stamped_with_start_time_not_completion(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, task
    ):
        """The next incremental sync reads from the stamp, so it is the start of the sync: with the end, what MISP
        received while the sync ran (hours in a baseline) is never read."""
        start = datetime(2026, 11, 20, 3, 0, 5, tzinfo=timezone.utc)
        monkeypatch.setattr(_Clock, "current", start, raising=False)
        monkeypatch.setattr(dag_module, "datetime", _Clock)
        monkeypatch.setattr(fake_sync_module, "MISPToNeo4jSync", _ClockMovingSync)
        _write_state(isolated_state, start - timedelta(hours=200))

        self._run(dag_module, monkeypatch, task)

        assert _Clock.current == start + timedelta(hours=2), "the sync took time"
        state_file = isolated_state / "edgeguard_last_neo4j_sync.json"
        assert json.loads(state_file.read_text())["last_sync"] == start.isoformat()

    @pytest.mark.parametrize("full", [False, True], ids=["incremental", "full"])
    def test_an_incremental_run_is_given_the_saved_event_tags_and_a_full_run_none(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch, full
    ):
        """An event whose own tags changed (its TLP) moves no attribute timestamp in MISP: the sync finds it by the
        digest of its tags at the last sync. Without the digests its data stays as open in the graph as before. A
        full run reads every event and starts the digests anew."""

        class _Requested(_StubVariable):
            @staticmethod
            def get(key, default=None):
                return "true" if key == "NEO4J_FULL_SYNC" else default

        if full:
            monkeypatch.setattr(dag_module, "Variable", _Requested)
        last_sync = datetime.now(timezone.utc) - timedelta(hours=10)
        state_file = _write_state(isolated_state, last_sync, event_tags={"52": "d1"})

        self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["incremental"] is not full
        assert _FakeSync.captured["known_event_tags"] == ({} if full else {"52": "d1"})
        assert _FakeSync.captured["sync_state_file"] == state_file, "the sync takes a digest out before it writes"

    def test_the_sync_and_the_job_of_a_run_are_given_no_time(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch
    ):
        """2026-10-16: the indicator aging is evaluated at the database's current time, lifted to a
        node's ``aging_evaluated_at`` (``indicator_aging``), so the DAG passes no time of the run: the
        sync is built without one and the enrichment runner gets the client only, for a newer run and
        an older run cleared after it alike, and no Airflow Variable is read or set for the aging."""
        monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(dag_module, "record_neo4j_sync_duration", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "record_dag_run", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "METRICS_SERVER_AVAILABLE", False)
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: True)
        keys: list = []

        class _Variable(_StubVariable):
            @staticmethod
            def get(key, default=None):
                keys.append(key)
                return default

            @staticmethod
            def set(key, value):
                keys.append(key)

        monkeypatch.setattr(dag_module, "Variable", _Variable)
        jobs: list = []

        def run_all_enrichment_jobs(*args, **kwargs):
            jobs.append((args, kwargs))
            return {}

        class _Client:
            def connect(self):
                return True

            def close(self):
                return None

        monkeypatch.setitem(
            sys.modules,
            "enrichment_jobs",
            SimpleNamespace(run_all_enrichment_jobs=run_all_enrichment_jobs, LinkCompileFailed=LookupError),
        )
        monkeypatch.setitem(sys.modules, "neo4j_client", SimpleNamespace(Neo4jClient=_Client))

        # A newer run, then an older run cleared and re-run.
        for due in (
            datetime(2026, 10, 16, 3, 0, tzinfo=timezone.utc),
            datetime(2026, 10, 10, 3, 0, tzinfo=timezone.utc),
        ):
            _write_state(isolated_state, datetime.now(timezone.utc) - timedelta(hours=200))
            _FakeSync.init_args = None
            dag_module.run_neo4j_sync(data_interval_end=due)
            dag_module.run_enrichment_jobs(data_interval_end=due)
            assert _FakeSync.init_args == ((), {}), due
            (args, kwargs) = jobs[-1]
            assert len(args) == 1 and isinstance(args[0], _Client) and kwargs == {}, due
        assert not [k for k in keys if "AGING" in str(k).upper()], keys

    def test_a_last_sync_that_is_not_a_time_falls_back_to_the_fixed_window(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch
    ):
        """2026-11-28: the window reads a ``last_sync`` that is no string as an unreadable file: the fixed window. The
        ``report_nodes`` marker is in the file, since without it the run is a full sync before the window is read
        (2026-11-29 review: it raised TypeError, which the window's fallback did not catch)."""
        isolated_state.mkdir(mode=0o700, exist_ok=True)
        for value in (None, 1732838400):
            state_file = isolated_state / "edgeguard_last_neo4j_sync.json"
            state_file.write_text(json.dumps({"last_sync": value, "report_nodes": 3}))
            _FakeSync.captured = {}
            self._run(dag_module, monkeypatch)
            assert _FakeSync.captured["incremental"] is True, value
            assert _FakeSync.captured["since"] is None, value
            assert isinstance(json.loads(state_file.read_text())["last_sync"], str), "the run stamps its start"

    def test_corrupt_state_file_falls_back_to_fixed_window(
        self, dag_module, isolated_state, fake_sync_module, monkeypatch
    ):
        isolated_state.mkdir(mode=0o700, exist_ok=True)
        (isolated_state / "edgeguard_last_neo4j_sync.json").write_text("{not json")

        self._run(dag_module, monkeypatch)

        assert _FakeSync.captured["incremental"] is True
        assert _FakeSync.captured["since"] is None, (
            "unreadable state file must fall back to the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window (since=None)"
        )


# ---------------------------------------------------------------------------
# Fix 1c — manual ``force_sync`` past the guards; no SKIP_NEXT after a full sync
# ---------------------------------------------------------------------------


class _RecordingVariable:
    """Airflow Variable stand-in backed by a dict."""

    store: dict = {}

    @classmethod
    def get(cls, key, default=None):
        return cls.store.get(key, default)

    @classmethod
    def set(cls, key, value):
        cls.store[key] = value


def _forced(value=True):
    return {"dag_run": SimpleNamespace(conf={"force_sync": value})}


class TestForceSyncAndSkipNext:
    @pytest.fixture()
    def variables(self, dag_module, isolated_state, monkeypatch):
        _RecordingVariable.store = {}
        monkeypatch.setattr(dag_module, "Variable", _RecordingVariable)
        return _RecordingVariable.store

    def _run(self, dag_module, monkeypatch, **context):
        monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(dag_module, "record_neo4j_sync_duration", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "record_dag_run", lambda *_a, **_k: None)
        monkeypatch.setattr(dag_module, "METRICS_SERVER_AVAILABLE", False)
        dag_module.run_neo4j_sync(**context)

    def test_force_sync_bypasses_the_interval(self, dag_module, isolated_state, variables, clock):
        clock.now = _at(0, 5)
        _write_state(isolated_state, _at(0, 4))
        assert dag_module.should_run_neo4j_sync() is False
        assert dag_module.should_run_neo4j_sync(**_forced()) is True
        assert dag_module.should_run_neo4j_sync(**_forced("false")) is False
        assert dag_module.should_run_neo4j_sync(dag_run=SimpleNamespace(conf=None)) is False

    def test_force_sync_ignores_and_keeps_skip_next(
        self, dag_module, isolated_state, variables, fake_sync_module, monkeypatch
    ):
        _write_state(isolated_state, datetime.now(timezone.utc) - timedelta(hours=1))
        variables["SKIP_NEXT_NEO4J_SYNC"] = "true"
        self._run(dag_module, monkeypatch, **_forced())
        assert _FakeSync.captured["incremental"] is True, "forced run must sync"
        assert variables["SKIP_NEXT_NEO4J_SYNC"] == "true", "forced run must not consume the operator flag"

    def test_skip_next_is_still_consumed_without_force(
        self, dag_module, isolated_state, variables, fake_sync_module, monkeypatch
    ):
        _write_state(isolated_state, datetime.now(timezone.utc) - timedelta(hours=1))
        variables["SKIP_NEXT_NEO4J_SYNC"] = "true"
        self._run(dag_module, monkeypatch)
        assert _FakeSync.captured == {}, "flagged run must skip the sync"
        assert variables["SKIP_NEXT_NEO4J_SYNC"] == "false"

    def test_full_sync_no_longer_sets_skip_next(
        self, dag_module, isolated_state, variables, fake_sync_module, monkeypatch
    ):
        # No state file → first run → full sync.
        self._run(dag_module, monkeypatch)
        assert _FakeSync.captured["incremental"] is False
        assert "SKIP_NEXT_NEO4J_SYNC" not in variables, (
            "incremental runs write only changed attributes now, so the post-full-sync skip only delays data"
        )


# ---------------------------------------------------------------------------
# Fix 2 — backup gate enforced on the DAG wipe path
# ---------------------------------------------------------------------------


# Import the REAL BaselineState up front: the fake probe below must return
# genuine instances so the gate's attribute access is exercised against the
# actual dataclass interface. (Review round 1 caught the first version of
# this fixture returning a SimpleNamespace with an invented attribute —
# which masked an AttributeError in the gate while all tests stayed green.)
from baseline_clean import BaselineState, clean_install_skips_backup_gate  # noqa: E402  (after sys.path setup)


def _real_state(
    *,
    reachable: bool,
    neo4j_count: int,
    misp_count: int,
    checkpoint_count: int = 0,
    checkpoint_ok: bool | None = None,
    neo4j_total_count: int | None = None,
    neo4j_total_ok: bool | None = None,
) -> BaselineState:
    return BaselineState(
        neo4j_count=neo4j_count,
        neo4j_total_count=neo4j_count if neo4j_total_count is None else neo4j_total_count,
        neo4j_total_ok=reachable if neo4j_total_ok is None else neo4j_total_ok,
        neo4j_ok=reachable,
        misp_count=misp_count,
        misp_ok=reachable,
        checkpoint_count=checkpoint_count,
        checkpoint_ok=reachable if checkpoint_ok is None else checkpoint_ok,
    )


@pytest.fixture()
def fake_baseline_clean(monkeypatch):
    """Inject a fake `baseline_clean` module so the gate's lazy imports hit
    controllable stubs (and the real wipe can never run from a test). The
    probe returns REAL BaselineState instances — see note above."""
    fake = ModuleType("baseline_clean")
    calls = SimpleNamespace(
        reset_called=False,
        gate_error=None,
        probe_state=_real_state(reachable=True, neo4j_count=350_000, misp_count=8_000),
        probe_raises=False,
    )

    def check_recent_backup_timestamp():
        return calls.gate_error

    def probe_baseline_state(client=None):
        if calls.probe_raises:
            raise RuntimeError("probe blew up")
        return calls.probe_state

    class BaselineCleanError(RuntimeError):
        pass

    def reset_baseline_data(**kwargs):
        calls.reset_called = True
        calls.reset_kwargs = kwargs
        return SimpleNamespace(
            before=SimpleNamespace(neo4j_count=1, misp_count=2, checkpoint_count=3),
            duration_seconds=0.1,
            deleted_summary=lambda: "deleted 1 Neo4j nodes, 2 MISP events, 3 checkpoint entries (0.1s)",
        )

    fake.check_recent_backup_timestamp = check_recent_backup_timestamp
    fake.probe_baseline_state = probe_baseline_state
    # The REAL clean-install rule (2026-12-03): the gate's decision is the code under test.
    fake.clean_install_skips_backup_gate = clean_install_skips_backup_gate
    fake.BaselineCleanError = BaselineCleanError
    fake.reset_baseline_data = reset_baseline_data
    monkeypatch.setitem(sys.modules, "baseline_clean", fake)
    return calls


def _run_baseline_clean(dag_module, conf):
    context = {"dag_run": SimpleNamespace(conf=conf)}
    return dag_module._baseline_clean(**context)


class TestDagBackupGate:
    GATE_FAIL_MSG = "EDGEGUARD_LAST_BACKUP_AT is not set"

    def test_fresh_baseline_without_backup_refuses(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is False, (
            "the destructive wipe MUST NOT run when the backup gate refuses — "
            "this is the exact UI/API bypass the 2026-06 fix closes"
        )

    def test_fresh_baseline_with_recent_backup_proceeds(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = None  # gate passes
        _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is True

    def test_cli_flag_skips_in_container_recheck(self, dag_module, fake_baseline_clean, caplog):
        """`edgeguard fresh-baseline` runs the gate on the HOST (where
        EDGEGUARD_LAST_BACKUP_AT lives) before triggering — the container
        env may lack the var, so the DAG must honor the CLI's attestation.
        The attestation is unverifiable (a bare conf key, replayable from
        any past dag_run), so it must be logged at WARNING for audit parity
        with skip_backup_check."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        with caplog.at_level(logging.WARNING):
            _run_baseline_clean(dag_module, {"fresh_baseline": True, "backup_check_passed_cli": True})
        assert fake_baseline_clean.reset_called is True
        assert any("backup_check_passed_cli" in r.message and r.levelno >= logging.WARNING for r in caplog.records), (
            "the unverifiable CLI attestation must be WARNING-visible to log-level-based audit review"
        )

    def test_explicit_skip_conf_bypasses(self, dag_module, fake_baseline_clean, caplog):
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        with caplog.at_level(logging.WARNING):
            _run_baseline_clean(dag_module, {"fresh_baseline": True, "skip_backup_check": True})
        assert fake_baseline_clean.reset_called is True
        assert any("BACKUP GATE BYPASSED" in r.message for r in caplog.records), (
            "the bypass must be loudly logged — it is an audited operator decision"
        )

    def test_clean_install_autoskips_gate(self, dag_module, fake_baseline_clean):
        """PR-F3 parity: empty + reachable stores → nothing to lose → no
        backup required (first-time setup must not be blocked). Uses a REAL
        BaselineState so the gate's attribute access is interface-checked."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(reachable=True, neo4j_count=0, misp_count=0)
        _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is True

    def test_clean_install_ignores_leftover_checkpoints(self, dag_module, fake_baseline_clean):
        """CLI parity detail (PR-F3): checkpoint files are cursor state, not
        user data — leftovers on an emptied graph must still auto-skip."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(reachable=True, neo4j_count=0, misp_count=0, checkpoint_count=7)
        _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is True

    def test_failed_checkpoint_probe_blocks_autoskip(self, dag_module, fake_baseline_clean):
        """Bugbot (PR #125): the checkpoint COUNT is ignored, but a FAILED
        checkpoint probe must still block the auto-skip — the CLI path
        refuses on any failed probe via all_reachable, and the DAG gate
        claims parity with it. Empty-but-unprobeable ≠ clean install."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(reachable=True, neo4j_count=0, misp_count=0, checkpoint_ok=False)
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is False

    def test_unreachable_stores_are_not_clean_install(self, dag_module, fake_baseline_clean):
        """probe_baseline_state reports unreachable stores via ok-flags with
        count=0 (it does NOT raise) — zero-counts with dead probes must
        enforce the gate, not auto-skip (fail-closed)."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(reachable=False, neo4j_count=0, misp_count=0)
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is False

    def test_probe_failure_fails_closed(self, dag_module, fake_baseline_clean):
        """A raising probe is NOT a clean install — the gate must still run."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_raises = True
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True})
        assert fake_baseline_clean.reset_called is False

    # -- wipe_scope=all (2026-12-03): the clean-install skip needs an empty DATABASE --------------

    PARTNER_ONLY = dict(reachable=True, neo4j_count=0, misp_count=0, neo4j_total_count=2_000_000)

    def test_wipe_all_on_partner_nodes_only_refuses_without_backup(self, dag_module, fake_baseline_clean):
        """No EdgeGuard node and no EdgeGuard event, but ResilMesh nodes: wipe_scope=all deletes them
        (clear_all), so this is not a clean install and the backup is required."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(**self.PARTNER_ONLY)
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert fake_baseline_clean.reset_called is False

    def test_wipe_all_on_an_empty_database_still_autoskips(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(reachable=True, neo4j_count=0, misp_count=0, neo4j_total_count=0)
        _run_baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert fake_baseline_clean.reset_called is True
        assert fake_baseline_clean.reset_kwargs == {"wipe_scope": "all"}

    def test_wipe_all_with_an_unreadable_total_refuses(self, dag_module, fake_baseline_clean):
        """A total node count that could not be read is not evidence of an empty database (fail-closed)."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(
            reachable=True, neo4j_count=0, misp_count=0, neo4j_total_count=0, neo4j_total_ok=False
        )
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert fake_baseline_clean.reset_called is False

    def test_wipe_all_with_a_recent_backup_proceeds_on_partner_nodes(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = None
        fake_baseline_clean.probe_state = _real_state(**self.PARTNER_ONLY)
        _run_baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert fake_baseline_clean.reset_kwargs == {"wipe_scope": "all"}

    @pytest.mark.parametrize("conf", [{}, {"wipe_scope": "edgeguard"}], ids=["default", "explicit"])
    def test_edgeguard_scope_keeps_the_skip_beside_partner_nodes(self, dag_module, fake_baseline_clean, conf):
        """Unchanged: the EdgeGuard-only wipe keeps the partner nodes, so they need no backup here."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(**self.PARTNER_ONLY, neo4j_total_ok=False)
        _run_baseline_clean(dag_module, {"fresh_baseline": True, **conf})
        assert fake_baseline_clean.reset_kwargs == {"wipe_scope": "edgeguard"}

    @pytest.mark.parametrize("attested_scope", [None, "edgeguard"], ids=["no-scope", "edgeguard-scope"])
    def test_cli_attestation_without_the_all_scope_is_not_trusted_for_wipe_all(
        self, dag_module, fake_baseline_clean, attested_scope, caplog
    ):
        """An attestation from a gate that applied the EdgeGuard-only rule (or a hand-written or replayed
        conf) does not cover wipe_scope=all: the gate runs here and refuses on partner nodes only."""
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(**self.PARTNER_ONLY)
        conf = {"fresh_baseline": True, "wipe_scope": "all", "backup_check_passed_cli": True}
        if attested_scope is not None:
            conf["backup_check_wipe_scope"] = attested_scope
        with caplog.at_level(logging.WARNING), pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _run_baseline_clean(dag_module, conf)
        assert fake_baseline_clean.reset_called is False
        assert any("does not cover wipe_scope=all" in r.message for r in caplog.records)

    def test_cli_attestation_with_the_all_scope_is_trusted_for_wipe_all(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        fake_baseline_clean.probe_state = _real_state(**self.PARTNER_ONLY)
        conf = {
            "fresh_baseline": True,
            "wipe_scope": "all",
            "backup_check_passed_cli": True,
            "backup_check_wipe_scope": "all",
        }
        _run_baseline_clean(dag_module, conf)
        assert fake_baseline_clean.reset_kwargs == {"wipe_scope": "all"}

    def test_gate_uses_only_real_baselinestate_attributes(self, dag_module):
        """Interface pin: every attribute _enforce_dag_backup_gate reads off
        the probe result must exist on the REAL BaselineState dataclass.
        Guards against the exact drift review round 1 caught (the gate read
        an invented `is_clean_install` that only the test stub defined)."""
        import inspect

        gate_src = inspect.getsource(dag_module._enforce_dag_backup_gate)
        import re

        accessed = set(re.findall(r"\bstate\.([A-Za-z_][A-Za-z0-9_]*)", gate_src))
        assert accessed, "expected the gate to read probe-state attributes"
        real_attrs = {f.name for f in __import__("dataclasses").fields(BaselineState)} | {
            name for name, val in vars(BaselineState).items() if isinstance(val, property)
        }
        missing = accessed - real_attrs
        assert not missing, f"gate reads attributes missing from the real BaselineState: {sorted(missing)}"

    def test_additive_mode_never_touches_gate(self, dag_module, fake_baseline_clean):
        fake_baseline_clean.gate_error = self.GATE_FAIL_MSG
        _run_baseline_clean(dag_module, {})  # no fresh_baseline → additive no-op
        assert fake_baseline_clean.reset_called is False

    def test_new_conf_keys_are_known_to_validator(self, dag_module):
        """The CLI now sends backup_check_passed_cli — the PR-F5 typo
        validator must not WARN on it (or on the documented bypass key)."""
        assert "backup_check_passed_cli" in dag_module._KNOWN_BASELINE_CONF_KEYS
        assert "backup_check_wipe_scope" in dag_module._KNOWN_BASELINE_CONF_KEYS
        assert "skip_backup_check" in dag_module._KNOWN_BASELINE_CONF_KEYS


class TestSharedGateFunction:
    """baseline_clean.check_recent_backup_timestamp — the shared (real)
    implementation, plus the edgeguard.py delegation wrapper."""

    @pytest.fixture()
    def real_baseline_clean(self):
        import baseline_clean

        return baseline_clean

    def test_unset_env_fails(self, real_baseline_clean, monkeypatch):
        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        assert real_baseline_clean.check_recent_backup_timestamp() is not None

    def test_fresh_iso_z_passes(self, real_baseline_clean, monkeypatch):
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", now)
        assert real_baseline_clean.check_recent_backup_timestamp() is None

    def test_epoch_seconds_pass(self, real_baseline_clean, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", str(int(_time.time()) - 3600))
        assert real_baseline_clean.check_recent_backup_timestamp() is None

    def test_stale_backup_fails(self, real_baseline_clean, monkeypatch):
        stale = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", stale)
        msg = real_baseline_clean.check_recent_backup_timestamp()
        assert msg is not None and "old" in msg

    def test_future_timestamp_fails(self, real_baseline_clean, monkeypatch):
        future = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", future)
        msg = real_baseline_clean.check_recent_backup_timestamp()
        assert msg is not None and "future" in msg

    def test_garbage_fails(self, real_baseline_clean, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", "last tuesday")
        assert real_baseline_clean.check_recent_backup_timestamp() is not None

    def test_max_age_override(self, real_baseline_clean, monkeypatch):
        two_days_ago = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", two_days_ago)
        monkeypatch.setenv("EDGEGUARD_BACKUP_MAX_AGE_HOURS", "24")
        assert real_baseline_clean.check_recent_backup_timestamp() is not None
        monkeypatch.setenv("EDGEGUARD_BACKUP_MAX_AGE_HOURS", "72")
        assert real_baseline_clean.check_recent_backup_timestamp() is None

    def test_edgeguard_wrapper_delegates(self, monkeypatch):
        """PR-F2's established import path keeps working (test_pr_f3 et al.)."""
        import edgeguard

        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", now)
        assert edgeguard._check_recent_backup_timestamp() is None
        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        assert edgeguard._check_recent_backup_timestamp() is not None


# ---------------------------------------------------------------------------
# Source pins — wiring + drift (style of test_pr_f5 / test_pr_n31)
# ---------------------------------------------------------------------------


class TestSourcePins:
    def test_cli_passes_attestation_flag(self):
        src = _read(CLI_PATH)
        assert '_conf["backup_check_passed_cli"] = True' in src, (
            "edgeguard fresh-baseline must attest its client-side gate run in the "
            "DAG conf, or the in-container re-check breaks the CLI flow (the "
            "container env may lack EDGEGUARD_LAST_BACKUP_AT)"
        )
        assert '_conf["skip_backup_check"] = True' in src, (
            "a CLI --skip-backup-check bypass must propagate AS the bypass key "
            "(WARNING-logged by the DAG), never as a false 'gate passed' attestation"
        )

    def test_slack_flag_reads_env(self):
        src = _read(DAG_PATH)
        assert "ENABLE_SLACK_ALERTS = False" not in src, (
            "ENABLE_SLACK_ALERTS must not be hardcoded False — "
            ".env.example has documented EDGEGUARD_ENABLE_SLACK_ALERTS since PR #35"
        )
        assert 'os.getenv("EDGEGUARD_ENABLE_SLACK_ALERTS"' in src

    def test_preflight_targets_real_compose_names(self):
        src = _read(PREFLIGHT_PATH)
        assert "airflow-worker" not in src, (
            "preflight must not reference the nonexistent `airflow-worker` service "
            "(real service: `airflow`, container: `edgeguard_airflow` — PR-N35 "
            "fixed RUNBOOK.md; this pins the executable)"
        )
        assert "edgeguard_airflow" in src
        assert "docker compose exec -T airflow airflow dags details" in src

    def test_preflight_checks_real_lock_path(self):
        src = _read(PREFLIGHT_PATH)
        assert "/tmp/edgeguard/baseline_lock.sentinel" not in src, (
            "preflight probed a lock path that appears nowhere in the code — "
            "the real sentinel is checkpoints/baseline_in_progress.lock (src/baseline_lock.py)"
        )
        assert "baseline_in_progress.lock" in src
        assert "EDGEGUARD_BASELINE_LOCK_PATH" in src, "preflight must honor the lock-path override env var"

    def test_compose_publishes_metrics_port_loopback(self):
        src = _read("docker-compose.yml")
        assert '"127.0.0.1:8001:8001"' in src, (
            "the loopback 8001 mapping gives host access to the metrics service "
            "(Prometheus scrapes metrics:8001 over edgeguard_net since 2026-10)"
        )
        assert 'EDGEGUARD_METRICS_HOST: "127.0.0.1"' not in src, (
            "the metrics host must be parameterized (a hardcoded container-loopback "
            "literal is unreachable by any scraper and not overridable from .env)"
        )

    def test_compose_passes_backup_gate_env(self):
        src = _read("docker-compose.yml")
        assert "EDGEGUARD_LAST_BACKUP_AT" in src, (
            "the airflow container needs EDGEGUARD_LAST_BACKUP_AT for the DAG-side "
            "backup gate to be satisfiable on UI/API triggers"
        )

    def test_env_example_says_the_tolerance_knob_is_no_longer_read(self):
        # 2026-10: the sync guard is fixed in the DAG; the knob is gone from compose and documented as unread.
        src = _read(".env.example")
        assert "EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN and the Airflow Variable" in src
        assert "# EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN=" not in src
        assert "EDGEGUARD_SYNC_INTERVAL_TOLERANCE_MIN" not in _read("docker-compose.yml")

    def test_dag_module_emits_no_syntax_warning(self):
        """The bash_command comment used to contain a literal backslash-space
        escape inside a non-raw triple-quoted string — SyntaxWarning today,
        hard SyntaxError in a future CPython (would break DAG parsing)."""
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            with open(DAG_PATH) as fh:
                compile(fh.read(), DAG_PATH, "exec")
