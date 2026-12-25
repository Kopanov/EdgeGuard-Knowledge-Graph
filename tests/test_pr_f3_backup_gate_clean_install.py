"""
Regression tests for PR-F3 — clean-install ergonomics for the
``edgeguard fresh-baseline`` backup-timestamp gate (Issue #58).

PR-F2 (#56, merged) added a backup-timestamp gate that refuses to run
``edgeguard fresh-baseline`` unless ``EDGEGUARD_LAST_BACKUP_AT`` records
a backup within the freshness window. That's correct for production
(steady-state) but creates UX friction for the first-time / dev-laptop /
CI-bringup workflow: on a truly empty install there is **nothing to
back up**, but the gate would still refuse.

PR-F3 closes the gap by auto-skipping the gate when both data stores
report zero EdgeGuard-managed objects. The bypass is logged at INFO
(audit-trail clarity: "no data exists" is a different state than the
WARNING-level explicit ``--skip-backup-check`` bypass).

This file pins the contract:

    | state                           | EDGEGUARD_LAST_BACKUP_AT | gate behavior          |
    |---------------------------------|--------------------------|------------------------|
    | empty Neo4j + empty MISP        | unset                    | AUTO-SKIP (INFO log)   |
    | empty Neo4j + empty MISP        | recent ISO ts            | helper runs (passes)   |
    | non-empty (either store)        | unset                    | gate REFUSES (exit 2)  |
    | non-empty (either store)        | recent ISO ts            | helper runs (passes)   |
    | --skip-backup-check (any state) | irrelevant               | bypass (WARNING log)   |

Naming: per the PR-F2 docstring recommendation, this is
``test_<module>_<aspect>.py`` rather than the older ``test_pr_<id>_*``
pattern; the ``pr_f3`` slug is kept here because the change is scoped
to a single PR with a clear audit-trail back to Issue #58.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def trigger(monkeypatch):
    """The trigger of the baseline DAG, recorded instead of sent: a gate that lets a wipe through is a recorded
    call here and never a run on the Airflow of this machine. The Airflow check before it passes without a
    request (its own tests are in ``tests/test_baseline_trigger_gate.py``)."""
    import edgeguard

    sent = MagicMock(return_value=(0, "run-1"))
    monkeypatch.setattr(edgeguard, "_trigger_baseline_dag", sent)
    monkeypatch.setattr(edgeguard, "_baseline_trigger_gate", lambda **kwargs: None)
    return sent


def _make_state(*, neo4j_count: int, misp_count: int, checkpoint_count: int = 0):
    """Build a ``BaselineState`` with all probes 'reachable' so the
    pre-flight (``state.all_reachable``) gate doesn't short-circuit
    before the backup-gate logic we're testing."""
    from baseline_clean import BaselineState

    return BaselineState(
        neo4j_count=neo4j_count,
        neo4j_ok=True,
        misp_count=misp_count,
        misp_ok=True,
        checkpoint_count=checkpoint_count,
        checkpoint_ok=True,
    )


def _make_args(**overrides):
    """Build an ``args`` object compatible with ``cmd_fresh_baseline``.
    ``force=False`` would block on ``input()``; tests that exercise the
    gate path only need to verify the gate result *before* the
    confirmation prompt, so we set ``force=True`` to bypass it."""
    args = MagicMock()
    args.days = 30
    args.force = True
    args.skip_backup_check = False
    # The default EdgeGuard-only scope (an unset MagicMock attribute is truthy and read as --wipe-all,
    # whose clean-install rule also needs an empty database; 2026-12-03).
    args.wipe_all = False
    args.dry_run = False
    args.yes = True
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


# ---------------------------------------------------------------------------
# The three test cases the user explicitly requested in the PR-F3 brief
# ---------------------------------------------------------------------------


class TestCleanInstallAutoSkip:
    """Empty graph + no backup timestamp → gate auto-skips, INFO log fires."""

    @pytest.mark.parametrize("checkpoint_count", [0, 7], ids=["no-checkpoint", "leftover-checkpoints"])
    def test_empty_graph_no_timestamp_auto_skips_gate(self, monkeypatch, caplog, trigger, checkpoint_count):
        """Checkpoints are cursors, not data: leftover ones do not turn an empty install into one that needs a backup."""
        import edgeguard

        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        empty = _make_state(neo4j_count=0, misp_count=0, checkpoint_count=checkpoint_count)

        with (
            patch("baseline_clean.probe_baseline_state", return_value=empty),
            caplog.at_level(logging.INFO, logger="edgeguard"),
        ):
            ret = edgeguard.cmd_fresh_baseline(_make_args())

        assert ret == 0, f"clean install must not be blocked by backup gate; got exit {ret}"
        trigger.assert_called_once()

        # The structured log entry MUST surface the auto-skip reason so
        # operators can grep for it later when wondering "why did the gate
        # accept on this run".
        msg = " ".join(rec.message for rec in caplog.records)
        assert "auto-skipped on clean install" in msg, (
            f"expected auto-skip log line; got records: {[r.message for r in caplog.records]}"
        )
        assert "neo4j_count=0" in msg
        assert "misp_count=0" in msg

    def test_auto_skip_log_is_info_not_warning(self, monkeypatch, caplog):
        """Audit-trail clarity: 'no data exists' is NOT a deliberate
        safety bypass like ``--skip-backup-check`` — the latter is
        WARNING-level for a reason. Auto-skip is INFO."""
        import edgeguard

        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        empty = _make_state(neo4j_count=0, misp_count=0)

        with (
            patch("baseline_clean.probe_baseline_state", return_value=empty),
            caplog.at_level(logging.DEBUG, logger="edgeguard"),
        ):
            edgeguard.cmd_fresh_baseline(_make_args())

        auto_skip_records = [r for r in caplog.records if "auto-skipped on clean install" in r.message]
        assert auto_skip_records, "auto-skip log line must be emitted"
        for rec in auto_skip_records:
            assert rec.levelno == logging.INFO, (
                f"auto-skip must be INFO (got {rec.levelname}); "
                "WARNING is reserved for the explicit --skip-backup-check path"
            )


class TestPopulatedGraphStillEnforces:
    """Non-empty graph + no backup timestamp → gate refuses (current behavior)."""

    @pytest.mark.parametrize(
        "neo4j_count, misp_count", [(42, 0), (0, 7), (350_000, 8000)], ids=["neo4j-only", "misp-only", "both"]
    )
    def test_data_in_either_store_without_a_backup_refuses(self, monkeypatch, capsys, trigger, neo4j_count, misp_count):
        """Data in one store is enough: the command names the missing backup time and starts no run. A failed
        trigger also exits 2, so the exit code alone does not show that the gate refused."""
        import edgeguard

        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        populated = _make_state(neo4j_count=neo4j_count, misp_count=misp_count)

        with patch("baseline_clean.probe_baseline_state", return_value=populated):
            ret = edgeguard.cmd_fresh_baseline(_make_args())

        trigger.assert_not_called()
        assert ret == 2
        assert "EDGEGUARD_LAST_BACKUP_AT is not set" in capsys.readouterr().err


class TestEmptyGraphRecentTimestampPassesThrough:
    """Empty graph + recent backup timestamp → gate passes through normal
    path (the auto-skip short-circuit fires FIRST, but the passthrough
    is still safe — recent timestamps must never trigger a refusal)."""

    def test_empty_graph_with_recent_timestamp_does_not_refuse(self, monkeypatch, caplog):
        import edgeguard

        # 1h-old backup, well within the 240h default
        recent = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", recent)
        empty = _make_state(neo4j_count=0, misp_count=0)

        with (
            patch("baseline_clean.probe_baseline_state", return_value=empty),
            # Root-level capture on purpose: the negative assertion below is about a line
            # logged by ``baseline_clean``, not ``edgeguard``. Scoped to "edgeguard" it could
            # never see that line and was vacuous (found 2026-10-10).
            caplog.at_level(logging.INFO),
        ):
            ret = edgeguard.cmd_fresh_baseline(_make_args())

        assert ret != 2, "recent timestamp + empty graph must never block"

        # Implementation choice: auto-skip fires first (short-circuit on
        # empty install). The helper's "gate passed" log must NOT fire
        # in this case — having BOTH would be confusing in the audit log.
        msg = " ".join(rec.message for rec in caplog.records)
        assert "auto-skipped on clean install" in msg
        assert "Backup-timestamp gate passed: backup is" not in msg, (
            "auto-skip path must short-circuit BEFORE the helper, so the "
            "helper's 'gate passed' log should not also fire"
        )


# ---------------------------------------------------------------------------
# Defensive coverage — the explicit --skip-backup-check flag must keep
# its WARNING-level audit semantics regardless of empty/non-empty state.
# ---------------------------------------------------------------------------


class TestSkipBackupCheckFlagUnchanged:
    """``--skip-backup-check`` is the explicit operator-bypass path.
    PR-F3 must not weaken its WARNING-level audit log just because the
    auto-skip path now also exists."""

    def test_skip_flag_logs_warning_even_on_clean_install(self, monkeypatch, caplog, capsys):
        import edgeguard

        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        empty = _make_state(neo4j_count=0, misp_count=0)

        with (
            patch("baseline_clean.probe_baseline_state", return_value=empty),
            caplog.at_level(logging.DEBUG, logger="edgeguard"),
        ):
            edgeguard.cmd_fresh_baseline(_make_args(skip_backup_check=True))

        # Must NOT auto-skip (the explicit flag takes precedence — operator
        # opted in, audit-trail must reflect it).
        msg = " ".join(rec.message for rec in caplog.records)
        assert "auto-skipped on clean install" not in msg, (
            "explicit --skip-backup-check must take precedence over auto-skip"
        )
        (line,) = [ln for ln in capsys.readouterr().out.splitlines() if "--skip-backup-check passed" in ln]
        assert "⚠" in line and "bypassing the backup-timestamp gate" in line
        assert [r.levelname for r in caplog.records if "backup-timestamp gate was bypassed" in r.message] == ["WARNING"]

    def test_skip_flag_bypasses_gate_when_populated_too(self, monkeypatch, trigger):
        import edgeguard

        monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
        populated = _make_state(neo4j_count=100, misp_count=50)

        with (
            patch("baseline_clean.probe_baseline_state", return_value=populated),
        ):
            ret = edgeguard.cmd_fresh_baseline(_make_args(skip_backup_check=True))

        assert ret == 0, "--skip-backup-check must bypass even on populated installs"
        trigger.assert_called_once()
