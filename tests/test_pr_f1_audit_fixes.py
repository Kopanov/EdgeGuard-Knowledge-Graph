"""
Regression tests for PR-F1 — easy + fast audit fixes.

Each fix below was a real finding from the post-PR-merge production-readiness
audit (8 agents, 2026-04-19 evening). PR-F1 lands the mechanical fixes; this
test file pins the contracts.

Coverage:
  - **Bug Hunter HIGH BH-H1** — OTX cursor advance over truncated pulse set
    (silent data loss when EDGEGUARD_INCREMENTAL_LIMIT bites)
  - **Bug Hunter HIGH BH2-HIGH** — EDGEGUARD_CHECKPOINT_DIR path-traversal
    guard was a substring-prefix check, not a directory-prefix check
  - **Prod Readiness BLOCK 1.3** — verify_timeout_seconds default 60s would
    fail on 350K+ node baselines (~70s+ for clear_all + APOC + commit)
  - **Devil's Advocate + Maintainer corroborated** — `_build_relationships_degraded`
    ghost attribute removed (no production reader)

The naming convention follows the global Skill recommendation: function-named,
not PR-numbered. Future test additions should adopt
``test_<module>_<aspect>.py`` as 92% of the test dir already does.
The ``test_pr_f1_*`` name is kept here ONLY because this file pins multiple
unrelated audit-fix contracts; it'll get split when next touched.
"""

from __future__ import annotations

import itertools
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


# ---------------------------------------------------------------------------
# Bug Hunter HIGH BH-H1 — OTX cursor advance fallback
# ---------------------------------------------------------------------------


class TestOtxCursorAdvanceUsesProcessedSet:
    """The OTX cursor advances over the pulses the run processed (``to_process``), not over every pulse it
    read (``pulses``). The previous bug advanced the cursor past the latest-modified timestamp of pulses we
    never actually processed, silently losing them on the next incremental run."""

    def test_the_cursor_advances_over_the_pulses_processed_not_over_every_pulse_read(self, caplog):
        """Behaviour, not source (2026-11-02: the cursor is now computed by ``_cursor_after`` in ``collect``, and
        ``test_otx_incremental_order.py`` drives ``collect`` with an OTX double): 60 pulses read and a limit of
        20, so the run processes the 20 oldest (fixture rows 40-59). The cursor goes to row 40, the newest pulse
        processed; taken over every pulse read, it would go to row 0 and pass the 40 pulses left to the next
        run."""
        from test_otx_incremental_order import ROWS, _collect, _Otx, _recorded

        run = _collect(_Otx(_recorded(range(60))), {}, caplog, limit=20)
        assert run.status["pulse_counts"]["deferred"] == 40
        assert run.cursor == ROWS[40]["modified"] != ROWS[0]["modified"]


# ---------------------------------------------------------------------------
# Bug Hunter HIGH BH2-HIGH — EDGEGUARD_CHECKPOINT_DIR path-traversal guard
# ---------------------------------------------------------------------------


class TestCheckpointDirPathTraversalGuard:
    """The guard must use ``Path.is_relative_to`` (directory-prefix check),
    not ``str.startswith`` (substring-prefix check). Otherwise
    ``EDGEGUARD_CHECKPOINT_DIR=/opt/edgeguard-evil`` passes when project
    root is ``/opt/edgeguard``."""

    def test_path_traversal_evil_prefix_directory_rejected(self, tmp_path, monkeypatch):
        """Concrete reproducer: a sibling directory whose prefix matches
        the project root must NOT pass the guard. Tests the CURRENT logic
        by simulating with synthetic project root + candidate dirs."""
        project_root = tmp_path / "edgeguard"
        project_root.mkdir()
        evil_sibling = tmp_path / "edgeguard-evil"
        evil_sibling.mkdir()

        # The buggy str.startswith check would PASS this:
        assert str(evil_sibling).startswith(str(project_root)) is True, "buggy check passes evil sibling"

        # The fixed Path.is_relative_to check must REJECT it:
        assert evil_sibling.is_relative_to(project_root) is False, "fixed check rejects evil sibling"

    def test_path_traversal_legitimate_subdir_accepted(self, tmp_path):
        """A genuine subdirectory of the project root must still pass."""
        project_root = tmp_path / "edgeguard"
        project_root.mkdir()
        legit_subdir = project_root / "checkpoints"
        legit_subdir.mkdir()

        assert legit_subdir.is_relative_to(project_root) is True

    def test_baseline_checkpoint_module_uses_is_relative_to(self):
        """Source-pin: the actual fix must be present in the module."""
        with open(ROOT / "src/baseline_checkpoint.py") as fh:
            src = fh.read()

        # Strip comment lines so the rationale comment doesn't false-pass
        code_only = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith("#"))

        # Negative — the buggy substring-prefix check must be absent from code
        assert "str(_candidate).startswith(str(_PROJECT_ROOT))" not in code_only, (
            "BH2-HIGH: must use Path.is_relative_to, not str.startswith"
        )
        # Positive — the fixed check must be present
        assert "_candidate.is_relative_to(_PROJECT_ROOT)" in code_only, (
            "expected directory-prefix check via Path.is_relative_to"
        )


# ---------------------------------------------------------------------------
# Prod Readiness BLOCK 1.3 — verify_timeout_seconds derived from neo4j_count
# ---------------------------------------------------------------------------


class TestVerifyTimeoutDerivedFromCount:
    """The wait for an empty database grows with the graph that was wiped. A fixed 60 s ended before a graph of
    350,000 nodes was gone, and the report called a wipe that worked a failure."""

    @pytest.mark.parametrize("nodes, seconds", [(10_000, 60), (350_000, 70), (1_000_000, 200)])
    def test_the_wait_grows_with_the_graph(self, nodes, seconds, monkeypatch):
        import baseline_clean

        def state(count):
            return baseline_clean.BaselineState(
                neo4j_count=count,
                neo4j_breakdown=(("Indicator", count),),
                neo4j_ok=True,
                neo4j_error=None,
                misp_count=0,
                misp_ok=True,
                misp_error=None,
                checkpoint_count=0,
                checkpoint_ok=True,
                checkpoint_error=None,
            )

        clock = {"now": 0.0}
        monkeypatch.setattr(
            baseline_clean,
            "time",
            SimpleNamespace(
                monotonic=lambda: clock["now"], sleep=lambda s: clock.update(now=clock["now"] + s), time=time.time
            ),
        )
        monkeypatch.setattr("neo4j_client.Neo4jClient", lambda *_a, **_kw: MagicMock())
        for wipe in ("_wipe_checkpoints", "_wipe_neo4j", "_wipe_misp_events"):
            monkeypatch.setattr(baseline_clean, wipe, lambda *_a, **_kw: 0)
        states = itertools.chain([state(nodes)], itertools.repeat(state(1)))
        monkeypatch.setattr(baseline_clean, "probe_baseline_state", lambda **_kw: next(states))

        with pytest.raises(baseline_clean.BaselineCleanError, match="Verify failed"):
            baseline_clean.reset_baseline_data(settle_seconds=0.0, verify_poll_interval_seconds=1.0)
        assert clock["now"] == seconds


# ---------------------------------------------------------------------------
# Devil's Advocate + Maintainer corroborated — _build_relationships_degraded removed
# ---------------------------------------------------------------------------


class TestBuildRelationshipsDegradedAttributeRemoved:
    """``self._build_relationships_degraded`` was a write-only attribute
    with zero production readers (only test framework grep referenced it).
    The PR-F1 fix replaces it with a structured log line carrying
    ``extra={"degraded": True, "step": "build_relationships"}`` — cloud-
    portable, zero-additional-state."""

    def test_attribute_no_longer_referenced_anywhere_in_src(self):
        """Repo-wide grep: the attribute name must not appear in src/ code
        (rationale comments are OK)."""
        # Walk src/ and check for any non-comment reference
        offenders = []
        for path in (ROOT / "src").rglob("*.py"):
            with open(path) as fh:
                lines = fh.readlines()
            for i, line in enumerate(lines, start=1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                if "_build_relationships_degraded" in line:
                    offenders.append(f"{path}:{i}: {line.rstrip()}")
        assert offenders == [], "ghost attribute should be removed from src/; references found:\n" + "\n".join(
            offenders
        )


# ---------------------------------------------------------------------------
# Prod Readiness LOW 1.8 — install.sh auto-gens AIRFLOW secrets
# ---------------------------------------------------------------------------


class TestInstallShAutoGensAirflowSecrets:
    """install.sh must auto-generate ``AIRFLOW_API_AUTH_JWT_SECRET`` and
    ``AIRFLOW_FERNET_KEY`` on first .env creation, mirroring the existing
    EDGEGUARD_API_KEY + GRAFANA_ADMIN_PASSWORD pattern."""

    def test_install_sh_generates_jwt_secret_on_empty_value(self):
        with open(ROOT / "install.sh") as fh:
            src = fh.read()
        # Detection grep + generator + awk replace
        assert "AIRFLOW_API_AUTH_JWT_SECRET=$" in src, "expected detection of empty AIRFLOW_API_AUTH_JWT_SECRET"
        assert "secrets.token_urlsafe(64)" in src, "expected python3 fallback generator (urlsafe_64) for JWT"
        assert "AIRFLOW_API_AUTH_JWT_SECRET=" in src

    def test_install_sh_generates_fernet_key(self):
        with open(ROOT / "install.sh") as fh:
            src = fh.read()
        assert "AIRFLOW_FERNET_KEY=$" in src, "expected detection of empty AIRFLOW_FERNET_KEY"
        # Must use the canonical Fernet generator OR openssl-base64
        assert "Fernet.generate_key" in src, "expected canonical Fernet generator path"

    def test_env_example_documents_airflow_fernet_key(self):
        """The .env.example must document AIRFLOW_FERNET_KEY (mirror the
        existing JWT_SECRET docstring)."""
        with open(ROOT / ".env.example") as fh:
            content = fh.read()
        assert "AIRFLOW_FERNET_KEY" in content
        assert "Fernet.generate_key" in content, "expected the canonical generator command in .env.example"
