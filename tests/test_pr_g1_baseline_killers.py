"""
Regression tests for PR-G1 — three baseline-killer defensive fixes from
the 2026-04-20 comprehensive multi-agent audit.

These fixes all landed as one PR because each is a small defensive patch
on a path that runs during every baseline / incremental sync:

  * P0-3 (Bug Hunter HIGH) — the MITRE tool + tactic branches of the
    sync's MISP-event STIX converter (``_attribute_to_stix21``). The
    converter had no caller and was removed on 2026-11-28, with its tests;
    STIX leaves EdgeGuard only through the graph exporter.

  * P0-4 (Bug Hunter HIGH) — four ``item.get(k, default)[:N]`` call sites
    in the error-recovery branches of ``_sync_single_item`` and the
    CVE / actor / tool batch handlers. ``dict.get(k, default)`` returns
    ``None`` — not the default — when the key is present with a None
    value, so ``None[:N]`` crashed the error-recovery path and aborted
    the whole sync after most of the work had already succeeded.

  * P0-5 (Bug Hunter HIGH) — NVD checkpoint ``page`` was computed as
    ``wi * 5000 + (idx // batch_size) + 1`` with ``batch_size = 2000``;
    the hard-coded ``5000`` was a stale constant and made the page
    counter jump from ~60 (end of window 0) to 5001 (start of window
    1). ``edgeguard baseline status`` reported meaningless page numbers.

Each remaining fix is source-pinned here against future regression.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "src")

REPO_ROOT = Path(__file__).resolve().parent.parent


# ===========================================================================
# Fix 1 (P0-4): NoneType slicing in error handlers
# ===========================================================================


class TestNoneTypeSlicingInErrorHandlers:
    """Every ``[:N]`` slice in an except-clause of ``run_misp_to_neo4j.py``
    MUST guard with ``or`` chaining against a present-but-None key.

    The old ``item.get("value", item.get("name", "N/A"))[:50]`` pattern
    crashed the error-recovery path itself when the key existed with a
    None value, aborting the whole sync mid-run (Bug Hunter HIGH)."""

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return (REPO_ROOT / "src" / "run_misp_to_neo4j.py").read_text()

    def test_item_value_fallback_uses_or_chain(self, source: str) -> None:
        """The catchall branch in the single-item sync loop must not use the broken
        ``item.get("value", item.get("name", "N/A"))[:50]`` pattern that crashes on present-but-None keys.
        2026-12-19 (S1b, build spec B3 rule 6): it logs the attribute's record key with an ``or`` fallback, never
        the value or name (a value or name of a restricted node must not reach a log)."""
        bad = 'item.get("value", item.get("name", "N/A"))[:50]'
        assert bad not in source, "the broken get(k, default)[:50] pattern must not reappear — see PR-G1 for why"
        assert '(item.get("value") or item.get("name") or "N/A")[:50]' not in source, "B3 rule 6: no value logged"
        assert source.count('item.get("misp_attribute_id") or "N/A"') == 2

    def test_plain_cve_error_uses_or_chain(self, source: str) -> None:
        """Plain-CVE retry except-clause MUST use ``(vuln.get("cve_id")
        or "?")[:20]``."""
        assert '(vuln.get("cve_id") or "?")[:20]' in source
        assert 'vuln.get("cve_id", "?")[:20]' not in source

    def test_actor_error_uses_or_chain(self, source: str) -> None:
        """Actor batch except-clause: no slice of a get that may be None. 2026-12-19 (S1b, B3 rule 6): it logs the
        attribute's record key and the error's class, never the actor's name."""
        assert 'actor.get("name", "unknown")[:30]' not in source
        assert '(actor.get("name") or "unknown")[:30]' not in source, "B3 rule 6: no name logged"
        assert re.search(
            r'"\[WARN\] Error syncing actor \(attribute=%s\): %s",\s*actor\.get\("misp_attribute_id"\)', source
        )

    def test_tool_error_uses_or_chain(self, source: str) -> None:
        """Tool batch except-clause: as the actor's (2026-12-19, S1b, B3 rule 6)."""
        assert 'tool.get("name", "unknown")[:30]' not in source
        assert '(tool.get("name") or "unknown")[:30]' not in source, "B3 rule 6: no name logged"
        assert re.search(
            r'"\[WARN\] Error syncing tool \(attribute=%s\): %s",\s*tool\.get\("misp_attribute_id"\)', source
        )

    def test_or_chain_actually_handles_none(self) -> None:
        """Behavioral check: the ``or`` pattern produces a valid string
        when the key is present with a None value. This is the core
        guarantee the source-pins above protect."""
        item = {"value": None, "name": None}
        # Old broken pattern would raise TypeError here:
        # (item.get("value", item.get("name", "N/A"))[:50])
        # New pattern falls through to "N/A":
        assert (item.get("value") or item.get("name") or "N/A")[:50] == "N/A"

        item_value_set = {"value": "203.0.113.5"}
        assert (item_value_set.get("value") or item_value_set.get("name") or "N/A")[:50] == "203.0.113.5"


# ===========================================================================
# Fix 3 (P0-5): NVD checkpoint page-numbering
# ===========================================================================


class TestNvdCheckpointPageMath:
    """NVD baseline MUST NOT use the stale ``wi * 5000`` hard-coded
    multiplier for ``page`` — it produced nonsense page numbers when
    ``batch_size = 2000`` (Bug Hunter HIGH)."""

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return (REPO_ROOT / "src" / "collectors" / "nvd_collector.py").read_text()

    def test_old_broken_page_formula_is_gone(self, source: str) -> None:
        """Neither of the two old broken ``page=`` expressions may
        appear as a live kwarg — only in the explanatory comment that
        documents what the audit found. We strip comment lines before
        checking to avoid a false-positive from our own prose."""
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        assert "wi * 5000 + (idx // batch_size) + 1" not in code, (
            "the old wi*5000-based page kwarg must not reappear in code"
        )
        assert "page=len(windows) * 5000" not in code, (
            "the old final-page expression ``page=len(windows) * 5000`` must not reappear in code"
        )

    def test_total_batches_counter_exists_and_is_used(self, source: str) -> None:
        """The replacement is a monotonic per-API-call counter called
        ``total_batches_done``. It MUST be defined once (seeded from
        checkpoint), incremented per successful batch, and used as the
        ``page`` kwarg in BOTH update_source_checkpoint call sites in
        the baseline block."""
        assert "total_batches_done" in source
        assert "total_batches_done += 1" in source
        assert "page=total_batches_done" in source
        # Two call sites must use the new formula (inner + final).
        assert source.count("page=total_batches_done") >= 2

    def test_counter_seeds_from_current_page_not_page(self, source: str) -> None:
        """Bugbot round-1 catch: ``update_source_checkpoint`` persists
        the ``page=`` kwarg under ``entry["current_page"]``
        (``baseline_checkpoint.py:135``) — NOT under ``"page"``. The
        seed MUST read ``current_page`` so resume actually recovers
        the counter; reading ``"page"`` would always return 0 and the
        counter would restart from scratch on every run."""
        assert 'checkpoint.get("current_page")' in source, (
            "seed must read the ``current_page`` key the writer stores, "
            "not the legacy ``page`` key which always returns 0"
        )
        # And the old broken expression must be gone.
        assert 'int(checkpoint.get("page", 0) or 0)' not in source, (
            'the original broken seed pinned ``.get("page", 0)`` which '
            "always returned 0 because the writer persists under "
            "``current_page`` — Bugbot caught this; don't let it regress"
        )

    def test_counter_resets_to_zero_on_completed_checkpoint(self, source: str) -> None:
        """Bugbot round-2 catch: a fresh baseline run AFTER a previously
        completed one MUST start the counter at 0, not at the prior
        run's final value.  The seed expression reads ``current_page``
        unconditionally, and the resume-detection block only runs when
        ``completed=False``, so the reset for completed checkpoints has
        to be explicit.

        Source-pin: verify the explicit guard is present."""
        assert 'if checkpoint.get("completed"):' in source
        # And the guard's body must reset to 0 (not to the seeded value).
        # Find the completed-branch and assert the reset is there.
        idx = source.find('if checkpoint.get("completed"):')
        assert idx > 0
        branch = source[idx : idx + 200]
        assert "total_batches_done = 0" in branch, (
            "completed-checkpoint branch must explicitly reset the counter to 0 for fresh baseline runs"
        )

    def test_seed_recovers_persisted_page_end_to_end(self, _baseline_checkpoint_outside_the_repo) -> None:
        """End-to-end: persist a fake NVD checkpoint via the real
        ``update_source_checkpoint`` API, then read back the value the
        nvd_collector seed expression would read.  This proves the
        seed + writer key agree, closing the class of bug Bugbot
        caught at the source level (writer persists under
        ``current_page`` but seed was reading ``page``).

        The checkpoint is written to the test's own empty directory outside
        the checkout (``_baseline_checkpoint_outside_the_repo`` in
        ``tests/conftest.py``), which also restores the module's paths."""
        import baseline_checkpoint

        assert baseline_checkpoint.CHECKPOINT_FILE.parent == _baseline_checkpoint_outside_the_repo
        assert not baseline_checkpoint.CHECKPOINT_FILE.is_relative_to(REPO_ROOT)
        assert not baseline_checkpoint.CHECKPOINT_FILE.exists()

        # Simulate what the NVD collector writes on each batch.
        baseline_checkpoint.update_source_checkpoint(
            "nvd",
            page=42,
            items_collected=84000,
            extra={"nvd_window_idx": 3, "nvd_start_index": 4000},
        )

        # Now read back and apply the nvd_collector's seed expression.
        ckpt = baseline_checkpoint.get_source_checkpoint("nvd")
        seeded = int(ckpt.get("current_page") or (max(ckpt.get("pages") or [0]) if ckpt.get("pages") else 0) or 0)
        assert seeded == 42, (
            f"seed expression must recover the persisted ``page`` value; got {seeded}. "
            f"checkpoint keys present: {sorted(ckpt.keys())}"
        )
