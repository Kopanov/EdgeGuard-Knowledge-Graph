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
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))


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
        """Plain-CVE except-clause: no slice of a get that may be None. 2026-12-27: it names the attribute, as the
        actor's does, not the CVE, which only a restricted record may state."""
        assert 'vuln.get("cve_id", "?")[:20]' not in source
        assert re.search(
            r'"\[WARN\] Error syncing plain CVE \(attribute=%s\): %s",\s*vuln\.get\("misp_attribute_id"\)', source
        )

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
    """The page number in the NVD checkpoint of a baseline."""

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return (REPO_ROOT / "src" / "collectors" / "nvd_collector.py").read_text()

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

    @pytest.mark.parametrize("earlier", [None, "interrupted", "completed"])
    def test_the_page_shown_counts_the_requests_of_this_attempt(self, earlier, monkeypatch) -> None:
        """``edgeguard baseline status`` shows the page. Every attempt reads all windows again, so the count starts
        again as well; carried over from an earlier attempt or computed from the window number, it tells the
        operator nothing about how far the run is."""
        from nvd_pages import one_page

        import baseline_checkpoint
        from collectors import nvd_collector as nc

        if earlier:
            baseline_checkpoint.update_source_checkpoint(
                "nvd",
                page=42,
                items_collected=84000,
                completed=earlier == "completed",
                extra={"nvd_window_idx": 3, "nvd_start_index": 4000},
            )
        shown = []

        def record(_self, start, _end, _index, _limit, _extra):
            shown.append(baseline_checkpoint.get_source_checkpoint("nvd").get("current_page"))
            return [{"cve": {"id": f"CVE-2099-{len(shown):04d}", "published": start[:-1], "lastModified": start[:-1]}}]

        monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
        monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
        monkeypatch.setattr(nc.time, "sleep", lambda _seconds: None)
        monkeypatch.setattr(nc.NVDCollector, "_fetch_cves_page", one_page(record))
        monkeypatch.setattr(nc.NVDCollector, "check_service_available", lambda _self: True)
        writer = MagicMock()
        writer.push_items.side_effect = lambda items, **_kw: (len(items), 0)

        status = nc.NVDCollector(misp_writer=writer).collect(baseline=True, baseline_days=365)

        assert status["success"] is True
        assert len(shown) >= 3, "one request per publication window"
        assert shown[1:] == list(range(1, len(shown)))
        checkpoint = baseline_checkpoint.get_source_checkpoint("nvd")
        assert (checkpoint["current_page"], checkpoint["completed"]) == (len(shown), True)
