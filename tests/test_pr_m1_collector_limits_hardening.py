"""
PR-M1 — Collector baseline-limit hardening.

Closes the subset of §7 audit findings that are pure wins (no trade-off
against upstream API quotas):

- §7-H3 (NVD): run-level ``limit`` silently truncates the windowed
  baseline collection by up to 99% when an operator leaks an
  incremental-style ``EDGEGUARD_BASELINE_COLLECTION_LIMIT`` into the
  baseline path. Guard: in baseline the limit is IGNORED with a
  WARNING pointing the operator at the leak.

- §7-H6 (VirusTotal): default substitute raised from 20 to 100. VT
  free tier is 4 req/min × 500 req/day; at ``limit=100`` the
  collector consumes ~100-105 API calls (~26 min wall-clock, well
  under the daily quota). Inner per-batch caps raised from 10 → 50
  so the new default actually flows through to the fetchers.

- §7-H7 (Energy / Healthcare placeholders): return
  ``make_skipped_optional_source(..., skip_reason_class="placeholder")``
  instead of silent ``count=0`` so the sector feeds surface on the
  skip dashboard with a clear reason.

- §7-H8 (ThreatFox): baseline_days was sent verbatim even though the
  abuse.ch ``get_iocs`` ``days`` parameter hard-caps at 7 (per docs,
  "Min: 1, Max: 7"). Baseline now clamps ``days`` to 7 and logs a
  pointer to the documented bulk JSON/CSV export for historical >7d.

OTX H1 is deliberately NOT addressed here — the current ``max_pages
= 200`` produces ~100k graph nodes/relationships in production, is
within the free-tier throttle, and raising it is a planned env-knob
follow-up for paid-tier operators (see docs/COLLECTORS.md).

## Test strategy

Source-pin each behaviour change so a future refactor that
regresses to the pre-fix form fails loudly. Runtime behaviour is
covered at unit level where it can be cheaply mocked (placeholders,
ThreatFox clamp).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


# ===========================================================================
# §7-H3 — NVD: defensive guard against incremental-limit leak
# ===========================================================================


class TestNvdBaselineIgnoresRunLevelLimit:
    """In baseline mode the NVD collector MUST ignore a non-None
    ``limit`` (it would truncate the full windowed collection) and
    emit a WARNING so the operator can see the leak."""

    @pytest.mark.parametrize("push", [True, False], ids=["pushed", "returned"])
    def test_the_limit_does_not_cut_the_baseline(self, push, monkeypatch, caplog) -> None:
        """A run-level limit of 1 (``EDGEGUARD_BASELINE_COLLECTION_LIMIT``, copied from an incremental configuration)
        once cut the whole period to the first CVEs without a word."""
        from nvd_pages import one_page

        from collectors import nvd_collector as nc

        def record(_self, start, _end, _index, _limit, _extra):
            return [
                {"cve": {"id": f"CVE-W{n}-{start[:10]}", "published": start[:-1], "lastModified": start[:-1]}}
                for n in range(3)
            ]

        monkeypatch.setenv("EDGEGUARD_NVD_BASELINE_KEV_SWEEP", "false")
        monkeypatch.delenv("EDGEGUARD_NVD_EXTRA_CVE_IDS", raising=False)
        monkeypatch.setattr(nc.time, "sleep", lambda _seconds: None)
        monkeypatch.setattr(nc.NVDCollector, "_fetch_cves_page", one_page(record))
        monkeypatch.setattr(nc.NVDCollector, "check_service_available", lambda _self: True)
        writer = MagicMock()
        writer.push_items.side_effect = lambda items, **_kw: (len(items), 0)
        now = nc._utc_now()
        windows = len(list(nc.iter_nvd_published_windows(now - nc.timedelta(days=365), now)))
        with caplog.at_level(logging.WARNING):
            result = nc.NVDCollector(misp_writer=writer).collect(
                limit=1, baseline=True, baseline_days=365, push_to_misp=push
            )
        items = writer.push_items.call_args.args[0] if push else result
        assert windows > 1 and len(items) == 3 * windows
        # The operator sees which value had no effect.
        assert "NVD baseline: ignoring run-level limit=1" in caplog.text


# ===========================================================================
# §7-H6 — VirusTotal: per-run lookups follow the free-tier budget
# ===========================================================================


class TestVirusTotalDefaultLimit:
    """``vt_collector`` performs lookups (free tier: 4/min, 500/day). A
    baseline run passes ``limit=None``; that must resolve to the per-run cap
    (``EDGEGUARD_VIRUSTOTAL_MAX_LOOKUPS_PER_RUN``, default 60), never to an
    unbounded run and never to the pre-2026-10 incremental default of 20."""

    def test_baseline_limit_none_resolves_to_the_per_run_cap(self, tmp_path, monkeypatch) -> None:
        from unittest.mock import MagicMock

        from collectors import vt_collector as mod
        from collectors.virustotal_budget import MAX_LOOKUPS_PER_RUN_DEFAULT

        monkeypatch.setenv("EDGEGUARD_VIRUSTOTAL_BUDGET_PATH", str(tmp_path / "vt.json"))
        monkeypatch.delenv("EDGEGUARD_VIRUSTOTAL_MAX_LOOKUPS_PER_RUN", raising=False)
        monkeypatch.delenv("EDGEGUARD_VIRUSTOTAL_DAILY_BUDGET", raising=False)
        vt = mod.VTCollector(misp_writer=MagicMock())
        vt.api_key = "k" * 64
        wanted: list[int] = []
        monkeypatch.setattr(vt, "_candidate_hashes", lambda n, budget: wanted.append(n) or [])
        vt.collect(limit=None, push_to_misp=True, baseline=True)
        assert wanted == [MAX_LOOKUPS_PER_RUN_DEFAULT]
        assert MAX_LOOKUPS_PER_RUN_DEFAULT == 60


# ===========================================================================
# §7-H7 — Energy / Healthcare placeholders return skipped status
# ===========================================================================


class TestPlaceholderCollectorsReturnSkippedStatus:
    """Placeholder sector feeds (``energy_feed_collector``,
    ``healthcare_feed_collector``) MUST return
    ``make_skipped_optional_source`` with
    ``skip_reason_class="placeholder"`` when ``push_to_misp=True``, so
    they appear on the Airflow/Grafana skip dashboard with a clear
    reason instead of silent ``count=0``."""

    def _mk_collector(self, module_name: str, class_name: str):
        # Lazy import — collectors pull in optional deps (MISP, requests)
        # that may be heavy; we only need the class for a placeholder
        # collect() call.
        import importlib

        mod = importlib.import_module(f"collectors.{module_name}")
        cls = getattr(mod, class_name)
        # Inject a MagicMock MISPWriter so we don't need real MISP
        return cls(misp_writer=MagicMock())

    def test_energy_placeholder_returns_skipped_status(self) -> None:
        collector = self._mk_collector("energy_feed_collector", "EnergyCollector")
        result = collector.collect(push_to_misp=True)
        assert isinstance(result, dict), "placeholder collect() must return a status dict, not a list"
        assert result.get("success") is True, "placeholder is not a failure — success must be True"
        assert result.get("skipped") is True, "placeholder must be marked skipped"
        assert result.get("skip_reason_class") == "placeholder", (
            f"placeholder must use skip_reason_class='placeholder', got {result.get('skip_reason_class')!r}"
        )
        assert result.get("count") == 0
        # The reason text should point operators at the implementation plan
        assert "placeholder" in (result.get("skip_reason") or "").lower()

    def test_healthcare_placeholder_returns_skipped_status(self) -> None:
        collector = self._mk_collector("healthcare_feed_collector", "HealthcareCollector")
        result = collector.collect(push_to_misp=True)
        assert isinstance(result, dict)
        assert result.get("success") is True
        assert result.get("skipped") is True
        assert result.get("skip_reason_class") == "placeholder"
        assert result.get("count") == 0
        assert "placeholder" in (result.get("skip_reason") or "").lower()

    def test_placeholders_accept_baseline_kwargs(self) -> None:
        """DAG signature-inspection routes based on kwargs; the
        placeholders MUST accept ``baseline`` and ``baseline_days``
        (previously they raised ``TypeError`` and fell into the else
        branch, silently returning ``count=0``)."""
        energy = self._mk_collector("energy_feed_collector", "EnergyCollector")
        healthcare = self._mk_collector("healthcare_feed_collector", "HealthcareCollector")
        # Should not raise
        energy.collect(push_to_misp=True, baseline=True, baseline_days=730)
        healthcare.collect(push_to_misp=True, baseline=True, baseline_days=730)


# ===========================================================================
# §7-H8 — ThreatFox: clamp days to [1, 7] (abuse.ch API hard cap)
# ===========================================================================


class TestThreatFoxDaysClampedToApiMax:
    """The ThreatFox ``get_iocs`` endpoint hard-caps ``days`` at 7
    (abuse.ch docs: "Min: 1, Max: 7"). Baseline MUST clamp the
    request and log a pointer to the bulk export."""

    @pytest.fixture(scope="class")
    def source(self) -> str:
        return (SRC / "collectors" / "global_feed_collector.py").read_text()

    def test_threatfox_clamp_present(self, source: str) -> None:
        """The fix applies ``days = max(1, min(7, int(days)))`` so
        out-of-range values (730, negative, 0) are all bounded."""
        assert "days = max(1, min(7, int(days)))" in source, (
            "ThreatFox baseline must clamp days to [1, 7] — the API hard cap"
        )

    def test_threatfox_clamp_actually_runs_in_baseline(self, monkeypatch) -> None:
        """Behavioural check: drive ``collect(baseline=True,
        baseline_days=730)`` with a mocked ``_fetch_iocs`` and assert
        the ``days`` argument observed by the fetcher is 7, not 730."""
        import collectors.global_feed_collector as gfc

        collector = gfc.ThreatFoxCollector.__new__(gfc.ThreatFoxCollector)
        collector.source_name = "threatfox"
        collector.api_key = "fake-but-non-placeholder-key"
        collector.misp_writer = MagicMock()
        collector.misp_writer.push_indicators.return_value = (0, 0)

        # Avoid circuit-breaker / rate-limiter side effects
        monkeypatch.setattr(gfc.THREATFOX_CIRCUIT_BREAKER, "can_execute", lambda: True)
        monkeypatch.setattr(gfc.THREATFOX_CIRCUIT_BREAKER, "record_success", lambda: None)
        monkeypatch.setattr(gfc.THREATFOX_RATE_LIMITER, "wait_if_needed", lambda: None)
        # The optional-key check must pass so we don't short-circuit
        monkeypatch.setattr(gfc, "optional_api_key_effective", lambda *a, **k: True)

        observed_days: list = []

        def fake_fetch(days: int):
            observed_days.append(days)
            # Return an empty but well-formed response so collect() exits cleanly
            return {"query_status": "ok", "data": []}

        collector._fetch_iocs = fake_fetch  # type: ignore[method-assign]

        collector.collect(push_to_misp=True, baseline=True, baseline_days=730)

        assert observed_days, "collect() should have invoked _fetch_iocs at least once"
        assert all(d == 7 for d in observed_days), (
            f"ThreatFox baseline must clamp days to 7 (API cap); got {observed_days}"
        )

    def test_threatfox_clamp_log_fires_when_requested_exceeds_7(
        self, monkeypatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The INFO log with the bulk-export pointer fires ONLY when
        the operator actually requested >7 days — an incremental call
        with ``days=3`` should not log the clamp notice."""
        import collectors.global_feed_collector as gfc

        collector = gfc.ThreatFoxCollector.__new__(gfc.ThreatFoxCollector)
        collector.source_name = "threatfox"
        collector.api_key = "fake"
        collector.misp_writer = MagicMock()
        collector.misp_writer.push_indicators.return_value = (0, 0)
        monkeypatch.setattr(gfc.THREATFOX_CIRCUIT_BREAKER, "can_execute", lambda: True)
        monkeypatch.setattr(gfc.THREATFOX_CIRCUIT_BREAKER, "record_success", lambda: None)
        monkeypatch.setattr(gfc.THREATFOX_RATE_LIMITER, "wait_if_needed", lambda: None)
        monkeypatch.setattr(gfc, "optional_api_key_effective", lambda *a, **k: True)

        def fake_fetch(days: int):
            return {"query_status": "ok", "data": []}

        collector._fetch_iocs = fake_fetch  # type: ignore[method-assign]

        # Case 1: baseline with days > 7 → clamp log fires
        with caplog.at_level(logging.INFO, logger=gfc.logger.name):
            collector.collect(push_to_misp=True, baseline=True, baseline_days=365)
        clamped = [rec.message for rec in caplog.records if "clamped to days=7" in rec.message]
        assert clamped, "baseline_days=365 should emit the clamp log"
        assert "https://threatfox.abuse.ch/export/ " in clamped[0], "the log names where the older records are"
        caplog.clear()

        # Case 2: incremental with days=3 → no clamp log
        with caplog.at_level(logging.INFO, logger=gfc.logger.name):
            collector.collect(push_to_misp=True, baseline=False, days=3)
        assert not any("clamped to days=" in rec.message for rec in caplog.records), (
            "incremental days=3 is inside the cap — no clamp log should fire"
        )
