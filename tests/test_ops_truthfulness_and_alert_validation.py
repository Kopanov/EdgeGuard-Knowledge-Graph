"""Operations truthfulness and inbound alert validation (2026-10 production-readiness check).

`edgeguard preflight` could never report MISP healthy (dict guard vs dataclass), `stats` read keys
the summary never emits, `monitor` always exited 0 and invented breaker states, the fresh-baseline
blast radius showed only EdgeGuard nodes while the wipe deletes every node, `clear misp` lacked the
info-field guard baseline_clean applies, liveness probe failures were logged at DEBUG, the MISP
alert rule paged on the optional workers check, and an alert without ``alert_id`` or with a
non-object ``threat`` was processed (and answered ``enriched=true``) instead of being rejected.
"""

from __future__ import annotations

import inspect
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest
import requests
import requests.adapters

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import clear_misp  # noqa: E402

import alert_processor  # noqa: E402
import baseline_checkpoint  # noqa: E402
import baseline_clean  # noqa: E402
import edgeguard  # noqa: E402
import metrics  # noqa: E402
import parent_dag_liveness  # noqa: E402
from misp_health import MISPHealthCheckResult  # noqa: E402

_ROOT = Path(__file__).resolve().parent.parent


class TestPreflightAndStats:
    def test_preflight_accepts_the_dataclass_health_result(self):
        src = inspect.getsource(edgeguard.cmd_preflight)
        assert 'hasattr(misp_result, "get")' in src
        assert "isinstance(misp_result, dict)" not in src
        healthy = MISPHealthCheckResult(
            healthy=True, status="healthy", checks={}, details={}, timestamp="t", healthy_for_collection=True
        )
        unhealthy = MISPHealthCheckResult(
            healthy=False, status="down", checks={}, details={}, timestamp="t", healthy_for_collection=False
        )
        assert bool(healthy.get("healthy", False)) is True
        assert bool(unhealthy.get("healthy", False)) is False

    def test_stats_reads_the_keys_the_summary_emits(self):
        src = inspect.getsource(edgeguard.cmd_stats)
        assert "success_rate_percent" in src and "average_duration_seconds" in src
        assert "'success_rate'" not in src and "'avg_duration'" not in src
        summary = metrics.PipelineMetrics().get_summary()
        assert "success_rate_percent" in summary and "average_duration_seconds" in summary


class TestStatsLastSync:
    """``stats`` printed a green "Last sync: Never (Noneh ago)" when it read no sync state on the host
    (every host but the pipeline's, or a state file it cannot open or parse); it warns instead, in
    words true for both cases, and never formats a missing age (2026-10-18)."""

    NEVER = {"last_sync": "Never", "age_hours": None}

    def test_no_state_file_is_a_warning(self, capsys):
        edgeguard._print_last_sync(self.NEVER)
        out = capsys.readouterr().out
        assert "⚠" in out and "✓" not in out
        assert "Last sync: no readable sync state file on this host (none found, or unreadable)" in out
        assert "None" not in out and "Never" not in out

    def test_a_recorded_sync_is_a_success_with_a_rounded_age(self, capsys):
        edgeguard._print_last_sync({"last_sync": "2026-10-18 10:00", "age_hours": 2.4567})
        out = capsys.readouterr().out
        assert "✓" in out and "Last sync: 2026-10-18 10:00 (2.5h ago)" in out

    def test_a_missing_age_never_reaches_the_format(self, capsys):
        edgeguard._print_last_sync({"last_sync": "2026-10-18 10:00", "age_hours": None})
        out = capsys.readouterr().out
        assert "⚠" in out and "None" not in out

    def test_stats_misp_off_the_pipeline_host(self, monkeypatch, capsys):
        """The scorecard's case: ``stats --misp`` where no sync state file exists."""
        edgeguard._ensure_runtime_imports()
        unreachable = SimpleNamespace(Neo4jClient=lambda: SimpleNamespace(connect=lambda: False))
        monkeypatch.setitem(sys.modules, "neo4j_client", unreachable)
        monkeypatch.setattr(
            edgeguard,
            "_fetch_misp_event_summary",
            lambda: {"total_events": 2, "total_attributes": 10, "by_source": [], "truncated": False},
        )
        monkeypatch.setattr(edgeguard, "get_sync_status", lambda: dict(self.NEVER))
        args = SimpleNamespace(json=False, full=False, by_zone=False, by_source=False, misp=True)
        assert edgeguard.cmd_stats(args) == 0
        out = capsys.readouterr().out
        assert "MISP Events: 2 events" in out
        assert "Last sync: no readable sync state file on this host" in out
        assert "Noneh" not in out and "Last sync: Never" not in out

    @pytest.mark.parametrize("content", ["{not json", '{"last_sync": "yesterday"}'], ids=["corrupt", "bad-time"])
    def test_an_unreadable_state_file_gets_the_same_true_warning(self, monkeypatch, tmp_path, capsys, content):
        """A state file exists but cannot be parsed: ``get_sync_status`` answers "Never", and the
        warning must not claim that no file was found."""
        (tmp_path / "src").mkdir()
        (tmp_path / "state").mkdir()
        (tmp_path / "state" / "edgeguard_last_neo4j_sync.json").write_text(content)
        (tmp_path / "tmp").mkdir()
        monkeypatch.setattr(edgeguard, "SCRIPT_DIR", str(tmp_path / "src"))
        monkeypatch.setattr(edgeguard.tempfile, "gettempdir", lambda: str(tmp_path / "tmp"))
        sync = edgeguard.get_sync_status()
        assert sync == self.NEVER
        edgeguard._print_last_sync(sync)
        out = capsys.readouterr().out
        assert "⚠" in out and "no readable sync state file on this host" in out
        assert "not found" not in out and "no sync state file found" not in out

    def test_json_output_keeps_the_raw_status(self, monkeypatch, capsys):
        edgeguard._ensure_runtime_imports()
        unreachable = SimpleNamespace(Neo4jClient=lambda: SimpleNamespace(connect=lambda: False))
        monkeypatch.setitem(sys.modules, "neo4j_client", unreachable)
        monkeypatch.setattr(edgeguard, "get_sync_status", lambda: dict(self.NEVER))
        args = SimpleNamespace(json=True, full=False, by_zone=False, by_source=False, misp=False)
        assert edgeguard.cmd_stats(args) == 0
        out = capsys.readouterr().out
        payload = json.loads(out[out.index("{") : out.rindex("}") + 1])
        assert payload["last_sync"] == self.NEVER


class TestMonitor:
    @pytest.fixture(autouse=True)
    def _runtime_names(self):
        # cmd_* functions expect the module-level names main() loads before dispatching
        edgeguard._ensure_runtime_imports()

    def test_breaker_state_is_unknown_when_nothing_wrote_the_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(edgeguard, "get_circuit_breaker_state_file", lambda: str(tmp_path / "absent.json"))
        assert edgeguard.get_circuit_breaker_info() == {"misp": "UNKNOWN", "neo4j": "UNKNOWN"}
        state = tmp_path / "state.json"
        state.write_text(json.dumps({"misp": "OPEN", "neo4j": "CLOSED"}))
        monkeypatch.setattr(edgeguard, "get_circuit_breaker_state_file", lambda: str(state))
        assert edgeguard.get_circuit_breaker_info() == {"misp": "OPEN", "neo4j": "CLOSED"}

    @pytest.mark.parametrize(
        "misp, neo4j, expected",
        [
            ({"status": "HEALTHY", "version": "2.5"}, {"status": "UP", "uri": "bolt://x"}, 0),
            ({"status": "DEGRADED", "version": "2.5"}, {"status": "UP", "uri": "bolt://x"}, 0),
            ({"status": "ERROR", "error": "refused"}, {"status": "UP", "uri": "bolt://x"}, 1),
            ({"status": "HEALTHY", "version": "2.5"}, {"status": "DOWN", "error": "refused"}, 1),
        ],
    )
    def test_monitor_exit_code_reflects_component_state(self, monkeypatch, capsys, misp, neo4j, expected):
        monkeypatch.setattr(edgeguard, "get_misp_status", lambda: misp)
        monkeypatch.setattr(edgeguard, "get_neo4j_status", lambda: neo4j)
        monkeypatch.setattr(edgeguard, "get_sync_status", lambda: {"last_sync": "Never", "age_hours": None})
        monkeypatch.setattr(edgeguard, "get_circuit_breaker_info", lambda: {"misp": "UNKNOWN", "neo4j": "UNKNOWN"})
        assert edgeguard.cmd_monitor(SimpleNamespace()) == expected
        assert "UNKNOWN" in capsys.readouterr().out


class _FakeResponse:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else []

    def json(self):
        return self._payload


class _FakeMispSession:
    """Search returns the foreign event on every page (it is never deleted); EdgeGuard events vanish once deleted."""

    def __init__(self):
        self.headers = {}
        self.deleted = []
        self.events = {
            "1": {"id": "1", "info": "EdgeGuard OTX pulses"},
            "2": {"id": "2", "info": "Partner event about CVEs (searchall hit on an attribute)"},
            "3": {"id": "3", "info": "[EdgeGuard] NVD CVEs"},
        }
        self.gets = 0

    def get(self, url, **kwargs):
        self.gets += 1
        return _FakeResponse(200, [dict(e) for e in self.events.values()])

    def delete(self, url, **kwargs):
        eid = url.rsplit("/", 1)[-1]
        self.deleted.append(eid)
        self.events.pop(eid, None)
        return _FakeResponse(200, {})


class _MispAdapter(requests.adapters.HTTPAdapter):
    """A MISP behind a real ``requests.Session``: ``/events/index`` honours ``limit`` and ``page``, ``DELETE``
    removes the event. With ``delete_redirects`` a DELETE answers 302 to the login page, which answers 200
    (an API key without delete rights); the session's own redirect handling decides what the client sees."""

    def __init__(self, events, *, delete_redirects=False, index_status=200):
        super().__init__()
        self.events = dict(events)
        self.delete_redirects = delete_redirects
        self.index_status = index_status
        self.index_reads = 0
        self.deletes = 0

    @staticmethod
    def _response(request, status, payload=None, headers=None):
        resp = requests.Response()
        resp.status_code = status
        resp.request = request
        resp.url = request.url
        resp._content = json.dumps(payload).encode() if payload is not None else b"<html>login</html>"
        resp._content_consumed = True
        resp.encoding = "utf-8"
        resp.headers.update(headers or {})
        return resp

    def send(self, request, **kwargs):
        parsed = urlparse(request.url)
        if parsed.path == "/events/index":
            self.index_reads += 1
            if self.index_status != 200:
                return self._response(request, self.index_status, {"message": "Authentication failed"})
            query = parse_qs(parsed.query)
            limit, page = int(query["limit"][0]), int(query.get("page", ["1"])[0])
            rows = list(self.events.values())[(page - 1) * limit : page * limit]
            return self._response(request, 200, [dict(row) for row in rows])
        if parsed.path.startswith("/events/") and request.method == "DELETE":
            self.deletes += 1
            if self.delete_redirects:
                return self._response(request, 302, {}, {"Location": "https://misp.test/users/login"})
            self.events.pop(parsed.path.rsplit("/", 1)[-1], None)
            return self._response(request, 200, {"saved": True})
        if parsed.path == "/users/login":
            return self._response(request, 200)
        raise AssertionError(f"unexpected request {request.method} {request.url}")


def _edgeguard_events(count, first_id=1):
    ids = range(first_id, first_id + count)
    return {str(i): {"id": str(i), "info": f"EdgeGuard-nvd-2026-01-01-part{i}"} for i in ids}


@pytest.fixture
def misp_behind_session(monkeypatch):
    """Install ``_MispAdapter`` on the session ``cmd_clear_misp`` or ``scripts/clear_misp.py`` opens; returns a
    factory for the adapter."""

    def install(events, **kwargs):
        edgeguard._ensure_runtime_imports()
        monkeypatch.setattr(edgeguard, "MISP_URL", "https://misp.test")
        monkeypatch.setattr(clear_misp, "MISP_URL", "https://misp.test")
        adapter = _MispAdapter(events, **kwargs)
        real_session = requests.Session

        def session():
            sess = real_session()
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            return sess

        monkeypatch.setattr(requests, "Session", session)
        return adapter

    return install


@pytest.mark.network  # requests.Session.request runs for real; ``_MispAdapter`` answers every request, none leaves
class TestClearMispIsComplete:
    """``edgeguard clear misp`` stopped after 20 rounds of 500 (10,000 events), never looked at what was left, and
    reported ``Deleted 10000/10000`` with exit 0; ``clear all`` then printed a full reset (2026-12-03). It now pages
    until the index lists no EdgeGuard event, and a clear that reaches the safety cap re-reads the index and fails
    while one is left. A DELETE redirected to the login page was followed, answered 200 and counted as deleted."""

    def test_more_than_ten_thousand_events_are_all_deleted(self, misp_behind_session, capsys):
        misp = misp_behind_session(_edgeguard_events(10_600))
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 0, out
        assert misp.events == {} and misp.deletes == 10_600
        assert "Deleted 10600/10600 EdgeGuard events" in out

    def test_a_clear_that_reaches_the_safety_cap_fails_and_names_what_is_left(
        self, misp_behind_session, monkeypatch, capsys
    ):
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_MAX_ROUNDS", 3)
        misp = misp_behind_session(_edgeguard_events(10_600))
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 1, out
        assert len(misp.events) == 10_600 - 1_500
        assert "safety cap of 3 rounds after deleting 1500 EdgeGuard events" in out
        assert "MISP still lists 500 EdgeGuard event(s) on the first index page, more may follow" in out
        assert "Deleted 1500/1500" not in out

    def test_clear_all_does_not_report_a_full_reset_when_events_are_left(
        self, misp_behind_session, monkeypatch, capsys
    ):
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_MAX_ROUNDS", 3)
        monkeypatch.setattr(edgeguard, "cmd_clear_neo4j", lambda args: 0)
        misp_behind_session(_edgeguard_events(1_600))
        rc = edgeguard.cmd_clear_all(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 1
        assert "Full reset complete" not in out and "Partial reset — not cleared: MISP, checkpoints;" in out

    def test_clear_all_keeps_the_checkpoints_when_the_misp_clear_did_not_finish(
        self, misp_behind_session, monkeypatch, capsys
    ):
        # The checkpoints describe what MISP still holds (cursors, report_pending, otx_retry_pulses): a clear all
        # whose MISP step did not finish must not wipe them, as scripts/clear_misp.py does not.
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_MAX_ROUNDS", 3)
        monkeypatch.setattr(edgeguard, "cmd_clear_neo4j", lambda args: 0)
        misp_behind_session(_edgeguard_events(1_600))
        baseline_checkpoint.update_source_incremental("mitre", mitre_bundle_etag='"v1"')
        rc = edgeguard.cmd_clear_all(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 1
        assert "Checkpoints kept: the MISP clear did not finish" in out
        assert "Partial reset — not cleared: MISP, checkpoints;" in out
        assert baseline_checkpoint.get_source_incremental("mitre") == {"mitre_bundle_etag": '"v1"'}

    def test_clear_all_is_a_partial_reset_when_the_checkpoint_clear_fails(
        self, misp_behind_session, monkeypatch, capsys
    ):
        # Neo4j and MISP are cleared; the checkpoint clear raises (e.g. its lock file cannot be opened). It printed a
        # warning, then "Full reset complete" with exit 0, and the incremental state stayed.
        monkeypatch.setattr(edgeguard, "cmd_clear_neo4j", lambda args: 0)
        misp = misp_behind_session(_edgeguard_events(3))
        baseline_checkpoint.update_source_incremental("mitre", mitre_bundle_etag='"v1"')

        def lock_fails(*args, **kwargs):
            raise PermissionError(13, "Permission denied", str(baseline_checkpoint._checkpoint_lock_path()))

        monkeypatch.setattr(baseline_checkpoint, "_atomic_acquire_lock_fd", lock_fails)
        rc = edgeguard.cmd_clear_all(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert misp.events == {}
        assert rc == 1, out
        assert "Full reset complete" not in out
        assert "Could not clear checkpoints (PermissionError" in out
        assert "Partial reset — not cleared: checkpoints;" in out
        assert baseline_checkpoint.get_source_incremental("mitre") == {"mitre_bundle_etag": '"v1"'}

    def test_a_full_page_of_other_systems_events_does_not_hide_edgeguard_events_behind_it(
        self, misp_behind_session, capsys
    ):
        # searchall hits on an attribute or comment; the info does not name EdgeGuard, so the clear keeps them
        foreign = {str(i): {"id": str(i), "info": "Partner event about CVEs"} for i in range(1, 501)}
        misp = misp_behind_session({**foreign, **_edgeguard_events(30, first_id=1001)})
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 0, out
        assert set(misp.events) == set(foreign)
        assert "Deleted 30/30" in out and "500 skipped" in out

    def test_kept_pages_ahead_of_edgeguard_events_are_climbed_once(self, misp_behind_session, monkeypatch, capsys):
        # Ten full pages of other systems' events, then six pages of EdgeGuard events. After a round that deletes,
        # the walk reads the same page again instead of starting over at page 1, so the rounds grow with the pages
        # (about 10 + 6 + 1), not with their square (restarting at page 1 needed about 6 x 11 rounds and hit a cap
        # of 25 with EdgeGuard events left).
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_PAGE_SIZE", 5)
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_MAX_ROUNDS", 25)
        foreign = {str(i): {"id": str(i), "info": "Partner event about CVEs"} for i in range(1, 51)}
        misp = misp_behind_session({**foreign, **_edgeguard_events(30, first_id=1001)})
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 0, out
        assert set(misp.events) == set(foreign)
        assert "Deleted 30/30" in out
        assert misp.index_reads <= 20

    def test_a_delete_redirected_to_the_login_page_is_a_failure(self, misp_behind_session, capsys):
        misp = misp_behind_session(_edgeguard_events(3), delete_redirects=True)
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 1, out
        assert len(misp.events) == 3
        assert "Partial clear: deleted 0/3 EdgeGuard events (3 failed)" in out


def _run_clear_misp_script(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["clear_misp.py", *argv])
    with pytest.raises(SystemExit) as exited:
        clear_misp.main()
    return exited.value.code


@pytest.mark.network  # requests.Session.request runs for real; ``_MispAdapter`` answers every request, none leaves
class TestClearMispScriptIsComplete:
    """``scripts/clear_misp.py`` read one index page of 1,000 events, answered an empty list when the listing failed
    (logged as "No EdgeGuard events found"), counted a redirected DELETE as deleted, and then cleared every
    checkpoint with exit 0, also after ``--old`` (2026-12-03). The checkpoints hold ``report_pending`` and the OTX
    retry list: records still to be pushed to MISP were forgotten while MISP kept its events."""

    @pytest.fixture(autouse=True)
    def _incremental_state(self):
        baseline_checkpoint.update_source_incremental("mitre", mitre_bundle_etag='"v1"')

    @staticmethod
    def _checkpoints_kept():
        return baseline_checkpoint.get_source_incremental("mitre") == {"mitre_bundle_etag": '"v1"'}

    def test_more_than_ten_thousand_events_are_all_deleted_then_the_checkpoints_cleared(
        self, misp_behind_session, monkeypatch
    ):
        misp = misp_behind_session(_edgeguard_events(10_600))
        assert _run_clear_misp_script(monkeypatch, "--force") == 0
        assert misp.events == {} and misp.deletes == 10_600
        assert not baseline_checkpoint.CHECKPOINT_FILE.exists()

    def test_a_failed_listing_fails_and_keeps_the_checkpoints(self, misp_behind_session, monkeypatch, caplog):
        misp = misp_behind_session(_edgeguard_events(3), index_status=403)
        assert _run_clear_misp_script(monkeypatch, "--force") == 1
        assert len(misp.events) == 3 and misp.deletes == 0
        assert self._checkpoints_kept()
        assert "No EdgeGuard events found" not in caplog.text
        assert "MISP returned 403" in caplog.text and "the checkpoints are kept" in caplog.text

    def test_a_redirected_delete_fails_and_keeps_the_checkpoints(self, misp_behind_session, monkeypatch, caplog):
        misp = misp_behind_session(_edgeguard_events(3), delete_redirects=True)
        assert _run_clear_misp_script(monkeypatch, "--force") == 1
        assert len(misp.events) == 3
        assert self._checkpoints_kept()
        assert "Partial clear: deleted 0/3 EdgeGuard events (3 failed)" in caplog.text

    def test_a_clear_that_reaches_the_safety_cap_fails_and_keeps_the_checkpoints(
        self, misp_behind_session, monkeypatch, caplog
    ):
        monkeypatch.setattr(baseline_clean, "MISP_CLEAR_MAX_ROUNDS", 3)
        misp = misp_behind_session(_edgeguard_events(1_600))
        assert _run_clear_misp_script(monkeypatch, "--force") == 1
        assert len(misp.events) == 100
        assert self._checkpoints_kept()
        assert "MISP still lists 100 EdgeGuard event(s)" in caplog.text

    def test_an_old_only_run_keeps_the_checkpoints(self, misp_behind_session, monkeypatch):
        events = {
            "1": {"id": "1", "info": "EdgeGuard-nvd-2020-01-01", "date": "2020-01-01"},
            "2": {"id": "2", "info": "EdgeGuard-nvd-today", "date": datetime.now(timezone.utc).strftime("%Y-%m-%d")},
        }
        misp = misp_behind_session(events)
        assert _run_clear_misp_script(monkeypatch, "--old", "30") == 0
        assert set(misp.events) == {"2"}
        assert self._checkpoints_kept()

    def test_an_old_run_with_a_failed_listing_fails(self, misp_behind_session, monkeypatch):
        misp_behind_session(_edgeguard_events(3), index_status=500)
        assert _run_clear_misp_script(monkeypatch, "--old", "30") == 1
        assert self._checkpoints_kept()

    def test_the_listing_reads_every_page(self, misp_behind_session, monkeypatch):
        misp_behind_session(_edgeguard_events(1_200))
        listed = clear_misp.MISPClearer().list_edgeguard_events()
        assert listed is not None and len(listed) == 1_200
        assert _run_clear_misp_script(monkeypatch, "--dry-run") == 0
        assert self._checkpoints_kept()

    def test_the_checkpoints_are_not_cleared_when_the_checkpoint_clear_fails(self, misp_behind_session, monkeypatch):
        misp = misp_behind_session(_edgeguard_events(3))

        def lock_fails(*args, **kwargs):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(baseline_checkpoint, "_atomic_acquire_lock_fd", lock_fails)
        assert _run_clear_misp_script(monkeypatch, "--force") == 1
        assert misp.events == {}
        assert self._checkpoints_kept()


class TestDestructiveFlows:
    def test_clear_misp_applies_the_info_guard(self):
        # The CLI and scripts/clear_misp.py share the clear of baseline_clean, which carries the guard.
        assert "clear_misp_edgeguard_events(" in inspect.getsource(edgeguard.cmd_clear_misp)
        assert "clear_misp_edgeguard_events(" in inspect.getsource(clear_misp.MISPClearer.clear_all)
        src = inspect.getsource(baseline_clean.clear_misp_edgeguard_events)
        assert '"EdgeGuard" not in _misp_index_row_info(ev)' in src and "continue" in src

    def test_clear_misp_skips_false_positives_and_terminates(self, monkeypatch, capsys):
        """Bugbot on #150: a skipped search hit used to stay in page 1 forever (loop to the page cap)
        and then count as a failed delete. Only the two EdgeGuard-named events are deleted, the
        loop stops when a page holds nothing new, and the command exits 0."""
        import requests

        edgeguard._ensure_runtime_imports()
        fake = _FakeMispSession()
        monkeypatch.setattr(requests, "Session", lambda: fake)
        monkeypatch.setattr(edgeguard, "apply_misp_http_host_header", lambda s: None, raising=False)
        rc = edgeguard.cmd_clear_misp(SimpleNamespace(force=True))
        out = capsys.readouterr().out
        assert rc == 0, out
        assert sorted(fake.deleted) == ["1", "3"]
        assert fake.gets <= 3, "the loop must stop once only skipped events remain"
        assert "Deleted 2/2" in out and "1 skipped" in out

    def test_probe_total_and_blast_radius_render(self):
        client = MagicMock()
        client.run.return_value = [{"cnt": 25}]
        assert baseline_clean._probe_neo4j_total(client) == (25, None)
        failing = MagicMock()
        failing.run.side_effect = RuntimeError("down")
        # 2026-12-03: a failed probe reports its error, so the backup gate can tell it from an empty database.
        assert baseline_clean._probe_neo4j_total(failing) == (0, "RuntimeError: down")
        # A COUNT query always returns one row: none (Neo4jClient.run's [] on a terminal error) is a failure.
        for rows in ([], [{}], [{"cnt": None}]):
            empty = MagicMock()
            empty.run.return_value = rows
            count, err = baseline_clean._probe_neo4j_total(empty)
            assert count == 0 and err is not None, rows
        zero = MagicMock()
        zero.run.return_value = [{"cnt": 0}]
        assert baseline_clean._probe_neo4j_total(zero) == (0, None)
        state = baseline_clean.BaselineState(neo4j_count=10, neo4j_total_count=25, neo4j_total_ok=True, neo4j_ok=True)
        text = state.render_summary()
        assert "Neo4j EdgeGuard nodes:" in text and "25" in text
        assert "15 not created by EdgeGuard" in text and "kept unless the wipe scope is 'all'" in text
        same = baseline_clean.BaselineState(
            neo4j_count=10, neo4j_total_count=10, neo4j_total_ok=True, neo4j_ok=True
        ).render_summary()
        assert "not created by EdgeGuard" not in same
        # 2026-12-03: an unreadable total is named, not left out (the partner count would be silently missing).
        unread = baseline_clean.BaselineState(neo4j_count=10, neo4j_total_count=10, neo4j_ok=True).render_summary()
        assert "Neo4j nodes in total:" in unread and "unreadable" in unread


class TestOperatorVisibility:
    def test_liveness_probe_failures_are_warnings(self):
        src = inspect.getsource(parent_dag_liveness)
        assert 'logger.warning("Liveness probe API error' in src
        assert 'logger.warning("Liveness probe non-dict response' in src
        assert 'logger.debug("Liveness probe API error' not in src

    def test_misp_unhealthy_rule_ignores_the_optional_workers_check(self):
        rules = (_ROOT / "prometheus" / "alerts.yml").read_text()
        assert 'expr: edgeguard_misp_health{check_type!="workers"} == 0' in rules
        assert "expr: edgeguard_misp_health == 0" not in rules


class TestInboundAlertValidation:
    @pytest.mark.parametrize(
        "payload, fragment",
        [
            ({"zone": "energy", "threat": {"indicator": "1.2.3.4", "type": "ipv4"}}, "alert_id"),
            ({"alert_id": "", "threat": {}}, "alert_id"),
            ({"alert_id": 42, "threat": {}}, "alert_id"),
            ({"alert_id": "a-1", "threat": "x"}, "threat"),
            ({"alert_id": "a-1", "threat": ["x"]}, "threat"),
        ],
    )
    def test_invalid_payloads_are_named(self, payload, fragment):
        reason = alert_processor._invalid_payload_reason(payload)
        assert reason and fragment in reason

    @pytest.mark.parametrize(
        "payload", [{"alert_id": "a-1"}, {"alert_id": "a-1", "threat": {}}, {"alert_id": "a-1", "threat": None}]
    )
    def test_valid_payloads_pass(self, payload):
        assert alert_processor._invalid_payload_reason(payload) is None

    def test_null_threat_is_normalised_for_the_write_path(self, monkeypatch):
        """Bugbot on #150: ``threat: null`` passed validation but the write path received the raw
        payload with ``None`` and crashed before persisting the Alert node."""
        proc = alert_processor.AlertProcessor.__new__(alert_processor.AlertProcessor)
        proc.neo4j = MagicMock()
        monkeypatch.setattr(proc, "connect", lambda: True)
        payload = {"alert_id": "a-3", "zone": "energy", "threat": None}
        try:
            proc.process_alert(payload)
        except Exception:  # enrichment against a MagicMock graph may fail later; the write call is what matters
            pass
        proc.neo4j.process_complete_resilmesh_alert.assert_called_once()
        written = proc.neo4j.process_complete_resilmesh_alert.call_args.args[0]
        # the canonicaliser fills indicator/type into the (now dict) threat before the write
        assert isinstance(written["threat"], dict) and written["alert_id"] == "a-3"

    def test_process_alert_rejects_before_touching_the_database(self, monkeypatch, caplog):
        proc = alert_processor.AlertProcessor.__new__(alert_processor.AlertProcessor)
        proc.neo4j = MagicMock()

        def must_not_connect():
            raise AssertionError("connect() must not be called for an invalid payload")

        monkeypatch.setattr(proc, "connect", must_not_connect)
        with caplog.at_level("WARNING", logger="alert_processor"):
            resp = proc.process_alert({"zone": "energy", "threat": {"indicator": "1.2.3.4", "type": "ipv4"}})
        assert resp.enriched is False
        assert "alert_id" in resp.query_metadata["error"]
        assert any("[ALERT-REJECTED]" in r.message for r in caplog.records)
        assert not any("1.2.3.4" in r.message for r in caplog.records), "payload values must not be logged"
        resp2 = proc.process_alert({"alert_id": "a-2", "threat": "not-an-object"})
        assert resp2.enriched is False and "threat" in resp2.query_metadata["error"]
