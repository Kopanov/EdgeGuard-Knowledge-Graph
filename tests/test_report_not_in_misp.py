"""The ``report_not_in_misp`` list (2026-11-28, ``src/report_records.py``, build spec §3.10).

Per source, beside ``report_pending`` in the collector's incremental state, the records MISP will not hold as the
record says and no push tries again: given up by the pending list (``given_up``), in a foreign event (``foreign``),
deleted in MISP (``deleted_in_misp``), or failing for good otherwise (``permanent``). The graph's checks exclude them
from the records an item cites (acceptance check 17h with ``--report-state``, INV-7). An entry leaves when a push
settles its record; the list keeps the newest 1,000 entries and names those it drops; the fresh wipe clears it;
``edgeguard checkpoint status`` shows it. The end-to-end tests run ``MISPWriter.push_reports`` against the
recorded-answer double and hand its stats to ``note_report_push``.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from report_misp_double import URL, ReportMisp  # noqa: E402

import baseline_checkpoint  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_records as rr  # noqa: E402
from collectors import misp_writer as mw  # noqa: E402

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
OTX_A = "alienvault_otx:6abf0b86fb14812f2dc84f0a"
OTX_B = "alienvault_otx:6abf0b86fb14812f2dc84f0b"
ICS_A = "cisa_ics:ICSA-26-281-01"


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_LOCK_PATH", str(tmp_path / "event.lock"))
    monkeypatch.setenv("EDGEGUARD_MISP_REPORT_THROTTLE_SEC", "0")
    monkeypatch.delenv("EDGEGUARD_REPORT_PENDING_MAX_DAYS", raising=False)
    monkeypatch.delenv("EDGEGUARD_MISP_EVENT_SPLIT_ABOVE", raising=False)


def _listed(state_source: str = "otx"):
    return [
        (e["record_ref"], e["reason"])
        for e in baseline_checkpoint.get_source_incremental(state_source).get(rr.NOT_IN_MISP_STATE_KEY, [])
    ]


def _record(n: int, **changes):
    fields = {"record_id": f"6abf0b86fb14812f2dc84f{n:02d}", "title": f"Pulse {n}", "tlp": "white"}
    fields.update(changes)
    return rr.build_record("alienvault_otx", fields)


class TestTheList:
    def test_given_up_and_permanent_records_go_on_it_and_a_settled_one_leaves(self, monkeypatch):
        monkeypatch.setenv("EDGEGUARD_REPORT_PENDING_MAX_DAYS", "7")
        rr.update_report_pending("alienvault_otx", failed=[(OTX_A, "HTTP 500")], now=NOW)
        rr.update_report_pending("alienvault_otx", failed=[(OTX_A, "HTTP 500")], now=NOW + timedelta(days=8))
        assert _listed() == [(OTX_A, "given_up")]
        rr.update_report_pending("alienvault_otx", permanent=[OTX_B], now=NOW + timedelta(days=9))
        assert _listed() == [(OTX_B, "permanent"), (OTX_A, "given_up")], "newest first"
        assert rr.load_report_not_in_misp("alienvault_otx")[0]["at"] == (NOW + timedelta(days=9)).isoformat()
        # a later run collects the record again and its push settles it: off the list
        rr.update_report_pending("alienvault_otx", settled=[OTX_A], now=NOW + timedelta(days=10))
        assert _listed() == [(OTX_B, "permanent")]

    def test_a_record_deleted_in_misp_stays_on_it_although_it_is_settled(self):
        """``push_reports`` settles a deleted record (it respects the deletion); the list keeps it."""
        stats = {"settled": [OTX_A, OTX_B], "deleted_in_misp_refs": [OTX_A]}
        rr.note_report_push("alienvault_otx", stats, now=NOW)
        assert _listed() == [(OTX_A, "deleted_in_misp")]
        assert rr.load_report_pending("alienvault_otx") == []

    def test_a_foreign_record_is_named_so(self):
        stats = {
            "failed": [
                {"record_ref": OTX_A, "reason": "a foreign event", "permanent": True, "foreign": True},
                {"record_ref": OTX_B, "reason": "invalid record: x", "permanent": True},
            ]
        }
        rr.note_report_push("alienvault_otx", stats, now=NOW)
        assert sorted(_listed()) == [(OTX_A, "foreign"), (OTX_B, "permanent")]

    def test_the_list_keeps_the_newest_entries_and_names_those_it_drops(self, monkeypatch, caplog):
        monkeypatch.setattr(rr, "NOT_IN_MISP_MAX", 2)
        stored = [
            {
                "record_ref": f"alienvault_otx:{n:024x}",
                "reason": "permanent",
                "at": (NOW - timedelta(days=n)).isoformat(),
            }
            for n in range(1, 4)
        ]
        baseline_checkpoint.update_source_incremental("otx", **{rr.NOT_IN_MISP_STATE_KEY: stored})
        result = rr.settle_not_in_misp(
            rr.load_report_not_in_misp("alienvault_otx"), added=[(OTX_A, "foreign")], now=NOW, limit=2
        )
        assert [e["record_ref"] for e in result.entries] == [OTX_A, stored[0]["record_ref"]]
        assert result.dropped == [stored[1]["record_ref"], stored[2]["record_ref"]]
        with caplog.at_level(logging.WARNING, logger=rr.logger.name):
            rr.update_report_pending("alienvault_otx", not_in_misp=[(OTX_A, "foreign")], now=NOW)
        assert len(_listed()) == 2
        (line,) = [r.getMessage() for r in caplog.records if "oldest entries dropped" in r.getMessage()]
        assert stored[1]["record_ref"] in line and stored[2]["record_ref"] in line

    def test_a_stored_list_is_read_defensively(self):
        baseline_checkpoint.update_source_incremental(
            "otx",
            **{
                rr.NOT_IN_MISP_STATE_KEY: [
                    {"record_ref": OTX_A, "reason": "who knows", "at": "not a time"},
                    {"record_ref": OTX_A, "reason": "foreign"},
                    {"record_ref": ICS_A, "reason": "foreign"},
                    "x",
                    {"reason": "foreign"},
                ]
            },
        )
        (entry,) = rr.load_report_not_in_misp("alienvault_otx", now=NOW)
        assert entry == {"record_ref": OTX_A, "reason": "permanent", "at": NOW.isoformat()}

    def test_each_source_keeps_its_own_list(self):
        rr.update_report_pending("cisa_ics", permanent=[ICS_A], now=NOW)
        assert _listed("cisa_ics") == [(ICS_A, "permanent")] and _listed("otx") == []

    def test_the_graph_checks_read_the_list_from_the_checkpoint(self):
        rr.note_report_push("alienvault_otx", {"settled": [OTX_A], "deleted_in_misp_refs": [OTX_A]}, now=NOW)
        rr.update_report_pending("alienvault_otx", failed=[(OTX_B, "HTTP 500")], now=NOW)
        state = rgc.report_state_refs(baseline_checkpoint.load_checkpoint())
        assert state["alienvault_otx"]["not_in_misp"] == [{"record_ref": OTX_A, "reason": "deleted_in_misp"}]
        assert state["alienvault_otx"]["pending"] == [OTX_B]
        assert rgc.excluded_refs(state) == [OTX_A, OTX_B]

    def test_the_fresh_baseline_wipe_clears_it(self):
        import baseline_clean

        rr.update_report_pending("alienvault_otx", permanent=[OTX_A], now=NOW)
        assert _listed() == [(OTX_A, "permanent")]
        baseline_clean._wipe_checkpoints()
        assert _listed() == [] and rr.load_report_not_in_misp("alienvault_otx") == []

    def test_a_plain_baseline_keeps_it(self):
        rr.update_report_pending("alienvault_otx", permanent=[OTX_A], now=NOW)
        baseline_checkpoint.clear_checkpoint()
        assert _listed() == [(OTX_A, "permanent")]


class TestTheWriterNamesTheRecords:
    def _writer(self, misp):
        writer = mw.MISPWriter(url=URL, api_key="test", verify_ssl=True)
        writer.session = misp
        return writer

    def test_a_record_deleted_in_misp_and_a_foreign_one_reach_the_list(self):
        misp = ReportMisp()
        misp.add_event("150", f"EdgeGuard-alienvault_otx-{datetime.now(timezone.utc):%Y-%m-%d}")
        misp.add_event("122", "livecheck-eventreports-20261107T174641Z")
        deleted, foreign, ok = _record(1), _record(2), _record(3)
        misp.store(
            rr.record_uuid(deleted), "150", name="x", content=rr.render_content(_record(1, revision=0)), deleted=True
        )
        misp.store(rr.record_uuid(foreign), "122", name="x", content=rr.render_content(foreign))
        stats = self._writer(misp).push_reports("alienvault_otx", [deleted, foreign, ok])
        assert (stats["reports_deleted_in_misp"], stats["reports_foreign"], stats["reports_added"]) == (1, 1, 1)
        assert stats["deleted_in_misp_refs"] == [deleted["record_ref"]]
        assert deleted["record_ref"] in stats["settled"]
        (failure,) = stats["failed"]
        assert failure == {
            "record_ref": foreign["record_ref"],
            "reason": failure["reason"],
            "permanent": True,
            "foreign": True,
        }
        rr.note_report_push("alienvault_otx", stats, now=NOW)
        assert sorted(_listed()) == sorted(
            [(deleted["record_ref"], "deleted_in_misp"), (foreign["record_ref"], "foreign")]
        )

    def test_an_invalid_record_is_permanent_but_not_foreign(self):
        stats = self._writer(ReportMisp()).push_reports("alienvault_otx", [{"record_ref": "alienvault_otx:x"}])
        (failure,) = stats["failed"]
        assert failure["permanent"] is True and "foreign" not in failure
        assert stats["deleted_in_misp_refs"] == []


class TestTheCollectorsHandTheListOn:
    """Both collectors copy ``deleted_in_misp_refs`` from the push into ``note_report_push``."""

    def test_otx(self, monkeypatch):
        from collectors import otx_collector

        seen = []
        monkeypatch.setattr(
            otx_collector.report_records,
            "note_report_push",
            lambda source, stats: seen.append(stats) or rr.PendingSettled([], [], [], [], []),
        )
        writer = type(
            "W",
            (),
            {
                "liveness_callback": None,
                "push_reports": lambda self, source, records, **kw: {
                    "settled": [r["record_ref"] for r in records],
                    "deleted_in_misp_refs": [records[0]["record_ref"]],
                },
            },
        )()
        collector = otx_collector.OTXCollector.__new__(otx_collector.OTXCollector)
        collector.misp_writer = writer
        pulse = {"id": "6abf0b86fb14812f2dc84f01", "name": "Pulse", "TLP": "white", "indicators": []}
        counts = otx_collector._new_report_counts()
        unsaved = collector._push_report_records([pulse], counts, set())
        assert unsaved == set()
        assert seen[0]["deleted_in_misp_refs"] == ["alienvault_otx:6abf0b86fb14812f2dc84f01"]

    def test_cisa_ics(self, monkeypatch):
        from collectors import cisa_ics_collector

        seen = []
        monkeypatch.setattr(
            cisa_ics_collector.report_records,
            "note_report_push",
            lambda source, stats: seen.append(stats) or rr.PendingSettled([], [], [], [], []),
        )
        record = rr.build_record("cisa_ics", {"record_id": "ICSA-26-281-01", "title": "x", "tlp": "white"})
        writer = type(
            "W",
            (),
            {
                "push_reports": lambda self, source, records, **kw: {
                    "settled": [r["record_ref"] for r in records],
                    "deleted_in_misp_refs": [records[0]["record_ref"]],
                }
            },
        )()
        collector = cisa_ics_collector.CISAICSCollector.__new__(cisa_ics_collector.CISAICSCollector)
        collector.misp_writer = writer
        counts, unsaved = collector._push_records([record], [])
        assert unsaved == set() and seen[0]["deleted_in_misp_refs"] == [ICS_A]


def test_checkpoint_status_shows_the_lists(capsys):
    """``edgeguard checkpoint status`` lists the records on both lists per source, by reason."""
    import edgeguard

    rr.update_report_pending("alienvault_otx", failed=[(OTX_B, "HTTP 500")], now=NOW)
    rr.note_report_push("alienvault_otx", {"settled": [OTX_A], "deleted_in_misp_refs": [OTX_A]}, now=NOW)
    rr.update_report_pending("cisa_ics", permanent=[ICS_A], now=NOW)
    args = type("A", (), {"json": False, "source": None})()
    assert edgeguard.cmd_checkpoint_status(args) == 0
    out = capsys.readouterr().out
    assert "alienvault_otx       report_pending 1; report_not_in_misp 1 (deleted_in_misp 1)" in out
    assert f"pending: {OTX_B}" in out and f"deleted_in_misp: {OTX_A}" in out
    assert "cisa_ics             report_pending 0; report_not_in_misp 1 (permanent 1)" in out
    args = type("A", (), {"json": False, "source": "cisa_ics"})()
    edgeguard.cmd_checkpoint_status(args)
    out = capsys.readouterr().out
    assert ICS_A in out and OTX_A not in out
