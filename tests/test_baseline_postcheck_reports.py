"""The baseline postcheck's INV-7 (2026-11-28, ``_report_record_violations``): the report records reached the graph.

When the OTX or CISA ICS collector pushed report records in the run (``report_counts.records`` of its status), the
postcheck reads the ``full_neo4j_sync`` XCom (``report_records`` by source and outcome), the report node counts, the
statements of acceptance checks 17e, 17f and 17h (``report_graph_checks``) and the collectors' record lists in the
checkpoint. These tests run the real postcheck callable with the fake session and task instance of
``tests/test_baseline_postcheck_shape.py`` (the 730-day graph's rows for INV-1 to INV-6) and report rows shaped as
the iMac's records of 2026-11-27 (3,151 OTX pulses, 1,030 CISA ICS advisories). Each part of INV-7 passes, fails on
its defect with a message that names it, and is not judged where it must not be.
"""

from __future__ import annotations

import copy
import logging
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import test_baseline_postcheck_shape as shape  # noqa: E402

import report_graph_checks as rgc  # noqa: E402

TR, VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY
FRESH = {"fresh_baseline": True}


@pytest.fixture(scope="module")
def ep():
    return shape._import_dag_module()


def _report_counts(records: int, added: int, **extra) -> dict:
    """A collector's ``report_counts`` (``otx_collector._new_report_counts`` / ``CISAICSCollector._push_records``)."""
    counts = {
        "records": records,
        "reports_added": added,
        "reports_updated": 0,
        "reports_unchanged": 0,
        "reports_deleted_in_misp": 0,
        "reports_failed": 0,
        "reports_foreign": 0,
        "reports_skipped": 0,
        "report_tag_drift": 0,
        "pending": 0,
        "given_up": 0,
        "pending_saved": True,
    }
    counts.update(extra)
    return counts


def _outcomes(**sync: Any) -> Dict[str, Any]:
    """``report_records`` of the sync XCom (``_sync_xcom``): every outcome per source."""
    base = {
        "alienvault_otx": {"listed": 3151, "written": 3151, "unchanged": 0},
        "cisa_ics": {"listed": 1030, "written": 1030, "unchanged": 0},
    }
    for source, values in sync.items():
        base[source].update(values)
    zero = {k: 0 for k in ("duplicate", "deleted_in_misp", "rejected", "invalid", "not_record", "failed")}
    return {source: {**zero, **values} for source, values in base.items()}


def _xcoms(
    sync_records: Optional[dict] = None, *, otx=None, ics=None, sync: bool = True, items: Optional[dict] = None
) -> Dict[str, Any]:
    xcoms = copy.deepcopy(shape.XCOMS_730D)
    xcoms["tier1_core.collect_otx"]["report_counts"] = otx if otx is not None else _report_counts(3151, 3151)
    xcoms["tier2_feeds.collect_cisa_ics"]["report_counts"] = ics if ics is not None else _report_counts(1030, 1030)
    if sync:
        xcoms["full_neo4j_sync"] = {
            "synced": True,
            "report_records": _outcomes() if sync_records is None else sync_records,
            "report_items_unreadable": {"alienvault_otx": 0, "cisa_ics": 0, "other": 0, **(items or {})},
            "report_members_unresolved": {},
        }
    return xcoms


def _refs_row(source: str, refs: int, unresolved: int = 0, examples=()) -> dict:
    return {
        "source": source,
        "refs": refs,
        "citing_edges": refs * 40,
        "resolved": refs - unresolved,
        "excluded": 0,
        "unresolved": unresolved,
        "examples": list(examples),
        "excluded_refs": [],
    }


def _report_rows(**override: Any) -> Dict[str, Any]:
    rows: Dict[str, Any] = {
        rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3151, VA: 1030}],
        rgc.REFS_RESOLVE_QUERY: [_refs_row("alienvault_otx", 3151), _refs_row("cisa_ics", 1030)],
    }
    for label, cut in ((TR, 3060), (VA, 99)):
        rows[rgc.TEXT_NODES_QUERIES[label]] = [
            {"nodes": 1, "cut_descriptions": cut, "over_cap": 0, "raw_text": 0, "examples": []}
        ]
        rows[rgc.TEXT_EDGES_QUERIES[label]] = [
            {"edges": 1, "cut_summaries": 0, "over_cap": 0, "raw_text": 0, "examples": []}
        ]
        rows[rgc.RESTRICTED_QUERIES[label]] = [
            {"restricted_nodes": 0, "with_other_keys": 0, "with_sector_label": 0, "edges_with_text": 0, "examples": []}
        ]
    rows.update(override)
    return rows


class _ReportSession(shape._Session):
    """The shape tests' session, answering the report statements too (and recording each one's keywords)."""

    def __init__(self, rows: Dict[str, Any], report_rows: Dict[str, Any]):
        super().__init__(rows)
        self.report_rows = report_rows
        self.keywords: Dict[str, Dict[str, Any]] = {}

    def run(self, query, parameters=None, **kw):
        if query in self.report_rows:
            self.statements.append(query)
            self.parameters[query] = parameters
            self.keywords[query] = kw
            return shape._Result(data=self.report_rows[query])
        return super().run(query, parameters, **kw)


def _postcheck(ep, monkeypatch, xcoms, report_rows=None, conf=None):
    from unittest.mock import MagicMock, patch

    monkeypatch.delenv("EDGEGUARD_BASELINE_COLLECTION_LIMIT", raising=False)
    monkeypatch.setenv("EDGEGUARD_BASELINE_REQUIRED_SOURCES", "")
    session = _ReportSession(shape._rows(), _report_rows() if report_rows is None else report_rows)
    client = MagicMock()
    client.driver.session.return_value = session
    ti = shape._ti(ep, xcoms)
    log = MagicMock()
    with patch("neo4j_client.Neo4jClient", return_value=client), patch.object(ep, "logger", log):
        try:
            assert (
                ep.assert_baseline_postconditions(ti=ti, task_instance=ti, dag_run=MagicMock(conf=conf or {})) is None
            )
            return shape._Outcome(None, session, log)
        except ep.AirflowException as exc:
            return shape._Outcome(exc, session, log)


def _inv7(out) -> str:
    return "\n".join(line for line in out.lines("error") if "[INV-7]" in line)


def _warnings(out) -> str:
    return "\n".join(out.lines("warning"))


class TestReportRecordsReachedTheGraph:
    def test_a_fresh_baseline_whose_records_all_reached_the_graph_passes(self, ep, monkeypatch):
        out = _postcheck(ep, monkeypatch, _xcoms(), conf=FRESH)
        assert out.error is None, out.violations
        info = "\n".join(out.lines("info"))
        assert (
            "[BASELINE-POSTCHECK] INV-7 report records: alienvault_otx nodes 3151 / synced 3151 / settled 3151, "
            "pending 0, not in MISP 0; cisa_ics nodes 1030 / synced 1030 / settled 1030, pending 0, not in MISP 0"
        ) in info
        ok = [x for x in out.lines("info") if x.startswith("[BASELINE-POSTCHECK] all invariants OK")]
        assert len(ok) == 1 and "INV-7 alienvault_otx nodes 3151" in ok[0]
        # the restricted rule is not exercised on live data: a WARNING, never a violation
        assert "the restricted report rule is not exercised" in _warnings(out)

    def test_each_report_statement_runs_under_the_limit_and_reads_its_parameters(self, ep, monkeypatch):
        out = _postcheck(ep, monkeypatch, _xcoms(), conf=FRESH)
        session = out.session
        statements = set(_report_rows())
        assert statements <= set(session.statements)
        for query in statements:
            assert session.keywords[query] == {"timeout": ep._POSTCHECK_STATEMENT_TIMEOUT}, query[:60]
        for label in rgc.REPORT_NODE_LABELS:
            assert session.parameters[rgc.TEXT_NODES_QUERIES[label]] == rgc.node_params(label)
            assert session.parameters[rgc.RESTRICTED_QUERIES[label]] == rgc.node_params(label)
        assert session.parameters[rgc.REFS_RESOLVE_QUERY] == rgc.refs_resolve_params([])

    def test_not_judged_without_report_records_in_the_run(self, ep, monkeypatch):
        xcoms = _xcoms(otx=_report_counts(0, 0), ics=_report_counts(0, 0), sync=False)
        out = _postcheck(ep, monkeypatch, xcoms, report_rows={}, conf=FRESH)
        assert out.error is None
        assert "INV-7 report records: not judged, no report collector pushed records in this run" in "\n".join(
            out.lines("info")
        )
        # a collector without report_counts (written before 2026-11-07) is not judged either
        out = _postcheck(ep, monkeypatch, copy.deepcopy(shape.XCOMS_730D), report_rows={}, conf=FRESH)
        assert out.error is None

    def test_a_failed_collector_is_not_judged(self, ep, monkeypatch):
        """A collector task that did not succeed is not asked for its status (``_baseline_collector_outcomes``)."""
        from unittest.mock import MagicMock, patch

        xcoms = _xcoms(otx=_report_counts(3151, 3151), sync=False)
        monkeypatch.setenv("EDGEGUARD_BASELINE_REQUIRED_SOURCES", "")
        session = _ReportSession(shape._rows(), {})
        client = MagicMock()
        client.driver.session.return_value = session
        ti = shape._ti(ep, xcoms, {"tier1_core.collect_otx": "failed", "tier2_feeds.collect_cisa_ics": "failed"})
        with patch("neo4j_client.Neo4jClient", return_value=client), patch.object(ep, "logger", MagicMock()):
            assert ep.assert_baseline_postconditions(ti=ti, task_instance=ti, dag_run=MagicMock(conf=FRESH)) is None

    # (a)
    def test_a_sync_without_report_records_fails(self, ep, monkeypatch):
        xcoms = _xcoms()
        xcoms["full_neo4j_sync"] = {"synced": True}
        out = _postcheck(ep, monkeypatch, xcoms, conf=FRESH)
        assert out.error is not None and "INV-7" in out.message
        assert (
            "[INV-7] full_neo4j_sync returned no report_records although tier1_core.collect_otx, "
            "tier2_feeds.collect_cisa_ics pushed report records in this run"
        ) in out.violations

    # (b)
    def test_nodes_other_than_the_synced_records_fail_a_fresh_baseline_and_warn_an_additive_one(self, ep, monkeypatch):
        rows = _report_rows(**{rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3151, VA: 1031}]})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows, conf=FRESH)
        assert (
            "[INV-7] cisa_ics: 1,031 VulnerabilityAdvisory nodes and 1,030 records the sync wrote or found unchanged "
            "(1,030 written, 0 unchanged)"
        ) in out.violations
        out = _postcheck(ep, monkeypatch, _xcoms(), rows)
        assert out.error is None
        assert "[INV-7] cisa_ics: 1,031 VulnerabilityAdvisory nodes and 1,030 records" in _warnings(out)

    def test_a_sync_row_without_its_counts_fails(self, ep, monkeypatch):
        records = _outcomes()
        del records["alienvault_otx"]["written"]
        out = _postcheck(ep, monkeypatch, _xcoms(records), conf=FRESH)
        assert "[INV-7] alienvault_otx: the sync's report_records give no written / unchanged count" in out.violations

    # (c)
    @pytest.mark.parametrize(("rejected", "invalid"), [(2, 0), (0, 2)], ids=["rejected", "invalid"])
    def test_rejected_or_invalid_rows_fail_a_fresh_baseline_only(self, ep, monkeypatch, rejected, invalid):
        records = _outcomes(alienvault_otx={"rejected": rejected, "invalid": invalid, "written": 3149})
        rows = _report_rows(**{rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3149, VA: 1030}]})
        out = _postcheck(ep, monkeypatch, _xcoms(records), rows, conf=FRESH)
        assert (
            f"[INV-7] alienvault_otx: {rejected} rejected and {invalid} invalid report rows in the sync of a fresh "
            "baseline"
        ) in out.violations
        tag = "[REPORT-SYNC-REJECTED]" if rejected else "[REPORT-SYNC-INVALID]"
        assert f"grep -F '{tag}'" in out.violations
        additive = _postcheck(ep, monkeypatch, _xcoms(records), rows)
        assert "in the sync of a fresh baseline" not in (additive.violations or ""), "(c) judges a fresh baseline only"
        if rejected:
            assert additive.error is None, "rejected rows count against (d), so an additive run passes"

    def test_invalid_rows_after_a_resumed_collector_pass_fail_through_c_alone(self, ep, monkeypatch):
        """After a resumed pass the collector settled 100 records and the sync wrote 3,149 nodes: (d) cannot see two
        invalid rows, only (c) does."""
        otx = _report_counts(100, 40, reports_unchanged=60)
        records = _outcomes(alienvault_otx={"invalid": 2, "written": 3149})
        rows = _report_rows(**{rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3149, VA: 1030}]})
        out = _postcheck(ep, monkeypatch, _xcoms(records, otx=otx), rows, conf=FRESH)
        assert out.error is not None
        assert "[INV-7] alienvault_otx: 0 rejected and 2 invalid report rows in the sync of a fresh baseline" in (
            out.violations
        )

    def test_a_duplicate_row_is_no_node_and_warns_without_failing(self, ep, monkeypatch):
        """A record two listed rows hold is one node: the sync counts 1,030 written and 1 duplicate of 1,031 rows.
        (b) holds, and the duplicate is a WARNING naming its log tag on a fresh baseline and an additive one."""
        records = _outcomes(cisa_ics={"listed": 1031, "duplicate": 1})
        for conf in (FRESH, None):
            out = _postcheck(ep, monkeypatch, _xcoms(records), conf=conf)
            assert out.error is None, out.violations
            assert (
                "[INV-7] cisa_ics: 1 report row(s) whose record another listed row also holds (one node each, not "
                "counted as written or unchanged): grep -F '[REPORT-SYNC-DUPLICATE]' in the full_neo4j_sync log"
            ) in _warnings(out)

    def test_unreadable_items_are_no_rows_and_warn_without_failing(self, ep, monkeypatch):
        """An item of MISP's report answer that is no report row is no row EdgeGuard wrote: (c) does not count it;
        a WARNING names it with its own log tag, on a fresh baseline and an additive one."""
        for conf in (FRESH, None):
            out = _postcheck(ep, monkeypatch, _xcoms(items={"cisa_ics": 2}), conf=conf)
            assert out.error is None, out.violations
            assert (
                "[INV-7] cisa_ics: 2 item(s) of MISP's report answers are no report rows and were not read"
            ) in _warnings(out)
            assert "grep -F '[REPORT-SYNC-ITEM]' in the full_neo4j_sync log names the events" in _warnings(out)
        out = _postcheck(ep, monkeypatch, _xcoms(), conf=FRESH)
        assert "[REPORT-SYNC-ITEM]" not in _warnings(out) and "[REPORT-SYNC-DUPLICATE]" not in _warnings(out)

    def test_a_sync_xcom_from_before_the_item_count_is_still_judged(self, ep, monkeypatch):
        xcoms = _xcoms()
        del xcoms["full_neo4j_sync"]["report_items_unreadable"]
        out = _postcheck(ep, monkeypatch, xcoms, conf=FRESH)
        assert out.error is None, out.violations

    # (d)
    def test_fewer_nodes_than_the_records_misp_settled_fail(self, ep, monkeypatch):
        """The collector settled 3,151 records in MISP and the sync wrote 3,000: 151 never reached the graph."""
        records = _outcomes(alienvault_otx={"written": 3000, "listed": 3000})
        rows = _report_rows(**{rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3000, VA: 1030}]})
        for conf in (FRESH, None):
            out = _postcheck(ep, monkeypatch, _xcoms(records), rows, conf=conf)
            assert out.error is not None
            assert (
                "[INV-7] alienvault_otx: 3,000 ThreatReport nodes for the 3,151 records tier1_core.collect_otx "
                "settled in MISP in this run (added, updated or unchanged), less 0 rejected rows"
            ) in out.violations

    def test_more_nodes_than_settled_after_a_resumed_collector_pass(self, ep, monkeypatch):
        otx = _report_counts(100, 40, reports_unchanged=60)
        out = _postcheck(ep, monkeypatch, _xcoms(otx=otx), conf=FRESH)
        assert out.error is None

    # (e), (f)
    @pytest.mark.parametrize("column", ["over_cap", "raw_text"])
    def test_text_over_its_cap_fails(self, ep, monkeypatch, column):
        row = {"edges": 4, "cut_summaries": 0, "over_cap": 0, "raw_text": 0, "examples": []}
        rows = _report_rows(**{rgc.TEXT_EDGES_QUERIES[VA]: [dict(row, **{column: 1})]})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows)
        assert "[INV-7] report text: 1 values over their cap or raw text on report nodes or their edges" in (
            out.violations
        )

    @pytest.mark.parametrize("column", rgc.RESTRICTED_DEFECTS)
    def test_text_on_a_restricted_report_fails(self, ep, monkeypatch, column):
        row = {"restricted_nodes": 1, "with_other_keys": 0, "with_sector_label": 0, "edges_with_text": 0}
        rows = _report_rows(**{rgc.RESTRICTED_QUERIES[TR]: [dict(row, examples=[], **{column: 1})]})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows)
        assert "[INV-7] restricted reports: 1 defects" in out.violations

    def test_a_missing_text_count_fails(self, ep, monkeypatch):
        rows = _report_rows(**{rgc.TEXT_NODES_QUERIES[TR]: [{"nodes": 3, "cut_descriptions": 1}]})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows)
        assert "[INV-7] report text: uncounted values" in out.violations

    # (g)
    def test_cited_records_without_their_nodes_fail_a_fresh_baseline_and_warn_an_additive_one(self, ep, monkeypatch):
        refs = [_refs_row("alienvault_otx", 3152, 1, ["alienvault_otx:6a00"]), _refs_row("cisa_ics", 1030)]
        rows = _report_rows(**{rgc.REFS_RESOLVE_QUERY: refs})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows, conf=FRESH)
        assert (
            "[INV-7] alienvault_otx: 1 record refs cited by the source's items have no ThreatReport node and are on "
            "neither report_pending nor report_not_in_misp (e.g. alienvault_otx:6a00)"
        ) in out.violations
        out = _postcheck(ep, monkeypatch, _xcoms(), rows)
        assert out.error is None and "[INV-7] alienvault_otx: 1 record refs cited" in _warnings(out)

    def test_the_records_on_the_collectors_lists_are_excluded_and_listed(self, ep, monkeypatch):
        import baseline_checkpoint

        baseline_checkpoint.update_source_incremental(
            "otx",
            report_pending=[{"record_ref": "alienvault_otx:6a01", "first_failed_at": "2026-11-27T00:00:00+00:00"}],
            report_not_in_misp=[
                {"record_ref": "alienvault_otx:6a02", "reason": "given_up", "at": "2026-11-27T00:00:00+00:00"}
            ],
        )
        out = _postcheck(ep, monkeypatch, _xcoms(), conf=FRESH)
        assert out.error is None
        assert out.session.parameters[rgc.REFS_RESOLVE_QUERY]["excluded"] == [
            "alienvault_otx:6a01",
            "alienvault_otx:6a02",
        ]
        assert (
            "[BASELINE-POSTCHECK] INV-7 alienvault_otx: 1 record(s) on report_pending (alienvault_otx:6a01), "
            "1 given up (alienvault_otx:6a02)"
        ) in _warnings(out)
        assert "alienvault_otx nodes 3151 / synced 3151 / settled 3151, pending 1, not in MISP 1" in "\n".join(
            out.lines("info")
        )

    def test_a_missing_node_count_fails(self, ep, monkeypatch):
        rows = _report_rows(**{rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 3151}]})
        out = _postcheck(ep, monkeypatch, _xcoms(), rows, conf=FRESH)
        assert "[INV-7] cisa_ics: the count of VulnerabilityAdvisory nodes could not be read" in out.violations

    def test_the_failure_names_inv_7(self, ep, monkeypatch):
        xcoms = _xcoms()
        xcoms["full_neo4j_sync"] = {"synced": True}
        out = _postcheck(ep, monkeypatch, xcoms, conf=FRESH)
        assert "(1 violations) — INV-7." in out.message


# --------------------------------------------------------------------------- the sync's counts, end to end


def _tagged_counts(caplog, tag: str) -> int:
    """The rows or items the sync's log lines of *tag* count: ``<reason>=<n>`` per event for the rejected and invalid
    rows, ``<n> item(s)`` for the items, one line per duplicate row."""
    total = 0
    for record in caplog.records:
        message = record.getMessage()
        if not message.startswith(tag):
            continue
        if tag == "[REPORT-SYNC-DUPLICATE]":
            total += 1
        elif tag == "[REPORT-SYNC-ITEM]":
            total += int(re.search(r": (\d+) item\(s\)", message).group(1))
        else:
            head = message.split(" first uuids:")[0]
            total += sum(int(n) for reason, n in re.findall(r"(\w+)=(\d+)", head) if reason != "event")
    return total


@pytest.mark.report_fetch
class TestTheSyncsCountsAgainstInv7:
    """The real report phase (``tests/test_report_sync.py``'s doubles: the test MISP's view of event 201, 5 CISA ICS
    records) on an empty graph, its XCom (``_sync_xcom``) handed to INV-7 of a fresh baseline whose CISA ICS collector
    settled those 5 records (OTX pushed none, so it is not judged), with the node count the phase left. The synced
    count is the nodes, and a fresh baseline fails only on rows EdgeGuard wrote badly, naming the tag of the log lines
    that give the count."""

    def _judge(self, ep, monkeypatch, caplog, events, **phase):
        import test_report_sync as trs

        graph = trs.ReportGraph()
        with caplog.at_level(logging.WARNING):
            sync = trs._phase(events, graph, "full", **phase)
        nodes = sum(1 for node in graph.nodes.values() if node.get("label") == VA)
        xcoms = _xcoms(otx=_report_counts(0, 0), ics=_report_counts(5, 5))
        xcoms["full_neo4j_sync"] = ep._sync_xcom(sync)
        rows = _report_rows(
            **{
                rgc.REPORT_NODE_COUNTS_QUERY: [{TR: 0, VA: nodes}],
                rgc.REFS_RESOLVE_QUERY: [_refs_row("cisa_ics", nodes)],
            }
        )
        counts = sync.stats["report_records"]["cisa_ics"]
        assert counts["listed"] == sum(v for k, v in counts.items() if k != "listed"), "every row in one outcome"
        return sync, counts, nodes, _postcheck(ep, monkeypatch, xcoms, rows, conf=FRESH)

    def test_a_record_listed_twice_is_one_node_and_passes(self, ep, monkeypatch, caplog):
        import test_report_sync as trs

        events = trs._events(201)
        trs._move_row(events, 0, "250")
        events["201"]["EventReport"].insert(0, dict(events["250"]["EventReport"][0], event_id="201", timestamp="1"))
        _sync, counts, nodes, out = self._judge(ep, monkeypatch, caplog, events)
        assert nodes == 5 and (counts["written"], counts["unchanged"], counts["duplicate"]) == (5, 0, 1)
        assert out.error is None, out.violations
        assert "cisa_ics nodes 5 / synced 5 / settled 5" in "\n".join(out.lines("info"))
        assert "grep -F '[REPORT-SYNC-DUPLICATE]'" in _warnings(out)
        assert _tagged_counts(caplog, "[REPORT-SYNC-DUPLICATE]") == counts["duplicate"]

    @pytest.mark.parametrize("form", ["null in the view", "garbled index item"])
    def test_an_item_that_is_no_row_passes_with_a_warning(self, ep, monkeypatch, caplog, form):
        import test_report_sync as trs

        events = trs._events(201)
        phase: Dict[str, Any] = {}
        if form == "null in the view":
            events["201"]["EventReport"].append(None)
        else:
            misp = trs.ReportMisp(events)
            body = misp.index_body("201") + [{"EventReport": "garbled"}]
            misp.index_answer["201"] = lambda _attempt: trs.Response(200, body)
            phase = {"via_index": {"201"}, "misp": misp}
        sync, counts, nodes, out = self._judge(ep, monkeypatch, caplog, events, **phase)
        assert nodes == 5 and (counts["listed"], counts["written"], counts["invalid"]) == (5, 5, 0)
        assert sync.stats["report_items_unreadable"]["cisa_ics"] == 1
        assert sync.stats["report_records_rejected"]["cisa_ics"] == {"invalid/item": 1}, "the counter still counts it"
        assert out.error is None, out.violations
        assert "grep -F '[REPORT-SYNC-ITEM]'" in _warnings(out)
        assert _tagged_counts(caplog, "[REPORT-SYNC-ITEM]") == 1
        assert _tagged_counts(caplog, "[REPORT-SYNC-INVALID]") == counts["invalid"] == 0

    def test_an_invalid_row_fails_through_c_with_the_tag_of_its_log_lines(self, ep, monkeypatch, caplog):
        """Control: a row EdgeGuard wrote that the sync cannot read still fails a fresh baseline, and the
        ``[REPORT-SYNC-INVALID]`` lines count exactly the invalid rows (C10: the uuid, never the content)."""
        import test_report_sync as trs

        events = trs._events(201)
        events["201"]["EventReport"][0] = trs._broken_block(events["201"]["EventReport"][0])
        _sync, counts, nodes, out = self._judge(ep, monkeypatch, caplog, events)
        assert nodes == 4 and (counts["written"], counts["invalid"]) == (4, 1)
        assert out.error is not None
        assert (
            "[INV-7] cisa_ics: 0 rejected and 1 invalid report rows in the sync of a fresh baseline, whose records "
            "EdgeGuard wrote itself: grep -F '[REPORT-SYNC-REJECTED]' and grep -F '[REPORT-SYNC-INVALID]'"
        ) in out.violations
        assert _tagged_counts(caplog, "[REPORT-SYNC-INVALID]") == counts["invalid"]
        assert _tagged_counts(caplog, "[REPORT-SYNC-REJECTED]") == counts["rejected"] == 0
