"""``scripts/verify_report_links.py`` on fakes (2026-11-28, build spec PR5-9).

The script reads the report records MISP holds (``misp_report_reader``, faked here with the records of the test MISP)
and each report node's links (a ThreatReport's, a VulnerabilityAdvisory's) from Neo4j (``_post``, faked by a graph that answers as the sync left it), plans every
record again and compares member by member. These tests show which records it compares (the collectors' lists left
out, ``--record``, ``--sample`` by the sha256 of the ref), what it reports (counts per type, never a member value), the
case-insensitive duplicate diagnostic, and its exit codes (1 only for a record whose links are written; 2 when MISP or
the state file cannot be read).

Real data: the OTX records ``alienvault_otx_otx_actor_malware_energy`` and ``alienvault_otx_otx_url_host_case_fold`` and
the CISA ICS record ``cisa_ics_ics_multi_cve_remediations`` of ``tests/fixtures/report_records_live_2026_11_27``
(TLP:WHITE, the iMac's test MISP of 2026-11-27).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS.parent / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

import verify_report_links as vrl  # noqa: E402

import misp_report_reader as mrr  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_link_audit as audit  # noqa: E402
import report_links as rl  # noqa: E402
import report_records as rr  # noqa: E402
from attack_revoked import load_revoked_ids  # noqa: E402
from canonical_threat_actors import load_canonical_reference  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
NAMES = ("alienvault_otx_otx_actor_malware_energy", "alienvault_otx_otx_url_host_case_fold")


def _records() -> List[Dict[str, Any]]:
    out = []
    for name in NAMES:
        payload = json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
        record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
        assert record is not None
        out.append(record)
    return out


def _misp(records) -> mrr.MispReports:
    out = mrr.MispReports(unbound={"alienvault_otx": []})
    for record in records:
        ref = record["record_ref"]
        out.records[ref] = mrr.MispRecord(
            ref, record["source"], rr.record_uuid(record), "137", ("137",), 1, record["tlp"], record["digest"], record
        )
    return out


class FakeGraph:
    """The graph as the sync left it for *records*: every planned target a node and linked, except the changes.
    *partner*: a partner's edge of the type (no ``edgeguard_managed``) joins the report to the target of the dropped
    link (*drop*)."""

    def __init__(
        self, records, *, drop=None, extra=None, pending=(), unresolved=None, folds=(), cited=None, partner=False
    ):
        ctx = rl.build_link_context(reference=load_canonical_reference(), revoked=load_revoked_ids())
        self.nodes = []
        self.links: Dict[str, List[Dict[str, Any]]] = {}
        self.unresolved = set(unresolved or ())
        self.partner: Set[Tuple[str, str, Tuple[Any, ...]]] = set()
        self.folds = list(folds)
        self.statements: List[str] = []
        for record in records:
            ref = record["record_ref"]
            node = {
                "label": rr.report_label(record["source"]),
                "record_ref": ref,
                "managed": True,
                "tlp": record["tlp"],
                "links_pending": ref in pending,
                "misp_event_ids": ["137"],
                "indicator_count": record.get("indicator_count"),
                "indicators_listed": len(record.get("indicators") or []),
            }
            self.nodes.append(node)
            plan = audit.plan_record(record, node, ctx)
            rows = [
                {
                    "record_ref": ref,
                    "type": t,
                    "key": list(audit.target_key(t, row)),
                    "link_version": links.link_version,
                    # the names the link cites, as the writer sets them (``cited``: (ref, type) -> other names)
                    "cited_names": (cited or {}).get((ref, t), row.get("cited_names")),
                }
                for t, links in plan.types.items()
                for row in links.rows
                if (t, audit.target_key(t, row)) not in self.unresolved
            ]
            if drop and drop[0] == ref:
                gone = next(r for r in rows if r["type"] == drop[1])
                rows = [r for r in rows if r is not gone]
                if partner:
                    self.partner.add((gone["type"], ref, tuple(gone["key"])))
            if extra and extra[0] == ref:
                rows.append({"record_ref": ref, "type": extra[1], "key": extra[2], "link_version": "x"})
            self.links[ref] = rows

    def __call__(self, statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180):
        params = params or {}
        self.statements.append(statement)
        if statement == rgc.MISP_MATCH_NODES_QUERY:
            return [dict(n) for n in self.nodes]
        if statement == rgc.RECORD_LINKS_QUERY:
            return [dict(r) for ref in params["refs"] for r in self.links.get(ref) or []]
        for rel_type, query in rgc.TARGETS_EXIST_QUERIES.items():
            if statement == query:
                return [{"key": k} for k in params["keys"] if (rel_type, tuple(k)) not in self.unresolved]
        for rel_type, query in rgc.PARTNER_EDGE_QUERIES.items():
            if statement == query:
                return [
                    {"record_ref": p["ref"], "key": p["key"]}
                    for p in params["pairs"]
                    if (rel_type, p["ref"], tuple(p["key"])) in self.partner
                ]
        if statement == rgc.CASE_FOLD_MATCH_QUERY:
            self.fold_params = params
            return [dict(f) for f in self.folds]
        return []  # the link context reads (no folded malware, no actor)


def _verify(graph, records, **kw):
    return vrl.verify(_misp(records), post=graph, **kw)


def test_a_graph_as_the_sync_left_it_has_no_difference():
    records = _records()
    result = _verify(FakeGraph(records), records)
    assert result["records"] == 2 and result["differing_written"] == [] and result["not_planned"] == 0
    assert result["by_type"]["REPORTS_INDICATOR"]["missing"] == 0
    assert {r["record_ref"] for r in result["results"]} == {r["record_ref"] for r in records}


def test_a_missing_and_an_extra_link_are_counted_per_type_without_their_values():
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"), extra=(ref, "REPORTS_CVE", ["CVE-2026-99999"]))
    result = _verify(graph, records)
    assert result["differing_written"] == [ref]
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["types"]["REPORTS_INDICATOR"]["missing"] == 1 and item["types"]["REPORTS_CVE"]["extra"] == 1
    assert "CVE-2026-99999" not in json.dumps(result)
    # a planned target that is no node is unresolved, not missing
    technique = next((r["type"], tuple(r["key"])) for r in graph.links[ref] if r["type"] == "REPORTS_TECHNIQUE")
    result = _verify(FakeGraph(records, unresolved=[technique]), records)
    assert result["differing_written"] == [] and result["by_type"]["REPORTS_TECHNIQUE"]["unresolved"] == 1


def test_a_record_with_pending_links_is_reported_and_does_not_fail(monkeypatch, capsys):
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"), pending=[ref])
    result = _verify(graph, records)
    assert result["differing_written"] == [] and result["differing_pending"] == [ref]
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    assert vrl.main([]) == 0
    out = capsys.readouterr().out
    assert f"[PENDING] {ref}" in out and "0 differ with their links written, 1 with their links pending" in out
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"))
    monkeypatch.setattr(vrl, "_post", graph)
    assert vrl.main(["--json"]) == 1
    printed = json.loads(capsys.readouterr().out)
    assert printed["differing_written"] == [ref]


def test_a_record_that_cannot_be_planned_fails_the_audit(monkeypatch, capsys):
    """Its links were not compared with anything, so the audit cannot report success. The others are compared."""
    records = _records()
    graph = FakeGraph(records)
    records[0]["indicators"] = 5
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    assert vrl.main(["--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["not_planned"] == 1 and result["differing_written"] == result["differing_pending"] == []
    assert [r["record_ref"] for r in result["results"]] == [records[1]["record_ref"]]


@pytest.mark.parametrize("flag", ["absent", None, True])
def test_only_links_the_sync_marked_as_written_are_judged(flag):
    """The sync sets ``links_pending`` to false once it wrote a report's links. A node without the flag is one whose
    links it has not written yet: a missing link there is no defect."""
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"))
    (node,) = [n for n in graph.nodes if n["record_ref"] == ref]
    if flag == "absent":
        del node["links_pending"]
    else:
        node["links_pending"] = flag
    result = _verify(graph, records)
    assert (result["differing_written"], result["differing_pending"]) == ([], [ref])


@pytest.mark.parametrize("managed", [None, False])
def test_a_report_node_of_a_partner_is_not_compared(managed):
    """A partner's node under the same ref does not carry EdgeGuard's links; the record counts as one without a node."""
    records = _records()
    graph = FakeGraph(records)
    graph.nodes[0]["managed"] = managed
    graph.links[graph.nodes[0]["record_ref"]] = []
    result = _verify(graph, records)
    assert result["records"] == 1 and result["left_out"]["without_node"] == 1 and result["differing_written"] == []


def test_the_lists_the_record_option_and_the_sample_choose_the_records():
    records = _records()
    refs = sorted(r["record_ref"] for r in records)
    nodes = {ref: {} for ref in refs}
    misp = _misp(records)
    chosen, left = vrl.choose_records(misp, nodes, excluded=[refs[0]])
    assert chosen == [refs[1]] and left["excluded"] == 1
    chosen, left = vrl.choose_records(misp, {refs[0]: {}})
    assert chosen == [refs[0]] and left["without_node"] == 1
    chosen, left = vrl.choose_records(misp, nodes, records=[refs[1]])
    assert chosen == [refs[1]] and left["not_asked"] == 1
    chosen, left = vrl.choose_records(misp, nodes, sample=1)
    assert chosen == [min(refs, key=audit.sample_order)] and left["not_asked"] == 1
    # a CISA ICS record with its VulnerabilityAdvisory node is compared too (2026-11-28); a record of another source
    # never is
    ics = mrr.MispRecord("cisa_ics:ICSA-1", "cisa_ics", "u", "152", ("152",), 1, "white", "d", {})
    other = mrr.MispRecord("nvd:CVE-1", "nvd", "u2", "153", ("153",), 1, "white", "d", {})
    misp.records[ics.record_ref] = ics
    misp.records[other.record_ref] = other
    nodes = dict(nodes, **{ics.record_ref: {}, other.record_ref: {}})
    assert vrl.choose_records(misp, nodes)[0] == sorted([*refs, ics.record_ref])


def test_an_unresolved_member_misp_dropped_as_a_case_duplicate_is_diagnosed_never_linked():
    unresolved = {
        "alienvault_otx:a": [("url", "https://Example.test/A"), ("ipv4", "203.0.113.1"), ("filename", "Evil.EXE")],
        "alienvault_otx:b": [("url", "https://Example.test/A")],
    }
    events = {"alienvault_otx:a": ["302"], "alienvault_otx:b": ["137"]}
    seen: Dict[str, Any] = {}

    def post(statement, params=None, timeout=180):
        seen.update(params or {})
        return [
            {"indicator_type": "url", "value": "https://example.test/A", "misp_event_ids": ["302"]},
            {"indicator_type": "filename", "value": "Evil.EXE", "misp_event_ids": ["302"]},
        ]

    assert vrl.case_fold_matches(unresolved, events, post) == {"alienvault_otx:a": 1}
    assert seen["types"] == list(vrl.CASE_FOLD_TYPES)
    assert set(seen["lowered"]) == {"url|https://example.test/a", "filename|evil.exe"}, "no ipv4 member is asked"
    assert vrl.case_fold_matches({"x": [("ipv4", "203.0.113.1")]}, {}, post) == {}


def test_the_diagnostic_reaches_the_result():
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records)
    ref = records[1]["record_ref"]
    url_rows = [r for r in graph.links[ref] if r["type"] == "REPORTS_INDICATOR" and r["key"][0] == "url"]
    assert url_rows, "the record lists urls"
    key = tuple(url_rows[0]["key"])
    graph = FakeGraph(
        records,
        unresolved=[("REPORTS_INDICATOR", key)],
        folds=[{"indicator_type": "url", "value": key[1].upper(), "misp_event_ids": ["137"]}],
    )
    result = _verify(graph, records)
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["unresolved_case_fold_matches_in_event"] == 1 and result["case_fold_matches"] == 1
    assert result["differing_written"] == [], "a diagnostic, never a link"


def test_the_diagnostic_asks_only_for_members_no_node_stands_for():
    """2026-11-28: a listed url whose node exists but has no link is missing (and unresolved, as the sync counts it),
    not a value MISP dropped as a case duplicate: the diagnostic does not count a case variant of it."""
    records = _records()
    ref = records[1]["record_ref"]
    graph = FakeGraph(records)
    url_rows = [r for r in graph.links[ref] if r["type"] == "REPORTS_INDICATOR" and r["key"][0] == "url"]
    key = tuple(url_rows[0]["key"])
    graph = FakeGraph(records, folds=[{"indicator_type": "url", "value": key[1].upper(), "misp_event_ids": ["137"]}])
    graph.links[ref] = [
        r for r in graph.links[ref] if not (r["type"] == "REPORTS_INDICATOR" and tuple(r["key"]) == key)
    ]
    result = _verify(graph, records)
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["types"]["REPORTS_INDICATOR"]["missing"] == 1 and item["types"]["REPORTS_INDICATOR"]["unresolved"] == 1
    assert item["unresolved_case_fold_matches_in_event"] == 0 and result["case_fold_matches"] == 0


def test_the_diagnostic_looks_in_the_events_of_the_pulse_s_attributes():
    """Review fix 2026-11-28: an OTX record sits in a companion "-reports" event (here 137, as 3,021 of 3,151 live
    records) that holds no attribute; its pulse's attributes, and so MISP's case-duplicate drop, are in the OTX day
    events its linked Indicators name (here 302). The case variant shares event 302 only: it is found."""
    records = _records()
    ref = records[1]["record_ref"]
    graph = FakeGraph(records)
    url_rows = [r for r in graph.links[ref] if r["type"] == "REPORTS_INDICATOR" and r["key"][0] == "url"]
    key = tuple(url_rows[0]["key"])
    graph = FakeGraph(
        records,
        unresolved=[("REPORTS_INDICATOR", key)],
        folds=[{"indicator_type": "url", "value": key[1].upper(), "misp_event_ids": ["302"]}],
    )
    assert {tuple(n["misp_event_ids"]) for n in graph.nodes} == {("137",)}, "the report nodes name event 137 only"
    for rows in graph.links.values():
        for row in rows:
            if row["type"] == "REPORTS_INDICATOR":
                row["target_event_ids"] = ["302"]
    result = _verify(graph, records)
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["unresolved_case_fold_matches_in_event"] == 1 and result["case_fold_matches"] == 1
    assert result["differing_written"] == [], "a diagnostic, never a link"
    assert vrl.attribute_events(["137"], [{"type": "REPORTS_INDICATOR", "target_event_ids": ["302", 303]}]) == {
        "137",
        "302",
        "303",
    }
    assert vrl.attribute_events(None, [{"type": "REPORTS_CVE", "target_event_ids": ["9"]}]) == set()


def test_a_link_citing_other_names_than_the_plan_differs_and_fails_without_naming_them(monkeypatch, capsys):
    """D1 (2026-11-28): a malware family link of a record whose links are written cites a name the plan does not (as a
    link an enrichment merge moved without its names would): the record differs (exit 1), per type the count only."""
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records, cited={(ref, rl.REPORTS_MALWARE): ["PlantedName"]})
    result = _verify(graph, records)
    assert result["differing_written"] == [ref]
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["types"][rl.REPORTS_MALWARE] == {
        "planned": 1,
        "linked": 1,
        "missing": 0,
        "extra": 0,
        "unresolved": 0,
        "stale_versions": 0,
        "cited_names": 1,
        "partner_edge": 0,
        # 2026-11-29: the plan cites no name, the link one: its names were compared
        "cited_names_compared": 1,
    }
    assert result["by_type"][rl.REPORTS_MALWARE]["cited_names"] == 1
    assert result["cited_names_compared"] == {rl.REPORTS_MALWARE: 1, rl.REPORTS_ACTOR: 0}
    assert "PlantedName" not in json.dumps(result), "counts only"
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    assert vrl.main([]) == 1
    printed = capsys.readouterr().out
    assert f"[DIFF] {ref}" in printed and '"cited_names": 1' in printed and "PlantedName" not in printed
    pending = FakeGraph(records, cited={(ref, rl.REPORTS_MALWARE): ["PlantedName"]}, pending={ref})
    assert _verify(pending, records)["differing_pending"] == [ref], "a pending record is rebuilt by the next sync"


def _twin_spelled(record: Dict[str, Any], tlp: str = "white") -> Dict[str, Any]:
    """Constructed: *record* stating its family with an ATT&CK software id (two planned targets; the base name's link
    cites the stated spelling), at *tlp*."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(malware_families=["IOCONTROL - S1234"], tlp=tlp)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def test_the_output_counts_the_links_whose_names_were_compared(monkeypatch, capsys):
    """2026-11-29 (the iMac run of 2026-11-27, whose capped and green runs compared no name and looked like the run
    that compared hundreds): per record, per type and in all, the REPORTS_MALWARE / REPORTS_ACTOR links whose names
    were compared (the plan or the link citing one). The two records of the test MISP state their family by its
    node's name and no actor a node has: 0. A family stated with its software id: 1 (its base name's link). The same
    record amber: 0 (its plan cites none). Counts only; the verdict and the exit code are unchanged."""
    rm, ra = rl.REPORTS_MALWARE, rl.REPORTS_ACTOR
    records = _records()
    result = _verify(FakeGraph(records), records)
    assert result["differing_written"] == [] and result["cited_names_compared"] == {rm: 0, ra: 0}
    assert result["by_type"][rm]["linked"] == 2 and result["by_type"][rm]["cited_names_compared"] == 0
    for item in result["results"]:
        assert item["types"][rm]["linked"] == 1 and item["types"][rm]["cited_names_compared"] == 0
        assert item["types"][ra]["cited_names_compared"] == 0
        assert "cited_names_compared" not in item["types"]["REPORTS_INDICATOR"]
    assert "cited_names_compared" not in result["by_type"]["REPORTS_INDICATOR"]

    twin = [_twin_spelled(records[0]), records[1]]
    ref = twin[0]["record_ref"]
    result = _verify(FakeGraph(twin), twin)
    assert result["differing_written"] == [] and result["cited_names_compared"] == {rm: 1, ra: 0}
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["types"][rm] == {
        "planned": 2, "linked": 2, "missing": 0, "extra": 0, "unresolved": 0, "stale_versions": 0,
        "cited_names": 0, "partner_edge": 0, "cited_names_compared": 1,
    }  # fmt: skip
    assert result["by_type"][rm]["cited_names_compared"] == 1 and result["by_type"][rm]["records"] == 2
    amber = [_twin_spelled(records[0], "amber"), records[1]]
    result = _verify(FakeGraph(amber), amber)
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert item["types"][rm]["linked"] == 2 and item["types"][rm]["cited_names_compared"] == 0
    assert result["cited_names_compared"] == {rm: 0, ra: 0}, "a restricted report's plan cites no name"

    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(twin))
    monkeypatch.setattr(vrl, "_post", FakeGraph(twin))
    assert vrl.main([]) == 0
    out = capsys.readouterr().out
    assert f'cited_names compared on links: {{"{rm}": 1, "{ra}": 0}}' in out, out
    assert '"cited_names_compared": 1' in out.split("by type: ", 1)[1].splitlines()[0]
    assert "IOCONTROL" not in out and "S1234" not in out, "counts only"
    assert vrl.main(["--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["cited_names_compared"] == {rm: 1, ra: 0} and "S1234" not in json.dumps(printed)
    # a record whose names differ: listed with the count of its compared names; exit 1 as before
    monkeypatch.setattr(vrl, "_post", FakeGraph(twin, cited={(ref, rm): ["Planted"]}))
    assert vrl.main([]) == 1
    out = capsys.readouterr().out
    diff_line = next(line for line in out.splitlines() if line.startswith(f"[DIFF] {ref}"))
    assert '"cited_names": 2' in diff_line and '"cited_names_compared": 2' in diff_line, diff_line
    # no record compared: the count is there, 0 per type
    monkeypatch.setattr(vrl, "_post", FakeGraph(twin))
    assert vrl.main(["--record", "alienvault_otx:000000000000000000000000", "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["records"] == 0 and printed["cited_names_compared"] == {rm: 0, ra: 0}
    assert vrl.main(["--record", "alienvault_otx:000000000000000000000000"]) == 0
    assert f'cited_names compared on links: {{"{rm}": 0, "{ra}": 0}}' in capsys.readouterr().out


def test_the_link_read_returns_the_indicator_events_as_ids_only():
    query = rgc.RECORD_LINKS_QUERY
    # 2026-12-24 (S5): of every record, from the item edges; the node's own list names its open records' events
    assert "CASE type(e) WHEN 'REPORTS_INDICATOR' THEN" in query and "[(t)-[_ie:SOURCED_FROM]->(:Source) |" in query
    assert "_ie.misp_event_ids" in query and "t.misp_event_ids" not in query
    assert query.rstrip().endswith("END AS target_event_ids")


def test_misp_and_the_state_file_failures_exit_2(monkeypatch, tmp_path, capsys):
    def refused(reader):
        raise mrr.MispReadError("GET /events/index/limit:500/page:1: HTTP 403")

    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", refused)
    assert vrl.main([]) == 2
    assert "HTTP 403" in capsys.readouterr().err
    bad = tmp_path / "state.json"
    bad.write_text("not json")
    assert vrl.main(["--report-state", str(bad)]) == 2
    assert capsys.readouterr().err.startswith("ERROR: cannot read ")


@pytest.mark.parametrize("wrapped", [False, True])
def test_a_read_waits_as_long_as_the_option_says(monkeypatch, capsys, wrapped):
    """Without an answer in time the script exits 2 and names the option; any other failure keeps its type only."""
    waited = []

    def silent(request, timeout=None):
        waited.append(timeout)
        raise vrl.urllib.error.URLError(TimeoutError("timed out")) if wrapped else TimeoutError("timed out")

    monkeypatch.setattr(vrl.urllib.request, "urlopen", silent)
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(_records()))
    for argv, seconds in (([], 180), (["--query-timeout", "900"], 900), ([], 180)):
        assert vrl.main(argv) == 2
        err = capsys.readouterr().err
        assert waited[-1] == seconds
        assert f"no answer within {seconds} s" in err and "--query-timeout" in err

    def refused(request, timeout=None):
        raise vrl.urllib.error.URLError(ConnectionRefusedError(61, "refused"))

    monkeypatch.setattr(vrl.urllib.request, "urlopen", refused)
    assert vrl.main([]) == 2
    assert capsys.readouterr().err == "ERROR: cannot query Neo4j: URLError\n"


def test_the_report_state_leaves_the_listed_records_out(monkeypatch, tmp_path, capsys):
    records = _records()
    ref = records[0]["record_ref"]
    state = tmp_path / "checkpoint.json"
    state.write_text(json.dumps({"otx": {"incremental": {"report_pending": [{"record_ref": ref}]}}}))
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"))
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    assert vrl.main(["--report-state", str(state), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["left_out"]["excluded"] == 1 and printed["records"] == 1


@pytest.mark.parametrize("state_key", [rgc.PENDING_STATE_KEY, rgc.NOT_IN_MISP_STATE_KEY])
def test_a_record_on_either_collector_list_is_left_out_and_its_difference_does_not_fail(
    state_key, monkeypatch, tmp_path, capsys
):
    """PR5-9: a record on ``report_pending`` or on ``report_not_in_misp`` (here the second record, whose links differ
    from its plan) is left out with ``--report-state``; without the flag the same graph exits 1."""
    records = _records()
    ref = records[1]["record_ref"]
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"))
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    assert vrl.main(["--json"]) == 1
    assert json.loads(capsys.readouterr().out)["differing_written"] == [ref]
    entry = {"record_ref": ref, "reason": "given_up", "at": "2026-11-27T00:00:00Z"}
    state = tmp_path / "checkpoint.json"
    state.write_text(json.dumps({"otx": {"incremental": {state_key: [entry]}}}))
    assert vrl.main(["--report-state", str(state), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["left_out"]["excluded"] == 1 and printed["records"] == 1
    assert [r["record_ref"] for r in printed["results"]] == [records[0]["record_ref"]]


def test_the_script_writes_nothing():
    """Every statement it sends is a read of ``report_graph_checks`` or of the link context."""
    records = _records()
    graph = FakeGraph(records)
    _verify(graph, records)
    for statement in graph.statements:
        upper = statement.upper()
        assert not any(w in upper for w in ("MERGE ", "CREATE ", "SET ", "DELETE ", "REMOVE ")), statement[:80]
    source = (TESTS.parent / "scripts" / "verify_report_links.py").read_text(encoding="utf-8")
    assert '"accessMode": "Read"' in source


def _with_advisory() -> List[Dict[str, Any]]:
    payload = json.loads((LIVE / "cisa_ics_ics_multi_cve_remediations.json").read_text(encoding="utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None and record["source"] == rr.SOURCE_CISA_ICS
    return [*_records(), record]


@pytest.mark.parametrize(
    "change",
    [
        {"drop": ("cisa_ics:ICSA-26-281-02", "ADVISES_ON_CVE")},
        {"extra": ("cisa_ics:ICSA-26-281-02", "ADVISES_ON_CVE", ["CVE-2026-99999"])},
        {"drop": ("cisa_ics:ICSA-26-281-02", "STATES_DEPLOYMENT_SECTOR")},
    ],
)
def test_an_advisorys_links_are_compared_with_its_record_too(change):
    """2026-11-28: a CISA ICS record with its VulnerabilityAdvisory node is planned again and compared member by
    member (``ADVISES_ON_CVE``, ``STATES_DEPLOYMENT_SECTOR``), like an OTX record's links."""
    records = _with_advisory()
    ref = "cisa_ics:ICSA-26-281-02"
    result = _verify(FakeGraph(records), records)
    assert result["records"] == 3 and result["differing_written"] == [] and result["not_planned"] == 0
    # every type's totals carry the cited_names counter; an advisory's link types cite no stated names, so it is 0
    assert result["by_type"]["ADVISES_ON_CVE"] == {
        "records": 1, "planned": 6, "linked": 6, "missing": 0, "extra": 0, "unresolved": 0, "stale_versions": 0,
        "cited_names": 0, "partner_edge": 0,
    }  # fmt: skip
    assert result["by_type"]["STATES_DEPLOYMENT_SECTOR"]["cited_names"] == 0
    assert result["by_type"]["STATES_DEPLOYMENT_SECTOR"]["linked"] == 1
    # only REPORTS_MALWARE / REPORTS_ACTOR links are compared by their cited_names: a value on an advisory link is not
    stray = {(ref, "ADVISES_ON_CVE"): ["stray"], (ref, "STATES_DEPLOYMENT_SECTOR"): ["stray"]}
    assert _verify(FakeGraph(records, cited=stray), records)["differing_written"] == []
    result = _verify(FakeGraph(records, **change), records)
    assert result["differing_written"] == [ref], change
    assert "CVE-2026-99999" not in json.dumps(result)
    assert result["by_type"]["REPORTS_INDICATOR"]["missing"] == 0, "the OTX records still match"
    if "drop" in change:
        # review fix 2026-11-28: the member whose node has no link is missing and unresolved, as the sync counted it
        # when its node did not exist yet (a count per planned target without a node gave 0)
        totals = result["by_type"][change["drop"][1]]
        assert (totals["missing"], totals["unresolved"], totals["partner_edge"]) == (1, 1, 0), totals
    else:
        assert result["by_type"][change["extra"][1]]["unresolved"] == 0


@pytest.mark.parametrize(
    "ref, rel_type",
    [
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "REPORTS_INDICATOR"),
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "REPORTS_MALWARE"),
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "REPORTS_TECHNIQUE"),
        ("alienvault_otx:6759e5dfca3e1d4cf399f586", "STATES_TARGETED_SECTOR"),
        ("cisa_ics:ICSA-26-281-02", "ADVISES_ON_CVE"),
        ("cisa_ics:ICSA-26-281-02", "STATES_DEPLOYMENT_SECTOR"),
    ],
)
def test_a_planned_member_a_partners_edge_joins_is_counted_apart_and_does_not_fail(ref, rel_type, monkeypatch, capsys):
    """2026-11-28: a partner's edge of the type (no ``edgeguard_managed``) joins the report to a planned target that
    has no EdgeGuard link: the link writer leaves that pair to the partner on purpose, and the sync counts the member
    unresolved. The script counts the target as ``partner_edge``, not as missing, and exits 0; without the partner's
    edge the same graph differs and exits 1."""
    records = _with_advisory()
    assert ref in {r["record_ref"] for r in records}
    graph = FakeGraph(records, drop=(ref, rel_type), partner=True)
    result = _verify(graph, records)
    assert result["differing_written"] == [] and result["differing_pending"] == [], result["differing_written"]
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    counts = item["types"][rel_type]
    assert (counts["missing"], counts["partner_edge"], counts["unresolved"]) == (0, 1, 1), counts
    assert result["by_type"][rel_type]["partner_edge"] == 1
    monkeypatch.setattr(vrl, "_post", graph)
    monkeypatch.setattr(vrl.misp_report_reader, "settings_from_env", lambda: mrr.MispSettings("https://m", "k"))
    monkeypatch.setattr(vrl.misp_report_reader, "read_report_records", lambda reader: _misp(records))
    assert vrl.main([]) == 0
    capsys.readouterr()
    without = FakeGraph(records, drop=(ref, rel_type))
    result = _verify(without, records)
    assert result["differing_written"] == [ref]
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert (item["types"][rel_type]["missing"], item["types"][rel_type]["partner_edge"]) == (1, 0)
    monkeypatch.setattr(vrl, "_post", without)
    assert vrl.main([]) == 1


def test_the_partner_edge_read_asks_only_for_planned_targets_that_are_nodes_without_a_link():
    """The pairs the script asks about: a planned target without a link that is a node; not a linked one, not one no
    node stands for. Refs and keys only, the read returns nothing else."""
    records = _records()
    ref = records[0]["record_ref"]
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"))
    technique = next((r["type"], tuple(r["key"])) for r in graph.links[ref] if r["type"] == "REPORTS_TECHNIQUE")
    graph = FakeGraph(records, drop=(ref, "REPORTS_INDICATOR"), unresolved=[technique])
    asked: List[Dict[str, Any]] = []
    real = graph.__call__

    def post(statement, params=None, timeout=180):
        if statement in rgc.PARTNER_EDGE_QUERIES.values():
            asked.append({"statement": statement, **(params or {})})
        return real(statement, params, timeout)

    _verify(post, records)
    assert [a["statement"] for a in asked] == [rgc.PARTNER_EDGE_QUERIES["REPORTS_INDICATOR"]]
    ((dropped_pair,),) = [a["pairs"] for a in asked]
    assert dropped_pair["ref"] == ref and len(dropped_pair["key"]) == 2
    for rel_type, query in rgc.PARTNER_EDGE_QUERIES.items():
        spec = rgc.REPORT_REL_SPEC[rel_type]
        assert f"MATCH (r:{spec.start} {{record_ref: pair.ref}})-[e:{rel_type}]->(t:{spec.end} {{" in query
        assert "WHERE coalesce(e.edgeguard_managed, false) <> true " in query, "the link writer's partner guard"
        assert query.endswith("RETURN DISTINCT pair.ref AS record_ref, pair.key AS key")
