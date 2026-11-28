"""The unresolved count of the report link audit (2026-11-28).

``scripts/verify_report_links.py`` and acceptance check 17p compare a report's links with its plan
(``report_link_audit.compare_plan``). Their ``unresolved`` count must equal the sync's ``unresolved_<kind>`` node
counter of the same record (``report_links.linked_counters``): per stated member, a member is resolved when one of its
planned targets is linked, and a member with no planned target (a placeholder family, an actor name no node has) is
unresolved. Before, the audit counted planned targets without a node: a family named with its ATT&CK software id plans
two names (its own and its base name), so it added one "unresolved" target although its base name was linked, and a
placeholder family, which plans no target, counted 0. On the graph these records come from, the sync counted 3
unresolved families; the audit counted 453 over all records. The link-level comparison (missing, extra, stale
versions, cited names) is unchanged.

Real data: three OTX records of the test MISP's 2026-11-27 pull, with their report nodes' links and counters as the
sync left them on a graph rebuilt from that MISP (``tests/fixtures/report_link_audit_unresolved_2026_11_28``, see its
PROVENANCE.md), and two CISA ICS records of ``tests/fixtures/report_records_live_2026_11_27``. Rows marked
constructed change a real record through ``report_records.build_record``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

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
from attack_software_names import CYPHER_FOLDED_FAMILIES_READ  # noqa: E402
from canonical_threat_actors import load_canonical_reference  # noqa: E402

FIXTURE = json.loads(
    (
        TESTS / "fixtures" / "report_link_audit_unresolved_2026_11_28" / "report_link_audit_unresolved_2026_11_28.json"
    ).read_text("utf-8")
)
RECORDS: Dict[str, Dict[str, Any]] = FIXTURE["records"]
GRAPH = FIXTURE["graph"]
LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
REFERENCE = load_canonical_reference()
REVOKED = load_revoked_ids()
RM, RA, RT = rl.REPORTS_MALWARE, rl.REPORTS_ACTOR, rl.REPORTS_TECHNIQUE
PLACEHOLDERS = "alienvault_otx:68af2b5648f9ceb82d43d3b9"  # Banking Trojan, Spyware (a placeholder)
TWO_PLACEHOLDERS = "alienvault_otx:67a03edfdd3e9badde085e50"  # ransomware, spyware (placeholders), trojans
WITH_ID = "alienvault_otx:677f8f51560c6b5abcb3a87c"  # Cobalt Strike - S0154
# The planned targets that are nodes on the graph (fixture): what the link writer's MATCH finds.
NODES: Dict[str, Set[Tuple[Any, ...]]] = {t: {tuple(k) for k in keys} for t, keys in GRAPH["target_nodes"].items()}


def _ctx(actor_rows: Optional[List[Dict[str, Any]]] = None) -> rl.LinkContext:
    return rl.build_link_context(
        reference=REFERENCE,
        revoked=REVOKED,
        malware_rows=GRAPH["malware_rows"],
        actor_rows=GRAPH["actor_rows"] if actor_rows is None else actor_rows,
    )


CTX = _ctx()


def _plan(ref: str, ctx: rl.LinkContext = CTX) -> rl.ReportLinkPlan:
    entry = RECORDS[ref]
    return audit.plan_record(entry["record"], entry["node"], ctx)


def _changed(record: Mapping[str, Any], source: str = rr.SOURCE_OTX, **fields: Any) -> Dict[str, Any]:
    """Constructed: *record* with *fields* replaced, normalised again (``build_record``)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(source, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _ics_record(name: str) -> Dict[str, Any]:
    payload = json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None
    return record


def _graph_links(ref: str, plan: rl.ReportLinkPlan) -> List[Dict[str, Any]]:
    """``RECORD_LINKS_QUERY`` rows of the record's links on the graph (fixture), with the plan's link versions."""
    return [
        {"record_ref": ref, "type": t, "key": key, "cited_names": cited, "link_version": plan.version_of(t)}
        for t, key, cited in RECORDS[ref]["links"]
    ]


def _sync_write(plan: rl.ReportLinkPlan, nodes: Mapping[str, Set[Tuple[Any, ...]]]) -> Tuple[Dict[str, Any], ...]:
    """What one sync's link write leaves for *plan* when *nodes* are the targets that exist: per type the rows the
    writer's MATCH keeps, the counters it writes from their members (``linked_counters``), and the
    ``RECORD_LINKS_QUERY`` rows the audit then reads."""
    counters: Dict[str, Dict[str, int]] = {}
    rows: List[Dict[str, Any]] = []
    for t, links in plan.types.items():
        written = [row for row in links.rows if audit.target_key(t, row) in (nodes.get(t) or set())]
        counters[t] = rl.linked_counters(links, [row["members"] for row in written], len(written))
        rows.extend(
            {
                "record_ref": plan.record_ref,
                "type": t,
                "key": list(audit.target_key(t, row)),
                "cited_names": row.get("cited_names"),
                "link_version": links.link_version,
            }
            for row in written
        )
    return counters, rows


def _audit(plan: rl.ReportLinkPlan, rows: List[Dict[str, Any]], nodes: Mapping[str, Set[Tuple[Any, ...]]]):
    """The audit of *plan* against the link rows, as ``verify_report_links.verify`` and 17p run it."""
    links = audit.links_by_type(rows)
    unlinked = audit.unlinked_planned([plan], {plan.record_ref: links})
    existing = {t: {k for k in keys if k in (nodes.get(t) or set())} for t, keys in unlinked.items()}
    return audit.compare_plan(plan, links, existing, audit.cited_names_by_type(rows))


# ---------------------------------------------------------------------------------------------------- live records


@pytest.mark.parametrize("ref", sorted(RECORDS))
def test_the_audit_counts_unresolved_as_the_sync_did_for_every_link_type(ref):
    """The record's links as the sync left them on the graph: per link type the audit's unresolved equals the node's
    stored ``unresolved_<kind>`` and the counter one sync's write would give; the link-level comparison finds nothing."""
    plan = _plan(ref)
    stored = RECORDS[ref]["stored_counters"]
    diff = _audit(plan, _graph_links(ref, plan), NODES)
    counters, rows = _sync_write(plan, NODES)
    assert sorted(json.dumps([r["type"], r["key"], r["cited_names"]]) for r in rows) == sorted(
        json.dumps(link) for link in RECORDS[ref]["links"]
    ), "the fixture's links are the ones one write leaves"
    assert set(diff) == set(rl.THREAT_REPORT_LINK_TYPES)
    for t, d in diff.items():
        key = rl.unresolved_key(t)
        assert d.unresolved == counters[t][key] == stored[key], (t, d)
        assert (d.missing, d.extra, d.cited_names, d.stale_versions) == ([], [], (), 0), (t, d)
    assert audit.differs(diff) is False


def test_a_placeholder_family_counts_unresolved_and_a_family_named_with_its_id_does_not():
    """The trial's two records the sync reported (1 and 2 unresolved families) and a family named with its ATT&CK
    software id: the old count per planned target gave 0, 0 and 1."""
    placeholder = _audit(_plan(PLACEHOLDERS), _graph_links(PLACEHOLDERS, _plan(PLACEHOLDERS)), NODES)[RM]
    assert (placeholder.planned, placeholder.linked, placeholder.without_node) == (1, 1, ())
    assert placeholder.unresolved == 1, "Spyware: no planned target, unresolved as the sync counts it"
    two = _audit(_plan(TWO_PLACEHOLDERS), _graph_links(TWO_PLACEHOLDERS, _plan(TWO_PLACEHOLDERS)), NODES)[RM]
    assert (two.planned, two.linked, two.without_node, two.unresolved) == (1, 1, (), 2)
    with_id = _audit(_plan(WITH_ID), _graph_links(WITH_ID, _plan(WITH_ID)), NODES)[RM]
    assert (with_id.planned, with_id.linked) == (2, 1)
    assert with_id.without_node == (("cobalt strike - s0154",),), "the name with its id has no node"
    assert with_id.unresolved == 0 and with_id.missing == [], "its base name is linked: the family is resolved"
    totals = audit.diff_totals(
        {
            ref: _audit(_plan(ref), _graph_links(ref, _plan(ref)), NODES)
            for ref in (PLACEHOLDERS, TWO_PLACEHOLDERS, WITH_ID)
        }
    )
    assert totals[RM]["unresolved"] == 3 == sum(RECORDS[r]["stored_counters"]["unresolved_malware"] for r in RECORDS)


def test_a_family_whose_names_have_no_node_counts_once():
    """Constructed graph: neither name of the family with its id is a node. The sync counts one unresolved family; the
    old count gave 2 (one per planned name)."""
    plan = _plan(WITH_ID)
    nodes = {t: set(keys) for t, keys in NODES.items()}
    nodes[RM] = set()
    counters, rows = _sync_write(plan, nodes)
    d = _audit(plan, rows, nodes)[RM]
    assert (d.planned, d.linked, len(d.without_node), d.missing) == (2, 0, 2, [])
    assert d.unresolved == counters[RM]["unresolved_malware"] == 1


# ---------------------------------------------------------------------------------------------------- constructed


def _actor_record() -> Dict[str, Any]:
    """Constructed from the family-with-id record: four stated actor names, three of them one actor (by its name, by
    the canonical reference, by a name the actor node folded, ``merged_from``), one no node has; four technique ids,
    two of them one technique (a revoked id and its successor), one an ATT&CK Mobile id (no node); two CVE ids."""
    return _changed(
        RECORDS[WITH_ID]["record"],
        adversary="APT32, OceanLotus, Lotus Test Alias, Ghost Group Zz",
        attack_ids=["T1193", "T1566.001", "T1406", "T1059"],
        cve_ids=["CVE-2026-10001", "CVE-2026-10002"],
    )


ACTOR_ROWS = [{"name": "apt32", "merged_from": ["apt-c-00", "lotus test alias"]}]


def test_several_actor_names_of_one_actor_and_a_name_no_node_has_count_per_name():
    plan = rl.plan_links(_actor_record(), _ctx(ACTOR_ROWS), tlp="white", misp_event_ids=["137"])
    actors = plan.types[RA]
    assert (actors.members, actors.unresolvable, [r["members"] for r in actors.rows]) == (4, 1, [[0, 1, 2]])
    assert {k for k, v in actors.notes.items() if v} == {
        "resolved_by_name",
        "resolved_by_canonical",
        "resolved_by_merged_from",
    }
    # apt32 linked: only the name no node has is unresolved (the old count: 0)
    counters, rows = _sync_write(plan, NODES)
    d = _audit(plan, rows, NODES)[RA]
    assert d.unresolved == counters[RA]["unresolved_actors"] == 1 and (d.linked, d.missing) == (1, [])
    # apt32 no node: the four names are unresolved (the old count: 1, its one planned target)
    gone = dict(NODES, **{RA: set()})
    counters, rows = _sync_write(plan, gone)
    d = _audit(plan, rows, gone)[RA]
    assert d.unresolved == counters[RA]["unresolved_actors"] == 4 and d.without_node == (("apt32",),)
    # apt32 a node without a link: missing, and its names unresolved, as a write that linked nothing counts them
    d = _audit(plan, [r for r in _sync_write(plan, NODES)[1] if r["type"] != RA], NODES)[RA]
    assert (d.missing, d.without_node, d.unresolved) == ([("apt32",)], (), 4)


def test_technique_ids_count_per_technique_through_the_revoked_translation():
    plan = rl.plan_links(_actor_record(), _ctx(ACTOR_ROWS), tlp="white", misp_event_ids=["137"])
    techniques = plan.types[RT]
    assert techniques.members == 3 and len(techniques.rows) == 3, "T1193 is translated to T1566.001: one member"
    counters, rows = _sync_write(plan, NODES)
    d = _audit(plan, rows, NODES)[RT]
    assert d.unresolved == counters[RT]["unresolved_techniques"] == 1, "T1406 (ATT&CK Mobile) has no node"
    assert d.without_node == (("T1406",),)


def _plans_of_every_kind() -> List[rl.ReportLinkPlan]:
    ics_ctx = rl.build_link_context(reference=REFERENCE, revoked=REVOKED)
    return [
        *(_plan(ref) for ref in sorted(RECORDS)),
        rl.plan_links(_actor_record(), _ctx(ACTOR_ROWS), tlp="white", misp_event_ids=["137"]),
        rl.plan_links(_ics_record("cisa_ics_ics_multi_cve_remediations"), ics_ctx, misp_event_ids=["201"]),
        rl.plan_links(_ics_record("cisa_ics_ics_sector_multiple"), ics_ctx, misp_event_ids=["201"]),
    ]


def _every_target(plan: rl.ReportLinkPlan) -> Dict[str, Set[Tuple[Any, ...]]]:
    return {t: {audit.target_key(t, row) for row in links.rows} for t, links in plan.types.items()}


def test_every_link_type_counts_as_the_sync_whatever_targets_exist():
    """For the live and constructed records of both labels and every link type: every target a node, none, and each
    target alone missing or alone present. After the sync's write (rows whose target exists, counters from their
    members) the audit's unresolved equals the written counter, and no link-level difference appears."""
    checked: Set[str] = set()
    for plan in _plans_of_every_kind():
        every = _every_target(plan)
        checked.update(t for t, keys in every.items() if keys)
        cases: List[Dict[str, Set[Tuple[Any, ...]]]] = [every, {t: set() for t in every}]
        for t, keys in every.items():
            for key in keys:
                cases.append(dict(every, **{t: keys - {key}}))
                cases.append(dict(every, **{t: {key}}))
        for nodes in cases:
            counters, rows = _sync_write(plan, nodes)
            for t, d in _audit(plan, rows, nodes).items():
                assert d.unresolved == counters[t][rl.unresolved_key(t)], (plan.record_ref, t, nodes.get(t))
                assert (d.missing, d.extra, d.cited_names, d.stale_versions) == ([], [], (), 0)
    assert checked == set(rl.REPORT_LINK_TYPES), "every link type of both labels has planned targets"


def test_the_link_level_comparison_is_unchanged():
    """The unresolved count adds no difference: a planned target without a link that is a node is missing, one that is
    no node is not (whatever the unresolved count), an unplanned link is extra."""
    plan = _plan(WITH_ID)
    rows = _graph_links(WITH_ID, plan)
    rows = [r for r in rows if not (r["type"] == RA)] + [
        {"record_ref": WITH_ID, "type": RM, "key": ["planted family"], "link_version": "old", "cited_names": None}
    ]
    diff = _audit(plan, rows, NODES)
    assert diff[RA].missing == [("apt32",)] and diff[RA].unresolved == 1
    assert diff[RM].extra == [("planted family",)] and diff[RM].missing == [] and diff[RM].stale_versions == 1
    assert diff[RM].unresolved == 0
    ok, detail = audit.sample_verdict({WITH_ID: diff}, {"others": [WITH_ID]})
    assert ok is False and detail["examples"] == [
        {
            "record_ref": WITH_ID,
            RM: {"missing": 0, "extra": 1, "cited_names": 0},
            RA: {"missing": 1, "extra": 0, "cited_names": 0},
        }
    ]
    assert detail["by_type"][RA]["unresolved"] == 1 and detail["by_type"][RM]["unresolved"] == 0
    assert "planted" not in json.dumps(detail) and "apt32" not in json.dumps(detail), "counts only"


# ---------------------------------------------------------------------------------------------------- the scripts


class LiveGraph:
    """The graph the records come from, answering the statements of ``verify_report_links.py`` and 17p: the report
    nodes, the link context reads, each record's links (with its plan's link versions), which planned targets are
    nodes; the oracle finds no report to judge."""

    def __init__(self) -> None:
        self.nodes = [
            {
                "label": rgc.THREAT_REPORT,
                "record_ref": ref,
                "managed": True,
                **entry["node"],
                "indicator_count": entry["record"].get("indicator_count"),
                "indicators_listed": len(entry["record"].get("indicators") or []),
            }
            for ref, entry in sorted(RECORDS.items())
        ]
        self.links = {ref: _graph_links(ref, _plan(ref)) for ref in RECORDS}

    def __call__(self, statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180):
        params = params or {}
        if statement == rgc.MISP_MATCH_NODES_QUERY:
            return [dict(n) for n in self.nodes]
        if statement == CYPHER_FOLDED_FAMILIES_READ:
            return [dict(m) for m in GRAPH["malware_rows"]]
        if statement == rl.CYPHER_LINK_ACTORS_READ:
            return [dict(a) for a in GRAPH["actor_rows"]]
        if statement == rgc.RECORD_LINKS_QUERY:
            return [dict(r) for ref in params["refs"] for r in self.links.get(ref) or []]
        for rel_type, query in rgc.TARGETS_EXIST_QUERIES.items():
            if statement == query:
                return [{"key": k} for k in params["keys"] if tuple(k) in (NODES.get(rel_type) or set())]
        if statement == rgc.ORACLE_REPORTS_QUERY:
            return [{"refs": []}]
        return []


def _misp() -> mrr.MispReports:
    out = mrr.MispReports(unbound={"alienvault_otx": []})
    for ref, entry in RECORDS.items():
        record = entry["record"]
        out.records[ref] = mrr.MispRecord(
            ref, record["source"], rr.record_uuid(record), "137", ("137",), 1, record["tlp"], record["digest"], record
        )
    return out


def test_verify_report_links_reports_the_sync_s_unresolved_counts():
    result = vrl.verify(_misp(), post=LiveGraph())
    assert result["records"] == 3 and result["differing_written"] == [] and result["not_planned"] == 0
    for item in result["results"]:
        stored = RECORDS[item["record_ref"]]["stored_counters"]
        for t, counts in item["types"].items():
            assert counts["unresolved"] == stored[rl.unresolved_key(t)], (item["record_ref"], t)
    assert result["by_type"][RM]["unresolved"] == 3 and result["by_type"][RM]["planned"] == 4
    assert result["case_fold_matches"] == 0


def _acceptance_script():
    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_unresolved", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_17p_reports_the_sync_s_unresolved_counts(monkeypatch):
    vfb = _acceptance_script()
    graph = LiveGraph()
    monkeypatch.setattr(vfb, "_post", graph)
    rep = vfb.Report()
    vfb._report_links_sample_check(rep, _misp(), graph(rgc.MISP_MATCH_NODES_QUERY), cutoff=None)
    (check,) = rep.checks
    plan = check["detail"]["plan"]
    assert check["ok"] is not False and plan["records_with_differences"] == 0, check
    assert plan["sampled"] == {"capped": 0, "restricted": 0, "others": 3}
    for t, totals in plan["by_type"].items():
        expected = sum(entry["stored_counters"][rl.unresolved_key(t)] for entry in RECORDS.values())
        assert totals["unresolved"] == expected, t
    assert plan["by_type"][RM]["unresolved"] == 3
