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

Real data: five OTX records and one CISA ICS record of the test MISP's 2026-11-27 pull, with their report nodes'
links, link versions and counters as the sync left them on a graph rebuilt from that MISP
(``tests/fixtures/report_link_audit_unresolved_2026_11_28``, see its PROVENANCE.md), and another CISA ICS record of
``tests/fixtures/report_records_live_2026_11_27``. Rows marked constructed change a real record through
``report_records.build_record``.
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
for _entry in RECORDS.values():
    if "record_fixture" in _entry:  # a record kept whole in another fixture (PROVENANCE.md)
        _payload = json.loads((TESTS / "fixtures" / _entry["record_fixture"]).read_text(encoding="utf-8"))
        _entry["record"] = rr.record_from_content(_payload["event_report_index_row"]["EventReport"]["content"])
REFERENCE = load_canonical_reference()
REVOKED = load_revoked_ids()
RM, RA, RT = rl.REPORTS_MALWARE, rl.REPORTS_ACTOR, rl.REPORTS_TECHNIQUE
PLACEHOLDERS = "alienvault_otx:68af2b5648f9ceb82d43d3b9"  # Banking Trojan, Spyware (a placeholder)
TWO_PLACEHOLDERS = "alienvault_otx:67a03edfdd3e9badde085e50"  # ransomware, spyware (placeholders), trojans
WITH_ID = "alienvault_otx:677f8f51560c6b5abcb3a87c"  # Cobalt Strike - S0154
MOBILE = "alienvault_otx:6ac52c8896a61ee777d4aee5"  # T1441, revoked, translated to T1475 (ATT&CK Mobile, no node)
WITH_CVES = "alienvault_otx:6ae9ac6e66c89c6be4d99928"  # two CVEs, two targeted sectors, 18 techniques
ADVISORY = "cisa_ics:ICSA-26-281-02"  # six CVEs, one deployment sector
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


def _label(ref: str) -> str:
    return rr.report_label(RECORDS[ref]["record"]["source"])


def _graph_links(ref: str) -> List[Dict[str, Any]]:
    """``RECORD_LINKS_QUERY`` rows of the record's links on the graph (fixture), each with the ``link_version`` the
    graph holds (review fix 2026-11-28: not the plan's, so a stale version can show)."""
    return [
        {"record_ref": ref, "type": t, "key": key, "cited_names": cited, "link_version": version}
        for t, key, cited, version in RECORDS[ref]["links"]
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
    stored ``unresolved_<kind>`` and the counter one sync's write would give; the link-level comparison finds nothing,
    the links' versions (as the graph holds them) included."""
    plan = _plan(ref)
    stored = RECORDS[ref]["stored_counters"]
    diff = _audit(plan, _graph_links(ref), NODES)
    counters, rows = _sync_write(plan, NODES)
    assert sorted(json.dumps([r["type"], r["key"], r["cited_names"]]) for r in rows) == sorted(
        json.dumps(link[:3]) for link in RECORDS[ref]["links"]
    ), "the fixture's links are the ones one write leaves"
    assert set(diff) == set(rl.LINK_TYPES[_label(ref)])
    for t, d in diff.items():
        key = rl.unresolved_key(t)
        assert d.unresolved == counters[t][key] == stored[key], (t, d)
        assert (d.missing, d.extra, d.cited_names, d.stale_versions) == ([], [], (), 0), (t, d)
    assert audit.differs(diff) is False


def test_a_placeholder_family_counts_unresolved_and_a_family_named_with_its_id_does_not():
    """The trial's two records the sync reported (1 and 2 unresolved families) and a family named with its ATT&CK
    software id: the old count per planned target gave 0, 0 and 1."""
    placeholder = _audit(_plan(PLACEHOLDERS), _graph_links(PLACEHOLDERS), NODES)[RM]
    assert (placeholder.planned, placeholder.linked, placeholder.without_node) == (1, 1, ())
    assert placeholder.unresolved == 1, "Spyware: no planned target, unresolved as the sync counts it"
    two = _audit(_plan(TWO_PLACEHOLDERS), _graph_links(TWO_PLACEHOLDERS), NODES)[RM]
    assert (two.planned, two.linked, two.without_node, two.unresolved) == (1, 1, (), 2)
    with_id = _audit(_plan(WITH_ID), _graph_links(WITH_ID), NODES)[RM]
    assert (with_id.planned, with_id.linked) == (2, 1)
    assert with_id.without_node == (("cobalt strike - s0154",),), "the name with its id has no node"
    assert with_id.unresolved == 0 and with_id.missing == [], "its base name is linked: the family is resolved"
    totals = audit.diff_totals(
        {ref: _audit(_plan(ref), _graph_links(ref), NODES) for ref in (PLACEHOLDERS, TWO_PLACEHOLDERS, WITH_ID)}
    )
    assert (
        totals[RM]["unresolved"]
        == 3
        == sum(RECORDS[r]["stored_counters"]["unresolved_malware"] for r in (PLACEHOLDERS, TWO_PLACEHOLDERS, WITH_ID))
    )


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
    rows = _graph_links(WITH_ID)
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


def test_a_target_whose_node_appeared_after_the_write_is_missing_and_unresolved_as_the_sync_counted_it():
    """Review fix 2026-11-28: a planned target that had no node when the sync wrote the links (its member counted
    unresolved) and is a node now, still without a link: the audit counts it missing, and its member unresolved as the
    stored counter says. For every record of both labels, every link type and every target; a count of the planned
    targets without a node gives 0 there, the counter 1 or more for the types with one row per member."""
    checked: Set[str] = set()
    for plan in _plans_of_every_kind():
        every = _every_target(plan)
        for t, keys in every.items():
            for key in keys:
                counters, rows = _sync_write(plan, dict(every, **{t: keys - {key}}))
                d = _audit(plan, rows, every)[t]
                assert (d.missing, d.without_node, d.partner_edge) == ([key], (), ()), (plan.record_ref, t, key)
                assert d.unresolved == counters[t][rl.unresolved_key(t)], (plan.record_ref, t, key, d)
                if all(len(row["members"]) == 1 for row in plan.types[t].rows) and t not in (RM, RA):
                    assert d.unresolved >= 1, (plan.record_ref, t, key)
                    checked.add(t)
    assert checked == set(rl.REPORT_LINK_TYPES) - {RM, RA}, "every type with one planned row per member"


def test_the_live_records_give_every_link_type_planned_members_and_counts_beyond_malware():
    """Review fix 2026-11-28: the live records plan and link members of every link type of both labels (no type
    compares empty with empty), and their stored counters are non-zero for techniques as well as malware: T1441, a
    revoked id, is translated to the ATT&CK Mobile id T1475, which has no node."""
    planned = {t: 0 for t in rl.REPORT_LINK_TYPES}
    linked = dict(planned)
    for ref in RECORDS:
        for t, d in _audit(_plan(ref), _graph_links(ref), NODES).items():
            planned[t] += d.planned
            linked[t] += d.linked
    assert all(planned[t] and linked[t] for t in rl.REPORT_LINK_TYPES), (planned, linked)
    assert _stored(RM) == 3 and _stored(RT) == 1
    mobile = _plan(MOBILE)
    assert set(RECORDS[MOBILE]["record"]["attack_ids"]) >= {"T1441", "T1145"}
    assert [audit.target_key(RT, row) for row in mobile.types[RT].rows] == [("T1078.004",), ("T1552.004",), ("T1475",)]
    d = _audit(mobile, _graph_links(MOBILE), NODES)[RT]
    assert (d.planned, d.linked, d.without_node, d.unresolved) == (3, 2, (("T1475",),), 1)
    assert RECORDS[MOBILE]["stored_counters"]["unresolved_techniques"] == 1
    cves = _audit(_plan(WITH_CVES), _graph_links(WITH_CVES), NODES)
    assert (cves[rl.REPORTS_CVE].planned, cves[rl.REPORTS_CVE].linked) == (2, 2)
    assert (cves[rl.STATES_TARGETED_SECTOR].planned, cves[rl.STATES_TARGETED_SECTOR].linked) == (2, 2)
    advisory = _audit(_plan(ADVISORY), _graph_links(ADVISORY), NODES)
    assert set(advisory) == set(rl.LINK_TYPES[rgc.VULNERABILITY_ADVISORY])
    assert (advisory[rl.ADVISES_ON_CVE].planned, advisory[rl.STATES_DEPLOYMENT_SECTOR].planned) == (6, 1)


def test_the_live_links_carry_the_graphs_link_versions_so_a_rule_change_shows(monkeypatch):
    """Review fix 2026-11-28: the live links carry the ``link_version`` the graph holds (the fixture), not the plan's;
    today they equal the plan's, and a rule version moved since the graph was built shows as stale versions of that
    type only."""
    for ref, entry in RECORDS.items():
        assert all(isinstance(link[3], str) and len(link[3]) == 16 for link in entry["links"]), ref
    monkeypatch.setitem(rl.RULE_VERSION_BASES, RM, "mal-v1-moved")
    moved = _ctx()
    stale = {t: 0 for t in rl.REPORT_LINK_TYPES}
    for ref in RECORDS:
        for t, d in _audit(_plan(ref, moved), _graph_links(ref), NODES).items():
            stale[t] += d.stale_versions
    malware_links = sum(1 for entry in RECORDS.values() for link in entry["links"] if link[0] == RM)
    assert malware_links == 3 and stale == dict({t: 0 for t in rl.REPORT_LINK_TYPES}, **{RM: malware_links}), stale


def test_a_planned_target_a_partners_edge_joins_is_counted_apart_from_missing():
    """2026-11-28: a partner's edge of the type (no ``edgeguard_managed``) joins the report to a planned target, so the
    link writer leaves the pair to the partner and the sync counts the member unresolved. The audit counts the target
    as ``partner_edge``: not missing, no difference, the member unresolved as the sync counts it. Without the partner's
    edge the same links differ (missing). A target the report links as well is linked; an unplanned one is ignored."""
    plan = _plan(WITH_CVES)
    left = {
        rl.REPORTS_INDICATOR: audit.target_key(rl.REPORTS_INDICATOR, plan.types[rl.REPORTS_INDICATOR].rows[0]),
        rl.REPORTS_CVE: ("CVE-2026-58115",),
        RT: ("T1190",),
        rl.STATES_TARGETED_SECTOR: ("energy",),
    }
    nodes_at_write = {
        t: (NODES.get(t) or set()) - ({left[t]} if t in left else set()) for t in rl.LINK_TYPES[rgc.THREAT_REPORT]
    }
    counters, rows = _sync_write(plan, nodes_at_write)
    links = audit.links_by_type(rows)
    existing = {t: set(NODES.get(t) or set()) for t in plan.types}
    partner = {t: {key, ("not planned",)} for t, key in left.items()}
    diff = audit.compare_plan(plan, links, existing, audit.cited_names_by_type(rows), partner)
    for t, d in diff.items():
        assert d.unresolved == counters[t][rl.unresolved_key(t)], (t, d)
        if t in left:
            assert (d.missing, d.partner_edge, d.without_node, d.unresolved) == ([], (left[t],), (), 1), (t, d)
    assert audit.differs(diff) is False
    totals = audit.diff_totals({WITH_CVES: diff})
    assert {t: totals[t]["partner_edge"] for t in left} == dict.fromkeys(left, 1)
    ok, detail = audit.sample_verdict({WITH_CVES: diff}, {"others": [WITH_CVES]})
    assert ok is True and detail["records_with_differences"] == 0 and "energy" not in json.dumps(detail)
    without = audit.compare_plan(plan, links, existing, audit.cited_names_by_type(rows))
    assert audit.differs(without) and all(without[t].missing == [key] for t, key in left.items())
    assert all(without[t].partner_edge == () for t in left)
    # a target the report links as well as the partner's edge: linked, no partner_edge
    linked_too = audit.compare_plan(plan, audit.links_by_type(_graph_links(WITH_CVES)), existing, None, partner)
    assert all(d.partner_edge == () and d.missing == [] for d in linked_too.values())
    # the pairs asked about: the planned targets without a link that are nodes, nothing else
    pairs = audit.unlinked_node_pairs([plan], {WITH_CVES: links}, existing)
    assert {t: [tuple(p["key"]) for p in ps] for t, ps in pairs.items()} == {t: [key] for t, key in left.items()}
    assert all(p["ref"] == WITH_CVES for ps in pairs.values() for p in ps)
    no_node = {t: set() for t in plan.types}
    assert audit.unlinked_node_pairs([plan], {WITH_CVES: links}, no_node) == {}
    rows_by_type = {t: [{"record_ref": WITH_CVES, "key": list(k)} for k in keys] for t, keys in partner.items()}
    rows_by_type[RT].append({"record_ref": None, "key": ["T1"]})
    rows_by_type[RT].append({"record_ref": WITH_CVES, "key": "T1190"})
    assert audit.partner_edges_by_ref(rows_by_type) == {WITH_CVES: partner}


# ---------------------------------------------------------------------------------------------------- the scripts


class LiveGraph:
    """The graph the records come from, answering the statements of ``verify_report_links.py`` and 17p: the report
    nodes, the link context reads, each record's links (with its plan's link versions), which planned targets are
    nodes; the oracle finds no report to judge."""

    def __init__(self) -> None:
        self.nodes = [
            {
                "label": _label(ref),
                "record_ref": ref,
                "managed": True,
                **entry["node"],
                "indicator_count": entry["record"].get("indicator_count"),
                "indicators_listed": len(entry["record"].get("indicators") or []),
            }
            for ref, entry in sorted(RECORDS.items())
        ]
        self.links = {ref: _graph_links(ref) for ref in RECORDS}
        # (type, ref, key) pairs a partner's edge joins (no ``edgeguard_managed``)
        self.partner: Set[Tuple[str, str, Tuple[Any, ...]]] = set()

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
        for rel_type, query in rgc.PARTNER_EDGE_QUERIES.items():
            if statement == query:
                return [
                    {"record_ref": p["ref"], "key": p["key"]}
                    for p in params["pairs"]
                    if (rel_type, p["ref"], tuple(p["key"])) in self.partner
                ]
        if statement == rgc.ORACLE_REPORTS_QUERY:
            return [{"refs": []}]
        return []


def _misp() -> mrr.MispReports:
    out = mrr.MispReports(unbound={"alienvault_otx": [], "cisa_ics": []})
    for ref, entry in RECORDS.items():
        record, event = entry["record"], entry["misp_event_id"]
        out.records[ref] = mrr.MispRecord(
            ref, record["source"], rr.record_uuid(record), event, (event,), 1, record["tlp"], record["digest"], record
        )
    return out


def _stored(rel_type: str) -> int:
    """The sum of the stored ``unresolved_<kind>`` of the type over the records whose label has it."""
    return sum(
        entry["stored_counters"][rl.unresolved_key(rel_type)]
        for ref, entry in RECORDS.items()
        if rel_type in rl.LINK_TYPES[_label(ref)]
    )


def test_verify_report_links_reports_the_sync_s_unresolved_counts():
    result = vrl.verify(_misp(), post=LiveGraph())
    assert result["records"] == len(RECORDS) == 6 and result["differing_written"] == [] and result["not_planned"] == 0
    for item in result["results"]:
        stored = RECORDS[item["record_ref"]]["stored_counters"]
        assert set(item["types"]) == set(rl.LINK_TYPES[_label(item["record_ref"])])
        for t, counts in item["types"].items():
            assert counts["unresolved"] == stored[rl.unresolved_key(t)], (item["record_ref"], t)
            assert counts["stale_versions"] == 0 and counts["partner_edge"] == 0, (item["record_ref"], t)
    assert set(result["by_type"]) == set(rl.REPORT_LINK_TYPES)
    for t, totals in result["by_type"].items():
        assert totals["unresolved"] == _stored(t), t
    assert result["by_type"][RM]["unresolved"] == 3 and result["by_type"][RM]["planned"] == 4
    assert result["by_type"][RT]["unresolved"] == 1, "T1475: the revoked T1441's ATT&CK Mobile successor, no node"
    assert result["by_type"][rl.REPORTS_CVE]["planned"] == result["by_type"][rl.REPORTS_CVE]["linked"] == 2
    assert result["by_type"][rl.ADVISES_ON_CVE]["planned"] == 6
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
    assert plan["sampled"] == {"capped": 0, "restricted": 0, "others": 6}
    assert set(plan["by_type"]) == set(rl.REPORT_LINK_TYPES)
    for t, totals in plan["by_type"].items():
        assert totals["unresolved"] == _stored(t), t
        assert totals["stale_versions"] == 0 and totals["partner_edge"] == 0, t
    assert plan["by_type"][RM]["unresolved"] == 3 and plan["by_type"][RT]["unresolved"] == 1


def test_the_compared_names_count_on_the_trial_graph(monkeypatch):
    """2026-11-29, real data: of the fixture's links only the family named with its ATT&CK software id cites a name
    (its base name's link cites the stated spelling, as the sync wrote it); its actor link and every other record's
    family links cite none. ``verify_report_links.py`` and 17p count 1 compared malware name and 0 actor names, per
    record and in all, with no difference."""
    with_names = [
        (ref, link[0]) for ref, entry in RECORDS.items() for link in entry["links"] if link[0] in (RM, RA) and link[2]
    ]
    assert with_names == [(WITH_ID, RM)], "the fixture's one link with names"
    result = vrl.verify(_misp(), post=LiveGraph())
    assert result["differing_written"] == [] and result["cited_names_compared"] == {RM: 1, RA: 0}
    assert result["by_type"][RM]["cited_names_compared"] == 1 and result["by_type"][RA]["cited_names_compared"] == 0
    assert result["by_type"][RA]["linked"] == 1, "an actor link compared, no actor name"
    for item in result["results"]:
        types = item["types"]
        expected = 1 if item["record_ref"] == WITH_ID else 0
        if RM in types:
            assert types[RM]["cited_names_compared"] == expected and types[RM]["cited_names"] == 0, item
        if RA in types:
            assert types[RA]["cited_names_compared"] == 0, item
    vfb = _acceptance_script()
    graph = LiveGraph()
    monkeypatch.setattr(vfb, "_post", graph)
    rep = vfb.Report()
    vfb._report_links_sample_check(rep, _misp(), graph(rgc.MISP_MATCH_NODES_QUERY), cutoff=None)
    (check,) = rep.checks
    plan = check["detail"]["plan"]
    assert plan["records_with_differences"] == 0 and plan["cited_names_compared"] == {RM: 1, RA: 0}, plan
    assert plan["by_type"][RM]["cited_names_compared"] == 1
    assert "Cobalt" not in json.dumps(check, default=str), "counts only"
