"""The report link checks on rows (2026-11-28; acceptance checks 17i-17p and 10a3, ``src/report_graph_checks.py`` and
``src/report_link_audit.py``).

The literals the checks keep apart from the link writer are pinned against it; each verdict is informational on an
empty set, fails on a defect and on a missing count; the MISP comparison (17o) and the link comparison of 17p (the plan
and the citations oracle) judge the cases the build spec names. The statements run on a real Neo4j in
``tests/test_report_link_checks_neo4j.py``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS, TESTS.parent / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

import report_graph_checks as rgc  # noqa: E402
import report_link_audit as audit  # noqa: E402
import report_links as rl  # noqa: E402
import report_records as rr  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402

TR, VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY
LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"


def _fixture_record(name: str) -> Dict[str, Any]:
    payload = json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None
    return record


def _changed(record: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


# ---------------------------------------------------------------------------------------------------- the literals


def test_the_link_literals_are_the_writers():
    # 2026-11-28: every report link type, the two VulnerabilityAdvisory types included
    assert set(rl.REPORT_LINK_TYPES) == set(rgc.REPORT_REL_SPEC)
    for rel_type in rl.REPORT_LINK_TYPES:
        target = rl.LINK_TARGETS[rel_type]
        assert rgc.LINK_TARGET_KEYS[rel_type] == tuple(prop for prop, _field in target.keys), rel_type
        assert rgc.REPORT_REL_SPEC[rel_type].end == target.label, rel_type
        assert rgc.REPORT_REL_SPEC[rel_type].start == rl.START_LABELS[rel_type], rel_type
    assert {rl.START_LABELS[t] for t in rl.THREAT_REPORT_LINK_TYPES} == {TR}
    assert {rl.START_LABELS[t] for t in rl.VULNERABILITY_ADVISORY_LINK_TYPES} == {VA}
    assert rgc.THREAT_REPORT_LINK_KINDS == {t: rl.MEMBER_KINDS[t] for t in rl.THREAT_REPORT_LINK_TYPES}
    assert rgc.THREAT_REPORT_LINK_TYPES == rl.THREAT_REPORT_LINK_TYPES
    assert (rgc.SOURCE_REPORT, rgc.BEYOND_LIST) == (rl.MATCH_TYPE, rl.BEYOND_LIST_MATCH_TYPE)
    assert dict(rgc.REPORT_REL_SPEC[rl.REPORTS_INDICATOR].match_types) == {
        rl.MATCH_TYPE: rl.CONFIDENCE,
        rl.BEYOND_LIST_MATCH_TYPE: rl.BEYOND_LIST_CONFIDENCE,
    }
    assert set(rgc.LINK_TARGET_KEYS) == set(rgc.REPORT_REL_SPEC)


def test_the_counters_17i_reads_are_the_whole_number_counters_the_writer_sets():
    lists_and_tokens = {
        "malware_names",
        "actor_names",
        "technique_ids",
        "invalid_attack_ids",
        "cited_tactic_ids",
        "links_write_id_indicators",
    }
    written = {k for t in rl.THREAT_REPORT_LINK_TYPES for k in rl.TYPE_NODE_COUNTERS[t]}
    assert set(rgc.THREAT_REPORT_LINK_COUNTERS) == (written - lists_and_tokens) | {"unresolved_total"}
    assert set(rgc.THREAT_REPORT_LINK_COUNTERS) <= rgc.LINK_PHASE_KEYS[TR]
    for kind in rgc.THREAT_REPORT_LINK_KINDS.values():
        assert {f"{kind}_linked", f"unresolved_{kind}"} <= set(rgc.THREAT_REPORT_LINK_COUNTERS)


def test_the_other_literals_are_their_sources():
    from graph_shape_checks import SOURCE_DELIVERY_MIN_SHARE

    assert rgc.MEMBERS_MIN_SHARE == SOURCE_DELIVERY_MIN_SHARE
    assert rgc._TLP_RANK == rr.TLP_RANK
    collector = (SRC / "collectors" / "otx_collector.py").read_text(encoding="utf-8")
    assert f'_RETRY_STATE_KEY = "{rgc.OTX_RETRY_STATE_KEY}"' in collector
    writer = (SRC / "collectors" / "misp_writer.py").read_text(encoding="utf-8")
    cap = int(re.search(r"^_MAX_REPORT_IDS = (\d+)$", writer, re.M).group(1))
    assert audit.CITATION_REFS_CAP == cap + 1, "an attribute cites its own pulse and the others up to the cap"
    import verify_report_links

    from graph_member_keys import MISP_TO_GRAPH_TYPE

    assert verify_report_links.CASE_FOLD_TYPES == tuple(
        MISP_TO_GRAPH_TYPE[t] for t in ("url", "filename", "regkey", "btc")
    )


def _link_statements() -> List[str]:
    return [
        *rgc.LINKS_FOLLOW_COUNTERS_QUERIES.values(),
        *rgc.LINK_EVIDENCE_QUERIES.values(),
        rgc.STATED_SECTORS_QUERY,
        rgc.OTX_STATED_REFS_QUERY,
        rgc.MEMBERS_RESOLVE_QUERY,
        rgc.NAMES_UNRESOLVED_QUERY,
        rgc.STATED_GLOBAL_SECTOR_QUERY,
        rgc.MISP_MATCH_NODES_QUERY,
        rgc.ORACLE_LINKED_QUERY,
        rgc.ORACLE_CITED_QUERY,
        rgc.ORACLE_REPORTS_QUERY,
    ]


def test_no_link_check_statement_returns_a_text_property():
    """Ids, keys, types and counts only: no title, summary, stated name or edge text is projected by a check statement
    (the target keys the link comparison reads come from ``RECORD_LINKS_QUERY`` and stay in Python; the sentinel test on
    a real database is in ``test_report_link_checks_neo4j.py``)."""
    text_props = {"title", "summary", "industries", "targeted_countries", "report_tags", "adversary", "description"}
    text_props |= {"malware_names", "actor_names", "invalid_attack_ids", "raw_data", "name", "aliases"}
    text_props |= set(rgc.EDGE_TEXT_KEYS) - {"summary_truncated", "affected_products_truncated"}
    for statement in _link_statements():
        returned = statement.rsplit(" RETURN ", 1)[1]
        for prop in text_props:
            assert not re.search(rf"\b[a-z]+\.{prop}\b(?!_)", returned), (prop, statement[:80])
    assert all("apoc." not in s for s in _link_statements()), "no APOC: the postcheck can share them"


def test_every_link_type_has_its_evidence_statement():
    assert set(rgc.LINK_EVIDENCE_QUERIES) == set(rgc.REPORT_REL_SPEC)
    for rel_type, statement in rgc.LINK_EVIDENCE_QUERIES.items():
        spec = rgc.REPORT_REL_SPEC[rel_type]
        assert statement.startswith(f"MATCH (a)-[e:{rel_type}]->(b) ")
        assert f"NOT (a:{spec.start} AND b:{spec.end})" in statement
        assert rgc.link_evidence_params(rel_type)["confidence"] == dict(spec.match_types)
        # 17j / check 12c: each of the three keys dropped in 2026-10 is a defect on a report link
        for key in ("source_id", "source_ids", "report_ids"):
            assert f"e.{key} IS NOT NULL" in statement, (rel_type, key)


# ---------------------------------------------------------------------------------------------------- 17i


def _counters_row(nodes=3151, **changes):
    return {"nodes": nodes, "links_pending": 0, "null_counters": 0, "counter_mismatch": 0, **changes}


@pytest.mark.parametrize("label", [TR, VA])
@pytest.mark.parametrize("column", rgc.LINKS_FOLLOW_COUNTERS_DEFECTS)
def test_17i_fails_on_each_defect(label, column):
    rows = {TR: _counters_row(), VA: _counters_row(1030)}
    assert rgc.links_follow_counters_verdict(rows)[0] is True
    rows[label] = _counters_row(**{column: 1})
    ok, detail = rgc.links_follow_counters_verdict(rows)
    assert ok is False
    if column == "links_pending":
        assert "[REPORT-LINK" in detail["hint"]


def test_17i_is_informational_without_a_node_and_fails_on_a_missing_count():
    assert rgc.links_follow_counters_verdict({TR: _counters_row(0), VA: _counters_row(0)})[0] is None
    assert rgc.links_follow_counters_verdict({TR: _counters_row()})[0] is False
    missing = {k: v for k, v in _counters_row().items() if k != "counter_mismatch"}
    assert rgc.links_follow_counters_verdict({TR: missing, VA: _counters_row(1)})[0] is False


# ---------------------------------------------------------------------------------------------------- 17j


def _evidence_rows(**changes):
    rows = {t: {"edges": 0, "managed": 0, **{c: 0 for c in rgc.LINK_EVIDENCE_DEFECTS}} for t in rgc.REPORT_REL_TYPES}
    rows["REPORTS_INDICATOR"].update(edges=10, managed=9)
    rows["REPORTS_INDICATOR"].update(changes)
    return rows


@pytest.mark.parametrize("column", rgc.LINK_EVIDENCE_DEFECTS)
def test_17j_fails_on_each_defect(column):
    assert rgc.link_evidence_verdict(_evidence_rows())[0] is True
    assert rgc.link_evidence_verdict(_evidence_rows(**{column: 1}))[0] is False


def test_17j_is_informational_without_an_edgeguard_link_and_fails_on_a_missing_count():
    rows = _evidence_rows(edges=4, managed=0)
    ok, detail = rgc.link_evidence_verdict(rows)
    assert ok is None and detail["note"].startswith("not exercised")
    rows = _evidence_rows()
    del rows["STATES_DEPLOYMENT_SECTOR"]["wrong_tlp"]
    assert rgc.link_evidence_verdict(rows)[0] is False
    rows = _evidence_rows()
    del rows["ADVISES_ON_CVE"]
    assert rgc.link_evidence_verdict(rows)[0] is False


# ---------------------------------------------------------------------------------------------------- 17k


def _sector_rows(**changes):
    node = {"judged_nodes": 3151, "zones_without_link": 0, "links_without_zone": 0, **changes.pop("node", {})}
    refs = {"judged_pairs": 1210, "not_stated": 0, "not_stated_revised": 0, **changes.pop("refs", {})}
    return node, refs


def test_17k_judges_both_directions_and_the_item_statements():
    ok, _detail, revised = rgc.stated_sectors_verdict(*_sector_rows())
    assert (ok, revised) == (True, None)
    for changes in (
        {"node": {"zones_without_link": 1}},
        {"node": {"links_without_zone": 2}},
        {"refs": {"not_stated": 1}},
    ):
        assert rgc.stated_sectors_verdict(*_sector_rows(**changes))[0] is False, changes
    # a revised report's items: a warning, the check itself passes
    ok, _detail, revised = rgc.stated_sectors_verdict(*_sector_rows(refs={"not_stated_revised": 3}))
    assert (ok, revised) == (True, False)
    ok, detail, _ = rgc.stated_sectors_verdict(*_sector_rows(node={"judged_nodes": 0}, refs={"judged_pairs": 0}))
    assert ok is None and detail["note"].startswith("not exercised")
    node, refs = _sector_rows()
    del refs["not_stated_revised"]
    assert rgc.stated_sectors_verdict(node, refs)[0] is False


# ---------------------------------------------------------------------------------------------------- 17m


def _members_row(**changes):
    return {
        "nodes": 3151,
        "cves_linked": 2211,
        "unresolved_cves": 0,
        "indicators_linked": 120864,
        "unresolved_indicators": 39,
        "retried_records": 0,
        **changes,
    }


def test_17m_cve_members_must_resolve_at_nine_tenths_and_indicators_warn():
    (cve_ok, cve), (ind_ok, ind) = rgc.members_resolve_verdict(_members_row(), state_given=True)
    assert (cve_ok, ind_ok) == (True, True) and cve["resolved_share"] == 1.0
    (cve_ok, cve), _ = rgc.members_resolve_verdict(_members_row(cves_linked=89, unresolved_cves=11), state_given=True)
    assert cve_ok is False and cve["resolved_share"] == 0.89
    (cve_ok, _), _ = rgc.members_resolve_verdict(_members_row(cves_linked=90, unresolved_cves=10), state_given=True)
    assert cve_ok is True, "exactly the share passes"
    _, (ind_ok, ind) = rgc.members_resolve_verdict(
        _members_row(indicators_linked=8, unresolved_indicators=2), state_given=False
    )
    assert ind_ok is False and "--report-state" in ind["note"]
    (cve_ok, cve), (ind_ok, _) = rgc.members_resolve_verdict(
        _members_row(cves_linked=0, unresolved_cves=0, indicators_linked=0, unresolved_indicators=0), state_given=True
    )
    assert (cve_ok, ind_ok) == (None, None) and cve["note"].startswith("not exercised")
    (cve_ok, _), (ind_ok, _) = rgc.members_resolve_verdict({"nodes": 1}, state_given=True)
    assert (cve_ok, ind_ok) == (False, False), "a missing count fails"


def test_17m_leaves_the_retry_list_out_by_parameter():
    params = rgc.members_resolve_params(["alienvault_otx:b", "alienvault_otx:a", "alienvault_otx:a", 3])
    assert params == {"retry": ["alienvault_otx:a", "alienvault_otx:b"]}
    assert "$retry" in rgc.MEMBERS_RESOLVE_QUERY


# ---------------------------------------------------------------------------------------------------- 17n


def test_17n_warns_about_names_no_node_stands_for():
    row = {"judged_nodes": 2950, **{c: 0 for c in rgc.NAMES_UNRESOLVED_COUNTS}}
    assert rgc.names_unresolved_verdict(row)[0] is True
    ok, detail = rgc.names_unresolved_verdict(dict(row, unresolved_techniques=53))
    assert ok is False and "verify_report_links.py" in detail["hint"]
    assert list(detail) == ["alienvault_otx", "hint"], "per source"
    assert rgc.names_unresolved_verdict(dict(row, judged_nodes=0))[0] is None
    assert rgc.names_unresolved_verdict({"judged_nodes": 5})[0] is False


# ---------------------------------------------------------------------------------------------------- 17o

OTX_A, OTX_B, OTX_C = (f"alienvault_otx:{c * 24}" for c in "abc")
ICS_A = "cisa_ics:ICSA-26-001-01"


def _misp(**changes):
    records = {
        "alienvault_otx": {
            OTX_A: {"uuid": "u-a", "timestamp": 100, "digest": "d-a", "tlp": "white"},
            OTX_B: {"uuid": "u-b", "timestamp": 200, "digest": "d-b", "tlp": "green"},
        },
        "cisa_ics": {ICS_A: {"uuid": "u-i", "timestamp": 150, "digest": "d-i", "tlp": "white"}},
    }
    for ref, fields in changes.items():
        source = "cisa_ics" if ref.startswith("cisa_ics") else "alienvault_otx"
        if fields is None:
            records[source].pop(ref, None)
        else:
            records[source].setdefault(ref, {}).update(fields)
    return records


def _nodes(**changes):
    nodes = {
        OTX_A: {"label": TR, "uuid": "u-a", "misp_report_timestamp": 100, "record_digest": "d-a", "tlp": "white"},
        OTX_B: {"label": TR, "uuid": "u-b", "misp_report_timestamp": 200, "record_digest": "d-b", "tlp": "green"},
        ICS_A: {"label": VA, "uuid": "u-i", "misp_report_timestamp": 150, "record_digest": "d-i", "tlp": "white"},
    }
    for ref, fields in changes.items():
        if fields is None:
            nodes.pop(ref, None)
        else:
            nodes.setdefault(ref, {"label": TR, "managed": True}).update(fields)
    return [{"record_ref": ref, "managed": True, **n} for ref, n in nodes.items()]


def test_17o_passes_when_the_graph_holds_what_misp_holds():
    ok, detail = rgc.misp_records_verdict(_misp(), {}, _nodes(), cutoff=None)
    assert ok is True
    assert detail["alienvault_otx"]["judged_records"] == 2 and detail["cisa_ics"]["nodes"] == 1
    assert "--sync-state" in detail["note_cutoff"]


@pytest.mark.parametrize(
    "misp, unbound, nodes, column",
    [
        (_misp(), {}, _nodes(**{OTX_B: None}), "missing"),
        (_misp(**{OTX_B: None}), {}, _nodes(), "extra"),
        (_misp(**{OTX_A: {"digest": "other"}}), {}, _nodes(), "digest_mismatch"),
        (_misp(**{ICS_A: {"timestamp": 151}}), {}, _nodes(), "timestamp_mismatch"),
        (_misp(**{OTX_A: {"tlp": "amber"}}), {}, _nodes(), "tlp_looser"),
        (_misp(), {}, _nodes(**{OTX_B: {"tlp": None}}), "tlp_looser"),
        (
            _misp(**{OTX_B: None}),
            {"alienvault_otx": [{"uuid": "U-B", "kind": "rejected", "reason": "org"}]},
            _nodes(),
            "unbound_present",
        ),
        (
            _misp(**{OTX_B: None}),
            {"alienvault_otx": [{"uuid": "u-b", "kind": "deleted", "reason": None}]},
            _nodes(),
            "unbound_present",
        ),
    ],
)
def test_17o_fails_on_each_difference(misp, unbound, nodes, column):
    ok, detail = rgc.misp_records_verdict(misp, unbound, nodes, cutoff=None)
    assert ok is False
    assert sum(detail[s][column] for s in ("alienvault_otx", "cisa_ics")) == 1, detail
    other = {c for c in rgc.MISP_MATCH_DEFECTS if c != column}
    assert all(detail[s][c] == 0 for s in ("alienvault_otx", "cisa_ics") for c in other), detail


def test_17o_lists_the_records_newer_than_the_cutoff_and_judges_the_others():
    ok, detail = rgc.misp_records_verdict(_misp(), {}, _nodes(**{OTX_B: None}), cutoff=150)
    assert ok is True, "B is newer than the last sync: listed, not missing"
    assert detail["alienvault_otx"]["newer_than_cutoff"] == 1 and detail["alienvault_otx"]["newer_examples"] == [OTX_B]
    ok, _ = rgc.misp_records_verdict(_misp(), {}, _nodes(**{OTX_A: None}), cutoff=150)
    assert ok is False, "A is older than the last sync"
    ok, detail = rgc.misp_records_verdict(_misp(), {}, _nodes(**{OTX_B: None}), cutoff=200)
    assert ok is False and detail["alienvault_otx"]["missing"] == 1, "a record at the cutoff is judged"
    # a newer record whose node is looser than MISP's TLP still fails (the TLP is no matter of timing)
    ok, detail = rgc.misp_records_verdict(_misp(**{OTX_B: {"tlp": "amber"}}), {}, _nodes(), cutoff=150)
    assert ok is False and detail["alienvault_otx"]["tlp_looser"] == 1


def test_17o_does_not_judge_a_partners_node_and_is_informational_on_nothing():
    nodes = _nodes(**{OTX_C: {"managed": False, "uuid": "u-c"}})
    for n in nodes:
        if n["record_ref"] == OTX_C:
            n["managed"] = False
    ok, detail = rgc.misp_records_verdict(_misp(), {}, nodes, cutoff=None)
    assert ok is True and detail["alienvault_otx"]["partner_nodes"] == 1
    ok, detail = rgc.misp_records_verdict({}, {}, [], cutoff=10)
    assert ok is None and detail["note"].startswith("not exercised")


def test_the_tlp_rank_reads_unknown_levels_as_none():
    assert [rgc.tlp_rank(x) for x in ("white", "CLEAR", "green", "amber", "amber+strict", "red")] == [1, 1, 2, 3, 4, 5]
    assert rgc.tlp_rank(None) == rgc.tlp_rank("unclear") == rgc.tlp_rank(3) == 0


# ---------------------------------------------------------------------------------------------------- 17p: the plan


def _ctx(**kw):
    return rl.build_link_context(reference=None, revoked=RevokedAttackIds(), **kw)


def _plan():
    record = _changed(
        _fixture_record("alienvault_otx_otx_actor_malware_energy"),
        indicators=[["ip-dst", "198.51.100.1"], ["domain", "a.test"], ["domain", "b.test"]],
        indicator_count=3,
        cve_ids=["CVE-2026-0001"],
        attack_ids=["T1190"],
        malware_families=["TestMal"],
        adversary="",
        industries=["Energy"],
    )
    return rl.plan_links(record, _ctx(), misp_event_ids=["137"])


def test_compare_plan_tells_missing_extra_and_unresolved_apart():
    plan = _plan()
    version = plan.version_of(rl.REPORTS_INDICATOR)
    links = audit.links_by_type(
        [
            {"type": "REPORTS_INDICATOR", "key": ["ipv4", "198.51.100.1"], "link_version": version},
            {"type": "REPORTS_INDICATOR", "key": ["domain", "c.test"], "link_version": "old"},
            {"type": None, "key": [None], "link_version": None},
            {"type": "REPORTS_CVE", "key": ["CVE-2026-0001"], "link_version": plan.version_of(rl.REPORTS_CVE)},
        ]
    )
    unlinked = audit.unlinked_planned([plan], {plan.record_ref: links})
    assert unlinked[rl.REPORTS_INDICATOR] == {("domain", "a.test"), ("domain", "b.test")}
    assert unlinked[rl.REPORTS_CVE] == set() and unlinked[rl.REPORTS_MALWARE] == {("testmal",)}
    diff = audit.compare_plan(plan, links, {rl.REPORTS_INDICATOR: {("domain", "a.test")}})
    ri = diff[rl.REPORTS_INDICATOR]
    assert (ri.planned, ri.linked) == (3, 2)
    assert ri.missing == [("domain", "a.test")] and ri.without_node == (("domain", "b.test"),)
    # 2026-11-28: unresolved counts the members no link stands for, as the sync counts them: the one with no node and
    # the one whose node has no link (also missing)
    assert ri.unresolved == 2
    assert ri.extra == [("domain", "c.test")] and ri.stale_versions == 1
    assert diff[rl.REPORTS_CVE] == audit.TypeDiff(1, 1, [], [], 0, 0)
    rm = diff[rl.REPORTS_MALWARE]
    assert (rm.unresolved, rm.without_node) == (1, (("testmal",),)) and not rm.missing
    assert audit.records_with_differences({plan.record_ref: diff}) == [plan.record_ref]
    ok, detail = audit.sample_verdict({plan.record_ref: diff}, {"others": [plan.record_ref]})
    assert ok is False and detail["examples"][0]["REPORTS_INDICATOR"] == {"missing": 1, "extra": 1, "cited_names": 0}
    assert "a.test" not in json.dumps(detail) and "c.test" not in json.dumps(detail), "counts only"
    clean = audit.compare_plan(plan, links, {})
    clean[rl.REPORTS_INDICATOR] = clean[rl.REPORTS_INDICATOR]._replace(missing=[], extra=[])
    assert audit.sample_verdict({plan.record_ref: clean}, {"others": [plan.record_ref]})[0] is True
    assert audit.sample_verdict({}, {"capped": [], "restricted": [], "others": []})[0] is None
    assert audit.sample_verdict({}, {"others": ["x"]}, not_planned=1)[0] is False


def _cited_plan(tlp: str = "white"):
    """A record stating an actor by its node's name and two names an earlier alias merge folded into it, and an ATT&CK
    software twin's spelling (two targets: the twin's own family and its base name, which cites the spelling)."""
    record = _changed(
        _fixture_record("alienvault_otx_otx_actor_malware_energy"),
        indicators=[],
        indicator_count=0,
        cve_ids=[],
        attack_ids=[],
        industries=[],
        malware_families=["TestMal - S0154"],
        adversary="Hidden Cobra, Bureau 121, APT38",
        tlp=tlp,
    )
    ctx = _ctx(actor_rows=[{"name": "apt38", "merged_from": ["hidden cobra", "bureau 121"]}])
    return rl.plan_links(record, ctx, misp_event_ids=["137"])


def _rows_as_written(plan, **cited: Any) -> List[Dict[str, Any]]:
    """``RECORD_LINKS_QUERY`` rows of every planned link as the writer left it; *cited*: ``"<type>|<key>"`` -> the
    ``cited_names`` the link holds instead."""
    rows = []
    for rel_type, links in plan.types.items():
        for row in links.rows:
            key = audit.target_key(rel_type, row)
            rows.append(
                {
                    "type": rel_type,
                    "key": list(key),
                    "link_version": links.link_version,
                    "cited_names": cited.get(f"{rel_type}|{key[0]}", row.get("cited_names")),
                }
            )
    return rows


def _cited_diff(plan, rows):
    links, cited = audit.links_by_type(rows), audit.cited_names_by_type(rows)
    return audit.compare_plan(plan, links, {}, cited)


def test_compare_plan_judges_the_cited_names_of_actor_and_malware_links():
    """D1 (2026-11-28): the names a REPORTS_ACTOR / REPORTS_MALWARE link cites follow the graph the names resolved
    against, which the link version does not hold; 17p and ``verify_report_links.py`` compare them with the plan: the
    list exactly (its order too), none and an empty list alike, a scalar never equal to a list (not even the list of
    that one name); an extra link's names are not judged, nor a missing link's (it counts as missing only, once);
    without the links' names (``cited`` None) nothing is compared. Counts only in the verdict."""
    plan = _cited_plan()
    assert [row["cited_names"] for row in plan.types[rl.REPORTS_ACTOR].rows] == [["Bureau 121", "Hidden Cobra"]]
    malware = {row["name"]: row["cited_names"] for row in plan.types[rl.REPORTS_MALWARE].rows}
    assert malware == {"testmal - s0154": None, "testmal": ["TestMal - S0154"]}
    ref = plan.record_ref

    as_written = _cited_diff(plan, _rows_as_written(plan))
    assert not audit.differs(as_written) and all(d.cited_names == () for d in as_written.values())
    same = _rows_as_written(plan, **{f"{rl.REPORTS_MALWARE}|testmal - s0154": []})
    assert not audit.differs(_cited_diff(plan, same)), "none and an empty list alike"

    for planted in (
        None,
        ["Hidden Cobra", "Bureau 121"],
        ["Bureau 121"],
        "Bureau 121",
        ["Bureau 121", "Hidden Cobra", "X"],
    ):
        diff = _cited_diff(plan, _rows_as_written(plan, **{f"{rl.REPORTS_ACTOR}|apt38": planted}))
        assert diff[rl.REPORTS_ACTOR].cited_names == (("apt38",),), planted
        assert not diff[rl.REPORTS_ACTOR].missing and not diff[rl.REPORTS_ACTOR].extra
        assert audit.differs(diff) and audit.records_with_differences({ref: diff}) == [ref]
    diff = _cited_diff(plan, _rows_as_written(plan, **{f"{rl.REPORTS_MALWARE}|testmal": "TestMal - S0154"}))
    assert diff[rl.REPORTS_MALWARE].cited_names == (("testmal",),), "the scalar of the one planned name"
    diff = _cited_diff(plan, _rows_as_written(plan, **{f"{rl.REPORTS_MALWARE}|testmal": None}))
    assert diff[rl.REPORTS_MALWARE].cited_names == (("testmal",),)
    assert audit.diff_totals({ref: diff})[rl.REPORTS_MALWARE]["cited_names"] == 1
    ok, detail = audit.sample_verdict({ref: diff}, {"others": [ref]})
    assert ok is False and detail["examples"] == [
        {"record_ref": ref, rl.REPORTS_MALWARE: {"missing": 0, "extra": 0, "cited_names": 1}}
    ]
    assert "TestMal" not in json.dumps(detail) and "Cobra" not in json.dumps(detail), "counts only"

    extra = _rows_as_written(plan) + [
        {"type": rl.REPORTS_ACTOR, "key": ["lazarus group"], "link_version": "v", "cited_names": ["Lazarus"]}
    ]
    diff = _cited_diff(plan, extra)
    assert diff[rl.REPORTS_ACTOR].extra == [("lazarus group",)] and diff[rl.REPORTS_ACTOR].cited_names == ()
    # a planned link with planned names that is missing (its node exists) is one difference: missing, not cited_names
    without_apt38 = [row for row in _rows_as_written(plan) if row["key"] != ["apt38"]]
    missing = audit.compare_plan(
        plan,
        audit.links_by_type(without_apt38),
        {rl.REPORTS_ACTOR: {("apt38",)}},
        audit.cited_names_by_type(without_apt38),
    )
    assert missing[rl.REPORTS_ACTOR].missing == [("apt38",)] and missing[rl.REPORTS_ACTOR].cited_names == ()
    totals = audit.diff_totals({ref: missing})[rl.REPORTS_ACTOR]
    assert (totals["missing"], totals["extra"], totals["cited_names"]) == (1, 0, 0)
    no_names = _rows_as_written(plan, **{f"{rl.REPORTS_ACTOR}|apt38": None})
    unjudged = audit.compare_plan(plan, audit.links_by_type(no_names), {})
    assert not audit.differs(unjudged), "without the links' names nothing is compared"
    assert set(audit.cited_names_by_type(no_names)) == set(audit.CITED_NAME_TYPES)
    assert set(audit.CITED_NAME_TYPES) == set(rl.MERGED_CITED_TYPES.values())


def test_a_restricted_records_links_must_cite_nothing():
    """The plan of an amber record cites nothing (§3.2); a link of it that holds names is a difference, and the verdict
    names none of them."""
    plan = _cited_plan("amber")
    assert plan.restricted and all(row["cited_names"] is None for row in plan.types[rl.REPORTS_ACTOR].rows)
    assert not audit.differs(_cited_diff(plan, _rows_as_written(plan)))
    diff = _cited_diff(plan, _rows_as_written(plan, **{f"{rl.REPORTS_ACTOR}|apt38": ["Hidden Cobra"]}))
    assert diff[rl.REPORTS_ACTOR].cited_names == (("apt38",),)
    ok, detail = audit.sample_verdict({plan.record_ref: diff}, {"restricted": [plan.record_ref]})
    assert ok is False and "Cobra" not in json.dumps(detail)


def test_the_links_whose_names_were_compared_are_counted_per_type():
    """2026-11-29 (the iMac run of 2026-11-27): the output counted ``cited_names`` differences only, so a run that
    compared no name looked like one that compared hundreds. ``cited_names_compared`` counts, per REPORTS_MALWARE /
    REPORTS_ACTOR type, the planned and linked targets whose comparison had a name on one side at least (none against
    none is not counted); it is never fewer than the differences. Counts only."""
    ra, rm = rl.REPORTS_ACTOR, rl.REPORTS_MALWARE
    plan = _cited_plan()
    ref = plan.record_ref
    as_written = _cited_diff(plan, _rows_as_written(plan))
    # the actor link cites the two folded names; of the two family targets only the base name cites the spelling
    assert (as_written[ra].linked, as_written[ra].cited_names_compared) == (1, 1)
    assert (as_written[rm].linked, as_written[rm].cited_names_compared) == (2, 1)
    assert all(d.cited_names_compared == 0 for t, d in as_written.items() if t not in audit.CITED_NAME_TYPES)
    assert audit.cited_names_compared({ref: as_written}) == {rm: 1, ra: 1}
    totals = audit.diff_totals({ref: as_written})
    assert (totals[rm]["linked"], totals[rm]["cited_names"], totals[rm]["cited_names_compared"]) == (2, 0, 1)
    assert (totals[ra]["linked"], totals[ra]["cited_names"], totals[ra]["cited_names_compared"]) == (1, 0, 1)

    # no name on either side: the links are compared, no name is (the capped and green runs of the iMac)
    by_node_names = _changed(
        _fixture_record("alienvault_otx_otx_actor_malware_energy"),
        indicators=[],
        indicator_count=0,
        cve_ids=[],
        attack_ids=[],
        industries=[],
        malware_families=["TestMal"],
        adversary="APT38",
        record_id="0000000000000000000000ab",
    )
    plain = rl.plan_links(by_node_names, _ctx(actor_rows=[{"name": "apt38"}]), misp_event_ids=["137"])
    diff = _cited_diff(plain, _rows_as_written(plain))
    assert (diff[ra].linked, diff[rm].linked) == (1, 1) and not audit.differs(diff)
    assert plain.record_ref != ref and audit.cited_names_compared({plain.record_ref: diff}) == {rm: 0, ra: 0}
    zero = audit.diff_totals({plain.record_ref: diff})
    assert (zero[ra]["linked"], zero[ra]["cited_names"], zero[ra]["cited_names_compared"]) == (1, 0, 0)
    # the two records together: the sum per type
    assert audit.cited_names_compared({ref: as_written, plain.record_ref: diff}) == {rm: 1, ra: 1}

    # a difference always counts as compared: names on the link only, or on the plan only
    planted = _cited_diff(plan, _rows_as_written(plan, **{f"{rm}|testmal - s0154": ["Planted"]}))
    assert (len(planted[rm].cited_names), planted[rm].cited_names_compared) == (1, 2)
    dropped = _cited_diff(plan, _rows_as_written(plan, **{f"{ra}|apt38": None}))
    assert (len(dropped[ra].cited_names), dropped[ra].cited_names_compared) == (1, 1)
    # a missing link and an extra link compare no name; without the links' names (``cited`` None) nothing is compared
    without_apt38 = [row for row in _rows_as_written(plan) if row["key"] != ["apt38"]]
    missing = audit.compare_plan(
        plan, audit.links_by_type(without_apt38), {ra: {("apt38",)}}, audit.cited_names_by_type(without_apt38)
    )
    assert missing[ra].missing == [("apt38",)] and missing[ra].cited_names_compared == 0
    extra = _rows_as_written(plan) + [{"type": ra, "key": ["lazarus group"], "link_version": "v", "cited_names": ["X"]}]
    assert _cited_diff(plan, extra)[ra].cited_names_compared == 1, "apt38 only, not the extra link"
    unjudged = audit.compare_plan(plan, audit.links_by_type(_rows_as_written(plan)), {})
    assert audit.cited_names_compared({ref: unjudged}) == {rm: 0, ra: 0}


def test_a_restricted_records_links_count_no_compared_name():
    """2026-11-29: an amber record's plan cites no name (§3.2), so its links, written without names, count 0 compared
    names; the same record public counts its names. A restricted link that holds names (a defect) counts as compared
    and differs. The detail names nothing."""
    ra, rm = rl.REPORTS_ACTOR, rl.REPORTS_MALWARE
    amber = _cited_plan("amber")
    diff = _cited_diff(amber, _rows_as_written(amber))
    assert (diff[ra].linked, diff[rm].linked) == (1, 2)
    assert audit.cited_names_compared({amber.record_ref: diff}) == {rm: 0, ra: 0}
    ok, detail = audit.sample_verdict({amber.record_ref: diff}, {"restricted": [amber.record_ref]})
    assert ok is True and detail["cited_names_compared"] == {rm: 0, ra: 0}
    assert detail["by_type"][ra]["cited_names_compared"] == 0 and detail["by_type"][ra]["linked"] == 1
    white = _cited_plan()
    assert audit.cited_names_compared({white.record_ref: _cited_diff(white, _rows_as_written(white))}) == {rm: 1, ra: 1}
    leak = _cited_diff(amber, _rows_as_written(amber, **{f"{ra}|apt38": ["Hidden Cobra"]}))
    assert (len(leak[ra].cited_names), leak[ra].cited_names_compared) == (1, 1)
    ok, detail = audit.sample_verdict({amber.record_ref: leak}, {"restricted": [amber.record_ref]})
    assert ok is False and detail["cited_names_compared"] == {rm: 0, ra: 1}
    assert "Cobra" not in json.dumps(detail) and "Bureau" not in json.dumps(detail)


def test_the_compared_names_count_s_place_in_the_detail():
    """2026-11-29: 17p's plan detail holds ``cited_names_compared`` (both types, 0 when none) right after ``compared``
    and before ``by_type``, so the acceptance script's text line (the first 300 characters of the check's detail)
    shows it; ``by_type`` and ``type_counts`` carry it for REPORTS_MALWARE / REPORTS_ACTOR only (no other type's
    names are compared)."""
    ra, rm = rl.REPORTS_ACTOR, rl.REPORTS_MALWARE
    plan = _cited_plan()
    diff = _cited_diff(plan, _rows_as_written(plan))
    ok, detail = audit.sample_verdict(
        {plan.record_ref: diff}, {"capped": [], "restricted": [], "others": [plan.record_ref]}
    )
    assert ok is True
    assert list(detail)[:4] == ["sampled", "compared", "cited_names_compared", "by_type"]
    assert detail["cited_names_compared"] == {rm: 1, ra: 1} and list(detail["cited_names_compared"]) == [rm, ra]
    line = json.dumps({"plan": detail, "citations": {}}, default=str)[:300]
    assert f'"cited_names_compared": {{"{rm}": 1, "{ra}": 1}}' in line, line
    for t in plan.types:
        has = "cited_names_compared" in detail["by_type"][t]
        assert has is (t in audit.CITED_NAME_TYPES), t
        assert ("cited_names_compared" in audit.type_counts(t, diff[t])) is has, t
    assert audit.type_counts(rm, diff[rm]) == {
        "planned": 2, "linked": 2, "missing": 0, "extra": 0, "unresolved": 0, "stale_versions": 0,
        "cited_names": 0, "partner_edge": 0, "cited_names_compared": 1,
    }  # fmt: skip
    assert audit.sample_verdict({}, {"capped": [], "restricted": [], "others": []})[1]["cited_names_compared"] == {
        rm: 0,
        ra: 0,
    }
    assert audit.names_compared(None, []) is False and audit.names_compared([], None) is False
    assert audit.names_compared(["a"], None) is True and audit.names_compared(None, "a") is True


def test_the_link_read_returns_the_cited_names_of_actor_and_malware_links_only():
    query = rgc.RECORD_LINKS_QUERY
    assert "CASE WHEN type(e) IN ['REPORTS_MALWARE', 'REPORTS_ACTOR'] THEN e.cited_names END AS cited_names" in query
    assert set(audit.CITED_NAME_TYPES) == {"REPORTS_MALWARE", "REPORTS_ACTOR"}


def test_the_sample_takes_every_capped_and_restricted_record_and_fifty_others_by_sha256():
    refs = [f"alienvault_otx:{i:024x}" for i in range(80)]
    nodes = {ref: {"indicator_count": 3, "indicators_listed": 3, "tlp": "white"} for ref in refs}
    nodes[refs[3]].update(indicator_count=29932, indicators_listed=2000)
    nodes[refs[4]].update(tlp="amber")
    nodes[refs[5]].update(tlp=None)
    sample = audit.select_sample(refs, nodes)
    assert sample["capped"] == [refs[3]] and sample["restricted"] == sorted([refs[4], refs[5]])
    others = [r for r in refs if r not in (refs[3], refs[4], refs[5])]
    assert sample["others"] == sorted(others, key=audit.sample_order)[:50]
    assert audit.sample_order(refs[0]) == __import__("hashlib").sha256(refs[0].encode()).hexdigest()


def test_the_sample_takes_fifty_others_of_each_label_so_advisories_are_compared_too():
    """17p (2026-11-28): the advisories get their own 50 others however many OTX records there are; a restricted
    advisory is taken whole, as a restricted report is."""
    otx = [f"alienvault_otx:{i:024x}" for i in range(80)]
    ics = [f"cisa_ics:ICSA-26-{i:03d}-01" for i in range(70)]
    nodes = {ref: {"label": TR, "indicator_count": 3, "indicators_listed": 3, "tlp": "white"} for ref in otx}
    nodes.update({ref: {"label": VA, "tlp": "white"} for ref in ics})
    nodes[ics[7]].update(tlp="amber")
    sample = audit.select_label_samples([*otx, *ics], nodes)
    assert sample["restricted"] == [ics[7]] and sample["capped"] == []
    assert len(sample["others"]) == 100
    assert set(sample["others"]) & set(ics) == set(sorted(set(ics) - {ics[7]}, key=audit.sample_order)[:50])
    assert set(sample["others"]) & set(otx) == set(sorted(otx, key=audit.sample_order)[:50])
    assert audit.select_label_samples(otx, nodes) == audit.select_sample(otx, nodes), "one label: the same sample"


# ---------------------------------------------------------------------------------------------------- 17p: the oracle


def _member(key, node="Indicator", **kw):
    return {"node": node, "key": list(key), **kw}


def test_the_oracle_explains_each_kind_of_difference():
    record = _changed(
        _fixture_record("alienvault_otx_otx_url_host_case_fold"),
        indicators=[
            ["url", "https://Example.TEST/Path"],
            ["ip-dst", "203.0.113.1"],
            ["vulnerability", "CVE-2026-10001"],
        ],
        indicator_count=3,
        cve_ids=["CVE-2026-10001"],
        revision=1,
    )
    listed = audit._listed(record)
    assert ("ipv4", "203.0.113.1") in listed.indicators and "CVE-2026-10001" in listed.cves
    # a linked member the node does not cite: cross-event dedup, or the citation cap
    assert audit.explain_linked_not_cited(_member(("ipv4", "203.0.113.1"), refs=3), listed) == "cross_event_dedup"
    assert audit.explain_linked_not_cited(_member(("ipv4", "203.0.113.1"), refs=501), listed) == "beyond_cap"
    assert audit.explain_linked_not_cited(_member(("ipv4", "203.0.113.9"), refs=0), listed) == "linked_not_listed"
    # a citing node without a link
    assert audit.explain_cited_not_linked(_member(("ipv4", "203.0.113.1")), listed, record) == "listed_not_linked"
    assert audit.explain_cited_not_linked(_member(("CVE-2026-10001",), "CVE"), listed, record) == "listed_not_linked"
    folded = _member(("url", "https://EXAMPLE.test/Path"))
    assert audit.explain_cited_not_linked(folded, listed, record) == "url_fold"
    stale = _member(("ipv4", "203.0.113.7"))
    assert audit.explain_cited_not_linked(stale, listed, record) == "cited_not_listed"
    assert audit.explain_cited_not_linked(stale, listed, dict(record, revision=3)) == "revision"
    partner = _member(("ipv4", "203.0.113.1"), partner_edge=True)
    assert audit.explain_cited_not_linked(partner, listed, record) == "partner_edge"


def test_the_oracle_verdict_counts_exact_explained_and_defects():
    record = _changed(
        _fixture_record("alienvault_otx_otx_actor_malware_energy"),
        indicators=[["ip-dst", "203.0.113.1"], ["ip-dst", "203.0.113.2"]],
        indicator_count=2,
        revision=2,
    )
    ref = record["record_ref"]
    other = "alienvault_otx:" + "e" * 24
    records = {ref: record, other: _changed(record, record_id="e" * 24, revision=1)}
    linked = [
        {"record_ref": ref, "linked": 2, "not_cited": [_member(("ipv4", "203.0.113.2"), has_edge=True, refs=4)]},
        {"record_ref": other, "linked": 2, "not_cited": []},
        {"record_ref": "alienvault_otx:" + "f" * 24, "linked": 9, "not_cited": [_member(("ipv4", "x"))]},
    ]
    cited = [
        {"record_ref": ref, "cited": 2, "not_linked": [_member(("ipv4", "203.0.113.8"))]},
        {"record_ref": other, "cited": 2, "not_linked": []},
    ]
    ok, detail = audit.oracle_verdict([ref, other, "alienvault_otx:" + "f" * 24], records, linked, cited)
    assert ok is True, detail
    assert detail["judged_records"] == 2, "a report whose record MISP does not hold is not judged"
    assert detail["records_matching_exactly"] == 1 and detail["records_with_differences"] == 1
    assert detail["explained"]["cross_event_dedup"] == 1 and detail["explained"]["revision"] == 1
    cited[1]["not_linked"] = [_member(("ipv4", "203.0.113.9"))]
    ok, detail = audit.oracle_verdict([ref, other], records, linked, cited)
    assert ok is False and detail["defects"]["cited_not_listed"] == 1
    assert detail["defect_examples"] == {"cited_not_listed": [other]}
    assert audit.oracle_verdict([], records, [], [])[0] is None
