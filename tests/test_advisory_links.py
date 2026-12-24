"""The links of a CISA ICS advisory (2026-11-28; build spec PR6b-4, PR6b-5, the plan and writer halves of tests T6-4 to
T6-8 and T6-10).

``report_links.plan_advisory_links(record, ctx)`` plans a ``VulnerabilityAdvisory``'s links: ``ADVISES_ON_CVE``, one row
per CVE of ``cve_ids`` with what the advisory's entries of that CVE state (summary, remediation categories, affected
products, ``report_links.advisory_pair``), and ``STATES_DEPLOYMENT_SECTOR``, one row per zone of its canonical
deployment sectors with the CISA names that map to it (``cited_sectors``). The link writer (``Neo4jClient.
write_report_links``) sends them in the same transaction as a ThreatReport's links. The Neo4j halves are in
``tests/test_advisory_links_neo4j.py``.

Real data: the CISA ICS records of ``tests/fixtures/report_records_live_2026_11_27`` (``node_row_rows.json`` and
``records/cisa_ics_*.json``) and of ``tests/fixtures/advisory_links_live_2026_11_27`` (see their PROVENANCE.md; TLP:WHITE,
public domain, kept whole). Rows marked constructed change a real record through ``report_records.build_record``.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
os.environ.setdefault("NEO4J_PASSWORD", "unit-test")
os.environ.setdefault("MISP_API_KEY", "unit-test")

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

import neo4j_client as nc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import text_caps  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
ADVISORY_ROWS = TESTS / "fixtures" / "advisory_links_live_2026_11_27" / "advisory_link_rows.json"
VA = rn.VULNERABILITY_ADVISORY
AOC, SDS = rl.ADVISES_ON_CVE, rl.STATES_DEPLOYMENT_SECTOR
CTX = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
PAIR_TEXT = rl.RESTRICTED_EDGE_TEXT[AOC]


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _rows() -> Dict[str, Dict[str, Any]]:
    """record_id -> the Event Report row of every CISA ICS record of the fixtures (row and event id)."""
    out: Dict[str, Dict[str, Any]] = {}
    for item in _load(LIVE / "node_row_rows.json")["cisa_ics"] + _load(ADVISORY_ROWS)["cisa_ics"]:
        row = item["EventReport"]
        out[rr.record_from_content(row["content"])["record_id"]] = row
    for path in sorted((LIVE / "records").glob("cisa_ics_*.json")):
        row = _load(path)["event_report_index_row"]["EventReport"]
        out.setdefault(rr.record_from_content(row["content"])["record_id"], row)
    return out


ROWS = _rows()


def _record(record_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    row = ROWS[record_id]
    record = rr.record_from_content(row["content"])
    assert record is not None and record["tlp"] == "white"
    return record, row


def _plan(record: Mapping[str, Any], event: str = "152", **kw: Any) -> rl.ReportLinkPlan:
    return rl.plan_advisory_links(record, CTX, misp_event_ids=[event], **kw)


def _pairs(plan: rl.ReportLinkPlan) -> Dict[str, Dict[str, Any]]:
    return {row["cve_id"]: row for row in plan.types[AOC].rows}


def _sectors(plan: rl.ReportLinkPlan) -> List[Tuple[str, Any]]:
    return [(row["sector"], row["cited_sectors"]) for row in plan.types[SDS].rows]


def _changed(record: Mapping[str, Any], **fields: Any) -> Dict[str, Any]:
    """Constructed: *record* with *fields* replaced, normalised again (``build_record``)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(rr.SOURCE_CISA_ICS, given)


def _node(record: Mapping[str, Any], row: Mapping[str, Any], tlp: str = "white") -> rn.NodeRow:
    return rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=tlp,
        report_tag_tlp=tlp,
        description_edited=False,
    )


def _entry(record: Mapping[str, Any], cve: str) -> Dict[str, Any]:
    (entry,) = [e for e in record["vulnerabilities"] if e["cve_id"] == cve]
    return entry


# --------------------------------------------------------------------------- the plan's shape


def test_an_advisory_plan_has_one_row_per_cve_and_per_zone_with_the_provenance():
    record, row = _record("ICSA-26-281-02")  # cisa_ics_ics_multi_cve_remediations: 6 CVEs, Energy
    plan = _plan(record, row["event_id"])
    assert plan.label == VA and tuple(plan.types) == rl.VULNERABILITY_ADVISORY_LINK_TYPES and not plan.restricted
    advises, states = plan.types[AOC], plan.types[SDS]
    assert [r["cve_id"] for r in advises.rows] == record["cve_ids"] and advises.members == 6
    assert [(r["sector"], r["cited_sectors"]) for r in states.rows] == [("energy", ["Energy"])]
    for links in (advises, states):
        assert links.unresolvable == 0 and len({r["link_version"] for r in links.rows}) == 1
        for r in links.rows:
            assert r["record_ref"] == record["record_ref"] == "cisa_ics:ICSA-26-281-02"
            assert (r["source"], r["misp_event_ids"], r["tlp"]) == ("cisa_ics", ["152"], "white")
            assert (r["match_type"], r["confidence"]) == ("source_report", 1.0)
            assert r["link_version"] == links.link_version
    assert [r["members"] for r in advises.rows] == [[i] for i in range(6)]
    for r in advises.rows:
        assert set(r) - {"cve_id", "members", "record_ref", "source", "misp_event_ids", "match_type", "confidence",
                         "tlp", "link_version"} == set(rl.ADVISORY_PAIR_PROPS)  # fmt: skip
    assert advises.counters == {"cves_without_entry": 0, "cves_with_several_entries": 0}
    assert set(advises.counters) <= set(rl.TYPE_NODE_COUNTERS[AOC]) and states.counters == {}
    assert plan.link_rules == CTX.link_rules(VA)
    assert plan.link_versions == [f"{AOC}:{advises.link_version}", f"{SDS}:{states.link_version}"]


def test_the_multi_cve_record_states_each_cves_own_categories_and_products():
    """T6-5: ``cisa_ics_ics_multi_cve_remediations.json`` (ICSA-26-281-02, 6 CVEs): each link holds its own CVE's
    summary, remediation categories and products."""
    record, _row = _record("ICSA-26-281-02")
    pairs = _pairs(_plan(record))
    assert {cve: p["remediation_categories"] for cve, p in pairs.items()} == {
        "CVE-2026-100730": ["no_fix_planned", "vendor_fix"],
        "CVE-2026-101022": ["mitigation"],
        "CVE-2026-104629": ["no_fix_planned", "vendor_fix"],
        "CVE-2026-105278": ["no_fix_planned"],
        "CVE-2026-105281": ["no_fix_planned", "vendor_fix"],
        "CVE-2026-85479": ["no_fix_planned", "vendor_fix"],
    }
    assert {cve: p["affected_product_count"] for cve, p in pairs.items()} == dict.fromkeys(pairs, 3) | {
        "CVE-2026-105278": 1
    }
    for cve, pair in pairs.items():
        entry = _entry(record, cve)
        assert pair["summary"] == entry["summary"] and pair["summary_truncated"] is False, "under 500 characters"
        assert pair["affected_product_names"] == entry["affected_products"]
        assert pair["affected_products_truncated"] is False


# --------------------------------------------------------------------------- T6-4 (pair parts): the 12 node-row records

T6_4_PAIRS = {
    "ICSA-24-326-05": ("CVE-2024-10575", ["mitigation", "vendor_fix"], 4, False, False),
    "ICSA-24-319-07": ("CVE-2023-32736", ["mitigation", "no_fix_planned", "vendor_fix"], 30, True, False),
    "ICSA-24-347-02": ("CVE-2024-52051", ["none_available", "vendor_fix"], 34, True, False),
    "ICSA-24-319-02": ("CVE-2024-47783", ["mitigation", "vendor_fix"], 1, False, False),
    "ICSA-25-063-08": ("CVE-2025-1316", ["mitigation"], 1, False, False),
    "ICSA-25-023-06": ("CVE-2025-0432", ["mitigation"], 1, False, False),
    "ICSA-25-079-01": ("CVE-2025-0327", ["mitigation", "vendor_fix"], 6, False, False),
    "ICSA-25-035-05": ("CVE-2024-12476", ["mitigation"], 4, False, False),
    "ICSA-25-205-02": ("CVE-2025-6260", ["mitigation", "vendor_fix"], 4, False, False),
    "ICSA-17-075-01": ("CVE-2017-6016", ["mitigation"], 1, False, False),
    "ICSA-25-140-04": ("CVE-2025-0921", ["mitigation", "no_fix_planned", "vendor_fix"], 19, True, True),
    "ICSMA-24-352-01": ("CVE-2024-10476", ["mitigation", "vendor_fix"], 6, False, False),
}
# The deployment links: canonical sectors -> zones (Energy, Healthcare and Public Health, Financial Services only).
T6_4_SECTORS = {
    "ICSA-24-326-05": [("energy", ["Energy"]), ("healthcare", ["Healthcare and Public Health"])],
    "ICSA-24-319-02": [],  # Multiple: no sector, no zone
    "ICSA-25-063-08": [],  # Commercial Facilities Sector
    "ICSA-25-023-06": [],  # Critical manufacturing
    "ICSA-25-079-01": [("energy", ["Energy"])],  # Water and Wastewater maps to no zone
    "ICSA-25-035-05": [("energy", ["Energy"])],  # Government Facilities maps to no zone
    "ICSA-17-075-01": [],  # no sector
    "ICSMA-24-352-01": [("healthcare", ["Healthcare and Public Health"])],
}


@pytest.mark.parametrize("record_id", sorted(T6_4_PAIRS))
def test_the_pair_rows_of_the_node_row_records(record_id):
    """T6-4, pair parts: the records whose node rows ``tests/test_report_nodes.py`` pins; each states one CVE."""
    record, row = _record(record_id)
    plan = _plan(record, row["event_id"])
    cve, categories, count, products_cut, summary_cut = T6_4_PAIRS[record_id]
    (pair,) = plan.types[AOC].rows
    entry = _entry(record, cve)
    assert pair["cve_id"] == cve and record["cve_ids"] == [cve]
    assert pair["remediation_categories"] == categories
    assert pair["affected_product_count"] == count == len(entry["affected_products"])
    assert pair["affected_products_truncated"] is products_cut
    assert pair["affected_product_names"] == entry["affected_products"][:10]
    assert pair["summary_truncated"] is summary_cut
    expected_summary = text_caps.cap_text(entry["summary"], 500, older_cut=False, emphasis=True)[0]
    assert pair["summary"] == expected_summary and len(pair["summary"]) <= 500
    if record_id in T6_4_SECTORS:
        assert _sectors(plan) == T6_4_SECTORS[record_id]
    # the deployment links follow the node's deployment_zones (17k compares them)
    zones = _node(record, row).props["deployment_zones"] or []
    assert [z for z, _cited in _sectors(plan)] == zones


def test_a_summary_over_the_cap_is_cut_at_a_sentence_and_flagged():
    """ICSA-25-140-04 (T6-4): its CVE-2025-0921 summary has 677 characters as the record holds it (the markup strip
    removes nothing), over the 500 cap: the link holds a 455-character prefix cut at a sentence, flagged as cut."""
    record, _row = _record("ICSA-25-140-04")
    (pair,) = _plan(record).types[AOC].rows
    stripped = text_caps.strip_markup(_entry(record, "CVE-2025-0921")["summary"], emphasis=True)
    assert pair["summary_truncated"] is True and stripped.startswith(pair["summary"]) and len(pair["summary"]) < 500
    assert (len(stripped), len(pair["summary"])) == (677, 455)


# --------------------------------------------------------------------------- T6-5: pair rows on real records


def test_a_product_list_over_ten_keeps_the_first_ten_and_the_exact_count():
    """T6-5: ICSA-24-319-07 lists 30 products for its CVE: the first 10 in record order, count 30, truncated."""
    record, _row = _record("ICSA-24-319-07")
    (pair,) = _plan(record).types[AOC].rows
    products = _entry(record, "CVE-2023-32736")["affected_products"]
    assert len(products) == 30 and pair["affected_product_names"] == products[:10]
    assert (pair["affected_product_count"], pair["affected_products_truncated"]) == (30, True)
    assert "no_fix_planned" in pair["remediation_categories"]


def test_the_longest_product_name_is_kept_whole():
    """T6-5: ICSA-25-077-03's second product name has 219 characters (the longest of the instance): kept whole."""
    record, _row = _record("ICSA-25-077-03")
    (pair,) = _plan(record).types[AOC].rows
    assert [len(name) for name in pair["affected_product_names"]] == [133, 219]
    assert pair["affected_product_names"] == _entry(record, "CVE-2025-1960")["affected_products"]
    assert pair["affected_products_truncated"] is False


def test_a_name_over_300_characters_is_left_out_whole_and_flagged():
    """Constructed (B23): the record keeps product names up to 300 characters; a link list item is never cut, so a
    longer value given to ``advisory_pair`` is left out and flagged, and still counted."""
    entry = {"cve_id": "CVE-2026-1", "summary": "", "remediations": [], "affected_products": ["A", "B" * 301, "C"]}
    pair, notes = rl.advisory_pair([entry])
    assert pair["affected_product_names"] == ["A", "C"] and pair["affected_product_count"] == 3
    assert pair["affected_products_truncated"] is True and notes["remediation_categories_dropped"] == 0


def test_an_entry_without_products_or_remediations_states_neither():
    """T6-5: ICSA-24-347-10's entry lists no product and no remediation: no list on the link, count 0."""
    record, _row = _record("ICSA-24-347-10")
    (pair,) = _plan(record).types[AOC].rows
    assert pair["remediation_categories"] is None and pair["affected_product_names"] is None
    assert (pair["affected_product_count"], pair["affected_products_truncated"]) == (0, False)
    assert pair["summary"] and pair["summary_truncated"] is False


def test_empty_summaries_leave_no_summary():
    """T6-5: the 16 entries of ICSA-25-133-01 have empty summaries: no summary on any of its 16 links."""
    record, _row = _record("ICSA-25-133-01")
    pairs = _pairs(_plan(record))
    assert len(pairs) == 16 == len(record["cve_ids"])
    assert {p["summary"] for p in pairs.values()} == {None}
    assert {p["summary_truncated"] for p in pairs.values()} == {False}
    assert {tuple(p["remediation_categories"]) for p in pairs.values()} == {("vendor_fix",)}


def test_links_in_a_summary_are_stripped_on_the_node_and_on_the_link():
    """T6-5: ICSA-26-020-01's CVE summary ends with a markdown link, its description holds one: the link's summary
    keeps the link's name and loses its URL, and so does the node's summary."""
    record, row = _record("ICSA-26-020-01")
    (pair,) = _plan(record).types[AOC].rows
    given = _entry(record, "CVE-2018-12130")["summary"]
    assert "](https://" in given
    assert "](" not in pair["summary"] and "https://" not in pair["summary"]
    assert pair["summary"].endswith("INTEL-SA-00233")
    assert pair["summary_truncated"] is False
    node_summary = _node(record, row).props["summary"]
    assert "](" in record["description"] and "](" not in node_summary and "https://" not in node_summary


def test_a_description_of_links_gives_a_node_summary_without_them():
    """T6-5: ICSA-25-070-01's description holds five markdown links: the node's summary keeps their names only; its
    CVE summary holds none."""
    record, row = _record("ICSA-25-070-01")
    assert record["description"].count("](https://") >= 5
    summary = _node(record, row).props["summary"]
    assert "](" not in summary and "https://" not in summary and "Uni-Telway driver" in summary
    (pair,) = _plan(record).types[AOC].rows
    assert pair["summary"] == _entry(record, "CVE-2024-10083")["summary"]


def test_one_cve_in_two_advisories_gives_two_links_with_their_own_products():
    """T6-5: CVE-2024-54091 in ICSA-24-347-04 and ICSA-25-100-03: one link from each advisory, each with the products
    and summary its own advisory states."""
    first, second = (_pairs(_plan(_record(r)[0]))["CVE-2024-54091"] for r in ("ICSA-24-347-04", "ICSA-25-100-03"))
    assert first["record_ref"] == "cisa_ics:ICSA-24-347-04" and second["record_ref"] == "cisa_ics:ICSA-25-100-03"
    assert first["affected_product_count"] == 3 and second["affected_product_count"] == 2
    assert not set(first["affected_product_names"]) & set(second["affected_product_names"])
    assert first["summary"] != second["summary"] and first["link_version"] != second["link_version"]


# --------------------------------------------------------------------------- T6-6: constructed CVE lists


def test_a_record_with_1001_cves_plans_1001_links_and_one_has_provenance_only():
    """T6-6, constructed: a record states 1,001 CVEs and an entry for each; the record keeps 1,000 entries
    (``report_records``' cap) and all 1,001 CVEs: 1,001 links, the last CVE (sorted) with provenance only, counted."""
    record, _row = _record("ICSA-24-326-05")
    (entry,) = record["vulnerabilities"]
    cves = [f"CVE-2026-{100000 + i}" for i in range(1001)]
    big = _changed(record, cve_ids=cves, vulnerabilities=[dict(entry, cve_id=c) for c in cves])
    assert len(big["cve_ids"]) == 1001 and len(big["vulnerabilities"]) == 1000
    advises = _plan(big).types[AOC]
    assert len(advises.rows) == advises.members == 1001
    (bare,) = [row for row in advises.rows if all(row[k] is None for k in rl.ADVISORY_PAIR_PROPS)]
    assert bare["cve_id"] == sorted(cves)[-1] and bare["link_version"] == advises.link_version
    assert bare["record_ref"] == big["record_ref"] and bare["match_type"] == "source_report"
    assert advises.counters == {"cves_without_entry": 1, "cves_with_several_entries": 0}
    assert advises.notes["cves_without_entry"] == 1


def test_entries_of_one_cve_are_merged_and_counted():
    """T6-6, constructed: two entries name one CVE (none live): one link, the summary of the first entry (record order),
    the union of their categories and of their products in record order, each once; counted."""
    record, _row = _record("ICSA-24-326-05")
    (entry,) = record["vulnerabilities"]
    cve = entry["cve_id"]
    other = {
        "cve_id": cve,
        "summary": "Zz a second note on the same flaw.",
        "remediations": [{"category": "workaround", "details": "Block port 80."}],
        "affected_products": [entry["affected_products"][0], "Another product 2.0"],
        "cwes": [],
    }
    changed = _changed(record, vulnerabilities=[entry, other])
    assert [e["cve_id"] for e in changed["vulnerabilities"]] == [cve, cve]
    first = changed["vulnerabilities"][0]
    (pair,) = _plan(changed).types[AOC].rows
    assert pair["summary"] == text_caps.cap_text(first["summary"], 500, older_cut=False, emphasis=True)[0]
    assert pair["remediation_categories"] == ["mitigation", "vendor_fix", "workaround"]
    merged = list(dict.fromkeys(changed["vulnerabilities"][0]["affected_products"]
                                + changed["vulnerabilities"][1]["affected_products"]))  # fmt: skip
    assert pair["affected_product_names"] == merged and pair["affected_product_count"] == 5
    counters = _plan(changed).types[AOC].counters
    assert counters == {"cves_without_entry": 0, "cves_with_several_entries": 1}


def test_a_cve_listed_without_an_entry_gets_a_provenance_only_row():
    record, _row = _record("ICSA-24-326-05")
    changed = _changed(record, cve_ids=[*record["cve_ids"], "CVE-2026-0001"])
    pairs = _pairs(_plan(changed))
    assert set(pairs) == {"CVE-2024-10575", "CVE-2026-0001"}
    assert all(pairs["CVE-2026-0001"][k] is None for k in rl.ADVISORY_PAIR_PROPS)
    assert pairs["CVE-2024-10575"]["affected_product_count"] == 4


def test_remediation_categories_outside_csaf_are_stored_and_counted_and_other_forms_left_out():
    """B24, constructed: a category of the form ``^[a-z_]{1,64}$`` is stored also when CSAF does not list it (CSAF 2.1's
    ``fix_planned`` and ``optional_patch`` are listed); a value of another form is left out; both counted."""
    entry = {
        "cve_id": "CVE-2026-1",
        "summary": "x",
        "affected_products": [],
        "remediations": [
            {"category": "fix_planned", "details": ""},
            {"category": "optional_patch", "details": ""},
            {"category": "vendor_fix", "details": ""},
            {"category": "future_category", "details": ""},
            {"category": "Vendor Fix", "details": ""},
            {"category": "x" * 65, "details": ""},
        ],
    }
    pair, notes = rl.advisory_pair([entry])
    assert pair["remediation_categories"] == ["fix_planned", "future_category", "optional_patch", "vendor_fix"]
    assert notes == {"remediation_categories_unknown": 1, "remediation_categories_dropped": 2}
    assert rl.CSAF_REMEDIATION_CATEGORIES == {
        "fix_planned", "mitigation", "no_fix_planned", "none_available", "optional_patch", "vendor_fix", "workaround"
    }  # fmt: skip


# --------------------------------------------------------------------------- T6-7: the amber copy (plan half)


def test_an_amber_copy_keeps_its_links_without_text():
    """T6-7, constructed: an amber copy of ICSA-24-326-05: the node keeps the keep-list only; its ADVISES_ON_CVE link
    has no summary, product names or categories (the count stays); its STATES_DEPLOYMENT_SECTOR links stay, without
    ``cited_sectors``; its link versions differ from the white record's."""
    white, row = _record("ICSA-24-326-05")
    amber = _changed(white, tlp="amber")
    node = _node(amber, row, tlp="amber")
    assert node.restricted and {k for k, v in node.props.items() if v is not None} <= rn.RESTRICTED_KEEP[VA]
    plan = _plan(amber, row["event_id"], tlp="amber")
    assert plan.restricted and plan.tlp == "amber"
    (pair,) = plan.types[AOC].rows
    assert all(pair[k] is None for k in PAIR_TEXT) and pair["affected_product_count"] == 4
    assert pair["tlp"] == "amber" and pair["cve_id"] == "CVE-2024-10575"
    assert _sectors(plan) == [("energy", None), ("healthcare", None)]
    assert PAIR_TEXT == {
        "summary", "summary_truncated", "remediation_categories", "affected_product_names", "affected_products_truncated"
    }  # fmt: skip
    white_plan = _plan(white, row["event_id"])
    for rel_type in rl.VULNERABILITY_ADVISORY_LINK_TYPES:
        assert plan.version_of(rel_type) != white_plan.version_of(rel_type)
    # the white record gated amber by an event tag: same rows as the amber copy, its own digest in the version
    tightened = _plan(white, row["event_id"], tlp="amber")
    assert tightened.types[AOC].rows[0] | {"link_version": None} == pair | {"link_version": None}
    assert tightened.version_of(AOC) != plan.version_of(AOC), "a restricted version digests the record"


def test_a_restricted_plan_never_carries_text_in_any_row():
    """§3.2: no row of a restricted advisory (amber, amber+strict, red, unknown) holds a value of a stated-text key."""
    record, _row = _record("ICSA-26-281-02")
    for level in ("amber", "amber+strict", "red", "unclear"):
        plan = _plan(record, tlp=level)
        for rel_type, links in plan.types.items():
            for row in links.rows:
                assert all(row.get(k) is None for k in rl.RESTRICTED_EDGE_TEXT[rel_type]), (level, rel_type)
        assert [r["affected_product_count"] for r in plan.types[AOC].rows] == [3, 3, 3, 1, 3, 3]


# --------------------------------------------------------------------------- T6-8: an advisory without a CVE


def test_an_advisory_without_a_cve_has_no_advises_on_cve_row():
    """T6-8, derived: ``cisa_ics_ics_sector_multiple.json`` with its vulnerabilities and cve_ids emptied
    (``build_record``): ``cve_count`` 0, no ADVISES_ON_CVE row, no member, nothing unresolved."""
    record, row = _record("ICSA-24-319-09")
    bare = _changed(record, vulnerabilities=[], cve_ids=[])
    assert _node(bare, row).props["cve_count"] == 0
    plan = _plan(bare, row["event_id"])
    advises = plan.types[AOC]
    assert advises.rows == () and advises.members == 0
    assert advises.counters == {"cves_without_entry": 0, "cves_with_several_entries": 0}
    assert rl.linked_counters(advises, [], 0) == {"cves_linked": 0, "unresolved_cves": 0}
    assert plan.types[SDS].rows == (), "Multiple names no sector"


# --------------------------------------------------------------------------- T6-10: versions and stated facts


def test_the_dotted_version_stays_apart_from_the_revision_and_moves_no_link():
    """T6-10: ``cisa_ics_ics_dotted_version.json`` (ICSA-25-051-02) keeps ``csaf_version`` 1.1.1 and ``revision`` 3
    apart on the node; its 3 CVEs give 3 links. A change of the version string alone changes the record (its digest),
    so its links are rebuilt (content changed), but no link property and no link version depends on it."""
    record, row = _record("ICSA-25-051-02")
    props = _node(record, row).props
    assert (props["csaf_version"], props["revision"]) == ("1.1.1", 3)
    plan = _plan(record, row["event_id"])
    assert [r["cve_id"] for r in plan.types[AOC].rows] == ["CVE-2024-48841", "CVE-2024-48849", "CVE-2024-48852"]
    bumped = _plan(_changed(record, version="1.1.2"), row["event_id"])
    assert bumped.link_versions == plan.link_versions
    assert bumped.types[AOC].rows == plan.types[AOC].rows


def test_the_not_cited_cve_record_plans_its_link():
    """T6-10 (plan half): ICSA-26-321-03 states CVE-2026-111497, whose cisa_ics item edge on the iMac did not cite it:
    the link comes from the record's ``cve_ids`` alone (the Neo4j half links it)."""
    record, row = _record("ICSA-26-321-03")
    (pair,) = _plan(record, row["event_id"]).types[AOC].rows
    assert pair["cve_id"] == "CVE-2026-111497" and pair["affected_product_count"] == 15
    assert pair["affected_products_truncated"] is True and pair["summary_truncated"] is True


# --------------------------------------------------------------------------- link versions and rules


def test_each_link_version_moves_with_its_own_inputs():
    record, _row = _record("ICSA-24-326-05")
    base = _plan(record)

    def differ(plan: rl.ReportLinkPlan) -> set:
        return {t for t in plan.types if plan.version_of(t) != base.version_of(t)}

    assert differ(_plan(_changed(record, deployment_sectors=["Energy"]))) == {SDS}
    assert (
        differ(_plan(_changed(record, deployment_sectors=["Energy", "Healthcare and Public Health", "Dams"]))) == set()
    )
    (entry,) = record["vulnerabilities"]
    assert differ(_plan(_changed(record, vulnerabilities=[dict(entry, summary="Another text.")]))) == {AOC}
    assert differ(_plan(_changed(record, title="Another title"))) == set(), "the node's text is no link input"
    assert differ(_plan(record, tlp="green")) == {AOC, SDS}
    assert differ(_plan(record, event="201")) == {AOC, SDS}


def test_a_rule_table_change_moves_its_type_only(monkeypatch):
    record, _row = _record("ICSA-24-326-05")
    base = _plan(record)
    monkeypatch.setattr(rl.text_caps, "TEXT_CAPS_VERSION", "caps-2099-01-01")
    ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
    moved = rl.plan_advisory_links(record, ctx, misp_event_ids=["152"])
    assert moved.version_of(AOC) != base.version_of(AOC) and moved.version_of(SDS) == base.version_of(SDS)
    monkeypatch.setattr(rl.ics_sectors, "ICS_SECTOR_TABLE_VERSION", "ics-sectors-v1:000000000000")
    ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
    again = rl.plan_advisory_links(record, ctx, misp_event_ids=["152"])
    assert again.version_of(SDS) != base.version_of(SDS)
    assert ctx.link_rules(VA) != CTX.link_rules(VA) and ctx.link_rules("ThreatReport") == CTX.link_rules("ThreatReport")


# --------------------------------------------------------------------------- the writer (fake driver)


def _writer():
    from test_report_link_writer import _client, _Driver

    return _client(_Driver())


def test_the_writer_sends_the_advisory_types_in_a_transaction_of_their_own_after_the_threat_report_types():
    """PR6b-5: an advisory's plan goes through ``write_report_links`` like a ThreatReport's: per advisory type the
    template, the token delete (VulnerabilityAdvisory start) and the counters (incl. ``cves_without_entry`` and
    ``cves_with_several_entries``), then the VulnerabilityAdvisory link state, with the timeout. A batch holds one
    label (2026-11-28), so the advisory has a transaction of its own after the ThreatReport's: a failure names its
    label and source."""
    from test_report_link_writer import _plan as otx_plan

    record, row = _record("ICSA-26-281-02")
    advisory = _plan(record, row["event_id"])
    client, driver = _writer()
    result = client.write_report_links([otx_plan(), advisory], write_id="w1")
    assert result.failed == {} and advisory.record_ref in result.written
    ((timeout_tr, tx_tr), (timeout, tx)) = driver.transactions
    assert timeout_tr == timeout == float(nc.NEO4J_READ_TIMEOUT) and tx_tr.end == tx.end == "commit"
    assert not any("VulnerabilityAdvisory" in q for q, _p in tx_tr.runs)
    assert not any("ThreatReport" in q for q, _p in tx.runs if "MATCH (r:" in q and "$rows" in q)
    template = [p for q, p in tx.runs if "MERGE (r)-[e:ADVISES_ON_CVE]->(t)" in q]
    assert len(template) == 1 and [r["cve_id"] for r in template[0]["rows"]] == record["cve_ids"]
    assert template[0]["write_id"] == "w1"
    delete = [p for q, p in tx.runs if "-[e:ADVISES_ON_CVE]->(_end)" in q and "DELETE e" in q]
    assert delete == [{"reports": [{"record_ref": advisory.record_ref}], "write_id": "w1"}]
    counters = [p for q, p in tx.runs if q == rl.report_link_counters_query(AOC)]
    assert counters == [
        {
            "nodes": [
                {
                    "record_ref": advisory.record_ref,
                    "cves_linked": 6,
                    "unresolved_cves": 0,
                    "cves_without_entry": 0,
                    "cves_with_several_entries": 0,
                }
            ]
        }
    ]
    sectors = [p for q, p in tx.runs if q == rl.report_link_counters_query(SDS)]
    assert sectors == [{"nodes": [{"record_ref": advisory.record_ref, "sectors_linked": 1, "unresolved_sectors": 0}]}]
    states = [p for q, p in tx.runs if q == rl.report_link_state_query(VA)]
    assert states == [
        {
            "nodes": [
                {
                    "record_ref": advisory.record_ref,
                    "link_versions": advisory.link_versions,
                    "link_rules": advisory.link_rules,
                }
            ]
        }
    ]
    assert all(r.consumed for r in tx.results), "every result read"
    assert result.rows[AOC] == 6 and result.linked[AOC] == 6 and result.rows[SDS] == 1
    assert result.unresolved_by_source.get("cisa_ics") == {"cves": 0, "sectors": 0}


def test_an_advisory_rebuild_of_one_type_sends_that_type_only():
    record, row = _record("ICSA-24-326-05")
    advisory = _plan(record, row["event_id"])
    client, driver = _writer()
    result = client.write_report_links([advisory], rebuild={advisory.record_ref: [SDS]}, write_id="w2")
    assert result.written == {advisory.record_ref}
    ((_timeout, tx),) = driver.transactions
    assert not any("ADVISES_ON_CVE" in q for q, _p in tx.runs)
    assert any("MERGE (r)-[e:STATES_DEPLOYMENT_SECTOR]->(t)" in q for q, _p in tx.runs)
    with pytest.raises(ValueError, match="no link type of VulnerabilityAdvisory"):
        client.write_report_links([advisory], rebuild={advisory.record_ref: [rl.REPORTS_CVE]})


# --------------------------------------------------------------------------- the link pass: stats and log lines


@pytest.mark.report_fetch
def test_the_remediation_categories_of_written_links_reach_the_stats(caplog):
    """B24 through the report phase (stand-in graph): an advisory whose record states a category outside CSAF's list
    and one of another form counts each in ``ics_remediation_categories_unknown`` / ``_dropped``, with one line each
    naming the record (never the values)."""
    from report_sync_doubles import MISP_URL, ReportGraph, ReportMisp, view_event

    import run_misp_to_neo4j as rm

    event = copy.deepcopy(view_event(201))
    row = event["EventReport"][0]
    record = rr.record_from_content(row["content"])
    vulns = copy.deepcopy(record["vulnerabilities"])
    vulns[0]["remediations"] = [
        *vulns[0]["remediations"],
        {"category": "future_category", "details": "x"},
        {"category": "Vendor Fix", "details": "y"},
    ]
    changed = _changed(record, vulnerabilities=vulns)
    row["content"] = rr.render_content(changed)
    sync = rm.MISPToNeo4jSync(neo4j_client=ReportGraph())
    sync.misp_url = MISP_URL
    sync.session = ReportMisp({"201": event})
    sync._collect_event_reports("201", event["info"], copy.deepcopy(event), None)
    with caplog.at_level(logging.INFO):
        sync._run_report_phase("full")
    assert sync.stats["report_errors"] == 0
    assert sync.stats["ics_remediation_categories_unknown"] == 1
    assert sync.stats["ics_remediation_categories_dropped"] == 1
    lines = [r for r in caplog.records if r.getMessage().startswith("[ICS-REMEDIATION-CATEGORY]")]
    assert [r.levelno for r in lines] == [logging.INFO, logging.WARNING]
    for line in lines:
        assert changed["record_ref"] in line.getMessage()
        assert "future_category" not in line.getMessage() and "Vendor Fix" not in line.getMessage()


# --------------------------------------------------------------------------- review findings (2026-11-28)


def test_the_summary_is_the_first_entrys_even_when_a_later_entry_has_one():
    """Constructed (ICSA-24-326-05, as T6-6): the first entry of a CVE has no summary, a second one has: the link holds
    no summary (the first entry's, build spec PR6b-4 item 1), never the later entry's."""
    record, _row = _record("ICSA-24-326-05")
    (entry,) = record["vulnerabilities"]
    first = dict(entry, summary="")
    other = {"cve_id": entry["cve_id"], "summary": "Zz a second note on the same flaw.", "remediations": [],
             "affected_products": [], "cwes": []}  # fmt: skip
    changed = _changed(record, vulnerabilities=[first, other])
    assert [e.get("summary") or "" for e in changed["vulnerabilities"]] == ["", "Zz a second note on the same flaw."]
    (pair,) = _plan(changed).types[AOC].rows
    assert pair["summary"] is None and pair["summary_truncated"] is False


def test_an_entry_whose_cve_is_not_in_cve_ids_gives_no_link_and_is_counted():
    """Constructed (ICSA-26-281-02: 6 CVEs, 6 entries): its last CVE taken out of ``cve_ids`` only. The entry stays in
    ``vulnerabilities``, gives no link and is counted (``entries_outside_cve_ids``), never dropped silently."""
    record, _row = _record("ICSA-26-281-02")
    changed = _changed(record, cve_ids=record["cve_ids"][:-1])
    assert len(changed["vulnerabilities"]) == 6 and len(changed["cve_ids"]) == 5
    advises = _plan(changed).types[AOC]
    assert [r["cve_id"] for r in advises.rows] == record["cve_ids"][:-1]
    assert advises.notes["entries_outside_cve_ids"] == 1
    assert _plan(record).types[AOC].notes["entries_outside_cve_ids"] == 0
    assert _plan(changed, tlp="amber").types[AOC].notes["entries_outside_cve_ids"] == 1, "a count, also restricted"


def test_the_deployment_links_follow_the_normalised_sectors_not_the_records_spellings():
    """Constructed (ICSA-24-326-05): the record keeps CISA's spellings as given ("Healthcare and Public Health Sector"
    is the real ICSMA-24-254-01's, ``tests/test_cisa_ics_report_records.py``); the plan maps them through
    ``ics_sectors.normalise_sectors``: one link per zone with the canonical names, the node row's ``deployment_zones``."""
    record, row = _record("ICSA-24-326-05")
    spelled = ["Healthcare and Public Health Sector", "energy", "Financial services", "Water and Wastewater"]
    changed = _changed(record, deployment_sectors=spelled)
    assert sorted(changed["deployment_sectors"]) == sorted(spelled), "the record keeps the spellings"
    assert _sectors(_plan(changed)) == [
        ("energy", ["Energy"]),
        ("finance", ["Financial Services"]),
        ("healthcare", ["Healthcare and Public Health"]),
    ]
    assert [z for z, _cited in _sectors(_plan(changed))] == _node(changed, row).props["deployment_zones"]


def test_the_deployment_links_of_the_1030_live_records_are_the_counts_of_the_build_spec():
    """PR6b-4 item 2 on every live record (build spec §4.2): the deployment sectors of the 1,030 CISA ICS records of
    2026-11-27 as each record holds them (``tests/fixtures/report_records_live_2026_11_27/ics_record_sectors.json``,
    the T6-2 fixture), each given to a real record (ICSA-24-326-05) through ``build_record`` and planned: 677
    STATES_DEPLOYMENT_SECTOR links (energy 423, healthcare 163, finance 91), 543 advisories with none, never
    ``global``; each link cites the record's canonical CISA names of its zone, and no canonical name of a zone is left
    uncited."""
    from collections import Counter

    import ics_sectors

    base, _row = _record("ICSA-24-326-05")
    live = _load(LIVE / "ics_record_sectors.json")["records"]
    assert len(live) == 1030
    links: Counter = Counter()
    without = 0
    for record_ref, sectors in live:
        record = _changed(base, record_id=record_ref.split(":", 1)[1], deployment_sectors=sectors)
        rows = _plan(record).types[SDS].rows
        without += not rows
        canonical, _unknown = ics_sectors.normalise_sectors(record["deployment_sectors"])
        for row in rows:
            links[row["sector"]] += 1
            assert row["cited_sectors"] and row["sector"] != "global", record_ref
            assert row["cited_sectors"] == [
                n for n in canonical if ics_sectors.deployment_zones([n]) == [row["sector"]]
            ]
        cited = {name for row in rows for name in row["cited_sectors"]}
        assert cited == {n for n in canonical if ics_sectors.deployment_zones([n])}, record_ref
    assert dict(links) == {"energy": 423, "healthcare": 163, "finance": 91} and sum(links.values()) == 677
    assert without == 543


def _phase(event: Dict[str, Any], *, fail_links: Tuple[str, ...] = ()) -> Any:
    from report_sync_doubles import MISP_URL, ReportGraph, ReportMisp

    import run_misp_to_neo4j as rm

    graph = ReportGraph()
    graph.fail_links.update(fail_links)
    sync = rm.MISPToNeo4jSync(neo4j_client=graph)
    sync.misp_url = MISP_URL
    sync.session = ReportMisp({"201": event})
    sync._collect_event_reports("201", event["info"], copy.deepcopy(event), None)
    sync._run_report_phase("full")
    return sync


def _future_category(record: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    vulns = copy.deepcopy(record["vulnerabilities"])
    vulns[0]["remediations"] = [*vulns[0]["remediations"], {"category": "future_category", "details": "x"}]
    return _changed(record, vulnerabilities=vulns, **fields)


@pytest.mark.report_fetch
def test_a_restricted_advisorys_unknown_categories_are_counted_and_the_line_says_where_they_are_kept(caplog):
    """B24 (2026-11-28): an amber advisory's category outside CSAF's list is counted (a change of CSAF's list shows
    there too), while its links withhold it; the line says the categories are kept on a public advisory's links, never
    that this one's are stored."""
    from report_sync_doubles import view_event

    event = copy.deepcopy(view_event(201))
    row = event["EventReport"][0]
    record = rr.record_from_content(row["content"])
    changed = _future_category(record, tlp="amber")
    row["content"] = rr.render_content(changed)
    row["Tag"] = [t for t in row.get("Tag") or [] if not str(t.get("name", "")).startswith("tlp:")]
    row["Tag"].append({"name": "tlp:amber"})
    with caplog.at_level(logging.INFO):
        sync = _phase(event)
    assert sync.stats["report_errors"] == 0 and sync.stats["ics_remediation_categories_unknown"] == 1
    (plan,) = [p for plans, _rb in sync.neo4j.link_writes for p in plans if p.record_ref == changed["record_ref"]]
    assert plan.restricted and all(r["remediation_categories"] is None for r in plan.types[AOC].rows)
    (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[ICS-REMEDIATION-CATEGORY]")]
    assert "(kept on a public advisory's links)" in line and "(stored)" not in line
    assert changed["record_ref"] in line and "future_category" not in line


@pytest.mark.report_fetch
def test_the_notes_of_an_advisory_whose_link_write_failed_are_not_counted(caplog):
    """B24 (M9): the categories and outside entries count for the advisories whose links the run wrote only; one whose
    link write failed adds nothing (it is a report error and is linked again next run)."""
    from report_sync_doubles import view_event

    event = copy.deepcopy(view_event(201))
    row = event["EventReport"][0]
    record = rr.record_from_content(row["content"])
    changed = _future_category(record)
    row["content"] = rr.render_content(changed)
    with caplog.at_level(logging.INFO):
        sync = _phase(copy.deepcopy(event))
    assert sync.stats["report_errors"] == 0 and sync.stats["ics_remediation_categories_unknown"] == 1
    caplog.clear()
    with caplog.at_level(logging.INFO):
        sync = _phase(copy.deepcopy(event), fail_links=(changed["record_ref"],))
    assert sync.stats["report_errors"] == 1 and sync.stats["ics_remediation_categories_unknown"] == 0
    assert not [r for r in caplog.records if r.getMessage().startswith("[ICS-REMEDIATION-CATEGORY]")]


@pytest.mark.report_fetch
def test_an_entry_outside_cve_ids_reaches_the_stats_and_a_warning_naming_the_record(caplog):
    """The report phase counts the entries naming no CVE of ``cve_ids`` of the advisories it linked
    (``ics_entries_outside_cve_ids``) with one WARNING naming the record refs (never a value)."""
    from report_sync_doubles import view_event

    event = copy.deepcopy(view_event(201))
    row = event["EventReport"][0]
    record = rr.record_from_content(row["content"])
    assert len(record["cve_ids"]) == 2, "ICSA-26-316-01 names two CVEs"
    changed = _changed(record, cve_ids=record["cve_ids"][:-1])
    row["content"] = rr.render_content(changed)
    with caplog.at_level(logging.INFO):
        sync = _phase(event)
    assert sync.stats["report_errors"] == 0 and sync.stats["ics_entries_outside_cve_ids"] == 1
    (line,) = [r for r in caplog.records if r.getMessage().startswith("[ICS-ENTRY-OUTSIDE-CVES]")]
    assert line.levelno == logging.WARNING and changed["record_ref"] in line.getMessage()
    assert record["cve_ids"][-1] not in line.getMessage()
