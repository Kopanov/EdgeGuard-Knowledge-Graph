"""The advisory link checks on rows (2026-11-28; acceptance checks 17i and 17k for VulnerabilityAdvisory, 17l, 17q,
17r, 17s and 17t in ``src/report_graph_checks.py``).

The literals the checks keep apart from the writers are pinned against them (the CISA sector names, the words of the
tracked sectors, the advisory counters); the statements return ids and counts only and use no APOC; each verdict is
informational on an empty set, fails on a defect and on a missing count, and the warnings (a revised advisory, an
unresolved CVE without ``--require-cisa-ics``, a sector value of another kind) stay apart. 17t names the wipe and
fresh baseline of checklist step 0 (a graph kept from an earlier release is not supported). The statements run on a real Neo4j in
``tests/test_advisory_checks_neo4j.py``; the acceptance script's use of them in ``tests/test_verify_fresh_baseline.py``.

Real data: the 20 distinct ``deployment_sectors`` values of the test MISP's 1,030 CISA ICS records
(``tests/fixtures/report_records_live_2026_11_27/ics_sector_strings.json``).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ics_sectors  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402

VA = rgc.VULNERABILITY_ADVISORY
CHECKLIST = TESTS.parent / "docs" / "BASELINE_LAUNCH_CHECKLIST.md"
SECTOR_STRINGS = TESTS / "fixtures" / "report_records_live_2026_11_27" / "ics_sector_strings.json"

STATEMENTS = {
    "17i": rgc.LINKS_FOLLOW_COUNTERS_QUERIES[VA],
    "17k": rgc.DEPLOYMENT_SECTORS_QUERY,
    "17k_items": rgc.ICS_STATED_REFS_QUERY,
    "17l": rgc.ADVISORY_SECTOR_LABELS_QUERY,
    "17q": rgc.ADVISORY_CVE_LINKS_QUERY,
    "17r": rgc.CVE_SIDE_ADVISORY_REFS_QUERY,
    "17r_lag": rgc.ADVISORY_LINKS_NOT_CITED_QUERY,
    "17s": rgc.ICS_SECTORS_CANONICAL_QUERY,
    "17t": rgc.CVE_AFFECTED_PRODUCTS_QUERY,
}
PARAMS = {
    "17i": rgc.links_follow_counters_params(),
    "17k": rgc.deployment_sectors_params(),
    "17k_items": rgc.deployment_sectors_params(),
    "17l": rgc.advisory_sector_labels_params(),
    "17q": {},
    "17r": rgc.cve_side_refs_params(),
    "17r_lag": {},
    "17s": rgc.ics_sectors_canonical_params(),
    "17t": {},
}


# ---------------------------------------------------------------------------------------------------- the literals


def test_the_cisa_names_17s_reads_are_the_sector_tables():
    assert rgc.CISA_SECTOR_NAMES == tuple(ics_sectors.CISA_SECTORS) and len(rgc.CISA_SECTOR_NAMES) == 16
    assert rgc.NOT_A_SECTOR == ics_sectors.NOT_A_SECTOR
    assert rgc.ics_sectors_canonical_params()["canonical"] == [*ics_sectors.CISA_SECTORS, ics_sectors.NOT_A_SECTOR]


def test_a_cisa_name_maps_to_a_zone_exactly_when_it_holds_a_tracked_word():
    """17s fails on an unknown value holding one of ``MAPPED_SECTOR_WORDS``: the words are those of the names that give
    a sector link (Energy, Financial Services, Healthcare and Public Health), and no other name holds one."""
    for name in ics_sectors.CISA_SECTORS:
        mapped = bool(ics_sectors.deployment_zones([name]))
        assert mapped == any(w in name.lower() for w in rgc.MAPPED_SECTOR_WORDS), name


def test_every_live_sector_string_is_canonical_once_normalised_and_the_variants_are_not():
    """The 20 values the 1,030 live records state: the node stores the canonical names (``normalise_sectors``), which
    17s accepts; four raw spellings (a suffix, a case, an old name) are no canonical name, so storing a raw value
    would fail or warn."""
    payload = json.loads(SECTOR_STRINGS.read_text(encoding="utf-8"))
    values = [v for v, _n in payload["values"]] if "values" in payload else list(payload)
    assert len(values) == 20
    allowed = set(rgc.ics_sectors_canonical_params()["canonical"])
    canonical, unknown = ics_sectors.normalise_sectors(values)
    assert unknown == [] and set(canonical) <= allowed
    raw_outside = sorted(v for v in values if v not in allowed)
    assert raw_outside == [
        "Commercial Facilities Sector",
        "Critical manufacturing",
        "Government Facilities",
        "Water and Wastewater",
    ]


def test_the_advisory_counters_17i_reads_are_the_whole_number_counters_the_writer_sets():
    written = {k for t in rl.VULNERABILITY_ADVISORY_LINK_TYPES for k in rl.TYPE_NODE_COUNTERS[t]}
    assert set(rgc.ADVISORY_LINK_COUNTERS) == written | {"unresolved_total", "cve_count"}
    assert set(rgc.ADVISORY_LINK_COUNTERS) - {"cve_count"} <= rgc.LINK_PHASE_KEYS[VA]
    assert "cve_count" in rgc.ROW_KEYS[VA] and "cve_count" in rgc.RESTRICTED_NODE_KEYS[VA]


def test_17t_names_the_wipe_and_fresh_baseline_of_checklist_step_0():
    """S2c (2026-12-19): a graph kept from an earlier release is not supported, so the hint names no clean-up but the
    wipe and fresh baseline, and checklist step 0 says so."""
    assert "docs/BASELINE_LAUNCH_CHECKLIST.md, step 0" in rgc.KEPT_GRAPH_REMEDY
    assert "wipe Neo4j and run a fresh baseline" in rgc.KEPT_GRAPH_REMEDY
    text = CHECKLIST.read_text(encoding="utf-8")
    step_0 = text.split("0. **Deploy `main` first.**", 1)[1].split("\n1. ", 1)[0]
    assert "a graph kept from an earlier\n   release is not supported" in step_0
    runbook = (TESTS.parent / "docs" / "RUNBOOK.md").read_text(encoding="utf-8").split("\n## History", 1)[0]
    assert "kept-graph-cveaffected_products" not in runbook and "\n## Kept graph" not in runbook


def test_the_runbook_s_links_within_itself_name_its_headings():
    """S2c (2026-12-19): the hints point at the RUNBOOK's "A kept graph" bullet, which points at the Link compiler
    section: every ``](#anchor)`` link of the RUNBOOK names one of its headings (GitHub's anchor: lower case, spaces
    as hyphens, punctuation but hyphens and underscores dropped, a repeat numbered)."""
    text = (TESTS.parent / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
    anchors, seen = set(), {}
    fenced = False
    for line in text.split("\n"):
        fenced = fenced != line.startswith("```")
        heading = re.match(r"#{1,6} (.*)", line)
        if heading and not fenced:
            slug = re.sub(r"[^\w\- ]", "", heading.group(1).strip().lower()).replace(" ", "-")
            anchors.add(slug if slug not in seen else f"{slug}-{seen[slug]}")
            seen[slug] = seen.get(slug, 0) + 1
    links = re.findall(r"\]\(#([^)\s]+)\)", text)
    assert links and "link-compiler-link-compile" in anchors
    assert sorted(set(links) - anchors) == []


# ---------------------------------------------------------------------------------------------------- the statements


def test_no_advisory_check_statement_returns_a_text_property():
    """Ids, counts, zones and key names only: no title, summary, sector or product name, cited sector or edge text is
    projected; a deployment sector is judged inside the statement and never returned (the sentinel test on a real
    database is in ``test_advisory_checks_neo4j.py``)."""
    text = {"title", "summary", "deployment_sectors", "vendors", "products", "affected_products", "description"}
    text |= {"deployment_countries", "vendor_headquarters", "cited_sectors", "affected_product_names", "raw_data"}
    text |= {"remediation_categories", "name"}
    for key, statement in STATEMENTS.items():
        returned = statement.rsplit(" RETURN ", 1)[1]
        for prop in text:
            assert not re.search(rf"\b[a-z]+\.{prop}\b(?!_)", returned), (key, prop)
        assert "apoc." not in statement, key


def test_every_parameter_a_statement_reads_is_given():
    for key, statement in STATEMENTS.items():
        names = set(re.findall(r"\$([a-z_]+)", statement))
        assert names <= set(PARAMS[key]), (key, names - set(PARAMS[key]))


def test_the_one_direction_of_17r_reads_the_item_citations_and_the_lag_the_links():
    assert "MATCH (:Source {source_id: 'cisa_ics'})<-[sf:SOURCED_FROM]-(c:CVE)" in rgc.CVE_SIDE_ADVISORY_REFS_QUERY
    assert "MATCH (a:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->(c:CVE)" in rgc.ADVISORY_LINKS_NOT_CITED_QUERY
    assert rgc.cve_side_refs_params(["cisa_ics:ICSA-1", "alienvault_otx:x", 3]) == {"excluded": ["cisa_ics:ICSA-1"]}


# ---------------------------------------------------------------------------------------------------- the verdicts


def _deployment_rows(node: Dict[str, Any] = None, refs: Dict[str, Any] = None) -> Tuple[Dict, Dict]:
    n = {
        "nodes": 1030,
        "judged_nodes": 1030,
        "deployment_zones": 677,
        "links": 677,
        "zones_without_link": 0,
        "links_without_zone": 0,
        "global_zones": 0,
        "zones_without_sector_node": 0,
        "examples": [],
    }
    r = {
        "judged_advisories": 1026,
        "citing_edges": 5689,
        "zones_differ": 0,
        "zones_differ_revised": 0,
        "examples": [],
        "advisories_with_cves": 1030,
    }
    n.update(node or {})
    r.update(refs or {})
    return n, r


def test_17k_for_advisories():
    ok, detail, revised = rgc.deployment_sectors_verdict(*_deployment_rows())
    assert (ok, revised) == (True, None) and detail["item_statements"]["advisories_no_item_cites"] == 4
    for changes in ({"zones_without_link": 1}, {"links_without_zone": 2}, {"global_zones": 1}):
        assert rgc.deployment_sectors_verdict(*_deployment_rows(node=changes))[0] is False, changes
    assert rgc.deployment_sectors_verdict(*_deployment_rows(refs={"zones_differ": 1}))[0] is False
    ok, detail, revised = rgc.deployment_sectors_verdict(*_deployment_rows(refs={"zones_differ_revised": 3}))
    assert (ok, revised) == (True, False) and "17p" in detail["item_statements"]["note_revised"]
    assert rgc.deployment_sectors_verdict(*_deployment_rows(node={"zones_without_sector_node": 5}))[0] is True
    ok, detail, _ = rgc.deployment_sectors_verdict(
        *_deployment_rows(node={"judged_nodes": 0}, refs={"judged_advisories": 0, "advisories_with_cves": 0})
    )
    assert ok is None and "not exercised" in detail["note"]
    for column in ("zones_without_link", "global_zones", "judged_nodes"):
        node, refs = _deployment_rows()
        del node[column]
        assert rgc.deployment_sectors_verdict(node, refs)[0] is False, column
    for column in ("zones_differ", "zones_differ_revised", "advisories_with_cves"):
        node, refs = _deployment_rows()
        del refs[column]
        assert rgc.deployment_sectors_verdict(node, refs)[0] is False, column


def test_17l():
    row = {"nodes": 1030, "partner_nodes": 0, "with_zone": 0, "with_sector_label": 0, "examples": []}
    assert rgc.advisory_sector_labels_verdict(row)[0] is True
    assert rgc.advisory_sector_labels_verdict(dict(row, with_zone=1))[0] is False
    assert rgc.advisory_sector_labels_verdict(dict(row, with_sector_label=2))[0] is False
    assert rgc.advisory_sector_labels_verdict(dict(row, nodes=0))[0] is None
    assert rgc.advisory_sector_labels_verdict({k: v for k, v in row.items() if k != "with_zone"})[0] is False


def _cve_links_row(**changes: Any) -> Dict[str, Any]:
    row = {
        "nodes": 1030,
        "judged_nodes": 1030,
        "pending_nodes": 0,
        "null_counters": 0,
        "cve_count_mismatch": 0,
        "cve_count": 5702,
        "cves_linked": 5702,
        "unresolved_cves": 0,
        "advisories_with_unresolved": 0,
        "examples": [],
        "pending_refs": [],
    }
    row.update(changes)
    return row


@pytest.mark.parametrize("require", [True, False])
def test_17q(require):
    ok, _detail, unresolved = rgc.advisory_cve_links_verdict(_cve_links_row(), require_cisa_ics=require)
    assert (ok, unresolved) == (True, None if require else True)
    for changes in ({"cve_count_mismatch": 1}, {"null_counters": 1}):
        assert rgc.advisory_cve_links_verdict(_cve_links_row(**changes), require_cisa_ics=require)[0] is False
    row = _cve_links_row(cves_linked=5700, unresolved_cves=2, advisories_with_unresolved=1)
    ok, detail, unresolved = rgc.advisory_cve_links_verdict(row, require_cisa_ics=require)
    assert (ok, unresolved) == ((False, None) if require else (True, False))
    assert "re-link" in detail["hint_unresolved"]
    ok, detail, _ = rgc.advisory_cve_links_verdict(_cve_links_row(pending_nodes=3), require_cisa_ics=require)
    assert ok is True and "report_links_follow_counters" in detail["hint"]
    assert rgc.advisory_cve_links_verdict(_cve_links_row(judged_nodes=0), require_cisa_ics=require)[0] is None
    # every advisory whose links are written has a null counter (none judged): a defect, not "not exercised"
    ok, detail, unresolved = rgc.advisory_cve_links_verdict(
        _cve_links_row(judged_nodes=0, null_counters=1), require_cisa_ics=require
    )
    assert (ok, unresolved) == (False, None) and "note" not in detail
    for column in ("cve_count_mismatch", "judged_nodes", "unresolved_cves"):
        row = {k: v for k, v in _cve_links_row().items() if k != column}
        assert rgc.advisory_cve_links_verdict(row, require_cisa_ics=require)[0] is False, column


def _cve_side_rows(**changes: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    row = {
        "pairs": 5689,
        "refs": 1026,
        "linked": 5689,
        "node_missing": 0,
        "node_missing_excluded": 0,
        "link_missing": 0,
        "link_missing_revised": 0,
        "link_missing_pending": 0,
        "examples": [],
        "excluded_refs": [],
    }
    row.update(changes)
    return row, {"links": 5702, "links_not_cited": 13, "examples": []}


def test_17r():
    ok, detail, revised = rgc.cve_side_refs_verdict(*_cve_side_rows(), state_given=True)
    assert (ok, revised) == (True, None) and "note_lag" in detail and "note" not in detail
    assert "--report-state" in rgc.cve_side_refs_verdict(*_cve_side_rows(), state_given=False)[1]["note"]
    for changes in ({"node_missing": 1}, {"link_missing": 2}):
        assert rgc.cve_side_refs_verdict(*_cve_side_rows(**changes), state_given=True)[0] is False, changes
    for changes in ({"node_missing_excluded": 1}, {"link_missing_pending": 4}):
        assert rgc.cve_side_refs_verdict(*_cve_side_rows(**changes), state_given=True)[0:3:2] == (True, None)
    ok, detail, revised = rgc.cve_side_refs_verdict(*_cve_side_rows(link_missing_revised=2), state_given=True)
    assert (ok, revised) == (True, False)
    # the warning says the graph cannot tell the revised case apart and names the member-by-member comparison
    assert "17p" in detail["note_revised"] and "verify_report_links" in detail["note_revised"]
    assert "note_revised" not in rgc.cve_side_refs_verdict(*_cve_side_rows(), state_given=True)[1]
    assert rgc.cve_side_refs_verdict(*_cve_side_rows(pairs=0, linked=0, refs=0), state_given=True)[0] is None
    for column in ("node_missing", "link_missing", "pairs", "link_missing_revised"):
        row, lag = _cve_side_rows()
        del row[column]
        assert rgc.cve_side_refs_verdict(row, lag, state_given=True)[0] is False, column
    row, _lag = _cve_side_rows()
    assert rgc.cve_side_refs_verdict(row, {"links": 5702}, state_given=True)[0] is False, "a missing lag count fails"


def _sectors_row(**changes: Any) -> Dict[str, Any]:
    row = {
        "nodes": 1030,
        "judged_nodes": 1028,
        "values": 2283,
        "not_strings": 0,
        "outside_with_mapped_word": 0,
        "outside_other": 0,
        "examples": [],
    }
    row.update(changes)
    return row


def test_17s():
    assert rgc.ics_sectors_canonical_verdict(_sectors_row())[0::2] == (True, True)
    assert rgc.ics_sectors_canonical_verdict(_sectors_row(outside_with_mapped_word=1))[0::2] == (False, True)
    assert rgc.ics_sectors_canonical_verdict(_sectors_row(not_strings=1))[0] is False
    ok, detail, other = rgc.ics_sectors_canonical_verdict(_sectors_row(outside_other=2))
    assert (ok, other) == (True, False) and "SECTOR_VARIANTS" in detail["hint"]
    assert rgc.ics_sectors_canonical_verdict(_sectors_row(judged_nodes=0))[0::2] == (None, None)
    for column in ("outside_with_mapped_word", "not_strings", "outside_other", "judged_nodes"):
        row = {k: v for k, v in _sectors_row().items() if k != column}
        assert rgc.ics_sectors_canonical_verdict(row)[0] is False, column


def test_17t():
    row = {
        "judged_cves": 82617,
        "cves_with_non_cpe": 0,
        "non_cpe_entries": 0,
        "untouched_cves": 0,
        "untouched_cves_with_non_cpe": 0,
        "examples": [],
    }
    ok, detail = rgc.cve_affected_products_verdict(row)
    assert ok is True and "hint" not in detail
    ok, detail = rgc.cve_affected_products_verdict(dict(row, cves_with_non_cpe=2637, non_cpe_entries=3001))
    assert ok is False and rgc.KEPT_GRAPH_REMEDY in detail["hint"]
    assert rgc.cve_affected_products_verdict(dict(row, untouched_cves=3, untouched_cves_with_non_cpe=3))[0] is True
    assert rgc.cve_affected_products_verdict(dict(row, judged_cves=0))[0] is None
    for column in ("cves_with_non_cpe", "non_cpe_entries", "judged_cves"):
        assert rgc.cve_affected_products_verdict({k: v for k, v in row.items() if k != column})[0] is False, column


def _counter_rows(**va: Any) -> Dict[str, Dict[str, Any]]:
    base = {"nodes": 10, "links_pending": 0, "null_counters": 0, "counter_mismatch": 0, "links": {}, "examples": []}
    return {rgc.THREAT_REPORT: dict(base), VA: dict(base, **va)}


def test_17i_judges_the_advisory_counters():
    assert rgc.links_follow_counters_verdict(_counter_rows())[0] is True
    for column in ("counter_mismatch", "null_counters", "links_pending"):
        assert rgc.links_follow_counters_verdict(_counter_rows(**{column: 1}))[0] is False, column
    # whitespace-insensitive: the behaviour is pinned on Neo4j (tests/test_advisory_checks_neo4j.py), this only names
    # the four advisory equations in the statement
    statement = " ".join(rgc.LINKS_FOLLOW_COUNTERS_QUERIES[VA].split())
    for clause in (
        "CASE WHEN cves <> n.cves_linked THEN 'cves' END",
        "CASE WHEN sectors <> n.sectors_linked THEN 'sectors' END",
        "CASE WHEN n.cves_linked + n.unresolved_cves <> n.cve_count THEN 'cve_count' END",
        "CASE WHEN n.unresolved_total <> n.unresolved_cves + n.unresolved_sectors THEN 'unresolved_total' END",
    ):
        assert clause in statement, clause


def test_the_lists_of_17_checks_name_every_new_statement():
    """Guard of the test above: the statements module lists each advisory statement in its docstring (the reader's
    index of what each check runs)."""
    doc = rgc.__doc__ or ""
    names: List[str] = [
        "DEPLOYMENT_SECTORS_QUERY",
        "ICS_STATED_REFS_QUERY",
        "ADVISORY_SECTOR_LABELS_QUERY",
        "ADVISORY_CVE_LINKS_QUERY",
        "CVE_SIDE_ADVISORY_REFS_QUERY",
        "ADVISORY_LINKS_NOT_CITED_QUERY",
        "ICS_SECTORS_CANONICAL_QUERY",
        "CVE_AFFECTED_PRODUCTS_QUERY",
    ]
    for name in names:
        assert f"``{name}``" in doc, name
