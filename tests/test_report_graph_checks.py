"""The report node checks (2026-11-28, ``src/report_graph_checks.py``; acceptance checks 17a-17h, 17u and INV-7).

The module's key lists are literals written apart from the writer's on purpose; these tests pin them against
``report_nodes``, ``report_records``, ``sector_labels``, ``indicator_aging`` and the index statements of
``Neo4jClient.create_indexes``, so a change to what the writer stores must change the checks too. Then the verdict
helpers: informational on an empty set, a failure on any defect, a missing count fails. The statements run on a
real Neo4j in ``tests/test_report_graph_checks_neo4j.py``.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import report_graph_checks as rgc  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
TR, VA = rgc.THREAT_REPORT, rgc.VULNERABILITY_ADVISORY


def _records():
    for path in sorted((LIVE / "records").glob("*.json")):
        fixture = json.loads(path.read_text(encoding="utf-8"))
        row = fixture["event_report_index_row"]["EventReport"]
        yield path.stem, rr.record_from_content(row["content"]), row


def _node_row(record, row, tlp):
    return rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=tlp,
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )


# ---------------------------------------------------------------------------------------------------- the literals


def test_the_module_imports_the_standard_library_only():
    tree = ast.parse((SRC / "report_graph_checks.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "typing"}, imported


def test_the_labels_and_levels_are_the_writers():
    assert rgc.REPORT_LABELS == rr.REPORT_LABELS
    assert rgc.REPORT_NODE_LABELS == rn.REPORT_NODE_LABELS
    assert set(rgc.PUBLIC_TLP) == set(rr.PUBLIC_TLP)
    from sector_labels import SECTOR_LABELS

    assert rgc.SECTOR_LABELS == tuple(SECTOR_LABELS)
    assert rgc.SUMMARY_CAP == rn.TEXT_CAPS["summary"]


@pytest.mark.parametrize("label", rgc.REPORT_NODE_LABELS)
def test_the_node_schema_is_the_writers(label):
    """B-D8: the check's own copy of what a node may hold equals the writer's."""
    assert rgc.MARKER_KEYS == rn.MARKERS
    assert rgc.ROW_KEYS[label] == rn.ROW_KEYS[label]
    assert rgc.LINK_PHASE_KEYS[label] == rn.LINK_PHASE_NODE_PROPS[label]
    assert rgc.RELINK_HOLD_KEYS == rn.RELINK_HOLD_KEYS
    assert rgc.ALLOWED_NODE_KEYS[label] == rn.ALLOWED[label]
    assert rgc.RESTRICTED_NODE_KEYS[label] == rn.RESTRICTED_KEEP[label]
    assert rgc.LINK_PHASE_STATED_KEYS[label] == rn.LINK_PHASE_STATED_LISTS[label]


def test_the_restricted_keys_hold_no_text():
    for label in rgc.REPORT_NODE_LABELS:
        assert not {"title", "summary", "summary_truncated", "description_length"} & rgc.RESTRICTED_NODE_KEYS[label]
        assert not set(rgc.EDGE_TEXT_KEYS) & rgc.RESTRICTED_NODE_KEYS[label]
        assert not rgc.LINK_PHASE_STATED_KEYS[label] & rgc.RESTRICTED_NODE_KEYS[label], "no stated name list"
    assert {"malware_names", "actor_names", "invalid_attack_ids"} <= rgc.LINK_PHASE_STATED_KEYS[TR]


@pytest.mark.parametrize("label", rgc.REPORT_NODE_LABELS)
@pytest.mark.parametrize("public", [True, False])
def test_the_required_keys_are_keys_the_label_may_hold(label, public):
    required = set(rgc.REQUIRED_NODE_KEYS[(label, public)])
    assert required <= (rgc.ALLOWED_NODE_KEYS[label] if public else rgc.RESTRICTED_NODE_KEYS[label])


@pytest.mark.parametrize("tlp", ["record", "amber"])
def test_every_node_row_sets_the_required_keys(tlp):
    """17c asks only what the writer always sets: every row of the 17 records of the test MISP, as published and
    rebuilt as amber, has a value for each required row key (the markers come from the write itself)."""
    seen = set()
    for name, record, row in _records():
        node = _node_row(record, row, record["tlp"] if tlp == "record" else tlp)
        public = not node.restricted
        assert public is (tlp == "record"), name
        for key in set(rgc.REQUIRED_NODE_KEYS[(node.label, public)]) - rgc.MARKER_KEYS:
            assert node.props[key] is not None, (name, key)
        seen.add(node.label)
    assert seen == set(rgc.REPORT_NODE_LABELS)


def test_the_node_caps_are_within_the_check_caps():
    """17e's caps are the ceiling: no node cap of the writer lies above them."""
    assert max(rn.TEXT_CAPS.values()) <= rgc.STRING_CAP
    for name, (_field, _count, chars) in rn.LIST_CAPS.items():
        assert chars <= (rgc.PRODUCT_ITEM_CAP if name in rgc.PRODUCT_LIST_KEYS else rgc.LIST_ITEM_CAP), name


def test_the_other_lists_are_their_sources():
    from indicator_aging import AGING_MAP_KEYS

    assert rgc.AGING_KEYS == AGING_MAP_KEYS
    assert rgc.OTX_COPY_TEXT_KEYS == rr.OTX_COPY_TEXT_KEYS
    assert rgc.STATE_SOURCES == {source: rr.pending_state_source(source) for source in rr.REPORT_SOURCES}
    assert rgc.PENDING_STATE_KEY == rr.PENDING_STATE_KEY
    assert rgc.NOT_IN_MISP_STATE_KEY == rr.NOT_IN_MISP_STATE_KEY
    assert set(rgc.DATE_KEYS) <= rgc.ROW_KEYS[TR] & rgc.ROW_KEYS[VA]
    assert set(LINK for label in rgc.REPORT_NODE_LABELS for LINK in rgc.LINK_COUNTERS[label]) <= (
        rgc.LINK_PHASE_KEYS[TR] | rgc.LINK_PHASE_KEYS[VA]
    )


def test_the_eight_report_link_types_are_declared():
    assert set(rgc.REPORT_REL_SPEC) == {
        "REPORTS_INDICATOR",
        "REPORTS_MALWARE",
        "REPORTS_ACTOR",
        "REPORTS_CVE",
        "REPORTS_TECHNIQUE",
        "STATES_TARGETED_SECTOR",
        "ADVISES_ON_CVE",
        "STATES_DEPLOYMENT_SECTOR",
    }
    for rel_type, spec in rgc.REPORT_REL_SPEC.items():
        assert spec.start in rgc.REPORT_NODE_LABELS, rel_type
        assert spec.match_types["source_report"] == 1.0, rel_type
    assert dict(rgc.REPORT_REL_SPEC["REPORTS_INDICATOR"].match_types) == {
        "source_report": 1.0,
        "otx_pulse_attribute": 0.9,
    }
    assert {t for t, s in rgc.REPORT_REL_SPEC.items() if s.start == VA} == {
        "ADVISES_ON_CVE",
        "STATES_DEPLOYMENT_SECTOR",
    }
    # B1: no report link type is a sector-evidence statement
    from graph_shape_checks import SECTOR_LINK_TYPES
    from sector_evidence import STATEMENT_LABELS

    assert not set(rgc.REPORT_REL_SPEC) & (set(STATEMENT_LABELS) | set(SECTOR_LINK_TYPES.values()))


def test_the_schema_is_what_create_indexes_creates():
    """17a judges the constraints and indexes the sync creates (``Neo4jClient.create_indexes``; the full-text
    definitions come from ``text_search``, which ``create_indexes`` names)."""
    import text_search

    client_source = (SRC / "neo4j_client.py").read_text(encoding="utf-8")
    create_indexes = client_source[client_source.index("def create_indexes(") :]
    create_indexes = create_indexes[: create_indexes.index("\n    def ", 1)]
    assert "text_search.REPORT_TEXT_INDEX_DEFINITION" in create_indexes
    assert "text_search.ENTITY_TEXT_INDEX_DEFINITION" in create_indexes
    assert "CREATE FULLTEXT INDEX" not in create_indexes, "no definition of its own"
    source = client_source + "\n".join(f'"{d}"' for d in text_search.FULLTEXT_INDEX_DEFINITIONS.values())
    for name, (_kind, labels, props) in rgc.REPORT_SCHEMA_CONSTRAINTS.items():
        assert f"CREATE CONSTRAINT {name} IF NOT EXISTS FOR (r:{labels[0]}) REQUIRE (r.{props[0]}) IS UNIQUE" in source
    for name, (kind, labels, props) in rgc.REPORT_SCHEMA_INDEXES.items():
        if name in rgc.REPORT_SCHEMA_CONSTRAINTS:
            continue
        if kind == "RANGE":
            assert f"CREATE INDEX {name} IF NOT EXISTS FOR (r:{labels[0]}) ON (r.{props[0]})" in source, name
        else:
            match = re.search(
                rf"CREATE FULLTEXT INDEX {name} IF NOT EXISTS FOR \(n:([A-Za-z|]+)\) ON EACH \[([^\]]+)\]",
                text_search.FULLTEXT_INDEX_DEFINITIONS[name],
            )
            assert match, name
            assert sorted(match.group(1).split("|")) == sorted(labels)
            assert [p.strip()[2:] for p in match.group(2).split(",")] == list(props)


def test_no_statement_returns_a_text_property():
    """The statements return ids, key names, types, lengths and counts: no title, summary, stated name or edge text
    is projected (the sentinel test on a real database is in ``test_report_graph_checks_neo4j.py``)."""
    statements = [
        rgc.INVENTORY_NODES_QUERY,
        rgc.INVENTORY_LINKS_QUERY,
        rgc.PULSE_COPIES_QUERY,
        rgc.REFS_RESOLVE_QUERY,
        *[q[label] for q in _per_label_queries() for label in rgc.REPORT_NODE_LABELS],
    ]
    text_props = {"title", "summary", "industries", "targeted_countries", "report_tags", "adversary", "vendors"}
    text_props |= {"products", "deployment_sectors", "vendor_headquarters", "description", "raw_data"}
    # the stated texts of the edges; their two truncation flags are booleans (read in a comparison by 17e)
    text_props |= set(rgc.EDGE_TEXT_KEYS) - {"summary_truncated", "affected_products_truncated"}
    for statement in statements:
        # the statement's own RETURN (a CALL subquery returns its rows to it, not to the caller)
        returned = statement.rsplit(" RETURN ", 1)[1] if " RETURN " in statement else statement
        for prop in text_props:
            assert not re.search(rf"\b[nr]\.{prop}\b(?!_)", returned), (prop, statement[:80])


def _per_label_queries():
    return (
        rgc.INVENTORY_COUNTERS_QUERIES,
        rgc.NODES_COMPLETE_QUERIES,
        rgc.NODE_UUIDS_QUERIES,
        rgc.TEXT_NODES_QUERIES,
        rgc.TEXT_EDGES_QUERIES,
        rgc.RESTRICTED_QUERIES,
        rgc.CLOSED_SCHEMA_QUERIES,
    )


def test_the_statements_are_fixed_text():
    """Labels enter the statements as literals of the two report labels; every list travels as a parameter."""
    for queries in _per_label_queries():
        assert set(queries) == set(rgc.REPORT_NODE_LABELS)
        for label, statement in queries.items():
            assert f"(n:{label})" in statement or f"(n:{label})-" in statement, statement[:80]
    assert "apoc." not in "".join(q[label] for q in _per_label_queries() for label in rgc.REPORT_NODE_LABELS)


# ---------------------------------------------------------------------------------------------------- the verdicts


@pytest.mark.parametrize(
    "defects, judged, verdict",
    [(0, 5, True), (0, 0, None), (1, 0, False), (2, 5, False), (None, 5, False), (0, None, False)],
)
def test_set_verdict(defects, judged, verdict):
    assert rgc.set_verdict(defects, judged) is verdict


def _complete_row(nodes, **defects):
    return {"nodes": nodes, "open_nodes": nodes, **{c: 0 for c in rgc.NODES_COMPLETE_DEFECTS}, **defects}


def test_nodes_complete_verdict():
    rows = {TR: _complete_row(3151), VA: _complete_row(1030)}
    items = {"alienvault_otx": 149000, "cisa_ics": 4574}
    assert rgc.nodes_complete_verdict(rows, items)[0] is True
    assert rgc.nodes_complete_verdict({TR: _complete_row(0), VA: _complete_row(0)}, {})[0] is None
    assert rgc.nodes_complete_verdict({TR: _complete_row(0), VA: _complete_row(0)}, {}, [TR])[0] is False
    ok, detail = rgc.nodes_complete_verdict({TR: _complete_row(0), VA: _complete_row(1030)}, items)
    assert ok is False and detail["labels_without_nodes"] == [TR]
    assert rgc.nodes_complete_verdict({TR: _complete_row(3151, aging_keys=1), VA: _complete_row(1)}, items)[0] is False
    missing = {k: v for k, v in _complete_row(3151).items() if k != "aging_keys"}
    assert rgc.nodes_complete_verdict({TR: missing, VA: _complete_row(1)}, items)[0] is False
    assert rgc.nodes_complete_verdict({TR: _complete_row(3151)}, items)[0] is False


def test_uuids_verdict():
    ref = "alienvault_otx:67cee3481de685393015d1b3"
    good = {TR: [{"record_ref": ref, "uuid": rr.report_uuid(ref, TR).upper()}], VA: []}
    assert rgc.uuids_verdict(good, rr.report_uuid)[0] is True
    assert rgc.uuids_verdict({TR: [], VA: []}, rr.report_uuid)[0] is None
    assert rgc.uuids_verdict({TR: [{"record_ref": ref, "uuid": None}], VA: []}, rr.report_uuid)[0] is False
    assert rgc.uuids_verdict({TR: [{"record_ref": None, "uuid": "x"}], VA: []}, rr.report_uuid)[0] is False
    other = "alienvault_otx:5d8dcf197ec3aea4d3e338df"
    shared = {
        TR: [
            {"record_ref": ref, "uuid": rr.report_uuid(ref, TR)},
            {"record_ref": other, "uuid": rr.report_uuid(ref, TR)},
        ]
    }
    ok, detail = rgc.uuids_verdict(shared, rr.report_uuid)
    assert ok is False and detail[TR]["nodes_sharing_a_uuid"] == 1 and detail[TR]["examples"] == [other]


def _text(cut=0, over=0, raw=0, column="cut_descriptions"):
    return {column: cut, "over_cap": over, "raw_text": raw}


def test_text_within_cap_verdict():
    nodes = {TR: _text(3060), VA: _text(99)}
    edges = {TR: _text(column="cut_summaries"), VA: _text(column="cut_summaries")}
    assert rgc.text_within_cap_verdict(nodes, edges)[0] is True
    assert rgc.text_within_cap_verdict({TR: _text(), VA: _text()}, edges)[0] is None
    assert rgc.text_within_cap_verdict({TR: _text(over=1), VA: _text()}, edges)[0] is False
    assert rgc.text_within_cap_verdict(nodes, {TR: _text(raw=1, column="cut_summaries"), VA: edges[VA]})[0] is False
    assert rgc.text_within_cap_verdict({TR: {"over_cap": 0, "raw_text": 0}, VA: _text(9)}, edges)[0] is False
    assert rgc.text_defects(nodes, edges) == 0 and rgc.text_defects({TR: {}}, edges) is None


def test_restricted_verdict():
    clean = {"restricted_nodes": 0, **{c: 0 for c in rgc.RESTRICTED_DEFECTS}}
    assert rgc.restricted_verdict({TR: clean, VA: clean})[0] is None
    assert rgc.restricted_verdict({TR: dict(clean, restricted_nodes=2), VA: clean})[0] is True
    assert rgc.restricted_verdict({TR: dict(clean, with_sector_label=1), VA: clean})[0] is False
    assert rgc.restricted_verdict({TR: clean})[0] is False


def test_pulse_copies_verdict():
    assert rgc.pulse_copies_verdict({"judged_edges": 0, "with_copies": 0})[0] is None
    assert rgc.pulse_copies_verdict({"judged_edges": 3, "with_copies": 0})[0] is True
    assert rgc.pulse_copies_verdict({"judged_edges": 3, "with_copies": 1})[0] is False
    assert rgc.pulse_copies_verdict({"judged_edges": 3})[0] is False
    assert rgc.PUBLIC_PULSE_TLP_MARKERS == ('"pulse_tlp": "white"', '"pulse_tlp": "clear"', '"pulse_tlp": "green"')
    # the markers are what json.dumps writes for the item (the SOURCED_FROM raw_data copy)
    assert '"pulse_tlp": "white"' in json.dumps({"value": "x", "pulse_tlp": "white"}, default=str)


def test_refs_resolve_verdict():
    rows = [
        {"source": "alienvault_otx", "refs": 3, "unresolved": 0},
        {"source": "cisa_ics", "refs": 1, "unresolved": 0},
    ]
    ok, detail = rgc.refs_resolve_verdict(rows, state_given=False)
    assert ok is True and "--report-state" in detail["note"]
    assert rgc.refs_resolve_verdict([dict(rows[0], unresolved=1)], state_given=True)[0] is False
    assert rgc.refs_resolve_verdict([], state_given=True)[0] is None
    assert rgc.refs_resolve_verdict([{"source": "cisa_ics", "refs": 1}], state_given=True)[0] is False


def test_closed_schema_verdict():
    row = {"nodes": 3, "partner_nodes": 1, "open_schema": 0}
    assert rgc.closed_schema_verdict({TR: row, VA: row})[0] is True
    assert rgc.closed_schema_verdict({TR: dict(row, open_schema=1), VA: row})[0] is False
    assert rgc.closed_schema_verdict({TR: dict(row, nodes=0), VA: dict(row, nodes=0)})[0] is None
    assert rgc.closed_schema_verdict({TR: row})[0] is False


def test_schema_verdict():
    def rows(table):
        return [
            {"name": n, "type": t, "state": "ONLINE", "labels": list(lb), "properties": list(p)}
            for n, (t, lb, p) in table.items()
        ]

    indexes, constraints = rows(rgc.REPORT_SCHEMA_INDEXES), rows(rgc.REPORT_SCHEMA_CONSTRAINTS)
    assert rgc.schema_verdict(indexes, constraints) == (True, rgc.schema_verdict(indexes, constraints)[1])
    ok, detail = rgc.schema_verdict(indexes[1:], constraints)
    assert ok is False and detail["problems"] == [f"{indexes[0]['name']}: missing"]
    # the full-text index's labels in any order
    shuffled = [dict(r, labels=list(reversed(r["labels"]))) for r in indexes]
    assert rgc.schema_verdict(shuffled, constraints)[0] is True
    assert rgc.schema_verdict(indexes, [])[0] is False
    # Cypher 5 and Neo4j 4.x name the constraint type UNIQUENESS; any other type is not the key constraint
    older = [dict(r, type="UNIQUENESS") for r in constraints]
    assert rgc.schema_verdict(indexes, older)[0] is True
    assert rgc.schema_verdict(indexes, [dict(r, type="NODE_KEY") for r in constraints])[0] is False


def test_report_state_refs_reads_the_checkpoint():
    checkpoints = {
        "otx": {
            "incremental": {
                "report_pending": [{"record_ref": "alienvault_otx:a"}, {"record_ref": "cisa_ics:wrong-source"}, "x"],
                "report_not_in_misp": [
                    {"record_ref": "alienvault_otx:b", "reason": "given_up", "at": "2026-11-01T00:00:00+00:00"},
                    {"record_ref": "alienvault_otx:c", "reason": "foreign"},
                ],
                # 2026-11-28: the item retry list (17m leaves its pulses out of the indicator share)
                "otx_retry_pulses": [{"id": "d", "attempts": 1}, {"id": "d"}, {"attempts": 2}, "e"],
            }
        },
        "cisa_ics": {"page": 3, "incremental": {"otx_retry_pulses": [{"id": "f"}]}},
    }
    state = rgc.report_state_refs(checkpoints)
    assert state["alienvault_otx"] == {
        "pending": ["alienvault_otx:a"],
        "not_in_misp": [
            {"record_ref": "alienvault_otx:b", "reason": "given_up"},
            {"record_ref": "alienvault_otx:c", "reason": "foreign"},
        ],
        "given_up": ["alienvault_otx:b"],
        "retry": ["alienvault_otx:d"],
    }
    assert state["cisa_ics"] == {"pending": [], "not_in_misp": [], "given_up": [], "retry": []}
    assert rgc.excluded_refs(state) == ["alienvault_otx:a", "alienvault_otx:b", "alienvault_otx:c"], "never retry"
    assert rgc.report_state_refs(None) == rgc.report_state_refs({})
