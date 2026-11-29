"""The feed-link level model without a database (2026-11-29, build spec L1).

``link_tlp`` holds the Python side of the model: the rank table is ``report_records``' own, the open levels are
white, clear and green, an unknown level counts as amber, a link's ``tlp`` is the least level of its assertions (null
for white or clear, green kept). The Cypher fragments in ``relationship_provenance`` write it; their live behaviour is
in ``tests/test_link_tlp_sync_neo4j.py``. Here: the tables, the helpers, the levels map read, the statement shapes of
the writers, the sync's row levels and the merge rule.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-link-tlp")
os.environ.setdefault("MISP_API_KEY", "test-key-link-tlp")

import campaign_evidence  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402
import report_records  # noqa: E402
from collectors import misp_writer  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _curated_claim_rows  # noqa: E402

KNOWN = report_records.TLP_LEVELS


# --------------------------------------------------------------------------- L1-T1: one rank table
class TestOneRankTable:
    def test_the_rank_table_is_report_records_own(self):
        assert link_tlp.TLP_RANK is report_records.TLP_RANK
        assert link_tlp.PUBLIC_TLP is report_records.PUBLIC_TLP
        assert link_tlp.UNKNOWN_TLP_GATES_AS == report_records.UNKNOWN_TLP_GATES_AS == "amber"
        assert link_tlp.REPORT_LABELS is report_records.REPORT_LABELS
        assert link_tlp.REPORT_FEEDS == ("alienvault_otx", "cisa_ics")
        assert link_tlp.REPORT_REF_PREFIXES == ("alienvault_otx:", "cisa_ics:")

    def test_parity_with_the_misp_writer_and_the_node_rule(self):
        assert link_tlp.TLP_RANK == misp_writer._TLP_RANK
        ranks = {}
        for level in KNOWN:
            case = neo4j_client._tlp_rank_case(f"'{level}'")
            ranks[level] = int(re.search(rf"WHEN '{re.escape(level)}' THEN (\d)", case).group(1))
        assert ranks == {level: link_tlp.TLP_RANK[level] for level in KNOWN}
        # On purpose: a link counts an unknown level as amber; the node rule ranks it 0 (a known level wins).
        assert "ELSE 0 END" in neo4j_client._tlp_rank_case("x")
        assert link_tlp.rank("not-a-level") == link_tlp.rank(None) == link_tlp.TLP_RANK["amber"]

    def test_the_cypher_rank_is_the_same_table(self):
        case = rp.level_rank("x")
        for level in KNOWN:
            assert f'WHEN "{level}" THEN {link_tlp.TLP_RANK[level]}' in case
        assert case.endswith(f"ELSE {link_tlp.TLP_RANK['amber']} END")
        assert f'ELSE "{link_tlp.UNKNOWN_TLP_GATES_AS}" END' in rp.level_of("x")

    @pytest.mark.parametrize(
        "values, least, tlp",
        [
            ([], None, None),
            (["white"], "white", None),
            (["clear"], "clear", None),
            (["green"], "green", "green"),
            (["green", "amber"], "green", "green"),
            (["amber", "white"], "white", None),
            (["amber+strict", "red"], "amber+strict", "amber+strict"),
            (["TLP:RED"], "red", "red"),
            (["bogus"], "amber", "amber"),
            ([None, "red"], "amber", "amber"),
        ],
    )
    def test_least_level(self, values, least, tlp):
        assert link_tlp.least_of(values) == least
        assert link_tlp.least_level(values) == tlp

    def test_most_restrictive_and_open(self):
        assert link_tlp.most_restrictive(["white", "green", "amber"]) == "amber"
        assert link_tlp.most_restrictive([]) is None
        assert [link_tlp.is_open(x) for x in ("white", "clear", "GREEN", "amber", None)] == [True] * 3 + [False] * 2

    def test_entries(self):
        assert link_tlp.entry("AMBER", "alienvault_otx:p1") == "amber|alienvault_otx:p1"
        assert link_tlp.parse_entry("Amber|alienvault_otx:p1") == ("amber", "alienvault_otx:p1")
        assert link_tlp.parse_entry("amber|key|with|bars") == ("amber", "key|with|bars"), "split on the first |"
        for bad in ("amber", "|key", "amber|", None, 3):
            assert link_tlp.parse_entry(bad) is None, bad
        assert link_tlp.ref_feed("alienvault_otx:p1") == "alienvault_otx" and link_tlp.ref_feed("misp") == "misp"

    def test_curated_sources_are_re_exported_by_campaign_evidence(self):
        assert campaign_evidence.CURATED_SOURCES is link_tlp.CURATED_SOURCES
        assert set(link_tlp.CURATED_SOURCES) == {"coreideas", "misp_galaxy", "curated_other"}

    def test_row_kind(self):
        assert link_tlp.row_kind("alienvault_otx", ["alienvault_otx:p1"]) == "R"
        assert link_tlp.row_kind("cisa_ics", ["cisa_ics:ICSA-1"]) == "R"
        assert link_tlp.row_kind("alienvault_otx", []) == "F", "a report-feed row without a ref is F"
        assert link_tlp.row_kind("alienvault_otx", ["threatfox:1"]) == "F"
        assert link_tlp.row_kind("threatfox", ["threatfox:1"]) == "F"
        assert link_tlp.row_kind("coreideas", ["coreideas:c1"], curated=True) == "C"

    def test_the_link_type_lists(self):
        assert len(link_tlp.FEED_LINK_TYPES) == 13 and link_tlp.CAMPAIGN_LINK_TYPES == ("RUNS", "PART_OF_CAMPAIGN")
        assert set(link_tlp.STATING_JOIN) == {
            ("USES_TECHNIQUE", "Indicator", "Technique"),
            ("INDICATES", "Indicator", "Malware"),
            ("INDICATES", "Indicator", "CVE"),
            ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"),
            ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"),
            ("ATTRIBUTED_TO", "Malware", "ThreatActor"),
        }
        import report_graph_checks

        for start, end in link_tlp.STATING_JOIN.values():
            assert report_graph_checks.REPORT_REL_SPEC[start].start == link_tlp.STATING_REPORT_LABEL
            assert report_graph_checks.REPORT_REL_SPEC[end].start == link_tlp.STATING_REPORT_LABEL


class TestExpectedLevel:
    LEVELS = {"alienvault_otx:g": "green", "alienvault_otx:a": "amber", "alienvault_otx:gone": "amber"}

    def test_the_least_of_every_assertion(self):
        row = {"source_refs": ["alienvault_otx:w"], "restricted_refs": ["amber|alienvault_otx:a"]}
        assert link_tlp.expected_level(row, self.LEVELS) is None
        assert link_tlp.expected_level({"source_refs": ["alienvault_otx:g"]}, self.LEVELS) == "green"
        assert link_tlp.expected_level({"restricted_refs": ["red|misp"]}, self.LEVELS) == "red"
        assert link_tlp.expected_level({"claim_tlps": ["amber|coreideas:c"], "attribute_tlp": "green"}, {}) == "green"

    def test_the_join_for_a_stating_kind(self):
        row = {"source_refs": ["alienvault_otx:w"], "restricted_refs": ["amber|alienvault_otx:a"]}
        assert link_tlp.expected_level(row, self.LEVELS, joined=["alienvault_otx:a"]) == "amber"
        assert link_tlp.expected_level(row, self.LEVELS, joined=[]) == "amber", "unjoined: the most restrictive"
        assert link_tlp.expected_level(row, self.LEVELS, joined=["alienvault_otx:w", "alienvault_otx:a"]) is None
        # No cited ref in the map: the join is not read.
        assert link_tlp.expected_level({"source_refs": ["alienvault_otx:w"]}, self.LEVELS, joined=[]) is None


class TestLevelsMap:
    def test_the_reads(self):
        calls = []

        def run(query, params):
            calls.append(query)
            if query == link_tlp.FEEDS_WITH_NODES_QUERY:
                return [{"feed": "alienvault_otx", "nodes": 3}, {"feed": "cisa_ics", "nodes": 0}]
            if query == link_tlp.MISSING_REFS_QUERIES["alienvault_otx"]:
                return [{"refs": ["alienvault_otx:gone", "alienvault_otx:gone"]}]
            if query == link_tlp.LEVELS_QUERY:
                return [
                    {"record_ref": "alienvault_otx:g", "tlp": "green"},
                    {"record_ref": "alienvault_otx:u", "tlp": None},
                ]
            raise AssertionError(query)

        levels = link_tlp.load_link_levels(run)
        assert levels.levels == {"alienvault_otx:g": "green", "alienvault_otx:u": "amber"}
        assert levels.missing == {"alienvault_otx": ["alienvault_otx:gone"]}
        assert levels.feeds_without_nodes == ("cisa_ics",)
        assert levels.as_param() == {
            "alienvault_otx:g": "green",
            "alienvault_otx:u": "amber",
            "alienvault_otx:gone": "amber",
        }
        assert link_tlp.MISSING_REFS_QUERIES["cisa_ics"] not in calls, "a feed without report nodes is not read"

    def test_the_statements_project_refs_and_levels_only(self):
        for query in [link_tlp.LEVELS_QUERY, link_tlp.FEEDS_WITH_NODES_QUERY, link_tlp.CHANGED_QUERY]:
            assert "'" not in query
            for text_key in ("title", "description", "summary", "name"):
                assert f".{text_key}" not in query
        for query in link_tlp.MISSING_REFS_QUERIES.values():
            assert "NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory" in query

    def test_the_client_read_raises_instead_of_reading_no_level(self):
        client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
        client.driver = None
        with pytest.raises(RuntimeError):
            client.read_link_levels()


# --------------------------------------------------------------------------- L1-T2: fragments
class TestFragments:
    KIND = ("INDICATES", "Indicator", "Malware")

    def _all(self):
        return [
            rp.split_with(
                rp.row_candidates("row"), "r", "row, i, m", replace_feeds=["alienvault_otx"], drop_events="$x"
            ),
            rp.split_prov_set("r"),
            rp.attribute_tlp_set("r"),
            rp.open_view_set(
                "r", "row.match_type", "row.confidence", "max", cited="row.cited_ids", times=("created_at",)
            ),
            rp.link_tlp_set("r", self.KIND, "i", "m"),
            rp.link_tlp_set("r"),
            rp.prov_with("n", rp.OTX_FEEDS),
            rp.zone_prov_with("n", '["energy"]'),
            rp.per_row("row, i, m", "MERGE (i)-[r:INDICATES]->(m)"),
            link_tlp.stated_pair_match(self.KIND, "i", "m", ref_prefix="alienvault_otx:"),
        ]

    def test_no_single_quote(self):
        for fragment in self._all():
            assert "'" not in fragment, fragment[:120]

    def test_the_split_binds_what_the_set_items_read(self):
        split = rp.split_with(rp.row_candidates("row"), "r", "row, i, m")
        for name in rp.SPLIT_VARS:
            assert f"AS {name}" in split, name
        for fragment in (rp.split_prov_set("r"), rp.attribute_tlp_set("r")):
            for name in re.findall(r"\b(_n_\w+|_open_\w+)\b", fragment):
                assert name in rp.SPLIT_VARS, name

    def test_the_join_runs_only_for_a_stating_kind_inside_a_case(self):
        joined = rp.link_tlp_expr("r", self.KIND, "i", "m")
        assert "REPORTS_INDICATOR" in joined and "REPORTS_MALWARE" in joined
        assert joined.index("$link_levels[_lt_c] IS NOT NULL) THEN") < joined.index("REPORTS_INDICATOR")
        assert "_lt_ja.edgeguard_managed = true AND _lt_jb.edgeguard_managed = true" in joined
        plain = rp.link_tlp_expr("r", ("TARGETS", "Indicator", "Sector"), "i", "s")
        assert "REPORTS_" not in plain and plain == rp.link_tlp_expr("r")
        with pytest.raises(ValueError):
            rp.link_tlp_expr("r", self.KIND)

    def test_stated_pair_match(self):
        match = link_tlp.stated_pair_match(self.KIND, "i", "m", ref_prefix="alienvault_otx:")
        assert match.startswith(
            "(i)<-[_sj_a:REPORTS_INDICATOR]-(_sj_rp:ThreatReport)-[_sj_b:REPORTS_MALWARE]->(m) WHERE "
        )
        assert '_sj_rp.record_ref STARTS WITH "alienvault_otx:"' in match
        with pytest.raises(ValueError):
            link_tlp.stated_pair_match(("TARGETS", "Indicator", "Sector"), "i", "s")

    def test_open_view_modes(self):
        with pytest.raises(ValueError):
            rp.open_view_set("r", "x", "1", "most")
        create = rp.open_view_set("r", "row.match_type", "row.confidence", "create")
        assert "(NOT _was_open AND _old_match_type IS NULL)" in create
        explicit = rp.open_view_set("r", '"cve_tag"', "1.0", "max", label_mode="explicit")
        assert explicit.startswith('r.match_type = CASE WHEN (_write_open OR NOT _was_open) THEN coalesce("cve_tag"')

    def test_prov_with_binds_the_feed_assertions_with_their_level(self):
        prov = rp.prov_with("n", rp.MITRE_FEEDS)
        assert "coalesce(_sfc.tlp, n.tlp)" in prov and "AS _prov_cands" in prov
        assert rp.PROV_VARS == "_feeds, _prov_refs, _prov_events, _prov_cands"
        zone = rp.zone_prov_with("n", '["energy"]')
        assert "l: coalesce(_sf.tlp, n.tlp)" in zone and "AS _prov_cands" in zone
        # The names the readers of zone_prov_with use stay.
        for name in ("zone_name", "_feeds", "_prov_refs", "_prov_events", "_stated_by"):
            assert f"AS {name}" in zone or f"AS {name} " in zone

    def test_prov_set_is_unchanged_in_l1(self):
        assert rp.prov_set("r") == (
            "r.sources = apoc.coll.toSet(coalesce(r.sources, []) + _feeds), "
            "r.source_refs = apoc.coll.toSet(coalesce(r.source_refs, []) + _prov_refs), "
            "r.misp_event_ids = apoc.coll.toSet(coalesce(r.misp_event_ids, []) + _prov_events)"
        )


class TestInheritedRestricted:
    def test_inherited_and_aggregated_union_the_restricted_lists(self):
        inherited = rp.inherited_prov_set("r", ["_at"], restricted=True)
        aggregated = rp.aggregated_prov_set("r", "(a)<-[_at:ATTRIBUTED_TO]-(:Malware)", "_at", restricted=True)
        for fragment in (inherited, aggregated):
            assert "r.restricted_refs = " in fragment and "r.restricted_event_ids = " in fragment
            assert "'" not in fragment
        assert "restricted_refs" not in rp.inherited_prov_set("r", ["_at"])
        assert "restricted_refs" not in rp.aggregated_prov_set("r", "(a)<-[_at:ATTRIBUTED_TO]-(:Malware)", "_at")


# --------------------------------------------------------------------------- L1-T15: every template's SET
_SYNC_ROWS = [
    {
        "rel_type": "EMPLOYS_TECHNIQUE",
        "from_type": t,
        "from_key": k,
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1"},
    }
    for t, k in (("ThreatActor", {"name": "a"}), ("Campaign", {"name": "c"}))
] + [
    {
        "rel_type": "IMPLEMENTS_TECHNIQUE",
        "from_type": "Malware",
        "from_key": {"name": "m"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1"},
    },
    {
        "rel_type": "IMPLEMENTS_TECHNIQUE",
        "from_type": "Tool",
        "from_key": {"mitre_id": "S1"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1"},
    },
    {
        "rel_type": "ATTRIBUTED_TO",
        "from_type": "Malware",
        "from_key": {"name": "m"},
        "to_type": "ThreatActor",
        "to_key": {"name": "a"},
    },
    {
        "rel_type": "INDICATES",
        "from_type": "Indicator",
        "from_key": {"value": "x", "indicator_type": "domain"},
        "to_type": "Malware",
        "to_key": {"name": "m"},
    },
    {
        "rel_type": "INDICATES",
        "from_type": "Indicator",
        "from_key": {"value": "x", "indicator_type": "domain"},
        "to_type": "CVE",
        "to_key": {"cve_id": "CVE-2024-0001"},
    },
    {
        "rel_type": "TARGETS",
        "from_type": "Indicator",
        "from_key": {"value": "x", "indicator_type": "domain"},
        "to_type": "Sector",
        "to_key": {"name": "energy"},
    },
    {
        "rel_type": "AFFECTS",
        "from_type": "Vulnerability",
        "from_key": {"cve_id": "CVE-2024-0001"},
        "to_type": "Sector",
        "to_key": {"name": "energy"},
    },
    {
        "rel_type": "EXPLOITS",
        "from_type": "Indicator",
        "from_key": {"value": "x", "indicator_type": "domain"},
        "to_type": "CVE",
        "to_key": {"cve_id": "CVE-2024-0001"},
    },
]
_WRITTEN = (
    "sources",
    "source_refs",
    "misp_event_ids",
    "restricted_refs",
    "restricted_event_ids",
    "claim_tlps",
    "attribute_tlp",
    "tlp",
)


def _capture(rows, **kw):
    client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
    client.driver = MagicMock()
    captured = []

    def run(query, rows=None, link_levels=None, timeout=None, **extra):
        captured.append((query, rows, link_levels))
        result = MagicMock()
        result.single.return_value = {"matched": len(rows or [])}
        return result

    client.driver.session.return_value.__enter__.return_value.run.side_effect = run
    client._connection_healthy = True
    written = client.create_misp_relationships_batch([dict(r, confidence=0.6, match_type="x") for r in rows], **kw)
    return written, captured


class TestEveryTemplateWritesTheLevels:
    def test_every_feed_and_curated_template(self):
        curated = _curated_claim_rows(
            [
                {"p": "uses_technique", "o": "T1", "id": "a"},
                {"p": "uses_malware", "o": "m", "id": "b"},
                {"p": "uses_tool", "o": "S1", "id": "c"},
                {"p": "exploits", "o": "CVE-2024-0001", "id": "d"},
            ],
            "ThreatActor",
            {"name": "a"},
            "coreideas",
            "5",
            tlp="amber",
        ) + _curated_claim_rows(
            [{"p": "implements_technique", "o": "T1", "id": "e"}, {"p": "exploits", "o": "CVE-2024-0001", "id": "f"}],
            "Malware",
            {"name": "m"},
            "coreideas",
            "5",
            tlp="amber",
        )
        written, captured = _capture(_SYNC_ROWS + curated, link_levels={"alienvault_otx:p": "amber"})
        assert written.failed == 0
        assert len(captured) == 18, "12 feed statements (AFFECTS and EXPLOITS run twice) and 6 curated"
        for query, rows, levels in captured:
            assert levels == {"alienvault_otx:p": "amber"}
            assert "CALL (row, " in query, "each row's write runs in its own subquery"
            for prop in _WRITTEN:
                assert re.search(rf"\br\.{prop} = ", query), (prop, query[:120])
            assert all(row["kind"] in ("R", "F", "C") and row["tlp"] in KNOWN for row in rows)
            if "_curated" in query or "RETURN count(r) AS matched" in query:
                assert {row["kind"] for row in rows} == {"C"} and {row["tlp"] for row in rows} == {"amber"}

    def test_a_curated_group_row_is_c_whatever_it_states(self):
        rows = _curated_claim_rows(
            [{"p": "uses_malware", "o": "m", "id": "b"}, {"p": "uses_technique", "o": "T1", "id": "a"}],
            "ThreatActor",
            {"name": "a"},
            "coreideas",
            "5",
            tlp="amber",
        )
        for row in rows:
            row.pop("kind")
        _, captured = _capture(rows)
        assert len(captured) == 2
        for _query, sent, _levels in captured:
            assert {row["kind"] for row in sent} == {"C"}

    def test_a_row_without_a_level_is_at_the_default_and_an_unknown_one_amber(self, monkeypatch):
        rows = [dict(_SYNC_ROWS[5], source="threatfox", source_refs=["threatfox:1"])]
        _, captured = _capture(rows)
        assert captured[0][1][0]["tlp"] == "white" and captured[0][1][0]["kind"] == "F"
        _, captured = _capture([dict(rows[0], tlp="tlp:ex")])
        assert captured[0][1][0]["tlp"] == "amber"
        _, captured = _capture([dict(rows[0], source="alienvault_otx", source_refs=["alienvault_otx:p"], tlp="GREEN")])
        assert (captured[0][1][0]["tlp"], captured[0][1][0]["kind"]) == ("green", "R")


# --------------------------------------------------------------------------- L1-4: the sync's row levels
def _sync():
    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.stats = {}
    return sync


class TestRowLevels:
    def test_an_r_row_takes_the_most_restrictive_of_item_event_and_report_row(self):
        sync = _sync()
        rel = {"source": "alienvault_otx", "source_refs": ["alienvault_otx:p1"]}
        sync._link_row_level(rel, ["white"], ["tlp:white"], [])
        assert (rel["kind"], rel["tlp"]) == ("R", "white")
        rel = {"source": "alienvault_otx", "source_refs": ["alienvault_otx:p1"]}
        sync._link_row_level(rel, ["white"], [], ["tlp:green"])
        assert rel["tlp"] == "green", "the event's tag"
        sync._report_levels_seen = {"alienvault_otx:p1": "amber"}
        rel = {"source": "alienvault_otx", "source_refs": ["alienvault_otx:p1"]}
        sync._link_row_level(rel, ["white"], [], [])
        assert rel["tlp"] == "amber", "the report row this run has read"
        rel = {"source": "alienvault_otx", "source_refs": ["alienvault_otx:p2"]}
        sync._link_row_level(rel, ["red"], [], [])
        assert rel["tlp"] == "red", "the item's level after the copy gate"

    def test_an_f_row_takes_the_attribute_and_event_tags_else_the_default(self):
        sync = _sync()
        rel = {"source": "threatfox", "source_refs": ["threatfox:1"]}
        sync._link_row_level(rel, ["white"], ["tlp:white"], ["tlp:amber"])
        assert (rel["kind"], rel["tlp"]) == ("F", "amber")
        rel = {"source": "misp"}
        sync._link_row_level(rel, ["white"], [], [])
        assert rel["tlp"] == "white", "EDGEGUARD_DEFAULT_TLP"
        rel = {"source": "misp"}
        sync._link_row_level(rel, ["white"], ["tlp:bogus"], [])
        assert rel["tlp"] == "amber", "a tlp: tag of no known level counts as amber"
        # Built without the attribute's tags (the cross-item zone rows): the item's level stands for them.
        rel = {"source": "misp"}
        sync._link_row_level(rel, ["green"], None, ["tlp:white"])
        assert rel["tlp"] == "green"

    def test_a_report_feed_row_without_a_ref_is_f_and_counted(self):
        sync = _sync()
        rel = {"source": "alienvault_otx", "source_refs": []}
        sync._link_row_level(rel, ["white"], [], [])
        assert (rel["kind"], rel["tlp"]) == ("F", "white")
        assert sync.stats["link_rows_report_feed_without_ref"] == 1

    def test_a_row_that_states_its_level_keeps_it_and_a_curated_row_is_c(self):
        sync = _sync()
        rel = {"source": "coreideas", "source_refs": ["coreideas:c1"], "kind": "C", "tlp": "AMBER"}
        sync._link_row_level(rel, ["white"], [], ["tlp:red"])
        assert (rel["kind"], rel["tlp"]) == ("C", "amber")

    def test_the_parsed_rows_carry_their_level(self):
        sync = _sync()
        attr = {
            "type": "text",
            "value": "emotet",
            "uuid": "11111111-1111-1111-1111-111111111111",
            "Tag": [{"name": "source:misp"}, {"name": "tlp:green"}],
        }
        item = {"type": "malware", "name": "emotet", "tag": "misp", "tlp": "green"}
        rows = [{"rel_type": "ATTRIBUTED_TO", "match_type": "misp_attribute_tag"}]
        _, out = sync._with_provenance(item, rows, attr["Tag"], {"Tag": [{"name": "tlp:white"}]})
        assert (out[0]["kind"], out[0]["tlp"]) == ("F", "green")

    def test_the_cross_item_rows_carry_their_level(self):
        sync = _sync()
        items = [
            {
                "type": "indicator",
                "indicator_type": "ipv4",
                "value": "203.0.113.5",
                "pulse_id": "P1",
                "tag": "alienvault_otx",
                "misp_event_id": "9",
                "tlp": "white",
            },
            {
                "type": "malware",
                "name": "emotet",
                "pulse_id": "P1",
                "tag": "alienvault_otx",
                "misp_event_id": "9",
                "tlp": "amber",
            },
        ]
        rels = sync._build_cross_item_relationships(items, event_tags=["tlp:white"])
        (row,) = [r for r in rels if r["rel_type"] == "INDICATES"]
        assert (row["kind"], row["tlp"]) == ("R", "amber"), "the most restrictive of the two items"
        assert "_item_levels" not in row

    def test_the_report_rows_read_this_run_give_their_level(self):
        sync = _sync()
        row = report_records.ReportRow("u", "1", "7", 1, False, None, ["tlp:amber"])
        read = report_records.ContentRead(1, None, "v1", {"record_ref": "alienvault_otx:p1", "tlp": "white"})
        sync._note_report_levels((row,), (read,), ["tlp:white"])
        assert sync._report_levels_seen == {"alienvault_otx:p1": "amber"}
        green = report_records.ContentRead(1, None, "v1", {"record_ref": "alienvault_otx:p1", "tlp": "green"})
        sync._note_report_levels((row._replace(tags=None),), (green,), [])
        assert sync._report_levels_seen == {"alienvault_otx:p1": "amber"}, "only tightens"
        deleted = row._replace(deleted=True)
        sync._note_report_levels(
            (deleted,), (read._replace(record={"record_ref": "alienvault_otx:p9", "tlp": "red"}),), []
        )
        assert "alienvault_otx:p9" not in sync._report_levels_seen


class TestLevelsMapAtTheSyncStart:
    def test_a_failed_read_counts_an_error_and_gives_the_empty_map(self, caplog):
        sync = _sync()
        sync.neo4j.read_link_levels.side_effect = RuntimeError("boom")
        assert sync._read_link_levels() == link_tlp.EMPTY_LINK_LEVELS
        assert sync.stats["link_tlp_errors"] == 1
        assert "[LINK-TLP-FAILED] stage=levels RuntimeError" in caplog.text
        assert "boom" not in caplog.text

    def test_the_map_reaches_every_chunk(self):
        sync = _sync()
        sync._link_levels = link_tlp.LinkLevels(
            {"alienvault_otx:a": "amber"}, {"alienvault_otx": ["alienvault_otx:x"]}, ()
        )
        sync.neo4j.create_misp_relationships_batch.return_value = neo4j_client.RelationshipBatchResult(1)
        sync._create_relationships([{"rel_type": "TARGETS"}], "misp")
        kwargs = sync.neo4j.create_misp_relationships_batch.call_args.kwargs
        assert kwargs["link_levels"] == {"alienvault_otx:a": "amber", "alienvault_otx:x": "amber"}

    def test_the_stats_hold_the_new_counters(self):
        from run_misp_to_neo4j import _report_phase_stats

        stats = _report_phase_stats()
        assert stats["link_tlp_errors"] == 0 and stats["link_rows_report_feed_without_ref"] == 0


# --------------------------------------------------------------------------- L1-8: merge strategies
class TestMergeStrategies:
    def test_the_new_lists_combine_and_are_wrapped_back(self):
        import enrichment_jobs as ej

        for prop in ("restricted_refs", "restricted_event_ids", "claim_tlps"):
            assert ej._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY[prop] == "combine"
            assert ej._MALWARE_TWIN_MERGE_PROPERTY_STRATEGY[prop] == "combine"
            assert prop in ej._ACTOR_ALIAS_MERGE_EDGE_LIST_PROPS and prop in ej._ALIAS_MERGE_EDGE_ONLY_PROPS
            assert prop not in ej._ACTOR_ALIAS_MERGE_LIST_PROPS
        keys = list(ej._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY)
        assert keys[-1] == ".*", "the wildcard comes last"
        assert ej._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY["attribute_tlp"] == "discard"
        normalise = ej._alias_merge_normalise_cypher("ThreatActor", ej._ACTOR_ALIAS_MERGE_LIST_PROPS)
        assert "r.restricted_refs = CASE WHEN r.restricted_refs IS NULL THEN NULL ELSE apoc.coll.sort(" in normalise
        assert "r.claim_tlps = CASE WHEN r.claim_tlps IS NULL THEN NULL ELSE apoc.coll.sort(" in normalise

    def test_a_feed_group_takes_the_least_level_and_others_the_most_restrictive(self):
        import enrichment_jobs as ej

        block = ej._strongest_on_parallel_edges("in")
        assert all(t in ej._FEED_LINK_TYPES for t in link_tlp.FEED_LINK_TYPES)
        assert "coalesce(_lt_v, 'white')" in block, "a feed link without tlp counts as white"
        assert "[_la_v IN [_g IN group | _g.attribute_tlp] WHERE _la_v IS NOT NULL]" in block
        assert neo4j_client._tlp_most_restrictive_clause("_t", "_e.tlp") in block


class TestAFailedLevelsReadFailsTheRun:
    def _run(self, monkeypatch, reader):
        import run_misp_to_neo4j

        monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
        monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
        monkeypatch.setattr(run_misp_to_neo4j.time, "sleep", lambda *_a, **_k: None)
        monkeypatch.setattr(run_misp_to_neo4j, "record_collection_success", lambda *_a, **_k: None)
        monkeypatch.setattr(run_misp_to_neo4j, "record_collection_failure", lambda *_a, **_k: None)
        run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False
        neo4j = MagicMock()
        neo4j.read_link_levels.side_effect = reader
        sync = MISPToNeo4jSync(neo4j_client=neo4j)
        monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
        monkeypatch.setattr(sync, "connect", lambda: True)
        # One event with one attribute, so the run reaches its verdict (an empty window returns before writing).
        index = [{"id": "53", "info": "EdgeGuard-cisa_kev-2026-11-01", "attribute_count": "1"}]
        monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: [dict(e) for e in index])
        monkeypatch.setattr(
            sync,
            "fetch_event_details",
            lambda event_id: {"id": event_id, "info": "x", "Attribute": [{"value": "CVE-2026-00001"}]},
        )
        monkeypatch.setattr(
            sync, "parse_attribute", lambda attr, event: ({"type": "vulnerability", "cve_id": attr["value"]}, [])
        )
        monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: (len(items), 0, []))
        try:
            return sync, sync.run(incremental=False)
        finally:
            run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False

    def test_a_failed_read_fails_the_run(self, monkeypatch, caplog):
        def fail():
            raise RuntimeError("down")

        sync, ok = self._run(monkeypatch, fail)
        assert ok is False and sync.stats["link_tlp_errors"] == 1
        assert "[LINK-TLP-FAILED] stage=levels RuntimeError" in caplog.text
        assert "feed-link level step(s) failed" in (sync._last_sync_failure_reason or "")

    def test_a_good_read_reaches_the_run(self, monkeypatch):
        levels = link_tlp.LinkLevels({"alienvault_otx:a": "amber"}, {}, ())
        sync, ok = self._run(monkeypatch, lambda: levels)
        assert ok is True and sync._link_levels is levels and sync.stats["link_tlp_errors"] == 0
