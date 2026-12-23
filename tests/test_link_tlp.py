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
from datetime import datetime, timezone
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
import link_records  # noqa: E402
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

    def test_the_module_imports_only_report_records_and_source_registry(self):
        # L1-1: standard library only, plus the two modules that hold the rank table and the curated sources; both
        # import the standard library only at module level (the acceptance script imports link_tlp).
        import ast

        def top_imports(name):
            tree = ast.parse((TESTS.parent / "src" / f"{name}.py").read_text(encoding="utf-8"))
            found = set()
            for node in tree.body:
                if isinstance(node, ast.Import):
                    found |= {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    found.add(node.module.split(".")[0])
            return found - set(sys.stdlib_module_names) - {"__future__"}

        # 2026-12-19 (S2c): link_records (the entry form of follow-up b) joins them; it imports report_records only.
        assert top_imports("link_tlp") == {"report_records", "source_registry", "link_records"}
        assert top_imports("report_records") == set() and top_imports("source_registry") == set()
        assert top_imports("link_records") == {"report_records"}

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

    @pytest.mark.parametrize("node_level", [None, "white", "green", "amber", "amber+strict", "red"])
    def test_a_ref_an_unparsable_entry_forces_reads_red_whatever_its_node(self, node_level):
        """2026-12-19 (S2c, owner decision): the refs of an item edge that holds an entry not of the entry form
        (``forced``) read red, the strictest level, over any stored map level (none, white, green, amber, ...); a
        missing ref no such edge carries keeps amber (0.5.3). One read, always with the entry form."""
        forced = "alienvault_otx:f"

        def run(query, params):
            if query == link_tlp.FEEDS_WITH_NODES_QUERY:
                return [{"feed": "alienvault_otx", "nodes": 2}, {"feed": "cisa_ics", "nodes": 0}]
            if query == link_tlp.MISSING_REFS_QUERIES["alienvault_otx"]:
                assert params == link_records.ENTRY_PARAMS
                return [{"refs": ["alienvault_otx:gone"], "malformed": 1, "forced": [forced]}]
            if query == link_tlp.LEVELS_QUERY:
                return [] if node_level in (None, "white") else [{"record_ref": forced, "tlp": node_level}]
            raise AssertionError(query)

        levels = link_tlp.load_link_levels(run)
        assert levels.forced == (forced,)
        assert levels.missing == {"alienvault_otx": [forced, "alienvault_otx:gone"]}
        assert levels.as_param()[forced] == link_tlp.MALFORMED_REF_LEVEL == "red"
        assert levels.as_param()["alienvault_otx:gone"] == "amber"
        params = link_tlp.check_link_levels_params(levels, ["SOURCED_FROM"])
        assert forced in params["restricted_keys"] and params["rank"] == dict(link_tlp.TLP_RANK)

    def test_without_a_forced_ref_as_param_is_unchanged(self):
        levels = link_tlp.LinkLevels({"alienvault_otx:g": "green"}, {"alienvault_otx": ["alienvault_otx:m"]}, ())
        assert levels.forced == ()
        assert levels.as_param() == {"alienvault_otx:g": "green", "alienvault_otx:m": "amber"}
        assert levels.unforced_param() == {}

    @pytest.mark.parametrize(
        "node_level, found, unforced",
        [(None, True, "amber"), ("white", False, ""), ("green", False, "green"), ("red", False, "red")],
    )
    def test_unforced_param_gives_a_forced_ref_its_level_without_the_forcing(self, node_level, found, unforced):
        """2026-12-19 (S2c): a forced ref reads red (``as_param``); the O-C10 raise reads the record's other refs
        without the forcing (``unforced_param``): its node's level, amber for a ref found without a node, else ""."""
        ref = "alienvault_otx:f"
        stored = {} if node_level in (None, "white") else {ref: node_level}
        levels = link_tlp.LinkLevels(stored, {"alienvault_otx": [ref]}, (), (ref,), (ref,) if found else ())
        assert levels.as_param()[ref] == "red"
        assert levels.unforced_param() == {ref: unforced}

    def test_the_statements_project_refs_and_levels_only(self):
        for query in [link_tlp.LEVELS_QUERY, link_tlp.FEEDS_WITH_NODES_QUERY, link_tlp.CHANGED_QUERY]:
            assert "'" not in query
            for text_key in ("title", "description", "summary", "name"):
                assert f".{text_key}" not in query
        for query in link_tlp.MISSING_REFS_QUERIES.values():
            assert "NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory" in query

    def test_the_otx_missing_refs_include_those_the_technique_links_cite(self):
        # 2026-11-30 (L2): steps 5b and 6b cite the reports that state a pair, whose refs need not be on any
        # SOURCED_FROM edge; a deleted record that only such a link cites still counts as missing (amber).
        otx = link_tlp.MISSING_REFS_QUERIES["alienvault_otx"]
        assert "'" not in otx
        for rel, start in (("EMPLOYS_TECHNIQUE", "ThreatActor"), ("IMPLEMENTS_TECHNIQUE", "Malware")):
            assert f"MATCH (:{start})-[r:{rel}]->(:Technique) WHERE r.edgeguard_managed = true " in otx
        # 2026-12-19 (S2a, S2-7): two more parts per feed, the record entries' and the R facts' refs.
        assert otx.count(" UNION ") == 4 and otx.startswith("CALL () { MATCH (:Source")
        assert "[_mr_e IN CASE WHEN r.restricted_refs IS NULL THEN []" in otx
        assert 'WITH DISTINCT ref WHERE ref STARTS WITH "alienvault_otx:" ' in otx
        assert "NOT EXISTS { MATCH (:ThreatReport {record_ref: ref}) }" in otx
        cisa = link_tlp.MISSING_REFS_QUERIES["cisa_ics"]
        assert cisa.count(" UNION ") == 2 and "TECHNIQUE" not in cisa

    def test_the_missing_refs_come_from_every_input_on_the_feeds_edges(self):
        # 2026-12-19 (S2a, build spec S2-7, GAP-11): beside the edge's source_refs, the record entries' r and the R
        # facts' r, read from the item edges to the feed's Source (report nodes left out); F and C facts are not refs
        # of a record of the feed.
        for feed, query in link_tlp.MISSING_REFS_QUERIES.items():
            parts = query.split("CALL () { ", 1)[1].split(" } WITH DISTINCT ref", 1)[0].split(" UNION ")
            source = f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory'
            assert parts[0] == source + " UNWIND coalesce(sf.source_refs, []) AS ref RETURN ref"
            assert parts[1] == (
                source + " AND sf.record_tlps IS NOT NULL "
                f"UNWIND {link_records.cypher_entries_of_form('sf.record_tlps', '_mr_x', 'record_tlps')} AS _mr_t "
                "UNWIND apoc.convert.fromJsonMap(_mr_t).r AS ref RETURN ref"
            )
            assert parts[2] == (
                source + " AND sf.link_facts IS NOT NULL "
                f"UNWIND {link_records.cypher_entries_of_form('sf.link_facts', '_mr_x', 'link_facts')} AS _mr_f WITH "
                'apoc.convert.fromJsonMap(_mr_f) AS _mr_m WHERE _mr_m.q = "R" UNWIND _mr_m.r AS ref RETURN ref'
            )
            assert "'" not in query

    @staticmethod
    def _levels_map_statements():
        return [link_tlp.FEEDS_WITH_NODES_QUERY, link_tlp.LEVELS_QUERY, *link_tlp.MISSING_REFS_QUERIES.values()]

    @staticmethod
    def _link_types_read(query):
        types = link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES
        return sorted({t for t in types if re.search(rf"[:|]{t}\b", query)})

    def test_s2_t15_no_statement_of_the_levels_map_reads_a_feed_link_but_the_technique_part(self):
        # 2026-12-19 (S2a, S2-T15): the levels map reads its inputs only. The one exception, until slice S3 compiles
        # the technique kinds (S3-11), is the OTX part over the links of steps 5b and 6b (_link_cited_refs).
        technique = {kind[0] for kind in link_tlp.OTX_TECHNIQUE_KINDS.values()}
        technique_parts = {link_tlp._link_cited_refs(kind) for kind in link_tlp.OTX_TECHNIQUE_KINDS.values()}
        for query in self._levels_map_statements():
            rest = query
            for part in technique_parts:
                rest = rest.replace(part, "")
            assert self._link_types_read(rest) == [], query
            assert set(self._link_types_read(query)) <= technique
        assert self._link_types_read(link_tlp.MISSING_REFS_QUERIES["alienvault_otx"]) == sorted(technique)

    @pytest.mark.xfail(strict=True, reason="S3-11 removes the technique-link part of the levels map (build spec S2-7)")
    def test_s2_t15_no_statement_of_the_levels_map_reads_a_feed_link(self):
        for query in self._levels_map_statements():
            assert self._link_types_read(query) == [], query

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
        # 2026-11-30 (L2): on toString(...), which no index serves, so a pattern with bound ends expands from them
        assert 'toString(_sj_rp.record_ref) STARTS WITH "alienvault_otx:"' in match
        with pytest.raises(ValueError):
            link_tlp.stated_pair_match(("TARGETS", "Indicator", "Sector"), "i", "s")

    def test_replace_feeds_drops_the_feeds_r_part_only(self):
        # 2026-11-30 (L2): only the refs and the entries keyed by a ref of a replaced feed go; an entry keyed by the
        # feed alone (an F assertion without a ref, "amber|alienvault_otx") stays.
        split = rp.split_with("c", "r", "x", replace_feeds=["alienvault_otx"])
        assert 'NOT (_sw_x CONTAINS ":" AND split(_sw_x, ":")[0] IN ["alienvault_otx"])' in split
        assert rp.split_with("c", "r", "x") == rp.split_with("c", "r", "x", restricted_events_follow_entries=False)

    def test_restricted_events_follow_entries(self):
        # Without it a link left with no restricted entry moves its stored restricted events to the open list; with
        # it they go with the dropped entries.
        moved = rp.split_with("c", "r", "x")
        follow = rp.split_with("c", "r", "x", restricted_events_follow_entries=True)

        def none_restricted(split: str) -> str:
            case = split.split("AS _n_events")[0].split("CASE WHEN size(_n_sources) = 0 THEN [] ")[1]
            assert case.startswith("WHEN size(_n_entries) = 0 THEN ")
            return case.split(" ELSE ")[0]

        assert "_sw_ev_old + _sw_open_ev + _sw_rev_old + _sw_restricted_ev" in none_restricted(moved)
        assert "_sw_ev_old + _sw_open_ev + _sw_restricted_ev" in none_restricted(follow)
        assert "_sw_rev_old" not in none_restricted(follow)
        assert moved.split("AS _n_events")[1] == follow.split("AS _n_events")[1]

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
# The rows of the kinds the link compiler writes (2026-12-19, S2c, build spec S2-6): the sync's writer has no template
# for them.
_COMPILED_ROWS = [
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
        "rel_type": "IN_TACTIC",
        "from_type": "Technique",
        "from_key": {"mitre_id": "T1"},
        "to_type": "Tactic",
        "to_key": {"mitre_id": "TA0001"},
    },
    {
        "rel_type": "SUBTECHNIQUE_OF",
        "from_type": "Technique",
        "from_key": {"mitre_id": "T1.001"},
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
        assert len(captured) == 14, "8 feed statements (AFFECTS and EXPLOITS run twice) and 6 curated"
        for query, rows, levels in captured:
            assert levels == {"alienvault_otx:p": "amber"}
            assert "CALL (row, " in query, "each row's write runs in its own subquery"
            for prop in _WRITTEN:
                assert re.search(rf"\br\.{prop} = ", query), (prop, query[:120])
            assert all(row["kind"] in ("R", "F", "C") and row["tlp"] in KNOWN for row in rows)
            if "_curated" in query or "RETURN count(r) AS matched" in query:
                assert {row["kind"] for row in rows} == {"C"} and {row["tlp"] for row in rows} == {"amber"}

    def test_the_compiled_kinds_have_no_template(self):
        """2026-12-19 (S2c, build spec S2-6): a row of a kind the link compiler writes reaches no statement; it is
        counted as a type no group writes."""
        written, captured = _capture(_COMPILED_ROWS, link_levels={})
        assert captured == []
        assert len(_COMPILED_ROWS) == len(link_tlp.COMPILED_KINDS)
        assert written.unknown_type == len(_COMPILED_ROWS) and written.failed == 0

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
        rows = [dict(_SYNC_ROWS[4], source="threatfox", source_refs=["threatfox:1"])]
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
        # 2026-12-19 (S2c): the report rows are gone (the link compiler writes INDICATES); a zone row carries its
        # item's level and the event's tags.
        items[0]["zone"] = ["energy"]
        items[0]["tlp"] = "green"
        rels = sync._build_cross_item_relationships(items, event_tags=["tlp:white"])
        assert not [r for r in rels if r["rel_type"] in ("INDICATES", "ATTRIBUTED_TO")]
        (row,) = [r for r in rels if r["rel_type"] == "TARGETS"]
        assert (row["kind"], row["tlp"]) == ("F", "green"), "the item's level"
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


def _partner_attribute(value, tags, uuid="22222222-2222-4222-8222-000000000001", attr_type="domain"):
    """A partner's attribute (no ``source:`` tag, so its feed is ``misp``), with a sector tag."""
    return {
        "type": attr_type,
        "value": value,
        "uuid": uuid,
        "category": "Network activity",
        "Tag": [{"name": t} for t in tags + ["zone:healthcare"]],
    }


def _event(*tlp_tags, event_id="901"):
    return {"id": event_id, "info": "EdgeGuard-misp-2026-11-29", "Tag": [{"name": t} for t in tlp_tags]}


class TestTheItemFLevel:
    """Build spec 0.1, O-2, O-9: an F assertion's level is the most restrictive ``tlp:`` tag of its attribute and its
    event; the item carries it (``link_tlp.F_TLP_KEY``) for its ``SOURCED_FROM`` edge and its rows; the node's own
    ``tlp`` keeps its rule (the attribute's first ``tlp:`` tag)."""

    @pytest.mark.parametrize(
        "attr_tags, event_tags, node, f_level",
        [
            ([], ["tlp:amber"], "white", "amber"),  # the event's tag; the attribute has none
            (["tlp:white", "tlp:red"], [], "white", "red"),  # every tag of the attribute, not the first
            (["tlp:green"], ["tlp:white"], "green", "green"),
            (["tlp:white"], [], "white", "white"),
        ],
    )
    def test_a_partner_item_carries_the_most_restrictive_tag_of_its_attribute_and_event(
        self, attr_tags, event_tags, node, f_level
    ):
        item, _rows = _sync().parse_attribute(_partner_attribute("p.it.example", attr_tags), _event(*event_tags))
        assert item["tag"] == "misp" and item["tlp"] == node
        assert item[link_tlp.F_TLP_KEY] == f_level
        assert neo4j_client._sourced_tlp_param(item.get(link_tlp.F_TLP_KEY) or item.get("tlp")) == f_level

    def test_an_item_without_a_level_sets_none(self):
        item = {"type": "malware", "name": "emotet", "tag": "coreideas", "tlp": ""}
        out, _ = _sync()._with_provenance(item, [], [{"name": "tlp:amber"}], _event("tlp:red"))
        assert link_tlp.F_TLP_KEY not in out

    def test_copies_of_one_value_in_one_event_fold_their_f_level(self):
        from run_misp_to_neo4j import _dedupe_parsed_items

        sync = _sync()
        event = _event()
        white, _ = sync.parse_attribute(_partner_attribute("dup.it.example", ["tlp:white"]), event)
        amber, _ = sync.parse_attribute(
            _partner_attribute("dup.it.example", ["tlp:amber"], uuid="22222222-2222-4222-8222-000000000002"), event
        )
        (kept,) = _dedupe_parsed_items([white, amber])
        assert (kept["tlp"], kept[link_tlp.F_TLP_KEY]) == ("white", "amber"), "the node keeps its rule"
        # A copy of another source does not fold into this source's level.
        white, _ = sync.parse_attribute(_partner_attribute("dup.it.example", ["tlp:white"]), event)
        (kept,) = _dedupe_parsed_items([white, dict(amber, tag="threatfox")])
        assert kept[link_tlp.F_TLP_KEY] == "white"

    @pytest.mark.parametrize(
        "attr_tags, event_tags, level",
        [([], ["tlp:amber"], "amber"), (["tlp:white", "tlp:red"], [], "red"), (["tlp:white"], [], "white")],
    )
    def test_the_cross_item_sector_rows_take_the_f_level(self, attr_tags, event_tags, level):
        sync = _sync()
        event = _event(*event_tags)
        item, _ = sync.parse_attribute(_partner_attribute("z.it.example", attr_tags), event)
        rows = sync._build_cross_item_relationships([item], event_tags=[t["name"] for t in event["Tag"]])
        targets = [r for r in rows if r["rel_type"] == "TARGETS"]
        assert targets and all((r["kind"], r["tlp"], r["source"]) == ("F", level, "misp") for r in targets)

    def test_raw_data_never_holds_the_f_level(self):
        assert link_tlp.F_TLP_KEY in neo4j_client._INDICATOR_RAW_DATA_EXCLUDED
        row = neo4j_client._prepare_cve_write(
            {"cve_id": "CVE-2024-0001", "tag": "nvd", "tlp": "white", link_tlp.F_TLP_KEY: "amber"}, "nvd"
        )
        assert row is not None and link_tlp.F_TLP_KEY not in row["edge"]["raw_data"]
        assert row["edge"]["tlp"] == "amber"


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
    def _run(self, monkeypatch, reader, since=None):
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
            return sync, sync.run(incremental=False, since=since)
        finally:
            run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False

    def test_a_failed_read_fails_the_run(self, monkeypatch, caplog):
        def fail():
            raise RuntimeError("down")

        sync, ok = self._run(monkeypatch, fail)
        # The read at the start of the run and the settler's read after the report phase both fail; 2026-12-19
        # (S2c): the compiled kinds' touched read then fails too (the same client gave no run start), closing nothing.
        assert ok is False and sync.stats["link_tlp_errors"] == 3
        assert caplog.text.count("[LINK-TLP-FAILED] stage=levels RuntimeError") == 2
        assert caplog.text.count("[LINK-TLP-FAILED] stage=touched ValueError") == 1
        assert "feed-link level step(s) failed" in (sync._last_sync_failure_reason or "")

    def test_a_good_read_reaches_the_run(self, monkeypatch):
        levels = link_tlp.LinkLevels({"alienvault_otx:a": "amber"}, {}, ())
        sync, ok = self._run(monkeypatch, lambda: levels)
        assert ok is True and sync._link_levels is levels and sync.stats["link_tlp_errors"] == 0


# --------------------------------------------------------------------------- L1-6: the settler's statements
_SETTLED_TYPES = link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES


class TestSettlerStatements:
    @pytest.mark.parametrize("rel_type", _SETTLED_TYPES)
    def test_every_type_reads_and_writes_by_element_id(self, rel_type):
        read = rp.settle_visit_query(rel_type)
        write = rp.settle_write_statement(rel_type)
        assert "'" not in read and "'" not in write
        assert read.startswith(f"MATCH (s)-[r:{rel_type}]->(t) WHERE {rp.settle_visit_predicate('r')} ")
        # The type in the pattern gives the planner the seek by element id (tests/test_link_tlp_settler_neo4j.py).
        assert write.startswith(f"MATCH (s)-[r:{rel_type}]->(t) WHERE elementId(r) = _id ")
        assert "RETURN collect(elementId(r)) AS ids" in read
        for column in ("refs_restricted", "refs_opened", "unjoined"):
            assert f"AS {column}" in read
        # Only the R refs of a feed that has report nodes are re-levelled; F and C entries stay as they are.
        assert write.count("IN $settle_feeds") >= 2 and "$link_levels" in write
        assert "r.attribute_tlp =" not in write and "r.claim_tlps =" not in write
        assert "r.match_type" not in write and "r.updated_at" not in write

    def test_one_periodic_iterate_per_type_in_batches_of_5000(self):
        # L1-6.3: one ``apoc.periodic.iterate`` per type, batch 5,000.
        assert rp.SETTLE_BATCH_SIZE == 5000

    def test_the_visit_reads_restricted_r_entries_and_the_visit_refs(self):
        predicate = rp.settle_visit_predicate("r")
        assert predicate.startswith("r.edgeguard_managed = true AND ((r.restricted_refs IS NOT NULL AND size(")
        assert "(size($visit_refs) > 0 AND any(_sv_x IN" in predicate and "WHERE _sv_x IN $visit_refs" in predicate

    @pytest.mark.parametrize("rel_type", _SETTLED_TYPES)
    def test_a_kept_entry_joins_the_closed_ones_at_its_stored_level(self, rel_type):
        """2026-12-22: the read names the refs that would open; the write keeps the entries of ``$kept_refs``, one
        per key at the strictest level (``_dedupe_entries``)."""
        read, write = rp.settle_visit_query(rel_type), rp.settle_write_statement(rel_type)
        assert read.endswith("AS opening") and "$kept_refs" not in read
        entry = f'{rp.entry_level("_st_e")} + "|" + {rp.entry_key("_st_e")}'
        assert f"[_st_e IN _st_re WHERE {rp.entry_key('_st_e')} IN $kept_refs | {entry}] AS _st_closed" in write

    @staticmethod
    def _settle(reads, answer):
        """``settle_link_tlp`` over a client whose reads *answer* gives; the writes' parameters per link type."""
        writes = {}

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return None

            def run(self, _query, params, timeout=None):
                writes[params["inner"].split("[r:")[1].split("]")[0]] = params["params"]
                return MagicMock(single=lambda: {"batches": 1, "total": 1, "failedBatches": 0})

        client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
        client.driver = MagicMock(session=lambda **_kw: Session())

        def strict(query, params=None, **_kw):
            reads.append((query, params))
            return answer(query, params)

        client._strict_rows = strict
        levels = link_tlp.LinkLevels({"alienvault_otx:amber": "amber"}, {}, ())
        return client.settle_link_tlp(levels, []), writes

    def test_no_entry_to_open_costs_no_extra_read(self):
        reads = []
        result, writes = self._settle(reads, lambda _q, _p: [{"ids": ["r1"], "refs_opened": 0, "opening": []}])
        assert result.failed == [] and len(reads) == len(_SETTLED_TYPES) == len(writes)
        assert all(p["kept_refs"] == [] for p in writes.values())
        assert all(p["link_levels"] == {"alienvault_otx:amber": "amber"} for p in writes.values())

    def test_the_lookup_reads_each_feeds_own_report_label(self):
        queries = link_tlp.REPORT_NODE_REFS_QUERIES
        assert set(queries) == set(link_tlp.REPORT_FEEDS)
        assert "(n:ThreatReport {record_ref: ref})" in queries["alienvault_otx"]
        assert "(n:VulnerabilityAdvisory {record_ref: ref})" in queries["cisa_ics"]

    def test_a_ref_without_a_report_node_is_looked_up_once_and_kept(self):
        """Two types would open the same two refs: one lookup for the settle, and each type's counts are read again
        with the ref that has no report node in the map as amber; the other opens."""
        gone, white = "alienvault_otx:gone", "alienvault_otx:white"
        lookup = link_tlp.REPORT_NODE_REFS_QUERIES["alienvault_otx"]
        opening = {rp.settle_visit_query(t) for t in ("RUNS", "PART_OF_CAMPAIGN")}
        reads = []

        def answer(query, params):
            if query == lookup:
                return [{"ref": white}]
            kept = params["link_levels"].get(gone) == "amber"
            refs = [white] if kept else [gone, white]
            return [{"ids": ["r1"], "refs_opened": len(refs), "opening": refs}] if query in opening else [{"ids": []}]

        result, writes = self._settle(reads, answer)
        assert result.failed == [] and result.refs_opened == 2, "the white ref on each of the two links"
        assert [p for q, p in reads if q == lookup] == [{"refs": [gone, white]}]
        assert len(reads) == len(_SETTLED_TYPES) + 1 + 2
        assert set(writes) == {"RUNS", "PART_OF_CAMPAIGN"}
        for params in writes.values():
            assert params["kept_refs"] == [gone]
            assert params["link_levels"] == {"alienvault_otx:amber": "amber", gone: "amber"}

    def test_a_failed_lookup_fails_the_types_that_would_open_a_ref(self):
        def answer(query, _params):
            if query in link_tlp.REPORT_NODE_REFS_QUERIES.values():
                raise RuntimeError("down")
            opens = query == rp.settle_visit_query("RUNS")
            return [{"ids": ["r1"], "refs_opened": 1, "opening": ["alienvault_otx:gone"] if opens else []}]

        result, writes = self._settle([], answer)
        assert result.failed == [("RUNS", "RuntimeError")]
        assert set(writes) == set(_SETTLED_TYPES) - {"RUNS"}

    def test_a_campaign_link_level_only_tightens_and_a_feed_link_level_is_recomputed(self):
        for rel_type in link_tlp.CAMPAIGN_LINK_TYPES:
            write = rp.settle_write_statement(rel_type)
            assert "r.tlp = CASE WHEN _st_tlp IS NULL THEN r.tlp WHEN r.tlp IS NULL THEN _st_tlp" in write
        for rel_type in link_tlp.FEED_LINK_TYPES:
            assert rp.settle_write_statement(rel_type).endswith("SET r.tlp = _st_tlp")

    def test_the_report_join_follows_the_end_labels_of_each_kind(self):
        write = rp.settle_write_statement("EMPLOYS_TECHNIQUE")
        assert "WHEN s:ThreatActor AND t:Technique THEN" in write
        assert "REPORTS_ACTOR" in write and "REPORTS_TECHNIQUE" in write
        read = rp.settle_visit_query("EMPLOYS_TECHNIQUE")
        assert "WHEN s:ThreatActor AND t:Technique THEN" in read and "sum(0) AS unjoined" not in read
        assert "sum(0) AS unjoined" in rp.settle_visit_query("TARGETS")
        assert "REPORTS_" not in rp.settle_write_statement("TARGETS")

    def test_the_settler_leaves_the_compiled_kinds_to_the_link_compiler(self):
        """2026-12-19 (S2c, build spec S2-8): L1's settler visits no link of ``link_tlp.COMPILED_KINDS``, pinned by
        the start and end labels; it keeps the other kinds of the same types (a campaign's ATTRIBUTED_TO)."""
        assert link_tlp.COMPILED_KINDS == (
            ("ATTRIBUTED_TO", "Malware", "ThreatActor"),
            ("INDICATES", "Indicator", "Malware"),
            ("INDICATES", "Indicator", "CVE"),
            ("IN_TACTIC", "Technique", "Tactic"),
            ("SUBTECHNIQUE_OF", "Technique", "Technique"),
            ("IMPLEMENTS_TECHNIQUE", "Tool", "Technique"),
        )
        for rel_type in ("INDICATES", "ATTRIBUTED_TO"):
            read = rp.settle_visit_query(rel_type)
            assert "AND NOT (" in read and rp.settle_skips_compiled(rel_type) in read
            write = rp.settle_write_statement(rel_type)
            assert "REPORTS_" not in write, "no compiled kind's report join is left in the write"
        assert "NOT ((s:Malware AND t:ThreatActor))" in rp.settle_visit_query("ATTRIBUTED_TO")
        assert "(s:Indicator AND t:Malware)" in rp.settle_skips_compiled("INDICATES")
        assert "(s:Indicator AND t:CVE)" in rp.settle_skips_compiled("INDICATES")
        assert rp.settle_skips_compiled("EMPLOYS_TECHNIQUE") == "true"

    @pytest.mark.parametrize("bad", ["", "INDICATES]->() DETACH DELETE r //", "1ABC", "A-B"])
    def test_a_type_must_be_a_plain_identifier(self, bad):
        with pytest.raises(ValueError):
            rp.settle_write_statement(bad)

    def test_the_stamp_and_the_change_statements(self):
        assert set(link_tlp.STAMP_QUERIES) == set(report_records.REPORT_LABELS.values())
        for label, statement in link_tlp.STAMP_QUERIES.items():
            assert statement.startswith(
                f"MATCH (n:{label}) WHERE n.record_ref IS NOT NULL AND n.edgeguard_managed = true"
            )
            assert "(n.link_tlp_settled IS NULL OR n.record_ref IN $changed)" in statement
            assert 'SET n.link_tlp_settled = coalesce(n.tlp, "")' in statement
        assert 'n.link_tlp_settled <> coalesce(n.tlp, "")' in link_tlp.CHANGED_QUERY
        for feed, statement in link_tlp.FEED_REFS_EXIST_QUERIES.items():
            assert f'source_id: "{feed}"' in statement and f'STARTS WITH "{feed}:"' in statement
        assert link_tlp.MAX_RESTRICTED_EVENT_IDS == rp.MAX_EVENT_IDS_PER_EDGE


class _Record(dict):
    """A neo4j record double: ``record["x"]`` and ``record.get("x")``."""


class _FakeSession:
    def __init__(self, script):
        self.script = script

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, params=None, timeout=None):
        return self.script(query, dict(params or {}))


class _FakeResult(list):
    def single(self):
        return self[0] if self else None


class TestSettlerClient:
    def _client(self, script):
        client = neo4j_client.Neo4jClient.__new__(neo4j_client.Neo4jClient)
        client.driver = MagicMock()
        client.driver.session.side_effect = lambda *a, **k: _FakeSession(script)
        return client

    def test_a_failed_type_is_listed_and_the_others_still_run(self):
        seen = []

        def script(query, params):
            if query.startswith("MATCH (s)-[r:"):
                rel_type = query.split("[r:", 1)[1].split("]", 1)[0]
                seen.append(("read", rel_type))
                if rel_type == "USES_TOOL":
                    raise RuntimeError("boom")
                ids = ["e1", "e2"] if rel_type in ("INDICATES", "TARGETS") else []
                return _FakeResult([_Record(ids=ids, refs_restricted=1, refs_opened=2, unjoined=3)])
            assert query.startswith("CALL apoc.periodic.iterate($outer, $inner")
            rel_type = params["inner"].split("[r:", 1)[1].split("]", 1)[0]
            seen.append(("write", rel_type))
            assert params["params"]["ids"] == ["e1", "e2"] and params["batch"] == rp.SETTLE_BATCH_SIZE
            assert params["params"]["settle_feeds"] == ["alienvault_otx"]
            failed = 1 if rel_type == "INDICATES" else 0
            return _FakeResult([_Record(failedBatches=failed, errorMessages={})])

        client = self._client(script)
        levels = link_tlp.LinkLevels(
            {"alienvault_otx:a": "amber"}, {"alienvault_otx": ["alienvault_otx:x"]}, ("cisa_ics",)
        )
        result = client.settle_link_tlp(levels, ["alienvault_otx:x", "alienvault_otx:a"])
        assert [t for kind, t in seen if kind == "read"] == list(_SETTLED_TYPES)
        assert [t for kind, t in seen if kind == "write"] == ["INDICATES", "TARGETS"]
        assert result.failed == [("INDICATES", "BatchFailed"), ("USES_TOOL", "RuntimeError")]
        # Only the type that succeeded counts its moves.
        assert (result.refs_restricted, result.refs_opened, result.unjoined) == (1, 2, 3)
        assert result.settled["INDICATES"] == 2 and result.settled["TARGETS"] == 2 and "USES_TOOL" not in result.settled

    def test_the_reads_raise_instead_of_reading_nothing(self):
        def script(query, params):
            raise RuntimeError("down")

        client = self._client(script)
        for call in (client.read_link_tlp_changed, lambda: client.report_feed_has_refs("cisa_ics")):
            with pytest.raises(RuntimeError):
                call()
        with pytest.raises(RuntimeError):
            client.stamp_link_tlp_settled(["alienvault_otx:a"])
        client.driver = None
        with pytest.raises(RuntimeError):
            client.read_link_tlp_changed()


class _SettlerDouble:
    """A Neo4j client double with the settler's methods; records the calls."""

    def __init__(self, levels, changed=(), has_refs=(), failed=(), raise_on=None):
        self.levels, self.changed, self.has_refs = levels, list(changed), set(has_refs)
        self.failed, self.raise_on = list(failed), raise_on
        self.calls = []

    def _maybe(self, name):
        self.calls.append(name)
        if self.raise_on == name:
            raise RuntimeError(name)

    def read_link_levels(self):
        self._maybe("levels")
        return self.levels

    def read_link_tlp_changed(self):
        self._maybe("changed")
        return list(self.changed)

    def report_feed_has_refs(self, feed):
        self._maybe("has_refs")
        return feed in self.has_refs

    def settle_link_tlp(self, levels, visit):
        self._maybe("settle")
        self.visit = visit
        return neo4j_client.LinkTlpSettleResult({"INDICATES": 4, "RUNS": 1}, 2, 1, 1, list(self.failed))

    def stamp_link_tlp_settled(self, changed):
        self._maybe("stamp")
        self.stamped = list(changed)
        return len(changed)


def _settler_sync(double):
    import run_misp_to_neo4j

    sync = MISPToNeo4jSync.__new__(MISPToNeo4jSync)
    sync.neo4j = double
    sync.stats = dict(run_misp_to_neo4j._report_phase_stats())
    return sync


class TestSettlerRun:
    LEVELS = link_tlp.LinkLevels(
        {"alienvault_otx:a": "amber"}, {"alienvault_otx": ["alienvault_otx:x"], "cisa_ics": []}, ()
    )

    def test_it_visits_the_changed_and_the_missing_refs_then_stamps(self, caplog):
        double = _SettlerDouble(self.LEVELS, changed=["alienvault_otx:a", "alienvault_otx:g"])
        sync = _settler_sync(double)
        with caplog.at_level("INFO"):
            sync._settle_link_tlp()
        assert double.calls == ["levels", "changed", "settle", "stamp"]
        assert double.visit == ["alienvault_otx:a", "alienvault_otx:g", "alienvault_otx:x"]
        assert double.stamped == ["alienvault_otx:a", "alienvault_otx:g"]
        stats = sync.stats
        assert stats["link_tlp_errors"] == 0
        assert stats["link_tlp_links_settled"]["INDICATES"] == 4 and stats["link_tlp_links_settled"]["USES_TOOL"] == 0
        assert (stats["link_tlp_refs_restricted"], stats["link_tlp_refs_opened"], stats["link_tlp_unjoined"]) == (
            2,
            1,
            1,
        )
        assert stats["link_tlp_missing_refs"] == {"alienvault_otx": 1, "cisa_ics": 0}
        assert (
            "[LINK-TLP] settled 5 link(s) over 0 kinds; 0 nodes visited; 2 ref(s) restricted; 1 opened; 1 missing ref(s) by feed "
            "(alienvault_otx 1, cisa_ics 0); 1 link(s) without a stating report (fail closed); "
            "0 report-feed row(s) without a ref (attribute level); touched read 0.00 s; settle "
        ) in caplog.text
        # 2026-12-19 (S2c): the line ends with the seconds of the touched read and of the whole settle.
        assert re.search(r"\[LINK-TLP\] settled .*; touched read \d+\.\d\d s; settle \d+\.\d\d s$", caplog.text, re.M)
        assert isinstance(stats["link_tlp_settle_seconds"], float) and stats["link_tlp_settle_seconds"] >= 0.0

    def test_a_failed_type_writes_no_stamp_and_fails_the_run_until_the_next_settle(self, caplog):
        # L1-T12
        double = _SettlerDouble(self.LEVELS, changed=["alienvault_otx:a"], failed=[("INDICATES", "BatchFailed")])
        sync = _settler_sync(double)
        sync._settle_link_tlp()
        assert "stamp" not in double.calls and sync.stats["link_tlp_errors"] == 1
        assert "[LINK-TLP-FAILED] stage=visit BatchFailed rel_type=INDICATES" in caplog.text
        # The next run reads the same unstamped nodes and settles everything.
        retry = _SettlerDouble(self.LEVELS, changed=["alienvault_otx:a"])
        sync = _settler_sync(retry)
        sync._settle_link_tlp()
        assert retry.calls[-1] == "stamp" and retry.stamped == ["alienvault_otx:a"]
        assert sync.stats["link_tlp_errors"] == 0

    @pytest.mark.parametrize(
        "raise_on, stage, calls",
        [
            # 2026-12-19 (S2c review): the three reads of step 1 are read apart (a failed one loses only its own
            # value), and the changed refs are read once more before they count as failed.
            ("levels", "levels", ["levels", "changed"]),
            ("changed", "levels", ["levels", "changed", "changed", "has_refs"]),
            ("has_refs", "levels", ["levels", "changed", "has_refs"]),
            ("settle", "visit", ["levels", "changed", "has_refs", "settle"]),
            ("stamp", "stamp", ["levels", "changed", "has_refs", "settle", "stamp"]),
        ],
    )
    def test_each_failed_stage_counts_one_error_and_names_its_type_only(self, caplog, raise_on, stage, calls):
        levels = self.LEVELS._replace(feeds_without_nodes=("cisa_ics",))
        double = _SettlerDouble(levels, changed=["alienvault_otx:a"], raise_on=raise_on)
        sync = _settler_sync(double)
        sync._settle_link_tlp()
        assert double.calls == calls and sync.stats["link_tlp_errors"] == 1
        assert f"[LINK-TLP-FAILED] stage={stage} RuntimeError" in caplog.text
        assert raise_on not in caplog.text.replace(f"stage={stage}", ""), "never the message"

    def test_a_feed_without_report_nodes_is_logged_only_when_it_has_refs(self, caplog):
        levels = link_tlp.LinkLevels({}, {"alienvault_otx": []}, ("cisa_ics",))
        sync = _settler_sync(_SettlerDouble(levels, has_refs=["cisa_ics"]))
        sync._settle_link_tlp()
        assert "[LINK-TLP-NO-REPORT-NODES] cisa_ics: its refs keep their write level" in caplog.text
        assert sync.stats["link_tlp_errors"] == 0, "an ERROR line, not a failed step"
        caplog.clear()
        sync = _settler_sync(_SettlerDouble(levels))
        sync._settle_link_tlp()
        assert "[LINK-TLP-NO-REPORT-NODES]" not in caplog.text

    def test_a_client_without_the_settler_is_skipped(self):
        sync = _settler_sync(MagicMock())
        sync._settle_link_tlp()
        assert sync.stats["link_tlp_errors"] == 0
        sync = _settler_sync(object())
        sync._settle_link_tlp()
        assert sync.stats["link_tlp_errors"] == 0


class TestTheSettlerRunsAfterTheReportPhase:
    # L1-6.7: full and incremental runs work the same way (a run with a cutoff reads the report phase in its
    # incremental mode and settles too).
    @pytest.mark.parametrize(
        "since, mode",
        [(None, "full"), (datetime(2026, 11, 28, tzinfo=timezone.utc), "incremental")],
        ids=["full", "incremental"],
    )
    def test_the_order_is_report_phase_settler_sector_labels(self, monkeypatch, since, mode):
        order = []
        monkeypatch.setattr(MISPToNeo4jSync, "_run_report_phase", lambda self, m: order.append(("report", m)))
        monkeypatch.setattr(MISPToNeo4jSync, "_settle_link_tlp", lambda self: order.append("settle"))
        levels = link_tlp.LinkLevels({}, {}, ())

        def reader():
            return levels

        import run_misp_to_neo4j

        original = run_misp_to_neo4j.MISPToNeo4jSync.__init__

        def init(self, *a, **k):
            original(self, *a, **k)
            self.neo4j.apply_sector_labels.side_effect = lambda *a, **k: order.append("sectors")

        monkeypatch.setattr(run_misp_to_neo4j.MISPToNeo4jSync, "__init__", init)
        _sync, ok = TestAFailedLevelsReadFailsTheRun()._run(monkeypatch, reader, since=since)
        assert ok is True and order == [("report", mode), "settle", "sectors"]


# --------------------------------------------------------------------------- L1-9: the export
class TestLinkTlpMetrics:
    def test_the_recorder_sets_every_value_and_the_docs_name_them(self):
        metrics_server = pytest.importorskip("metrics_server")
        from prometheus_client import REGISTRY

        def sample(name, **labels):
            return REGISTRY.get_sample_value(name, labels)

        k6, k7 = "INDICATES:Indicator->Malware", "INDICATES:Indicator->CVE"
        metrics_server.record_sync_link_tlp(
            {"INDICATES": 4, "RUNS": 0, k6: 8, k7: 9}, 2, 1, {"alienvault_otx": 3}, 5, 1, report_feed_rows_without_ref=7
        )
        settled = "edgeguard_sync_link_tlp_links_settled"
        assert sample(settled, rel_type="INDICATES", kind="") == 4, "the links the settler visited"
        # 2026-12-21: the links the settle compiled, by kind: the two kinds of a type are told apart.
        assert [sample(settled, rel_type="INDICATES", kind=k) for k in (k6, k7)] == [8, 9]
        assert sample("edgeguard_sync_link_rows_report_feed_without_ref") == 7
        assert sample("edgeguard_sync_link_tlp_refs", outcome="restricted") == 2
        assert sample("edgeguard_sync_link_tlp_refs", outcome="opened") == 1
        assert sample("edgeguard_sync_link_tlp_missing_refs", source="alienvault_otx") == 3
        assert sample("edgeguard_sync_link_tlp_unjoined_links") == 5
        assert sample("edgeguard_sync_link_tlp_errors") == 1
        metrics_server.record_sync_link_tlp({"INDICATES": 0}, 0, 0, {"alienvault_otx": 0}, 0, 0)
        assert sample(settled, rel_type="INDICATES", kind="") == 0, "reset each run"
        assert sample("edgeguard_sync_link_tlp_errors") == 0
        assert sample("edgeguard_sync_link_rows_report_feed_without_ref") == 0, "reset each run"
        setup = (TESTS.parent / "docs" / "PROMETHEUS_SETUP.md").read_text().split("\n## History", 1)[0]
        for metric in (
            "edgeguard_sync_link_tlp_links_settled",
            "edgeguard_sync_link_tlp_refs",
            "edgeguard_sync_link_tlp_missing_refs",
            "edgeguard_sync_link_tlp_unjoined_links",
            "edgeguard_sync_link_tlp_errors",
            "edgeguard_sync_link_rows_report_feed_without_ref",
        ):
            assert f"| `{metric}` |" in setup, metric

    def test_the_run_exports_the_counters(self, monkeypatch, caplog):
        import run_misp_to_neo4j

        seen = []
        monkeypatch.setattr(run_misp_to_neo4j, "_METRICS_AVAILABLE", True)
        monkeypatch.setattr(run_misp_to_neo4j, "record_sync_report_records", lambda *a, **k: None)
        monkeypatch.setattr(run_misp_to_neo4j, "record_sync_link_tlp", lambda *a, **k: seen.append((a, k)))
        sync = _settler_sync(_SettlerDouble(TestSettlerRun.LEVELS, changed=["alienvault_otx:a"]))
        # Report-feed rows without a ref of their feed, counted while the rows were built (``_link_row_level``).
        for _ in range(3):
            sync._link_row_level({"source": "alienvault_otx", "source_refs": []}, ["white"], None, [])
        with caplog.at_level("INFO"):
            sync._settle_link_tlp()
        assert "; 3 report-feed row(s) without a ref (attribute level)" in caplog.text
        sync._export_report_metrics()
        (settled, restricted, opened, missing, unjoined, errors), extra = seen[0]
        assert settled["INDICATES"] == 4 and (restricted, opened, unjoined, errors) == (2, 1, 1, 0)
        assert missing == {"alienvault_otx": 1, "cisa_ics": 0}
        assert extra == {"report_feed_rows_without_ref": 3}


# --------------------------------------------------------------------------- L1-10: checks 17z1, 17z2, 18a, 18b
def _vfb():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_l1", TESTS.parent / "scripts" / "verify_fresh_baseline.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _level_row(rel_type="INDICATES", **changes):
    row = {"type": rel_type, "scanned": 3}
    for prefix in ("z1", "z2", "a", "b"):
        row.update({f"{prefix}_judged": 2, f"{prefix}_defects": 0, f"{prefix}_examples": []})
    row.update(z2_restricted_refs_named=0, z2_refs_in_both_lists=0)
    for key in ("bad_entries", "level_mismatch", "duplicate_keys", "empty_lists", "events_without_refs",
                "too_many_events", "bad_claims", "duplicate_claims"):  # fmt: skip
        row[f"a_{key}"] = 0
    row.update(b_unclaimed=0, b_misplaced_claims=0, b_curated_sources_disagree=0)
    row.update(changes)
    return row


class TestLinkLevelChecks:
    LEVELS = link_tlp.LinkLevels(
        {"alienvault_otx:a": "amber", "alienvault_otx:g": "green"}, {"cisa_ics": ["cisa_ics:x"]}, ()
    )
    NAMES = ("feed_links_rest_on_an_open_record", "source_refs_name_open_records_only", "restricted_lists_well_formed",
             "curated_claim_levels")  # fmt: skip

    def test_pass(self):
        vfb = _vfb()
        out = vfb.link_level_verdicts(self.LEVELS, [_level_row(), _level_row("EMPLOYS_TECHNIQUE")])
        assert [out[n][0] for n in self.NAMES] == [True] * 4
        detail = out["source_refs_name_open_records_only"][1]
        # The amber record and the ref without a node are not open; the green record is.
        assert detail["records_not_open"] == 2 and detail["missing_refs"] == {"cisa_ics": 1}
        assert detail["judged_edges"] == 4 and detail["skipped_types"][0] == "SOURCED_FROM"

    @pytest.mark.parametrize(
        "prefix, name, counter",
        [
            ("z1", "feed_links_rest_on_an_open_record", None),
            ("z2", "source_refs_name_open_records_only", "z2_restricted_refs_named"),
            ("a", "restricted_lists_well_formed", "a_level_mismatch"),
            ("b", "curated_claim_levels", "b_unclaimed"),
        ],
    )
    def test_one_defect_fails_only_its_check(self, prefix, name, counter):
        vfb = _vfb()
        changes = {f"{prefix}_defects": 1, f"{prefix}_examples": ["u1 -> u2"]}
        if counter:
            changes[counter] = 1
        out = vfb.link_level_verdicts(self.LEVELS, [_level_row(**changes)])
        assert [out[n][0] for n in self.NAMES] == [n != name for n in self.NAMES]
        assert out[name][1]["defects"] == 1 and out[name][1]["examples"] == ["u1 -> u2"]
        if counter:
            assert out[name][1][counter[len(prefix) + 1 :]] == 1

    def test_not_exercised_and_a_missing_count(self):
        vfb = _vfb()
        empty = {f"{p}_judged": 0 for p in ("z1", "z2", "a", "b")}
        out = vfb.link_level_verdicts(self.LEVELS, [_level_row(**empty)])
        assert [out[n][0] for n in self.NAMES] == [None] * 4
        assert out["curated_claim_levels"][1]["note"].startswith("not exercised")
        out = vfb.link_level_verdicts(self.LEVELS, [])
        assert [out[n][0] for n in self.NAMES] == [None] * 4, "no link carries anything to judge"
        broken = _level_row()
        del broken["a_judged"]
        out = vfb.link_level_verdicts(self.LEVELS, [broken])
        assert out["restricted_lists_well_formed"][0] is False and out["curated_claim_levels"][0] is True

    def test_the_scan_projects_counts_and_link_ids_only(self):
        statement = link_tlp.CHECK_LINK_LEVELS_QUERY
        returned = statement[statement.index("RETURN type(r) AS type") :]
        assert re.search(r"[A-Za-z_]\.[A-Za-z_]", returned.replace("type(r)", "")) is None
        assert 'coalesce(r.src_uuid + " -> " + r.trg_uuid, elementId(r)) AS ex' in statement
        assert "'" not in statement and "'" not in link_tlp.CHECK_RESTRICTED_BREAKDOWN_QUERY

    def test_the_parameters(self):
        vfb = _vfb()
        params = link_tlp.check_link_levels_params(self.LEVELS, vfb.LINK_LEVEL_SKIPPED_TYPES)
        assert params["restricted_keys"] == ["alienvault_otx:a", "cisa_ics:x"]
        assert params["settle_feeds"] == ["alienvault_otx", "cisa_ics"]
        assert params["link_types"] == list(_SETTLED_TYPES)
        assert params["campaign_types"] == ["RUNS", "PART_OF_CAMPAIGN"]
        assert "NOT type(r) IN $campaign_types AND" in link_tlp.CHECK_LINK_LEVELS_QUERY, "18b judges feed links only"
        assert params["restricted_levels"] == ["amber", "amber+strict", "red"]
        assert params["curated"] == list(campaign_evidence.CURATED_SOURCES)
        assert params["max_events"] == 200 and params["public"] == ["clear", "green", "white"]
        assert set(params["skip_types"]) == {"SOURCED_FROM", *vfb.rgc.REPORT_REL_TYPES}
        no_ics = link_tlp.LinkLevels({}, {"alienvault_otx": []}, ("cisa_ics",))
        assert link_tlp.check_link_levels_params(no_ics, ())["settle_feeds"] == ["alienvault_otx"]


# --------------------------------------------------------------------------- L1-11 and the L1 docs
def _main_text(path):
    """The current-state text of a document: everything before its History section."""
    return (TESTS.parent / path).read_text(encoding="utf-8").split("\n## History", 1)[0]


class TestTheDocsAndTheReviewRule:
    def test_the_review_rule_names_what_to_flag(self):
        # L1-11: the BUGBOT rule beside the gate's rule.
        text = _main_text(".cursor/BUGBOT.md")
        heading = "### Feed links keep open and restricted records apart"
        assert heading in text
        rule = text.split(heading, 1)[1].split("\n### ", 1)[0]
        for term in (
            "`sources`, `source_refs` or `misp_event_ids`",  # a non-open record's ref or event in the open lists
            "`split_prov_set` and `link_tlp_set`",  # a feed-link writer that does not use them
            "a second table of TLP ranks or of open levels",
            "a title, a description, a stated value or the name of a node whose `tlp` is not open",
        ):
            assert term in rule, term

    def test_the_docs_name_the_properties_the_logs_and_the_checks(self):
        # L1 docs: the relationship properties and the report node key (KNOWLEDGE_GRAPH, TECHNICAL_SPEC), the
        # settler's logs (RUNBOOK) and the checks (BASELINE_LAUNCH_CHECKLIST), in the current-state text.
        props = ("restricted_refs", "restricted_event_ids", "claim_tlps", "attribute_tlp", "link_tlp_settled")
        for path in ("docs/KNOWLEDGE_GRAPH.md", "docs/TECHNICAL_SPEC.md"):
            text = _main_text(path)
            for prop in props:
                assert prop in text, (path, prop)
        graph = _main_text("docs/KNOWLEDGE_GRAPH.md")
        assert "**Levels of a link.**" in graph
        # L1-8.5: the merge text names the level rule of a collapsed link.
        assert "A collapsed link built from records takes the least restrictive `r.tlp` of the group" in graph
        runbook = _main_text("docs/RUNBOOK.md")
        for line in ("[LINK-TLP] settled", "[LINK-TLP-FAILED] stage=", "[LINK-TLP-NO-REPORT-NODES]"):
            assert line in runbook, line
        checklist = _main_text("docs/BASELINE_LAUNCH_CHECKLIST.md")
        for name in _vfb().LINK_LEVEL_CHECKS + ("relationships_name_their_source", "provenance_lists_are_lists"):
            assert name in checklist, name

    def test_the_api_docs_state_which_links_carry_a_level(self):
        # The API gate's docs read a link's `tlp`: they state L1's level of a link (the least level of its assertions
        # on the links the sync writes, none of their own yet on the links the build derives) and the merge rule of a
        # collapsed link built from records, not a curated claim's level on the link.
        for path in ("docs/TECHNICAL_SPEC.md", "docs/RESILMESH_INTEROPERABILITY.md"):
            text = " ".join(_main_text(path).split())
            assert (
                "a link the sync writes from feed records or curated claims carries the least level of its assertions"
                in text.lower()
            ), path
            # 2026-11-30 (L2): the technique links of steps 5, 5b, 6 and 6b keep the split; 2026-12-23: so do the link
            # compiler's kinds, each named by its type; the remaining build steps not yet.
            assert "The remaining links the relationship build derives set no level of their own yet" in text, path
            (compiled,) = re.findall(r"So do the links of the link compiler's kinds \((.*?)\)\.", text)
            for rel_type, _start, _end in link_tlp.COMPILED_KINDS:
                assert f"`{rel_type}`" in compiled, (path, rel_type)
            assert "The technique links of build steps 5, 5b, 6 and 6b" in text, path
        interop = " ".join(_main_text("docs/RESILMESH_INTEROPERABILITY.md").split())
        assert (
            "takes the least restrictive `r.tlp` of the relationships it replaces when those are built from" in interop
        )
        for path in (
            ".cursor/BUGBOT.md",
            "docs/GRAPH_EXPLORER.md",
            "docs/DEMO.md",
            "docs/TECHNICAL_SPEC.md",
            "docs/RESILMESH_INTEROPERABILITY.md",
        ):
            text = " ".join(_main_text(path).split())
            for stale in (
                "carries its level on the link",
                "a link built from feed records carries the least level",
                "a collapsed relationship the most restrictive `r.tlp`",
            ):
                assert stale not in text, (path, stale)
