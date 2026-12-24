"""The facts of ``SOURCED_FROM`` on the sync side (2026-12-19, build spec S1b: 0.2.3, S1-4, S1-13).

An attribute's tag rows (the actor technique tag, the malware actor tag, the indicator malware and sector tags,
``cve_tag`` and the CVE sector tag) become facts (``link_facts`` entries) on its node's edge to its feed, keyed by the
attribute; the link rows stay. The tool sector tag row is not built and is counted. A curated package attribute's
claims become facts on its subject's curated claim edges, at the strictest ``tlp:`` level of the attribute and its
event; a claim under an unregistered source writes no fact and is counted. Every curated event is re-read in full in
every run, after the feed events. Neo4j is not needed here: the writes are checked live in
``tests/test_link_facts_neo4j.py``.
"""

from __future__ import annotations

import json
import logging
import math
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import link_records  # noqa: E402
import neo4j_client as nc  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from source_registry import curated_source_ids  # noqa: E402

U1 = "44444444-4444-4444-8444-000000000001"
U2 = "44444444-4444-4444-8444-000000000002"
CURATED = curated_source_ids()[0]
CURATED_2 = curated_source_ids()[1]


def _tag_of(source_id: str) -> str:
    return next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == source_id)


@pytest.fixture
def sync():
    s = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    s.stats = {}
    return s


def _event(event_id="90", tags=()):
    return {"id": str(event_id), "info": "EdgeGuard-test-2026-12-19", "Tag": [{"name": t} for t in tags]}


def _attr(uuid, attr_type, value, tags=(), comment=""):
    return {
        "type": attr_type,
        "value": value,
        "uuid": uuid,
        "id": "7001",
        "category": "Other",
        "comment": comment,
        "Tag": [{"name": t} for t in tags],
    }


def _facts(item):
    return sorted(item.get("facts") or [], key=lambda f: (f["t"], f["k"]))


# ------------------------------------------------------------------------------------------ the entry encoding
class TestFactEntry:
    BASE = {
        "a": U1,
        "t": "INDICATES",
        "to": "Malware",
        "k": "family-one",
        "q": "F",
        "f": "misp",
        "l": "Amber",
        "e": "9",
    }

    def test_the_required_keys_and_the_optional_ones(self):
        obj = json.loads(link_records.fact_entry(dict(self.BASE, r=["b", "a", "a"], m="x", c=0.5, ci=["T2", "T1"])))
        assert obj == dict(self.BASE, l="amber", r=["a", "b"], m="x", c=0.5, ci=["T1", "T2"])
        bare = json.loads(link_records.fact_entry(dict(self.BASE, m="", c=None, ci=[])))
        assert set(bare) == {"a", "t", "to", "k", "q", "f", "r", "l", "e"} and bare["r"] == []

    def test_the_entry_starts_with_its_attribute_prefix(self):
        entry = link_records.fact_entry(self.BASE)
        assert (
            entry.startswith(link_records.fact_prefix(U1))
            and link_records.entry_defects(entry, "link_facts")[0] == set()
        )

    @pytest.mark.parametrize(
        "bad",
        [
            {"a": "not-a-key"},
            {"a": "4444444A-4444-4444-8444-000000000001"},
            {"t": ""},
            {"to": None},
            {"k": 7},
            {"q": "X"},
            {"f": ""},
            {"l": ""},
            {"e": 9},
            {"c": math.nan},
            {"c": math.inf},
        ],
    )
    def test_a_fact_that_breaks_a_rule_raises(self, bad):
        with pytest.raises(ValueError):
            link_records.fact_entry(dict(self.BASE, **bad))

    def test_a_bool_is_no_confidence(self):
        assert "c" not in json.loads(link_records.fact_entry(dict(self.BASE, c=True)))


class TestFactInputs:
    def test_one_fact_per_identity_and_a_prefix_for_every_attribute(self):
        f1 = dict(TestFactEntry.BASE, a=U1, m="first")
        f1b = dict(TestFactEntry.BASE, a=U1, m="second")  # same identity: the first is kept
        f2 = dict(TestFactEntry.BASE, a=U2, k="family-two")
        other = dict(TestFactEntry.BASE, a="44444444-4444-4444-8444-000000000009")  # not a written attribute
        facts, prefixes = link_records.fact_inputs([f1, f1b, f2, other], [U2, U1, "bad"])
        assert [json.loads(x)["a"] for x in facts] == [U1, U2] and json.loads(facts[0])["m"] == "first"
        assert facts == sorted(facts)
        assert prefixes == [link_records.fact_prefix(U1), link_records.fact_prefix(U2)]

    def test_an_attribute_with_no_fact_still_sends_its_prefix(self):
        assert link_records.fact_inputs([], [U1]) == ([], [link_records.fact_prefix(U1)])
        assert link_records.fact_inputs([], []) == ([], [])

    def test_curated_claims_of_one_object_under_two_refs_are_two_facts(self):
        c1 = dict(TestFactEntry.BASE, q="C", f=CURATED, r=[f"{CURATED}:c1"])
        c2 = dict(TestFactEntry.BASE, q="C", f=CURATED, r=[f"{CURATED}:c2"])
        assert len(link_records.fact_inputs([c1, c2], [U1])[0]) == 2

    def test_the_writer_parameters_carry_the_facts(self):
        params = nc._record_params(
            {"records": [{"a": U1, "e": "9", "l": "white", "r": []}], "facts": [dict(TestFactEntry.BASE)]}
        )
        assert params["fact_prefixes"] == [link_records.fact_prefix(U1)]
        assert [json.loads(x)["k"] for x in params["facts"]] == ["family-one"]
        assert nc._record_params({}) == {"recs": [], "rec_prefixes": [], "facts": [], "fact_prefixes": []}


# ------------------------------------------------------------------------------------------ S1-4.1: tag facts
class TestTagFacts:
    def test_an_indicator_s_malware_sector_and_cve_tags_are_facts(self, sync):
        attr = _attr(
            U1,
            "domain",
            "facts.example",
            tags=[
                _tag_of("misp"),
                "tlp:green",
                'misp-galaxy:malware="Family One"',
                "sector:energy",
                "exploits:CVE-2026-0001",
            ],
        )
        item, rows = sync.parse_attribute(attr, _event("90", ["tlp:amber"]))
        facts = _facts(item)
        assert [(f["t"], f["to"], f["k"]) for f in facts] == [
            ("EXPLOITS", "Vulnerability", "CVE-2026-0001"),
            ("INDICATES", "Malware", "family one"),
            ("TARGETS", "Sector", "energy"),
        ]
        for fact in facts:
            # the attribute's record key, its F level (green tag, amber event: amber), its event and feed
            assert (fact["a"], fact["q"], fact["f"], fact["r"], fact["l"], fact["e"]) == (
                U1,
                "F",
                "misp",
                [],
                "amber",
                "90",
            )
            assert fact["l"] == item["records"][0]["l"]
        assert {f["t"]: f["m"] for f in facts} == {
            "EXPLOITS": "cve_tag",
            "INDICATES": "misp_attribute_tag",
            "TARGETS": "zone_classification",
        }
        # facts only: the link compiler writes the links (K6; since 2026-12-23 also K8 and K9, and the sectors')
        assert rows == []

    @pytest.mark.parametrize("tag, conf", [("confidence:high", 0.8), ("confidence:low", 0.7), (None, 0.7)])
    def test_a_cve_tag_s_fact_has_its_attribute_s_confidence_at_least_0_7(self, sync, tag, conf):
        tags = [_tag_of("misp"), "tlp:white", "exploits:CVE-2026-0001", *([tag] if tag else [])]
        item, _rows = sync.parse_attribute(_attr(U1, "domain", "example.test", tags=tags), _event())
        (fact,) = [f for f in _facts(item) if f["t"] == "EXPLOITS"]
        assert (fact["m"], fact["c"]) == ("cve_tag", conf)

    def test_an_actor_s_technique_tag_is_a_fact_with_its_cited_ids(self, sync, monkeypatch):
        revoked = MagicMock()
        revoked.technique_successor.side_effect = lambda t: "T1001" if t == "T1999" else None
        monkeypatch.setattr(rm, "load_revoked_ids", lambda: revoked)
        attr = _attr(
            U1,
            "threat-actor",
            "Example Group 7",
            tags=[_tag_of("misp"), "tlp:white", 'misp-galaxy:mitre-attack-pattern="X - T1999"'],
        )
        item, _rows = sync.parse_attribute(attr, _event())
        (fact,) = item["facts"]
        assert (fact["t"], fact["to"], fact["k"], fact["ci"], fact["l"]) == (
            "EMPLOYS_TECHNIQUE",
            "Technique",
            "T1001",
            ["T1999"],
            "white",
        )

    def test_a_malware_s_actor_tag_and_a_cve_s_sector_tag_are_facts(self, sync):
        malware, _ = sync.parse_attribute(
            _attr(
                U1, "malware-type", "family-two", tags=[_tag_of("misp"), "tlp:white", "threat-actor:Example Group 7"]
            ),
            _event(),
        )
        assert [(f["t"], f["to"], f["k"]) for f in malware["facts"]] == [
            ("ATTRIBUTED_TO", "ThreatActor", "example group 7")
        ]
        cve, _ = sync.parse_attribute(
            _attr(U2, "vulnerability", "CVE-2026-0002", tags=[_tag_of("nvd"), "tlp:white", "sector:healthcare"]),
            _event(),
        )
        # the row names the Vulnerability end; the fact sits on the edge of the node the item writes, the CVE
        assert [(f["a"], f["t"], f["to"], f["k"]) for f in cve["facts"]] == [(U2, "AFFECTS", "Sector", "healthcare")]

    def test_a_report_feed_tag_row_with_a_ref_is_an_r_fact(self, sync):
        pulse = "6759e5dfca3e1d4cf399f586"
        attr = _attr(
            U1,
            "domain",
            "pulse.example",
            tags=[_tag_of("alienvault_otx"), "tlp:white", 'misp-galaxy:malware="Family One"'],
            comment="OTX_META:" + json.dumps({"pulse_id": pulse}),
        )
        item, _rows = sync.parse_attribute(attr, _event())
        (fact,) = item["facts"]
        assert (fact["q"], fact["f"], fact["r"]) == ("R", "alienvault_otx", [f"alienvault_otx:{pulse}"])

    @pytest.mark.parametrize(
        "attr_type, tag, fact",
        [
            ("domain", 'misp-galaxy:malware="Cobalt Strike"', ("Malware", "cobalt strike")),
            ("domain", 'misp-galaxy:mitre-malware="Cobalt Strike - S0154"', ("Malware", "cobalt strike")),
            ("domain", "malware-type:Cobalt Strike", ("Malware", "cobalt strike")),
            ("domain", 'misp-galaxy:malware="Cafe\u0301 Bot"', ("Malware", "caf\u00e9 bot")),
            ("malware-type", 'misp-galaxy:threat-actor="Wizard Spider"', ("ThreatActor", "wizard spider")),
            ("malware-type", "threat-actor:Wizard Spider", ("ThreatActor", "wizard spider")),
            ("domain", "target-sector:Energy", ("Sector", "energy")),
            ("domain", "exploits:cve-2026-0001", ("Vulnerability", "CVE-2026-0001")),
            ("vulnerability", "sector:Healthcare", ("Sector", "healthcare")),
            ("threat-actor", 'misp-galaxy:mitre-attack-pattern="PowerShell - T1059.001"', ("Technique", "T1059.001")),
        ],
    )
    def test_a_fact_names_its_end_as_the_node_is_keyed(self, sync, attr_type, tag, fact):
        """2026-12-21: the end key ``k`` in the form the node writer gives the end node's key, whatever the case of the
        tag (the link compiler compares it with the node's name as it stands)."""
        value = "CVE-2026-0002" if attr_type == "vulnerability" else "tagged.example"
        item, _rows = sync.parse_attribute(_attr(U1, attr_type, value, tags=[_tag_of("misp"), tag]), _event())
        assert [(f["to"], f["k"]) for f in item["facts"]] == [fact]
        label, key = fact
        assert nc.canonicalize_merge_key(label, {"name": key}) == {"name": key}, "the key of the node"

    def test_an_attribute_without_a_tag_row_has_no_fact(self, sync):
        item, _rows = sync.parse_attribute(_attr(U1, "domain", "plain.example", tags=[_tag_of("misp")]), _event())
        assert item["facts"] == []

    def test_copies_of_one_feed_keep_their_own_facts(self, sync):
        event = _event()
        a = sync.parse_attribute(_attr(U1, "domain", "copy.example", tags=[_tag_of("misp"), "sector:energy"]), event)[0]
        b = sync.parse_attribute(
            _attr(
                U2, "domain", "copy.example", tags=[_tag_of("misp"), "tlp:amber", 'misp-galaxy:malware="Family One"']
            ),
            event,
        )[0]
        (kept,) = rm._dedupe_parsed_items([a, b])
        assert sorted((f["a"], f["t"], f["l"]) for f in kept["facts"]) == [
            (U1, "TARGETS", "white"),
            (U2, "INDICATES", "amber"),
        ]
        params = nc._record_params(kept)
        assert params["fact_prefixes"] == sorted([link_records.fact_prefix(U1), link_records.fact_prefix(U2)])
        assert len(params["facts"]) == 2

    def test_facts_stay_out_of_raw_data(self):
        item = {"indicator_type": "domain", "value": "x.example", "facts": [{"a": U1}]}
        assert "facts" in nc._INDICATOR_RAW_DATA_EXCLUDED and "facts" in item


# ------------------------------------------------------------------------------------------ S1-4.2: tool sector
class TestToolSectorTag:
    def test_the_row_is_not_built_and_is_counted_when_written(self, sync):
        attr = _attr(U1, "text", "S0002 - Tool Two", tags=[_tag_of("mitre_attck"), "tlp:white", "sector:energy"])
        item, rows = sync.parse_attribute(attr, _event())
        assert not any(r.get("from_type") == "Tool" for r in rows) and item.get("facts") == []
        assert rm.TOOL_SECTOR_DROPPED_KEY not in item, "kept in the record map, never on the item (raw_data)"
        sync._count_record_inputs([item])
        assert sync.stats["tool_sector_tag_rows_dropped"] == 1
        assert rm.TOOL_SECTOR_DROPPED_KEY not in link_records.record_entry(item["records"][0])

    def test_a_tool_without_a_sector_tag_counts_nothing(self, sync):
        item, _rows = sync.parse_attribute(
            _attr(U1, "text", "S0002 - Tool Two", tags=[_tag_of("mitre_attck")]), _event()
        )
        sync._count_record_inputs([item])
        assert sync.stats.get("tool_sector_tag_rows_dropped", 0) == 0


class TestUntrackedSectorTag:
    """A tag of a sector EdgeGuard has no node for (2026-12-23): the fact is stored, no link comes of it, it counts."""

    @pytest.mark.parametrize(
        "tag, counted",
        [("target-sector:Water", 1), ("sector:water", 1), ("target-sector:energy", 0), ("target-sector:global", 0)],
    )
    @pytest.mark.parametrize("kind, value", [("domain", "x.example"), ("vulnerability", "CVE-2026-0001")])
    def test_it_counts_when_the_item_is_written(self, sync, kind, value, tag, counted):
        item, _rows = sync.parse_attribute(_attr(U1, kind, value, tags=[_tag_of("misp"), "tlp:white", tag]), _event())
        assert [f["k"] for f in item["facts"]] == [tag.split(":")[1].lower()]
        assert sync.stats.get("sector_tags_untracked", 0) == 0, "a parse writes nothing"
        sync._count_record_inputs([item])
        assert sync.stats.get("sector_tags_untracked", 0) == counted


# ------------------------------------------------------------------------------------------ S1-4.3-4.5: curated
def _claims_comment(claims):
    return "CURATED_CLAIMS:" + json.dumps({"c": claims})


class TestCuratedClaimFacts:
    def _item(self, sync, claims, attr_tags=("tlp:white",), event_tags=()):
        attr = _attr(
            U1, "threat-actor", "Example Group 7", tags=[_tag_of(CURATED), *attr_tags], comment=_claims_comment(claims)
        )
        item, rows = sync.parse_attribute(attr, _event("178", [_tag_of(CURATED), *event_tags]))
        return item, rows

    def test_each_claim_is_a_c_fact_under_its_curated_source(self, sync):
        item, rows = self._item(
            sync,
            [
                {"p": "uses_technique", "o": "T1001", "id": "c1"},
                {"p": "uses_malware", "o": "family-one", "src": CURATED_2, "id": "g1"},
            ],
        )
        data = item["curated_facts"]
        assert data["subject"] == ["ThreatActor", "name", "example group 7"] and data["unregistered"] == 0
        assert sorted(
            (f["t"], f["to"], f["k"], f["q"], f["f"], tuple(f["r"]), f["e"]) for f in data["facts"]
        ) == sorted(
            [
                ("EMPLOYS_TECHNIQUE", "Technique", "T1001", "C", CURATED, (f"{CURATED}:c1",), "178"),
                ("USES_MALWARE", "Malware", "family-one", "C", CURATED_2, (f"{CURATED_2}:g1",), "178"),
            ]
        )
        assert "records" not in item and "facts" not in item, "a curated subject writes no node and no record"
        # 2026-12-23: a claim is a fact only; the link compiler writes its link
        assert [r for r in rows if r.get("kind") == "C"] == []

    def test_a_claim_s_object_is_named_as_its_node_is_keyed(self, sync):
        item, _rows = self._item(sync, [{"p": "uses_malware", "o": "Family One", "id": "c1"}])
        assert [f["k"] for f in item["curated_facts"]["facts"]] == ["family one"]

    def test_the_claim_level_is_the_strictest_tag_of_attribute_and_event(self, sync):
        # review finding 22: the first tag found (the attribute's white) used to be the level
        claims = [{"p": "uses_technique", "o": "T1001", "id": "c1"}, {"p": "uses_malware", "o": "m", "id": "c2"}]
        item, _rows = self._item(sync, claims, ("tlp:white",), ("tlp:amber",))
        assert [f["l"] for f in item["curated_facts"]["facts"]] == ["amber", "amber"]
        assert rm._curated_claims_tlp([{"name": "tlp:amber"}], {"Tag": [{"name": "tlp:green"}]}) == "amber"
        assert rm._curated_claims_tlp([], {"Tag": []}) == rm._extract_tlp_tag([])

    def test_a_claim_under_an_unregistered_source_writes_no_fact(self, sync, caplog):
        item, rows = self._item(
            sync,
            [
                {"p": "uses_malware", "o": "family-one", "src": "other_intel", "id": "o1"},
                {"p": "uses_technique", "o": "T1001"},
            ],
        )
        data = item["curated_facts"]
        assert data["unregistered"] == 1 and [f["k"] for f in data["facts"]] == ["T1001"]
        assert rows == [], "and no link row"
        sync.neo4j.merge_curated_claim_facts.return_value = {"claims_subject_missing": 0}
        with caplog.at_level(logging.DEBUG, logger="run_misp_to_neo4j"):
            sync._write_curated_claim_facts([item])
        assert sync.stats["curated_claims_unregistered_source"] == 1
        (line,) = [r for r in caplog.records if "[CURATED-FACTS]" in r.getMessage()]
        assert line.levelno == logging.WARNING and "other_intel" not in line.getMessage()
        assert "example group 7" not in caplog.text.lower(), "the subject's name is never logged"
        (call,) = sync.neo4j.merge_curated_claim_facts.call_args_list
        (row,) = call.args[0]
        assert row["a"] == U1 and row["subject"] == ["ThreatActor", "name", "example group 7"]

    def test_a_missing_subject_is_counted_at_info(self, sync, caplog):
        item, _rows = self._item(sync, [{"p": "uses_technique", "o": "T1001", "id": "c1"}])
        sync.neo4j.merge_curated_claim_facts.return_value = {
            "claims_subject_missing": 1,
            "attributes_subject_missing": 1,
        }
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._write_curated_claim_facts([item])
        assert sync.stats["curated_claims_subject_missing"] == 1
        (line,) = [r for r in caplog.records if "[CURATED-FACTS]" in r.getMessage()]
        assert line.levelno == logging.INFO

    def test_facts_that_were_not_written_are_counted_at_warning(self, sync, caplog):
        item, _rows = self._item(sync, [{"p": "uses_technique", "o": "T1001", "id": "c1"}])
        sync.neo4j.merge_curated_claim_facts.return_value = {"attributes_failed": 1}
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            for _ in range(2):
                assert sync.sync_to_neo4j([item]) == (0, 0, [])
        assert sync.stats["curated_facts_failed"] == 2, "the counts of the events of a run add up"
        lines = [r for r in caplog.records if "[CURATED-FACTS]" in r.getMessage()]
        assert [r.levelno for r in lines] == [logging.WARNING] * 2
        assert "example group 7" not in caplog.text.lower(), "the subject's name is never logged"

    def test_sync_to_neo4j_writes_the_curated_facts_and_merges_no_node(self, sync):
        item, _rows = self._item(sync, [{"p": "uses_technique", "o": "T1001", "id": "c1"}])
        sync.neo4j.merge_curated_claim_facts.return_value = {}
        assert sync.sync_to_neo4j([item]) == (0, 0, [])
        assert sync.neo4j.merge_curated_claim_facts.call_count == 1
        assert not sync.neo4j.merge_actor.called and not sync.neo4j.merge_node_with_source.called

    def test_an_attribute_of_a_curated_source_without_claims_writes_no_node(self, sync, caplog):
        # S1-4.6 guard: an attribute tagged with a curated source whose comment holds no claims is not a feed item;
        # its node write would list the curated source in n.source and put a record on a curated edge (0.2.1).
        plain = _attr(U2, "threat-actor", "Example Group 10", tags=[_tag_of(CURATED), "tlp:white"])
        item, _rows = sync.parse_attribute(plain, _event("178", [_tag_of(CURATED)]))
        assert item["curated"] is False and item["records"], "the parser still reads it as an item"
        feed, _rows = sync.parse_attribute(
            _attr(U1, "threat-actor", "Example Group 11", tags=[_tag_of("misp")]), _event("9")
        )
        sync.neo4j.merge_actor.return_value = True
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync.sync_to_neo4j([item, feed])
        (call,) = sync.neo4j.merge_actor.call_args_list
        assert call.args[0]["name"] == feed["name"], "only the feed item is written"
        assert sync.stats["curated_source_items_skipped"] == 1
        (line,) = [r for r in caplog.records if "without claims" in r.getMessage()]
        assert line.levelno == logging.WARNING and U2 in line.getMessage()
        assert "Example Group 10" not in caplog.text and "example group 10" not in caplog.text
        # alone, nothing is written at all
        sync.neo4j.reset_mock()
        assert sync.sync_to_neo4j([item]) == (0, 0, [])
        assert not sync.neo4j.merge_actor.called and sync.stats["curated_source_items_skipped"] == 2

    def test_two_package_attributes_of_one_subject_in_one_event_both_write_their_claims(self, sync):
        one, _ = self._item(sync, [{"p": "uses_technique", "o": "T1001", "id": "c1"}])
        attr = _attr(
            U2,
            "threat-actor",
            "Example Group 7",
            tags=[_tag_of(CURATED), "tlp:white"],
            comment=_claims_comment([{"p": "uses_technique", "o": "T1005"}]),
        )
        two, _ = sync.parse_attribute(attr, _event("178", [_tag_of(CURATED)]))
        (kept,) = rm._dedupe_parsed_items([one, two])
        sync.neo4j.merge_curated_claim_facts.return_value = {}
        sync.sync_to_neo4j([kept])
        (call,) = sync.neo4j.merge_curated_claim_facts.call_args_list
        assert [(row["a"], [f["k"] for f in row["facts"]]) for row in call.args[0]] == [
            (U1, ["T1001"]),
            (U2, ["T1005"]),
        ]
        assert rm.CURATED_COPIES_KEY not in kept, "the copies never reach a node write"

    def test_a_curated_copy_of_a_feed_item_writes_its_claims_and_the_feed_node(self, sync):
        feed, _ = sync.parse_attribute(
            _attr(U2, "threat-actor", "Example Group 7", tags=[_tag_of("misp"), "tlp:white"]), _event("178")
        )
        package, _ = self._item(sync, [{"p": "uses_technique", "o": "T1001", "id": "c1"}])
        (kept,) = rm._dedupe_parsed_items([feed, package])
        sync.neo4j.merge_curated_claim_facts.return_value = {}
        sync.neo4j.merge_actor.return_value = True
        sync.sync_to_neo4j([kept])
        (call,) = sync.neo4j.merge_curated_claim_facts.call_args_list
        assert [row["a"] for row in call.args[0]] == [U1]
        (node,) = sync.neo4j.merge_actor.call_args_list
        assert rm.CURATED_COPIES_KEY not in node.args[0], "never in the node write (raw_data)"

    def test_the_claim_logs_name_no_subject(self, caplog):
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            rm._curated_claim_rows(
                [{"p": "nope", "o": "x"}, {"p": "uses_technique", "o": "T1001", "src": "other_intel"}],
                "ThreatActor",
                {"name": "Marker Subject"},
                CURATED,
                "5",
            )
        assert caplog.records and "Marker Subject" not in caplog.text


# ------------------------------------------------------------------------------------------ S1-13: the counters
class TestFactCounters:
    def test_the_counters_are_in_the_stats_and_logged_as_counts(self, sync, caplog):
        for key in (
            "curated_claims_unregistered_source",
            "curated_claims_subject_missing",
            "tool_sector_tag_rows_dropped",
            "sector_tags_untracked",
            "curated_source_items_skipped",
            "curated_facts_failed",
            "curated_events_reread",
            "curated_reread_incomplete",
        ):
            assert rm.MISPToNeo4jSync(neo4j_client=MagicMock()).stats[key] == 0
        sync.neo4j = MagicMock()
        sync.neo4j.take_link_input_counts.return_value = {"link_inputs_large": 0}
        sync.stats.update(
            curated_claims_unregistered_source=2,
            curated_claims_subject_missing=3,
            tool_sector_tag_rows_dropped=4,
            sector_tags_untracked=5,
        )
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._log_record_inputs()
        (rec,) = [r for r in caplog.records if "[LINK-FACTS]" in r.getMessage()]
        assert rec.levelno == logging.WARNING and rec.getMessage().endswith(
            ": 2; curated claims whose subject is not in the graph: 3; tool sector tag rows not stored: 4; curated "
            "source attributes without claims (no node): 0; tags of a sector without a node (no link): 5"
        )
        caplog.clear()
        sync.stats.update(curated_claims_unregistered_source=0)
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._log_record_inputs()
        (rec,) = [r for r in caplog.records if "[LINK-FACTS]" in r.getMessage()]
        assert rec.levelno == logging.INFO


# ------------------------------------------------------------------------------------------ S1-4.7: the re-read
def _run_sync(monkeypatch, window_events, all_events):
    monkeypatch.setenv("EDGEGUARD_SYNC_MIN_EVENTS", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "_run_report_phase", lambda *_a, **_k: None)
    monkeypatch.setattr(sync, "_settle_link_tlp", lambda *_a, **_k: None)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    calls = []

    def fetch(since=None, sector=None):
        calls.append(since)
        return list(window_events) if since is not None else list(all_events)

    processed = []

    def process(event_id, info, attribute_count=0):
        processed.append((event_id, sync._attr_since))
        sync.stats["events_processed"] += 1
        return 0, 0, 0

    monkeypatch.setattr(sync, "fetch_edgeguard_events", fetch)
    monkeypatch.setattr(sync, "_process_single_event", process)
    return sync, calls, processed


def _row(event_id, tags=("EdgeGuard",)):
    return {"id": str(event_id), "info": f"row-{event_id}", "Tag": [{"name": t} for t in tags], "attribute_count": 1}


class TestCuratedReread:
    def test_a_windowed_run_re_reads_every_curated_event_in_full_after_the_feed_events(self, monkeypatch):
        curated_in, curated_out = _row(5, ["EdgeGuard", _tag_of(CURATED)]), _row(6, ["EdgeGuard", _tag_of(CURATED_2)])
        feed, old_feed = _row(1), _row(2)
        sync, calls, processed = _run_sync(monkeypatch, [curated_in, feed], [old_feed, curated_in, curated_out, feed])
        since = datetime.now(timezone.utc) - timedelta(days=2)
        assert sync.run(incremental=True, since=since) is True
        assert calls == [since, None]
        assert [e for e, _ in processed] == ["1", "5", "6"], "the old feed event is not read; curated events last"
        assert dict(processed) == {"1": since, "5": None, "6": None}, "curated events are read without the filter"
        assert sync._attr_since == since
        assert sync.stats["events_index_total"] == 3 and sync.stats["curated_events_reread"] == 1
        assert sync.stats["events_processed"] == 3

    def test_a_full_run_lists_once(self, monkeypatch):
        rows = [_row(1), _row(5, ["EdgeGuard", _tag_of(CURATED)])]
        sync, calls, processed = _run_sync(monkeypatch, [], rows)
        assert sync.run(incremental=False) is True
        assert calls == [None] and [e for e, _ in processed] == ["1", "5"]

    def test_a_truncated_re_read_listing_does_not_fail_the_windowed_run(self, monkeypatch, caplog):
        sync, calls, processed = _run_sync(monkeypatch, [_row(1)], [_row(1), _row(7, ["EdgeGuard", _tag_of(CURATED)])])
        listing = sync.fetch_edgeguard_events

        def truncated(since=None, sector=None):
            if since is None:
                sync.stats["events_index_truncated"] = True
            return listing(since=since, sector=sector)

        monkeypatch.setattr(sync, "fetch_edgeguard_events", truncated)
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            assert sync.run(incremental=True) is True
        assert sync.stats["events_index_truncated"] is False and sync.stats["curated_reread_incomplete"] == 1
        assert [e for e, _ in processed] == ["1", "7"], "the curated events it did list are read"
        assert any("[CURATED-REREAD]" in r.getMessage() and "truncated" in r.getMessage() for r in caplog.records)

    def test_a_failed_re_read_listing_does_not_fail_the_windowed_run(self, monkeypatch, caplog):
        sync, calls, processed = _run_sync(monkeypatch, [_row(1)], [])
        listing = sync.fetch_edgeguard_events

        def failing(since=None, sector=None):
            if since is None:
                raise rm._MispFallbackHardError("listing failed")
            return listing(since=since, sector=sector)

        monkeypatch.setattr(sync, "fetch_edgeguard_events", failing)
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            assert sync.run(incremental=True) is True
        assert sync.stats["curated_reread_incomplete"] == 1 and [e for e, _ in processed] == ["1"]
        assert any("_MispFallbackHardError" in r.getMessage() for r in caplog.records)

    def test_a_truncated_window_still_fails_the_run(self, monkeypatch):
        sync, calls, processed = _run_sync(monkeypatch, [_row(1)], [_row(1)])
        listing = sync.fetch_edgeguard_events

        def truncated_window(since=None, sector=None):
            if since is not None:
                sync.stats["events_index_truncated"] = True
            return listing(since=since, sector=sector)

        monkeypatch.setattr(sync, "fetch_edgeguard_events", truncated_window)
        assert sync.run(incremental=True) is False
        assert sync.stats["events_index_truncated"] is True and sync.stats["curated_reread_incomplete"] == 0

    def test_the_re_read_logs_counts_and_event_ids_only(self, monkeypatch, caplog):
        sync, _calls, _processed = _run_sync(
            monkeypatch, [_row(1)], [_row(1), _row(7, ["EdgeGuard", _tag_of(CURATED)])]
        )
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            assert sync.run(incremental=True) is True
        (line,) = [r.getMessage() for r in caplog.records if "[CURATED-REREAD]" in r.getMessage()]
        assert "1 curated package event(s)" in line and "(7)" in line and "row-7" not in line
