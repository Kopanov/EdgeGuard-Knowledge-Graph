"""The list-source facts the MISP -> Neo4j sync lifts from ``TF_META`` (2026-11-28, ``src/feed_facts.py``).

    MISP attribute (TF_META) -> MISPToNeo4jSync.parse_attribute (feed_facts.parse)
                             -> Neo4jClient.merge_indicators_batch (the row and the statement)

Checked without a database (the statements' effect on a real Neo4j: ``tests/test_feed_facts_neo4j.py``):

- the registry against the writer, both ways, and the names it gives (T7-1);
- the facts of real MISP attributes, one per case, captured read-only from the test instance's MISP
  (``tests/fixtures/list_source_tf_meta_attributes_2026_11_28.json``; over all 248,512 list-source attributes of
  that MISP the parser lifted every value), exact and with no value left out (T7-2);
- the order of the parser's steps and its strict types (T7-4);
- the batch statement of each source (T7-5), the ThreatFox record ids (T7-7), the CVE paths unchanged (T7-8), the
  edge's ``raw_data`` (T7-10), the same-source duplicate fold (T7-11), ``merge_indicator`` through the batch
  (T7-12), the empty rule lists (T7-13) and the accounting of values not lifted (T7-14).
"""

from __future__ import annotations

import ast
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import feed_facts as ff  # noqa: E402
import neo4j_client as nc  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _dedupe_parsed_items  # noqa: E402

FIXTURE = json.loads((TESTS / "fixtures" / "list_source_tf_meta_attributes_2026_11_28.json").read_text())
CASES: Dict[str, Dict[str, Any]] = FIXTURE["cases"]
PINNED = json.loads((TESTS / "fixtures" / "sourced_from_statements_6959f33.json").read_text())


@pytest.fixture
def sync() -> MISPToNeo4jSync:
    return MISPToNeo4jSync(neo4j_client=MagicMock())


@pytest.fixture
def batch(monkeypatch: pytest.MonkeyPatch):
    """``run(items, source_id) -> (statement, rows, result)``: ``merge_indicators_batch`` with the driver call
    replaced by a recorder of the statement and the rows it sends."""
    captured: List[Dict[str, Any]] = []

    def recorder(driver, query, *, label, source_id, batch_len, query_kwargs, **_kw):
        captured.append({"query": query, "rows": query_kwargs["batch"]})
        return True, batch_len

    monkeypatch.setattr(nc, "_execute_batch_with_retry", recorder)
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = object()

    def run(items: List[Dict[str, Any]], source_id: str):
        captured.clear()
        result = client.merge_indicators_batch(items, source_id=source_id)
        if not captured:
            return None, [], result
        return captured[0]["query"], captured[0]["rows"], result

    run.client = client  # type: ignore[attr-defined]
    run.captured = captured  # type: ignore[attr-defined]
    return run


def _parse(sync: MISPToNeo4jSync, case: str) -> Dict[str, Any]:
    item, _rels = sync.parse_attribute(dict(CASES[case]["attribute"]), dict(CASES[case]["event"]))
    assert item is not None
    return item


def _attr(source_tag: str, meta: Dict[str, Any], *, value: str = "203.0.113.7", attr_type: str = "ip-dst", **kw):
    return {
        "type": attr_type,
        "value": value,
        "uuid": kw.pop("uuid", "00000000-0000-4000-8000-000000000001"),
        "comment": "TF_META:" + json.dumps(meta),
        "Tag": [{"name": f"source:{source_tag}"}, {"name": "tlp:white"}, *kw.pop("tags", [])],
        **kw,
    }


_EVENT = {"id": "901", "info": "EdgeGuard-threatfox-2026-11-28", "date": "2026-11-28"}


# ------------------------------------------------------------------------------------------------- T7-1 registry
def _writer_tf_meta_keys() -> set:
    """Every key ``MISPWriter.create_attribute`` can write into ``TF_META``, read from its source: the keys of the
    dict literal assigned to ``tf_meta``, the optional and list-source key tuples, and ``as_of``."""
    import collectors.misp_writer as mw

    tree = ast.parse(Path(mw.__file__).read_text())
    literal: set = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "tf_meta" for t in node.targets):
            if isinstance(node.value, ast.Dict):
                literal |= {k.value for k in node.value.keys if isinstance(k, ast.Constant)}
    assert {"malware_malpedia", "reference", "tags", "ioc_id", "threat_type"} <= literal, "the default keys are found"
    tuples = (
        mw._TF_META_OPTIONAL_STRINGS
        + mw._TF_META_OPTIONAL_LISTS
        + mw._TF_META_SOURCE_STRINGS
        + mw._TF_META_SOURCE_INTS
        + mw._TF_META_SOURCE_LISTS
    )
    assert 'tf_meta["as_of"]' in Path(mw.__file__).read_text(), "the writer writes as_of"
    return literal | set(tuples) | {"as_of"}


def _misp_only_keys() -> set:
    return {key for keys in ff.MISP_ONLY_TF_META_KEYS.values() for key in keys}


class TestRegistry:
    def test_every_writer_key_is_in_a_group(self):
        """(a) A key the writer can emit that no group names would be ignored without a decision."""
        known = {f.key for f in ff.FEED_FACTS} | set(ff.EXISTING_ITEM_KEYS) | _misp_only_keys()
        assert _writer_tf_meta_keys() - known == set()

    def test_every_registry_key_is_a_writer_key(self):
        """(b) A registry key the writer never writes lifts nothing (``families``, not ``malware_families``)."""
        assert {f.key for f in ff.FEED_FACTS} - _writer_tf_meta_keys() == set()
        assert {k for k in ff.EXISTING_ITEM_KEYS} - _writer_tf_meta_keys() == set()
        assert _misp_only_keys() - _writer_tf_meta_keys() == set()

    def test_names_are_cypher_identifiers_and_sources_canonical(self):
        """(c)"""
        import source_registry

        for fact in ff.FEED_FACTS:
            assert nc._PROP_NAME_RE.match(fact.prop), fact.prop
            assert fact.kind in ff.KINDS and fact.place in (ff.PLACE_EDGE, ff.PLACE_NODE)
            assert fact.rule in (ff.RULE_SET_WHEN_PRESENT, ff.RULE_UNION_WHEN_PRESENT, ff.RULE_TIME_VARIANT)
            for source in fact.sources:
                found = source_registry.get_source(source)
                assert found is not None and found.canonical_id == source, source
        for source in ff.LIST_SOURCES + tuple(ff.MISP_ONLY_TF_META_KEYS):
            assert source_registry.get_source(source).canonical_id == source
        assert len({f.prop for f in ff.FEED_FACTS}) == len(ff.FEED_FACTS)
        assert len({f.key for f in ff.FEED_FACTS}) == len(ff.FEED_FACTS)

    def test_time_variant_keys_are_the_writers(self):
        """(d) ``as_of`` dates the group; ``last_online`` is a date itself and stays a node property."""
        import collectors.misp_writer as mw

        keys = {f.key for f in ff.FEED_FACTS if f.rule == ff.RULE_TIME_VARIANT} - {"as_of"}
        assert keys == set(mw._TF_META_TIME_VARIANT) - {"last_online"}

    def test_existing_item_keys_are_what_parse_attribute_reads(self):
        """``EXISTING_ITEM_KEYS`` are the ``TF_META`` keys ``parse_attribute`` copied into the item before the
        registry, read from its source."""
        import run_misp_to_neo4j

        text = Path(run_misp_to_neo4j.__file__).read_text()
        branch = text.split("            if tf_meta:\n", 1)[1].split("_facts = feed_facts_parse(", 1)[0]
        read = set(re.findall(r'tf_meta\.get\("(\w+)"', branch))
        for loop in re.findall(r"for _opt in \(([^)]*)\)", branch):
            read |= set(re.findall(r'"(\w+)"', loop))
        assert read == set(ff.EXISTING_ITEM_KEYS)

    def test_list_caps_match_the_single_item_array_cap(self):
        assert ff.MAX_LIST_ITEMS == nc._MAX_ARRAY_ITEMS
        for fact in ff.FEED_FACTS:
            if fact.kind in ff.LIST_KINDS:
                assert fact.max_items == ff.MAX_LIST_ITEMS, fact.prop


# --------------------------------------------------------------------------------------------- T7-2 real data
_TF_REF = "https://magnify.modat.io/hosts/192.255.149.226"
EXPECTED: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {
    "threatfox_merged_value": (
        {
            "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/win.sliver",
            "reference": _TF_REF,
            "feed_tags": ["drb-ra", "sliver", "modat", "Havoc"],
            "malware_family": "Sliver",
            "reporter": "abuse_ch",
            "threat_type": "botnet_cc",
            "confidence_level": 75,
            "ports": [443, 8887, 8888, 31337],
            "threat_types": ["botnet_cc"],
            "malware_families": ["Sliver", "Havoc"],
        },
        {},
    ),
    "urlhaus_comma_tags": (
        {
            "reference": "https://urlhaus.abuse.ch/url/4060926/",
            "feed_tags": ["32-bit", "arm", "elf", "Mozi"],
            "reporter": "geenensp",
            "threat_type": "malware_download",
            "url_status": "online",
            "values_as_of": "2026-11-08T15:18:25+00:00",
        },
        {},
    ),
    "feodo_multi_family": (
        {
            "reference": "https://feodotracker.abuse.ch/browse/host/195.159.28.230/",
            "malware_family": "Emotet",
            "threat_type": "botnet_cc",
            "c2_status": "offline",
            "ports": [4443, 8080],
            "malware_families": ["Emotet", "Dridex"],
            "values_as_of": "2026-11-08T15:17:28+00:00",
        },
        {},
    ),
    "ssl_blacklist_family": (
        {
            "reference": "https://sslbl.abuse.ch/ssl-certificates/sha1/2bd2f03a3b80945764e4f552162c5529447af270/",
            "threat_type": "botnet_cc",
            "listing_reason": "PureRAT C&C",
            "listing_family": "PureRAT",
        },
        {},
    ),
    "ssl_blacklist_malware_cc": (
        {
            "reference": "https://sslbl.abuse.ch/ssl-certificates/sha1/f27ee2327532465a3db66496a09ad92e8d47abdb/",
            "threat_type": "botnet_cc",
            "listing_reason": "Malware C&C",
        },
        {},
    ),
    "ssl_blacklist_reason_without_role": (
        {
            "reference": "https://sslbl.abuse.ch/ssl-certificates/sha1/3daea1141d907b74ee9ee0f3d310501f8294e124/",
            "listing_reason": "QuasarRAT",
        },
        {},
    ),
    "abuseipdb": (
        {"ip_country_code": "KR", "abuse_confidence_score": 100, "values_as_of": "2026-11-08T15:17:27+00:00"},
        {},
    ),
    "malwarebazaar_labelled": (
        {
            "reference": "https://bazaar.abuse.ch/sample/a0796de3b0f3b80b721a15e1b4cb523d617e53541f8a2ef00e95864c4300f710/",
            "malware_family": "GolstaStealer",
            "reporter": "abuse_ch",
            "file_type": "exe",
        },
        {"file_md5": "16ccc76a17cb2da3d715854e8729ff04", "file_sha1": "83739efa01c6234ca39b5913f9800a18abf44120"},
    ),
    "malwarebazaar_unlabelled": (
        {
            "reference": "https://bazaar.abuse.ch/sample/40eae1b929fa8a40b19339a3e4b9f5b877d3b75969296e83f2820c4e0bdc8a64/",
            "reporter": "abuse_ch",
            "file_type": "elf",
        },
        {"file_md5": "5983d83fa6edc5aaaab7ea785fd9f6b7", "file_sha1": "417f59c33b068d9a8574205bd75ab9b03835b946"},
    ),
    "virustotal_lookup": (
        {
            "file_type": "ZIP",
            "detection_malicious": 43,
            "detection_total": 64,
            "values_as_of": "2026-11-08T20:14:17+00:00",
        },
        {
            "file_md5": "b53f5d8baf6840fa3a5ea8e56d208ddf",
            "file_sha1": "701f2a5c8d8bdc28e51e11a12955197fbd652698",
            "threat_category": "trojan",
            "file_size": 134661,
        },
    ),
}


class TestRealAttributes:
    def test_every_case_is_checked(self):
        assert set(EXPECTED) == set(CASES)

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_parse_gives_the_exact_facts_and_drops_nothing(self, sync, case):
        item = _parse(sync, case)
        edge, node = EXPECTED[case]
        assert item.get("feed_facts") == edge
        assert item.get("file_facts", {}) == node
        if not node:
            assert "file_facts" not in item, "absent stays absent, never {}"
        assert not sync.__dict__.get("_feed_fact_pending"), "no value of a real attribute is left out"
        meta = json.loads(CASES[case]["attribute"]["comment"][len("TF_META:") :])
        source = item["tag"]
        result = ff.parse(meta, source)
        assert result.drops == []

    def test_threatfox_record_ids_reach_the_item(self, sync):
        item = _parse(sync, "threatfox_merged_value")
        assert item["ioc_ids"] == ["2016390", "2016853", "2017265", "2017266"]
        assert item["source_refs"] == [
            "threatfox:2017266",
            "threatfox:2016390",
            "threatfox:2016853",
            "threatfox:2017265",
        ], "the primary record first, then MISP's order"

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_the_row_carries_the_facts_and_raw_data_does_not(self, sync, batch, case):
        item = _parse(sync, case)
        _query, rows, result = batch([dict(item)], item["tag"])
        assert result == (1, 0)
        (row,) = rows
        edge, node = EXPECTED[case]
        assert row["feed_facts"] == edge and row["file_facts"] == (node or None)
        raw = json.loads(row["raw_data"])
        assert not {"feed_facts", "file_facts", "ioc_ids", "pulse_name"} & set(raw)

    def test_lure_names_stay_in_misp(self, sync, batch):
        """B42: MalwareBazaar's file name and VirusTotal's meaningful name are in MISP only."""
        for case, key in (("malwarebazaar_labelled", "file_name"), ("virustotal_lookup", "meaningful_name")):
            name = json.loads(CASES[case]["attribute"]["comment"][len("TF_META:") :])[key]
            item = _parse(sync, case)
            _q, rows, _r = batch([dict(item)], item["tag"])
            assert name not in json.dumps(rows[0], default=str)


# -------------------------------------------------------------------------------------- T7-4 order and types
_TF_DEFAULTS = {
    "malware_malpedia": "",
    "reference": "",
    "tags": [],
    "last_seen": "",
    "threat_type_desc": "",
    "malware_family": "",
    "reporter": "",
    "attributed_to": "",
    "threat_type": "",
    "ioc_id": "",
    "malware_alias": None,
}


class TestParserOrderAndTypes:
    def test_empty_always_written_keys_and_built_tags_count_nothing(self):
        for source in ff.LIST_SOURCES:
            assert ff.parse(_TF_DEFAULTS, source) == ff.ParsedFacts({}, {}, [], [])
        feodo = {**_TF_DEFAULTS, "tags": ["c2_status:offline", "port:443", "family:Emotet", "family:Dridex"]}
        mb = {**_TF_DEFAULTS, "tags": ["elf"]}
        assert ff.parse(feodo, "feodo_tracker").drops == [] and ff.parse(mb, "malwarebazaar").drops == []
        assert "feed_tags" not in ff.parse(feodo, "feodo_tracker").edge

    def test_registry_keys_that_are_item_keys_are_lifted_for_their_sources(self):
        assert ff.parse({"threat_type": "botnet_cc"}, "threatfox").edge == {"threat_type": "botnet_cc"}
        assert ff.parse({"url_status": "online"}, "urlhaus").edge == {"url_status": "online"}
        ignored = ff.parse({"threat_type": "botnet_cc", "reference": "https://x.example/"}, "abuseipdb")
        assert ignored == ff.ParsedFacts({}, {}, [], []), "an existing item key of another source: ignored, uncounted"

    def test_a_registry_key_from_another_source_is_counted(self):
        assert ff.parse({"listing_reason": "Vidar C&C"}, "threatfox").drops == [("listing_reason", "unexpected_source")]
        assert ff.parse({"ports": [443]}, "misp").drops == [("ports", "unexpected_source")]

    def test_a_key_in_no_group_is_ignored(self):
        assert ff.parse({"some_key_of_an_older_writer": "x"}, "threatfox") == ff.ParsedFacts({}, {}, [], [])

    def test_ports_are_typed_by_kind(self):
        result = ff.parse({"ports": ["443", True, 70000, 443.0, 443]}, "threatfox")
        assert result.edge == {"ports": [443]}
        assert result.drops == [("ports", "type")] * 4

    @pytest.mark.parametrize("level", ["90", 101, True, -1, 90.0])
    def test_confidence_level_must_be_an_int_from_0_to_100(self, level):
        assert ff.parse({"confidence_level": level}, "threatfox") == ff.ParsedFacts(
            {}, {}, [], [("confidence_level", "type")]
        )
        assert ff.parse({"confidence_level": 0}, "threatfox").edge == {"confidence_level": 0}

    @pytest.mark.parametrize("code", ["nl", "NLD", 31, "N1"])
    def test_country_code_must_be_two_upper_case_letters(self, code):
        assert ff.parse({"ip_country_code": code}, "abuseipdb").drops == [("ip_country_code", "type")]

    def test_list_entries_of_the_wrong_type_are_dropped_one_by_one(self):
        result = ff.parse({"families": [["x"], "Emotet"]}, "feodo_tracker")
        assert result.edge == {"malware_families": ["Emotet"]} and result.drops == [("malware_families", "type")]

    def test_list_forms_follow_the_source(self):
        assert ff.parse({"tags": "elf, mirai,,"}, "urlhaus").edge == {"feed_tags": ["elf", "mirai"]}
        assert ff.parse({"tags": ["elf"]}, "urlhaus").drops == [("feed_tags", "type")]
        assert ff.parse({"tags": "elf,mirai"}, "threatfox").drops == [("feed_tags", "type")]

    def test_over_cap_values_are_skipped_never_cut(self):
        long_ref = "https://example.org/" + "a" * 481
        assert len(long_ref) == 501
        assert ff.parse({"reference": long_ref}, "threatfox") == ff.ParsedFacts({}, {}, [], [("reference", "over_cap")])
        assert ff.parse({"reference": long_ref[:500]}, "threatfox").edge == {"reference": long_ref[:500]}
        assert ff.parse({"tags": ["x" * 65, "ok"]}, "threatfox").edge == {"feed_tags": ["ok"]}

    def test_a_list_over_its_cap_keeps_the_first_entries(self):
        result = ff.parse({"ioc_ids": ["1"], "threat_types": [f"t{i}" for i in range(51)]}, "threatfox")
        assert result.edge["threat_types"] == [f"t{i}" for i in range(50)]
        assert result.drops == [("threat_types", "list_capped")]

    def test_urls_need_http(self):
        assert ff.parse({"malware_malpedia": "malpedia/win.x"}, "threatfox").drops == [("malware_malpedia", "type")]

    def test_hash_patterns(self):
        result = ff.parse({"file_md5": "A" * 32, "file_sha1": "0" * 40}, "malwarebazaar")
        assert result.node == {"file_sha1": "0" * 40} and result.drops == [("file_md5", "type")]

    def test_as_of_needs_an_offset_and_is_stored_in_utc(self):
        dated = ff.parse({"c2_status": "online", "as_of": "2026-11-08T17:17:28.5+02:00"}, "feodo_tracker")
        assert dated.edge == {"c2_status": "online", "values_as_of": "2026-11-08T15:17:28+00:00"}
        naive = ff.parse({"c2_status": "online", "as_of": "2026-11-08T15:17:28"}, "feodo_tracker")
        assert naive.edge == {"c2_status": "online"} and naive.drops == [("values_as_of", "type")]

    def test_a_copy_whose_time_variant_value_was_dropped_is_undated(self):
        result = ff.parse({"c2_status": 5, "ports": [443], "as_of": "2026-11-08T15:17:28+00:00"}, "feodo_tracker")
        assert result.edge == {"ports": [443]}, "without values_as_of the copy cannot replace the stored group"
        assert result.drops == [("c2_status", "type")]

    def test_contradicting_detection_counts_are_both_left_out(self):
        result = ff.parse(
            {"detection_malicious": 70, "detection_total": 64, "as_of": "2026-11-08T20:14:17+00:00"}, "virustotal"
        )
        assert result.edge == {}
        assert result.drops == [("detection_malicious", "inconsistent"), ("detection_total", "inconsistent")]

    def test_record_ids_are_strings(self):
        result = ff.parse({"ioc_ids": ["41", 42, " ", "41"]}, "threatfox")
        assert result.record_ids == ["41"] and result.drops == [("ioc_ids", "type")]
        assert ff.parse({"ioc_ids": ["41"]}, "feodo_tracker").record_ids == [], "ThreatFox only"

    def test_an_attribute_without_facts_gets_no_fact_keys(self, sync):
        """The item keys are set only with a value: absent stays absent, never ``{}`` or ``[]``."""
        for tag, meta in (
            ("ThreatFox", {**_TF_DEFAULTS, "ioc_id": "7", "ioc_ids": [], "ports": [], "families": []}),
            ("Feodo-Tracker", {**_TF_DEFAULTS, "tags": ["port:443"], "ioc_ids": ["7"]}),
        ):
            item, _rels = sync.parse_attribute(_attr(tag, meta), _EVENT)
            assert item is not None
            assert not {"feed_facts", "file_facts", "ioc_ids"} & set(item), tag


# -------------------------------------------------------------------------------------- T7-5 statement shape
_OTHER_SOURCES = ("alienvault_otx", "misp", "nvd")


class TestBatchStatement:
    @pytest.mark.parametrize("source", ff.LIST_SOURCES + _OTHER_SOURCES)
    def test_each_source_writes_only_its_facts(self, batch, source):
        query, _rows, _r = batch([{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": source}], source)
        mine = {f.prop for f in ff.facts_for(source)}
        for fact in ff.FEED_FACTS:
            ref = f"item.{'feed_facts' if fact.place == ff.PLACE_EDGE else 'file_facts'}.{fact.prop}"
            assert (re.search(rf"{re.escape(ref)}\b", query) is not None) == (fact.prop in mine), (source, fact.prop)
        assert not re.search(r"coalesce\(item\.(feed_facts|file_facts)\.\w+, \[\]\)", query)
        if source in _OTHER_SOURCES:
            assert "item.feed_facts" not in query and "item.file_facts" not in query and "_tv" not in query

    @pytest.mark.parametrize("source", ff.LIST_SOURCES)
    def test_lists_union_and_scalars_keep_the_stored_value(self, batch, source):
        query, _rows, _r = batch([{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": source}], source)
        for fact in ff.facts_for(source, ff.PLACE_EDGE):
            p = fact.prop
            if fact.rule == ff.RULE_UNION_WHEN_PRESENT:
                union = nc._dedup_concat_clause(f"r.{p}", f"item.feed_facts.{p}")
                assert f"r.{p} = CASE WHEN item.feed_facts.{p} IS NULL THEN r.{p} ELSE {union} END" in query
            elif fact.rule == ff.RULE_SET_WHEN_PRESENT:
                assert f"r.{p} = CASE WHEN item.feed_facts.{p} IS NULL THEN r.{p} ELSE item.feed_facts.{p} END" in query
        for fact in ff.facts_for(source, ff.PLACE_NODE):
            p = fact.prop
            assert f"n.{p} = CASE WHEN item.file_facts.{p} IS NULL THEN n.{p} ELSE item.file_facts.{p} END" in query

    @pytest.mark.parametrize("source", ["urlhaus", "feodo_tracker", "abuseipdb", "virustotal"])
    def test_the_time_variant_decision_precedes_its_writes(self, batch, source):
        query, _rows, _r = batch([{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": source}], source)
        decision = query.index("END AS _tv")
        assert query.index("WITH n, r, item, CASE") < decision
        assert query.index("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)") < query.index(
            "WITH n, r, item, CASE"
        )
        for prop in ff.time_variant_props(source):
            assert query.index(f"r.{prop} = CASE _tv WHEN 'replace'") > decision
        assert "WHEN datetime(item.feed_facts.values_as_of) >= r.values_as_of THEN 'replace'" in query
        assert query.count("AS _tv") == 1

    def test_the_url_status_of_the_node_follows_the_urlhaus_edge(self, batch):
        query, rows, _r = batch(
            [{"indicator_type": "url", "value": "http://198.51.100.20/x", "tag": "urlhaus", "url_status": "online"}],
            "urlhaus",
        )
        # 2026-12-19 (S1b): the statement then ends with the record entries' strip and bound check
        end = nc._INDICATOR_RECORD_ENTRIES_END.strip()
        assert query.rstrip().endswith(end)
        last = query.rstrip()[: -len(end)].rstrip().rsplit("FOREACH (", 1)[1]
        assert last.startswith("_open IN CASE WHEN item.open THEN [1] ELSE [] END"), "2026-12-24: of an open record"
        assert "n.url_status = CASE _tn WHEN 'replace' THEN item.feed_facts.url_status" in last
        assert "n.url_status_as_of = CASE _tn WHEN 'replace' THEN datetime(item.feed_facts.values_as_of)" in last
        assert "r.url_status" not in last, "the edge's group may be a closed record's"
        assert "coalesce(item.url_status" not in query and "url_status" not in rows[0], "B43: one value, the edge's"
        for source in ("threatfox", "feodo_tracker", "alienvault_otx"):
            other, _rows, _r = batch([{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": source}], source)
            assert "n.url_status" not in other

    def test_the_node_report_items_and_the_aging_rule_stay_last(self, batch):
        import indicator_aging as ia

        query, _rows, _r = batch(
            [{"indicator_type": "hash", "value": "a" * 64, "tag": "virustotal", "zone": ["global"]}], "virustotal"
        )
        node_set = query.split("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)", 1)[0]
        assert node_set.index("item.file_facts.file_size") < node_set.index(
            ia.node_report_items("n", "item.report", "item.source_id")
        )
        assert node_set.split("WITH n, item", 1)[0].rstrip().endswith(ia.aging_set_clause("n") + ")")


# ------------------------------------------------------------------------------------- T7-7 ThreatFox records
class TestThreatFoxRecords:
    def _item(self, sync):
        meta = {**_TF_DEFAULTS, "ioc_id": "42", "ioc_ids": ["41", "42"], "malware_family": "Sliver"}
        attr = _attr("ThreatFox", meta, tags=[{"name": "malware-type:Sliver"}, {"name": "zone:Finance"}])
        item, rels = sync.parse_attribute(attr, _EVENT)
        return item, rels

    def test_every_record_is_cited(self, sync, batch):
        item, rels = self._item(sync)
        refs = ["threatfox:42", "threatfox:41"]
        assert item["source_refs"] == refs and item["ioc_ids"] == ["41", "42"]
        # 2026-12-19 (S2c): the malware tag of the indicator is a fact only (the link compiler's K6 writes the link)
        assert rels == []
        assert [f["r"] for f in item["facts"] if f["t"] == "INDICATES"] == [refs], "the item's fact"
        assert [(r["z"], r["r"]) for r in item["records"]] == [(["finance"], refs)], "the record, for the sector link"
        _query, rows, _r = batch([dict(item)], "threatfox")
        assert rows[0]["source_refs"] == refs, "the row"

    def test_the_stix_link_lists_both(self, sync):
        import stix_exporter

        item, _rels = self._item(sync)
        refs = stix_exporter._external_references(item["facts"][0]["r"])
        assert [r["external_id"] for r in refs] == ["41", "42"]

    def test_the_edge_keeps_every_ref_it_held(self, batch):
        # 2026-12-19 (S1b): an edge without record entries keeps every ref it held; one with entries holds the refs
        # of its records (tests/test_link_records_writers_neo4j.py)
        query, _rows, _r = batch([{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": "threatfox"}], "threatfox")
        old_rule = nc._dedup_concat_clause("r.source_refs", "coalesce(item.source_refs, [])")
        assert f"source_refs: {old_rule}," in query


# ----------------------------------------------------------------------------------------- T7-8 CVE paths
_PIN_CALLS = {
    "upsert_statement_param_refresh": lambda: nc._sourced_from_upsert_clauses(
        nc._statement_param, refresh_raw_data=True
    ),
    "upsert_statement_param_keep": lambda: nc._sourced_from_upsert_clauses(nc._statement_param, refresh_raw_data=False),
    "upsert_batch_row_refresh": lambda: nc._sourced_from_upsert_clauses(nc._batch_row_param, refresh_raw_data=True),
    "upsert_batch_row_keep": lambda: nc._sourced_from_upsert_clauses(nc._batch_row_param, refresh_raw_data=False),
    "cve_batch_refresh": lambda: nc._cve_batch_sourced_from_query(True),
    "cve_batch_keep": lambda: nc._cve_batch_sourced_from_query(False),
}


def _fact_tokens(statement: str) -> List[str]:
    """The list-source fact properties a statement names on any variable (``n.``, ``r.``, ``row.``, ``item.``, and
    the ``c.`` of the CVE source-fact statements)."""
    names = "|".join(re.escape(f.prop) for f in ff.FEED_FACTS)
    return re.findall(rf"\b\w+\.(?:{names})\b", statement)


# A plain record and records that reach every statement of the CVE writes (2026-11-28: the CWE names, the CVSS
# scorer, the facts only NVD gives and those only KEV gives, on the single path and in the batch).
_CVE_PLAIN = {"cve_id": "CVE-2026-0001", "description": "x", "tag": "nvd", "source": ["nvd"], "zone": ["global"]}
_CVE_NVD = {
    **_CVE_PLAIN,
    "cve_id": "CVE-2026-0002",
    "nvd_record": True,
    "misp_event_id": "501",
    "cwe": ["CWE-79"],
    "cwe_names": ["CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"],
    "nvd_vuln_status": "Analyzed",
    "exploit_urls": ["https://example.org/exploit"],
    "exploit_urls_truncated": False,
    "cna_vendors": ["Example"],
    "cvss_v31_data": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base_score": 9.8},
    "cvss_scorers": {"cvss_v31_data": {"scored_by": "nvd@nist.gov", "score_type": "Primary"}},
}
_CVE_KEV = {
    "cve_id": "CVE-2026-0003",
    "description": "y",
    "tag": "cisa_kev",
    "source": ["cisa_kev"],
    "zone": ["global"],
    "kev_record": True,
    "cwe": ["CWE-20"],
    "cwe_names": ["CWE-20: Improper Input Validation"],
    "cisa_notes": "https://example.org/advisory ; https://nvd.nist.gov/vuln/detail/CVE-2026-0003",
    "cisa_notes_truncated": False,
    "cisa_short_description": "z",
    "cisa_cwes": ["CWE-20"],
    "cisa_vendor_project": "Example",
    "cisa_product": "Product",
}


class TestCvePathsUnchanged:
    @pytest.mark.parametrize("name", sorted(_PIN_CALLS))
    def test_the_shared_sourced_from_builder_is_byte_equal_to_6959f33(self, name):
        # 2026-11-29: plus exactly one line, the item level of the edge (``SOURCED_FROM.tlp``), right after the zone
        # items. 2026-12-19 (S1b, build spec 0.2.2): plus the ``SET`` of the record entries before the values, each
        # value of an edge with entries taken from them (the pinned rule stays that of an edge without), and the
        # CVE batch's end (the strip from the node's other item edges and the bound check). Taken off here, the rest
        # is the pinned text.
        # 2026-12-19 (S1b, build spec 0.2.3): plus the ``SET`` of the facts after that of the record entries, and the
        # fact strip at the CVE batch's end.
        # 2026-12-24: plus the marker in the ``MERGE`` pattern (an edge another system wrote is never matched).
        text = _PIN_CALLS[name]()
        assert text.count("[r:SOURCED_FROM {edgeguard_managed: true}]->(s)") == 1
        text = text.replace("[r:SOURCED_FROM {edgeguard_managed: true}]->(s)", "[r:SOURCED_FROM]->(s)")
        param = "row." if name.startswith(("cve_batch", "upsert_batch_row")) else "$"
        record_set = f"        SET {nc._record_tlps_item('r', param + 'recs', param + 'rec_prefixes')}\n"
        facts_set = f"        SET {nc._link_facts_item('r', param + 'facts', param + 'fact_prefixes')}\n"
        assert text.count(record_set + facts_set) == 1
        text = text.replace(record_set + facts_set, "")
        if name.startswith("cve_batch"):
            end = nc._strip_other_edges(
                "n", "r", "row.rec_prefixes", "row.fact_prefixes", ", row"
            ) + nc._link_input_sizes_return("r")
            assert text.endswith(end)
            text = text[: -len(end)]
        # 2026-12-20 (S2c follow-up): the six values are one item, ``r += CASE WHEN <entries> THEN <their fold> ELSE
        # {<prop>: <the rule without entries>, ...} END`` (the entries read once per edge); each ``<prop>: <rule>`` line
        # is read back as the pinned ``r.<prop> = <rule>``. The fold gets the row's event, refs and zones, which an edge
        # holding a skipped entry keeps.
        row = {"e": "misp_event_id", "r": "source_refs", "z": "zones", "sz": "stated_zones", "sr": "stated_refs"}
        row = {key: param + name for key, name in row.items()}
        head = f"r += CASE WHEN r.record_tlps IS NOT NULL THEN {nc._sourced_entry_fold('r', row)} ELSE {{"
        source = text.split("\n")
        (at,) = [i for i, line in enumerate(source) if line.strip() == head]
        props = list(nc.SOURCED_ENTRY_PROPS)
        lines = source[:at]
        for prop, line in zip(props, source[at + 1 : at + 1 + len(props)], strict=True):
            indent = line[: len(line) - len(line.lstrip())]
            body = line.strip()
            assert body.startswith(f"{prop}: ")
            body = body[len(prop) + 2 :]
            if prop == props[-1]:
                assert body.endswith("} END,") or body.endswith("} END")
                comma = "," if body.endswith(",") else ""
                body = body.rstrip(",")[: -len("} END")] + comma
            lines.append(f"{indent}r.{prop} = {body}")
        lines += source[at + 1 + len(props) :]
        tlp_lines = [i for i, line in enumerate(lines) if line.strip().startswith("r.tlp = CASE WHEN ")]
        assert len(tlp_lines) == 1, tlp_lines
        assert lines[tlp_lines[0] - 1].strip().startswith("r.stated_refs = ")
        assert "\n".join(lines[: tlp_lines[0]] + lines[tlp_lines[0] + 1 :]) == PINNED[name]
        assert _fact_tokens(_PIN_CALLS[name]()) == []

    def test_the_token_match_is_not_a_substring_match(self):
        assert _fact_tokens("SET n.reports = 1, n.reference_urls = [], r.ports = [1]") == ["r.ports"]
        assert _fact_tokens("SET c.reference = $reference, c.reference_urls = $reference_urls") == ["c.reference"]

    def test_the_cve_writes_carry_no_list_source_fact(self):
        """Every statement of the CVE writes, those of the CVE source facts (2026-11-28) and of
        ``merge_cves_batch``, the path the sync takes, included: none names a list-source fact."""
        session = MagicMock()
        session.run.return_value.single.return_value = None
        tx = session.begin_transaction.return_value.__enter__.return_value
        driver = MagicMock()
        driver.session.return_value.__enter__.return_value = session
        client = nc.Neo4jClient.__new__(nc.Neo4jClient)
        client.driver = driver
        for call in (
            lambda: client.merge_cve(dict(_CVE_PLAIN), source_id="nvd"),
            lambda: client.merge_cve(dict(_CVE_NVD), source_id="nvd"),
            lambda: client.merge_cve(dict(_CVE_KEV), source_id="cisa_kev"),
            lambda: client.merge_cves_batch([(dict(_CVE_NVD), "nvd"), (dict(_CVE_KEV), "cisa_kev")]),
        ):
            try:
                call()
            except Exception:  # noqa: BLE001 - a MagicMock answer; the statements are what is checked
                pass
        statements = [
            c.args[0]
            for c in session.run.call_args_list + tx.run.call_args_list
            if c.args and isinstance(c.args[0], str)
        ]
        expected = {
            "CWE names": nc._cve_cwe_names_statement(nc._statement_param),
            "NVD-owned data": nc._nvd_owned_cve_statement(nc._statement_param),
            "KEV-only data": nc._kev_only_cve_statement(nc._statement_param),
            "batch node": nc._CVE_BATCH_NODE_QUERY,
            "batch SOURCED_FROM": nc._cve_batch_sourced_from_query(True),
            "batch CWE names": nc._CVE_BATCH_CWE_NAMES_QUERY,
            "batch NVD-owned data": nc._CVE_BATCH_NVD_OWNED_QUERY,
            "batch KEV-only data": nc._CVE_BATCH_KEV_ONLY_QUERY,
            "batch score": nc._CVE_BATCH_SCORE_QUERY,
        }
        assert [name for name, s in expected.items() if s not in statements] == [], "every CVE statement was captured"
        scorers = [s for s in statements if "CVSSv31" in s and "scored_by" in s]
        assert any("$scored_by" in s for s in scorers) and any("row.scored_by" in s for s in scorers), "CVSS scorer"
        assert [t for s in statements for t in _fact_tokens(s)] == []


# ----------------------------------------------------------------------------------------------- T7-10 raw_data
# The ``raw_data`` keys of each captured attribute's edge, the same as at 6959f33 less ``pulse_name`` (computed with
# both versions on 2026-11-28).
RAW_DATA_KEYS = {
    "_common": [
        "attributed_to",
        "confidence_score",
        "first_seen_at_source",
        "ioc_id",
        "last_seen",
        "last_seen_at_source",
        "malware_alias",
        "malware_family",
        "malware_malpedia",
        "misp_attribute_id",
        "misp_event_id",
        "recorded_at",
        "reference",
        "relationships",
        "report_ref",
        "reported_at",
        "reported_basis",
        "reporter",
        "source",
        "source_id",
        "tf_tags",
        "threat_type",
        "threat_type_desc",
        "tlp",
        "zone",
    ],
    "threatfox_merged_value": ["source_refs"],
    "urlhaus_comma_tags": ["last_online", "source_refs", "url_status"],
    "feodo_multi_family": ["last_online"],
    "virustotal_lookup": ["sigma_rules", "threat_label"],
}


class TestRawData:
    @pytest.mark.parametrize("case", sorted(CASES))
    def test_raw_data_keeps_its_key_set(self, sync, batch, case):
        item = _parse(sync, case)
        _q, rows, _r = batch([dict(item)], item["tag"])
        expected = set(RAW_DATA_KEYS["_common"]) | set(RAW_DATA_KEYS.get(case, []))
        assert set(json.loads(rows[0]["raw_data"])) == expected

    def test_the_single_item_write_excludes_the_facts_too(self, sync, batch):
        item = _parse(sync, "threatfox_merged_value")
        assert batch.client.merge_indicator(dict(item), source_id="threatfox") is True
        raw = json.loads(batch.captured[0]["rows"][0]["raw_data"])
        assert not {"feed_facts", "file_facts", "ioc_ids"} & set(raw)


# --------------------------------------------------------------------------------------------- T7-11 dedup fold
class TestDuplicateFold:
    def test_same_source_copies_keep_both_facts_and_the_newer_group(self, sync):
        base = {**_TF_DEFAULTS, "threat_type": "botnet_cc", "malware_family": "Emotet"}
        first = _attr(
            "Feodo-Tracker",
            {
                **base,
                "c2_status": "offline",
                "ports": [443],
                "families": ["Emotet"],
                "as_of": "2026-11-08T15:00:00+00:00",
            },
            attr_type="ip-src",
        )
        second = _attr(
            "Feodo-Tracker",
            {
                **base,
                "c2_status": "online",
                "ports": [8080, 443],
                "families": ["Dridex"],
                "as_of": "2026-11-09T15:00:00+00:00",
            },
            attr_type="ip-dst",
            uuid="00000000-0000-4000-8000-000000000002",
        )
        event = {**_EVENT, "info": "EdgeGuard-feodo_tracker-2026-11-08"}
        items = [sync.parse_attribute(a, event)[0] for a in (first, second)]
        (kept,) = _dedupe_parsed_items(items)
        facts = kept["feed_facts"]
        assert facts["ports"] == [443, 8080] and facts["malware_families"] == ["Emotet", "Dridex"]
        assert (facts["c2_status"], facts["values_as_of"]) == ("online", "2026-11-09T15:00:00+00:00")
        # the other order: the newer group still wins
        (kept,) = _dedupe_parsed_items([sync.parse_attribute(a, event)[0] for a in (second, first)])
        assert (kept["feed_facts"]["c2_status"], kept["feed_facts"]["ports"]) == ("online", [8080, 443])

    def test_a_different_source_duplicate_is_dropped_as_before(self, sync):
        tf = sync.parse_attribute(_attr("ThreatFox", {**_TF_DEFAULTS, "ports": [443], "ioc_id": "1"}), _EVENT)[0]
        feodo = sync.parse_attribute(
            _attr("Feodo-Tracker", {**_TF_DEFAULTS, "ports": [8080], "c2_status": "online"}), _EVENT
        )[0]
        (kept,) = _dedupe_parsed_items([tf, feodo])
        assert kept["tag"] == "threatfox" and kept["feed_facts"] == {"ports": [443]}

    def test_fold_rules(self):
        kept = {"feed_facts": {"reference": "https://a/", "url_status": "online"}}
        dup = {"feed_facts": {"reference": "https://b/", "url_status": "offline", "feed_tags": ["x"]}}
        ff.fold(kept, dup, "urlhaus")
        assert kept["feed_facts"] == {"reference": "https://a/", "url_status": "online", "feed_tags": ["x"]}, (
            "two undated groups fill each other; static facts keep the kept value"
        )
        kept = {"feed_facts": {"url_status": "online", "values_as_of": "2026-11-09T00:00:00+00:00"}}
        ff.fold(kept, {"feed_facts": {"url_status": "offline", "values_as_of": "2026-11-09T00:00:00+00:00"}}, "urlhaus")
        assert kept["feed_facts"]["url_status"] == "online", "equal dates: the kept group stays"
        ff.fold(kept, {"feed_facts": {"url_status": "offline"}}, "urlhaus")
        assert kept["feed_facts"]["url_status"] == "online", "a dated group beats an undated one"
        kept = {"file_facts": {"file_md5": "0" * 32}, "ioc_ids": ["1"]}
        ff.fold(kept, {"file_facts": {"file_md5": "1" * 32, "file_sha1": "2" * 40}, "ioc_ids": ["2", "1"]}, "threatfox")
        assert kept["file_facts"] == {"file_md5": "0" * 32, "file_sha1": "2" * 40} and kept["ioc_ids"] == ["1", "2"]
        empty: Dict[str, Any] = {}
        ff.fold(empty, {}, "threatfox")
        assert empty == {}, "nothing to fold sets nothing"


# ---------------------------------------------------------------------------------------- T7-12 merge_indicator
class TestSingleIndicatorWrite:
    def test_merge_indicator_sends_the_batch_statement_and_one_row(self, batch):
        data = {"indicator_type": "url", "value": "HTTP://Example.COM/Path", "tag": "urlhaus", "zone": ["global"]}
        snapshot = json.loads(json.dumps(data))
        assert batch.client.merge_indicator(data, source_id="urlhaus") is True
        single = batch.captured[0]
        assert data == snapshot, "the caller's dict is unchanged"
        expected_query, expected_rows, _r = batch(
            [{**snapshot, "indicator_type": "url", "value": "http://example.com/Path"}], "urlhaus"
        )
        assert single["query"] == expected_query
        assert single["rows"] == expected_rows and len(single["rows"]) == 1
        assert single["rows"][0]["value"] == "http://example.com/Path", "the canonical key"

    @pytest.mark.parametrize("bad", [None, "", "   "])
    def test_the_none_guard_holds(self, batch, bad):
        assert batch.client.merge_indicator({"indicator_type": "ipv4", "value": bad}, source_id="misp") is False
        assert batch.captured == []

    def test_an_unregistered_source_is_refused(self, batch, caplog):
        with caplog.at_level(logging.ERROR):
            ok = batch.client.merge_indicator({"indicator_type": "ipv4", "value": "203.0.113.5"}, "not_a_source")
        assert ok is False and batch.captured == []
        assert "merge_indicators_batch refused" in caplog.text

    def test_no_production_code_calls_it(self):
        """The sync sends every item with an ``indicator_type`` and a ``value`` to the batch; the unreachable
        indicator branch of ``_sync_single_item`` is gone, and no module of ``src/``, ``dags/`` or ``scripts/``
        calls ``merge_indicator``."""
        root = TESTS.parent
        calls = []
        for folder in ("src", "dags", "scripts"):
            for path in sorted((root / folder).rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "merge_indicator"
                    ):
                        calls.append(f"{path.relative_to(root)}:{node.lineno}")
        assert calls == []


# ---------------------------------------------------------------------------------------- T7-13 ghost lists
class TestEmptyRuleLists:
    def test_rule_lists_are_written_only_when_present_and_abuse_categories_never(self, batch):
        item = {"indicator_type": "ipv4", "value": "203.0.113.5", "tag": "abuseipdb", "abuse_categories": [18, 22]}
        query, rows, _r = batch([item], "abuseipdb")
        assert "abuse_categories" not in query and "abuse_categories" not in rows[0]
        assert "yara_rules" not in rows[0] and "sigma_rules" not in rows[0]
        assert (
            f"n.yara_rules = CASE WHEN item.yara_rules IS NULL THEN n.yara_rules ELSE "
            f"{nc._dedup_concat_clause('n.yara_rules', 'item.yara_rules')} END" in query
        )
        assert "coalesce(item.yara_rules, [])" not in query and "coalesce(item.sigma_rules, [])" not in query

    def test_the_apis_return_null_for_a_node_without_them(self):
        """On a rebuilt graph a node without rule lists has no property: GraphQL gives ``null``, not ``[]`` (the
        fields are Optional). ``abuse_categories`` is written by no path, so neither GraphQL nor the REST graph view
        returns it (2026-11-28). Read from the sources, so no API module is imported."""
        graphql = (SRC / "graphql_api.py").read_text()
        schema = (SRC / "graphql_schema.py").read_text()
        view = (SRC / "query_api.py").read_text()
        assert 'yara_rules=n.get("yara_rules")' in graphql and "yara_rules: Optional[List[str]] = None" in schema
        assert "abuse_categories" not in graphql and "abuse_categories" not in schema
        block = re.search(r"elif view == GraphView\.indicators:(.*?)elif view == GraphView\.", view, re.S)
        assert block is not None, "the indicators view of the REST graph"
        assert "abuse_categories" not in block.group(1)


# ------------------------------------------------------------------------------------------ T7-14 accounting
_EVENT_PATHS = ("_process_event_attributes", "_process_large_event_paged")


def _dropped_sample(source: str, reason: str) -> float:
    import metrics_server

    value = metrics_server.REGISTRY.get_sample_value(
        "edgeguard_sync_feed_fact_values_dropped_total", {"source": source, "reason": reason}
    )
    return value or 0.0


def _process(sync, monkeypatch, path: str, event_id: str, attrs: List[Dict[str, Any]]) -> List[int]:
    """Run one event's attributes through ``path``; the paged path with one attribute per page. The batch
    accepts every row. Returns the number of items of each ``sync_to_neo4j`` call of this event (one call per
    page on the paged path)."""
    calls: List[int] = []
    real = MISPToNeo4jSync.sync_to_neo4j.__get__(sync)

    def counting(items):
        calls.append(len(items))
        return real(items)

    monkeypatch.setattr(sync, "sync_to_neo4j", counting)
    sync.neo4j.merge_indicators_batch.side_effect = lambda items, source_id="misp": (len(items), 0)
    if path == "_process_large_event_paged":
        monkeypatch.setattr(sync, "_ATTR_PAGE_SIZE", 1)
    getattr(sync, path)(event_id, dict(_EVENT, id=event_id, Attribute=attrs), attrs)
    return list(calls)


def _feed_fact_lines(caplog) -> List[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith("[FEED-FACT]")]


class TestValuesNotLifted:
    @pytest.mark.parametrize("path", _EVENT_PATHS)
    def test_drops_are_counted_logged_once_per_event_and_never_errors(self, sync, caplog, monkeypatch, path):
        """Both event paths: an event over ``_ATTR_PAGE_SIZE`` attributes is written page by page (here one
        attribute per page, so the two attributes' values are not lifted on two pages) and still gives one
        line with the event's count."""
        sample = _dropped_sample
        before = sample("threatfox", "type"), sample("threatfox", "unexpected_source")
        attrs = [
            _attr("ThreatFox", {**_TF_DEFAULTS, "ports": ["443", 8080], "ioc_id": "1"}),
            _attr(
                "ThreatFox",
                {**_TF_DEFAULTS, "listing_reason": "x", "confidence_level": 101, "ioc_id": "2"},
                value="203.0.113.8",
                uuid="00000000-0000-4000-8000-000000000009",
            ),
        ]
        errors_before = sync.stats["errors"]
        with caplog.at_level(logging.WARNING):
            writes = _process(sync, monkeypatch, path, "901", attrs)
            _process(sync, monkeypatch, path, "902", [_attr("ThreatFox", {**_TF_DEFAULTS, "ports": [8080]})])
        assert writes == ([1, 1] if path == "_process_large_event_paged" else [2]), "one write per page"
        lines = _feed_fact_lines(caplog)
        assert len(lines) == 1 and lines[0].levelno == logging.WARNING
        message = lines[0].getMessage()
        assert message.startswith("[FEED-FACT] event 901: 3 value(s) not lifted (")
        assert "threatfox.ports type ×1" in message and "threatfox.listing_reason unexpected_source ×1" in message
        assert "00000000-0000-4000-8000-000000000001" in message and message.endswith("MISP keeps them")
        assert "443" not in message.split("first uuids")[0].replace("event 901", ""), "never a value"
        assert sync.stats["feed_facts_dropped"] == {
            "threatfox|ports|type": 1,
            "threatfox|confidence_level|type": 1,
            "threatfox|listing_reason|unexpected_source": 1,
        }
        json.dumps(sync.stats["feed_facts_dropped"])
        assert sample("threatfox", "type") - before[0] == 2
        assert sample("threatfox", "unexpected_source") - before[1] == 1
        assert sync.stats["errors"] == errors_before, "not an error"

    def test_an_event_without_drops_logs_nothing(self, sync, caplog):
        attrs = [_attr("ThreatFox", {**_TF_DEFAULTS, "ports": [8080], "ioc_id": "1"})]
        with caplog.at_level(logging.WARNING):
            sync._process_event_attributes("902", dict(_EVENT, Attribute=attrs), attrs)
        assert not [r for r in caplog.records if r.getMessage().startswith("[FEED-FACT]")]
        assert sync.stats["feed_facts_dropped"] == {}

    @pytest.mark.parametrize("path", _EVENT_PATHS)
    def test_values_left_by_an_event_that_failed_are_not_the_next_events(self, sync, caplog, monkeypatch, path):
        """What an event that raised left pending is discarded when the next event starts (its retry counts
        its own parse)."""
        sync._note_feed_fact_drops("threatfox", [("ports", "type")], "00000000-0000-4000-8000-00000000000a")
        before = _dropped_sample("threatfox", "type")
        attrs = [_attr("ThreatFox", {**_TF_DEFAULTS, "ports": [8080], "ioc_id": "1"})]
        with caplog.at_level(logging.WARNING):
            _process(sync, monkeypatch, path, "902", attrs)
        assert _feed_fact_lines(caplog) == [] and sync.stats["feed_facts_dropped"] == {}
        assert _dropped_sample("threatfox", "type") == before

    def test_an_unchanged_attribute_of_an_incremental_run_is_not_parsed_nor_counted(self, sync, caplog, monkeypatch):
        """2026-12-19 (S2c): an incremental run parses only the attributes changed since its window (the report
        context that made it parse unchanged ones fed the sync's report rows, which the link compiler replaced)."""
        from datetime import datetime, timezone

        since = datetime(2026, 10, 13, 12, 0, tzinfo=timezone.utc)
        changed = _attr("AlienVault-OTX", {}, value="203.0.113.30", uuid="00000000-0000-4000-8000-0000000000c1")
        changed["timestamp"] = str(int(since.timestamp()) + 60)
        unchanged = _attr("ThreatFox", {**_TF_DEFAULTS, "ports": ["443"], "ioc_id": "1"})
        unchanged["timestamp"] = str(int(since.timestamp()) - 60)
        real_parse = sync.parse_attribute
        parsed: List[str] = []

        def parse(attr, event):
            parsed.append(attr["uuid"])
            return real_parse(attr, event)

        monkeypatch.setattr(sync, "parse_attribute", parse)
        monkeypatch.setattr(sync, "fetch_event_details", lambda event_id: dict(_EVENT, Attribute=[changed, unchanged]))
        sync.neo4j.merge_indicators_batch.side_effect = lambda items, source_id="misp": (len(items), 0)
        sync._attr_since = since
        before = _dropped_sample("threatfox", "type")
        with caplog.at_level(logging.WARNING):
            sync._process_single_event("905", "EdgeGuard-test")
        assert parsed == [changed["uuid"]]
        assert _feed_fact_lines(caplog) == [] and sync.stats["feed_facts_dropped"] == {}
        assert _dropped_sample("threatfox", "type") == before

    @pytest.mark.parametrize("path", ["_process_event_attributes", "_process_large_event_paged"])
    def test_an_event_retried_in_the_same_run_counts_once(self, caplog, monkeypatch, path):
        """``run()`` retries an event that raised; the values of the attempt that raised are not counted, the
        retry's once (the event's writes raise once, after its parse)."""
        from test_sync_loss_accounting import _run_sync

        attrs = [
            _attr("ThreatFox", {**_TF_DEFAULTS, "ports": ["443", 8080], "ioc_id": "1"}),
            _attr(
                "ThreatFox",
                {**_TF_DEFAULTS, "ioc_id": "2"},
                value="203.0.113.8",
                uuid="00000000-0000-4000-8000-0000000000d2",
            ),
        ]
        event = dict(_EVENT, Attribute=attrs)
        sync, fetched, _outcomes = _run_sync(
            monkeypatch, [{"id": "901", "info": event["info"]}], details={"901": event}
        )
        sync.neo4j.merge_indicators_batch.side_effect = lambda items, source_id="misp": (len(items), 0)
        if path == "_process_large_event_paged":
            monkeypatch.setattr(sync, "_ATTR_PAGE_SIZE", 1)
        failing = "sync_to_neo4j"
        real = getattr(sync, failing)
        raised: List[str] = []

        def once(*args, **kwargs):
            if not raised:
                raised.append(failing)
                raise RuntimeError("simulated failure of the event's writes")
            return real(*args, **kwargs)

        monkeypatch.setattr(sync, failing, once)
        monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
        before = _dropped_sample("threatfox", "type")
        with caplog.at_level(logging.INFO):
            sync.run(incremental=False)
        assert raised == [failing] and fetched == ["901", "901"], "the event raised once and was retried"
        assert any("recovered on retry" in r.getMessage() for r in caplog.records)
        lines = _feed_fact_lines(caplog)
        assert len(lines) == 1 and lines[0].getMessage().startswith("[FEED-FACT] event 901: 1 value(s) not lifted (")
        assert sync.stats["feed_facts_dropped"] == {"threatfox|ports|type": 1}
        assert _dropped_sample("threatfox", "type") - before == 1
