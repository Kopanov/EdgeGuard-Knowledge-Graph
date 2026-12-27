"""ATT&CK's own facts on MITRE's nodes (2026-11-28): ``platforms``, ``attack_domains``, ``attack_url``, tool ``aliases``
and ``revoked_ids``.

The sync reads the ``platform:``, ``attack-domain:`` and ``alias:`` tags MISPWriter writes on ATT&CK attributes and
derives the page URL from the ATT&CK id (``attack_urls``); the merges write them for a ``mitre_attck`` record with a
value only, each MITRE write replacing the list; a tool's aliases accumulate as every alias list does.
``build_relationships`` writes ``revoked_ids`` from the pinned revoked-id map before its first link step.

Records: real MISP attributes of the test MISP's ATT&CK event (``misp_event_view_galaxies_2026_11_08.json``: T1677,
T1027.017; ``misp_cve_attack_attributes_2026_11_28.json``: T0829, whose only platform tag is ``platform:none``, Net
and Empire with their alias tags), and STIX objects of the ATT&CK 20.1 bundles through ``MITRECollector`` and
``MISPWriter`` (``attack_source_text_objects_2026_11_07.json``: T1136, Net, Empire, Sandworm Team, Industroyer2,
TA0004; ``attack_software_galaxy_and_ics_ids_2026_11_08.json``: BlackEnergy 3 S1002, T0850 and T0833, the objects of
the ATT&CK for ICS ids the test MISP does not hold yet). Values no source gives are marked "constructed".
"""

from __future__ import annotations

import copy
import json
import logging
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from fake_bolt import FakeBolt  # noqa: E402

import attack_revoked  # noqa: E402
import neo4j_client as nc  # noqa: E402
from attack_urls import attack_page_url  # noqa: E402
from collectors import misp_writer as mw  # noqa: E402
from collectors import mitre_collector as mc  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _extract_attack_domain_tags, _extract_platform_tags  # noqa: E402

FIXTURES = TESTS / "fixtures"
TEXT_OBJECTS = json.loads((FIXTURES / "attack_source_text_objects_2026_11_07.json").read_text(encoding="utf-8"))
ICS_IDS = json.loads((FIXTURES / "attack_software_galaxy_and_ics_ids_2026_11_08.json").read_text(encoding="utf-8"))
VIEW = json.loads((FIXTURES / "misp_event_view_galaxies_2026_11_08.json").read_text(encoding="utf-8"))
LIVE = json.loads((FIXTURES / "misp_cve_attack_attributes_2026_11_28.json").read_text(encoding="utf-8"))
WRITER = mw.MISPWriter.__new__(mw.MISPWriter)
EVENT = {"id": "135", "info": "EdgeGuard-mitre_attck-2026-11-08", "Tag": []}
BUILDERS = {
    "techniques": "create_technique_attribute",
    "tactics": "create_tactic_attribute",
    "actors": "create_actor_attribute",
    "malware": "create_malware_attribute",
    "tools": "create_tool_attribute",
}


def _parsed(document: Dict[str, Any], domain: str) -> Dict[str, list]:
    collector = mc.MITRECollector(misp_writer=MagicMock())
    return collector._parse_bundle(
        copy.deepcopy(document[domain]),
        domain=mc.ATTACK_DOMAIN_ENTERPRISE if domain == "enterprise" else mc.ATTACK_DOMAIN_ICS,
        kill_chain_name="mitre-attack" if domain == "enterprise" else mc.ICS_KILL_CHAIN_NAME,
    )


def _merged(document: Dict[str, Any]) -> Dict[str, list]:
    return mc.MITRECollector._merge_domain_bundles(_parsed(document, "enterprise"), _parsed(document, "ics"))


def _collector_item(document: Dict[str, Any], key: str, attack_id: str) -> Dict[str, Any]:
    (item,) = [i for i in _merged(document)[key] if i.get("mitre_id") == attack_id]
    return item


def _sync(attribute: Dict[str, Any], sync: Any = None) -> Dict[str, Any]:
    item = (sync or MISPToNeo4jSync(neo4j_client=MagicMock())).parse_attribute(copy.deepcopy(attribute), EVENT)
    assert item is not None
    return item


def _through_misp(document: Dict[str, Any], key: str, attack_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    item = _collector_item(document, key, attack_id)
    attribute = getattr(WRITER, BUILDERS[key])(copy.deepcopy(item))
    attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{key}:{attack_id}")), event_id="135", timestamp="1")
    return item, _sync(attribute)


def _live(value: str) -> Dict[str, Any]:
    row = next(r for r in LIVE["attributes"] if r["source"] == "mitre_attck" and r["attribute"]["value"] == value)
    attribute = dict(row["attribute"])
    attribute.pop("Event")
    return attribute


# ------------------------------------------------------------------------------------------ T13-12 the parse
class TestParse:
    @pytest.mark.parametrize(
        ("value", "platforms"), [("T1677", ["SaaS"]), ("T1027.017", ["Linux", "macOS", "Windows"])]
    )
    def test_real_attributes_in_attacks_spelling(self, value, platforms):
        (attribute,) = [a for a in VIEW["without_galaxies"]["Event"]["Attribute"] if a["value"].startswith(value + " ")]
        assert {t["name"] for t in attribute["Tag"] if t["name"].startswith("platform:")} == {
            "platform:" + p.lower() for p in platforms
        }, "MISP holds the platform tags lower-cased"
        item = _sync(attribute)
        assert sorted(item["platforms"]) == sorted(platforms)
        assert item["attack_url"] == attack_page_url(value) and item["attack_domain"] == "enterprise"

    def test_the_collectors_items_through_misp(self):
        technique, synced = _through_misp(TEXT_OBJECTS, "techniques", "T1136")
        assert synced["platforms"] == technique["platforms"] and len(synced["platforms"]) == 10
        for attack_id in ("S0039", "S0363"):  # Net, Empire
            tool, synced = _through_misp(TEXT_OBJECTS, "tools", attack_id)
            assert synced["aliases"] == tool["aliases"] and synced["platforms"] == tool["platforms"]
            assert synced["attack_domains"] == ["enterprise"] and synced["attack_url"].endswith(
                "/software/" + attack_id
            )
        actor, synced = _through_misp(TEXT_OBJECTS, "actors", "G0034")  # Sandworm Team
        assert synced["attack_domains"] == actor["attack_domains"] and len(synced["attack_domains"]) == 3
        assert synced["attack_url"] == "https://attack.mitre.org/groups/G0034"
        malware, synced = _through_misp(TEXT_OBJECTS, "malware", "S1072")  # Industroyer2
        assert synced["attack_domains"] == malware["attack_domains"] and len(synced["attack_domains"]) == 2
        assert synced["platforms"] == malware["platforms"] and synced["attack_url"].endswith("/software/S1072")
        _tactic, synced = _through_misp(TEXT_OBJECTS, "tactics", "TA0004")
        assert synced["attack_url"] == "https://attack.mitre.org/tactics/TA0004"

    def test_the_ics_objects_the_test_misp_lacks(self):
        """BlackEnergy 3 (S1002) and the deprecated ICS techniques T0850 and T0833, ids of ATT&CK for ICS only."""
        malware, synced = _through_misp(ICS_IDS, "malware", "S1002")
        assert malware["deprecated"] is True and synced["attack_domains"] == ["ics"]
        assert synced["attack_url"] == "https://attack.mitre.org/software/S1002"
        for attack_id in ("T0850", "T0833"):
            _technique, synced = _through_misp(ICS_IDS, "techniques", attack_id)
            assert synced["attack_url"] == f"https://attack.mitre.org/techniques/{attack_id}"

    def test_platform_none_is_dropped_and_counted(self, caplog):
        """B57: T0829 of the test MISP holds only ``platform:none``; ATT&CK's None is no platform."""
        attribute = _live("T0829 - Loss of View")
        assert [t["name"] for t in attribute["Tag"] if t["name"].startswith("platform:")] == ["platform:none"]
        sync = MISPToNeo4jSync(neo4j_client=MagicMock())
        item = _sync(attribute, sync)
        assert item["platforms"] == [] and item["attack_url"] == "https://attack.mitre.org/techniques/T0829"
        assert sync.stats["attack_property_values_skipped"] == {"platforms_none": 1}
        # the MISP attribute, not the ATT&CK id, which a restricted record can state (2026-12-27)
        assert sync.stats["attack_property_values_skipped_first"] == {"platforms_none": attribute["uuid"]}
        # constructed: None beside a real platform, and a value over the bound
        tags = [{"name": "platform:None"}, {"name": "platform:Windows"}, {"name": "platform:" + "x" * 65}]
        assert _extract_platform_tags(tags) == (["Windows"], {"platforms_none": 1, "platforms": 1})

    def test_real_tool_alias_tags(self):
        net = _sync(_live("S0039 - Net"))
        assert net["aliases"] == ["Net", "net.exe"] and net["platforms"] == ["Windows"]
        empire = _sync(_live("S0363 - Empire"))
        assert empire["aliases"] == ["Empire", "EmPyre", "PowerShell Empire"]
        assert empire["platforms"] == ["Linux", "macOS", "Windows"] and empire["attack_domains"] == ["enterprise"]

    def test_domains_in_order_without_a_default(self):
        tags = [{"name": "attack-domain:ICS"}, {"name": "attack-domain:enterprise"}, {"name": "attack-domain:ics"}]
        assert _extract_attack_domain_tags(tags) == ["ics", "enterprise"]
        assert _extract_attack_domain_tags([{"name": "attack-domain:pre"}]) == []

    def test_another_sources_record_gets_no_attack_property(self):
        attribute = copy.deepcopy(_live("S0363 - Empire"))
        attribute["Tag"] = [t for t in attribute["Tag"] if not t["name"].startswith("source:")] + [
            {"name": "source:AlienVault-OTX"}
        ]
        item = _sync(attribute)
        assert item["tag"] == "alienvault_otx"
        assert not {"attack_url", "attack_domains", "platforms"} & set(item)
        assert item["aliases"] == ["Empire", "EmPyre", "PowerShell Empire"], "a tool's aliases come from any source"

    def test_galaxy_tags_create_nothing(self):
        (attribute,) = [a for a in VIEW["with_galaxies"]["Event"]["Attribute"] if a["value"].startswith("T1677 ")]
        assert any(t["name"].startswith("misp-galaxy:") for t in attribute["Tag"])
        item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(copy.deepcopy(attribute), EVENT)
        assert "relationships" not in item
        assert set(item["platforms"]) == {"SaaS"}


# ------------------------------------------------------------------------------------------ T13-14 the merges
@pytest.fixture
def bolt():
    opened = []

    def start():
        server = FakeBolt([])
        client = nc.Neo4jClient(uri=server.uri, user="neo4j", password="pw")
        opened.append((server, client))
        assert client.connect() is True
        return server, client

    yield start
    for server, client in opened:
        client.close()
        server.close()


def _node_write(server: FakeBolt, label: str) -> Tuple[str, Dict[str, Any]]:
    (pair,) = [(q, p) for q, p in zip(server.runs, server.parameters, strict=True) if f"MERGE (n:{label} {{" in q]
    return pair


MERGES = {
    "Technique": (
        "merge_technique",
        {"mitre_id": "T1136", "name": "Create Account", "platforms": ["Windows", "Linux"]},
    ),
    "Tactic": ("merge_tactic", {"mitre_id": "TA0004", "name": "Privilege Escalation"}),
    "ThreatActor": (
        "merge_actor",
        {"name": "Sandworm Team", "mitre_id": "G0034", "attack_domains": ["enterprise", "ics"]},
    ),
    "Malware": (
        "merge_malware",
        {
            "name": "Industroyer2",
            "mitre_id": "S1072",
            "platforms": ["Windows"],
            "attack_domains": ["enterprise", "ics"],
        },
    ),
    "Tool": (
        "merge_tool",
        {
            "mitre_id": "S0039",
            "name": "Net",
            "aliases": ["Net", "net.exe"],
            "platforms": ["Windows"],
            "attack_domains": ["enterprise"],
        },
    ),
}


class TestMerges:
    @pytest.mark.parametrize("label", sorted(MERGES))
    def test_a_mitre_record_sets_and_replaces_them(self, bolt, label):
        method, data = MERGES[label]
        data = dict(data, attack_url=attack_page_url(data["mitre_id"]), tag="mitre_attck", source=["mitre_attck"])
        server, client = bolt()
        assert getattr(client, method)(data, source_id="mitre_attck") is True
        query, params = _node_write(server, label)
        wanted = {"attack_url"} | ({"platforms"} if label in ("Technique", "Malware", "Tool") else set())
        wanted |= {"attack_domains"} if label in ("ThreatActor", "Malware", "Tool") else set()
        for prop in wanted:
            assert f"n.{prop} = ${prop}" in query, prop  # replaced, never accumulated
            assert params[prop] == data[prop], prop
        for prop in {"platforms", "attack_domains"} - wanted:
            assert f"n.{prop}" not in query, prop

    @pytest.mark.parametrize("label", sorted(MERGES))
    def test_another_source_or_an_empty_value_leaves_them(self, bolt, label):
        method, data = MERGES[label]
        data = dict(data, attack_url=attack_page_url(data["mitre_id"]))
        server, client = bolt()
        assert getattr(client, method)(dict(data, tag="alienvault_otx"), source_id="alienvault_otx") is True
        query, params = _node_write(server, label)
        assert all(f"n.{p} =" not in query for p in ("platforms", "attack_domains", "attack_url"))
        assert not {"platforms", "attack_domains", "attack_url"} & set(params)
        server, client = bolt()
        empty = dict(data, platforms=[], attack_domains=[], attack_url="", tag="mitre_attck")
        assert getattr(client, method)(empty, source_id="mitre_attck") is True
        query, _ = _node_write(server, label)
        assert all(f"n.{p} =" not in query for p in ("platforms", "attack_domains", "attack_url"))

    @pytest.mark.parametrize(
        "method, label, placed",
        [
            ("merge_technique", "Technique", {"attack_domain": "ics"}),
            ("merge_tactic", "Tactic", {"attack_domain": "ics", "shortname": "collection"}),
        ],
    )
    def test_what_places_an_attack_object_is_attacks_to_state(self, bolt, method, label, placed):
        """2026-12-23: the link compiler matches a technique to its tactics by domain and short name on ATT&CK's records.
        ATT&CK's record sets them; another source's fills them only where the node has none."""
        data = dict(MERGES[label][1], **placed)
        server, client = bolt()
        assert getattr(client, method)(dict(data, tag="mitre_attck"), source_id="mitre_attck") is True
        query, params = _node_write(server, label)
        for prop, value in placed.items():
            assert f"n.{prop} = ${prop}" in query and params[prop] == value and f"fill_{prop}" not in params
        for source_id in ("misp", "alienvault_otx"):
            server, client = bolt()
            assert getattr(client, method)(dict(data, tag=source_id), source_id=source_id) is True
            query, params = _node_write(server, label)
            for prop, value in placed.items():
                assert f"n.{prop} = CASE WHEN n.{prop} IS NULL OR n.{prop} = '' THEN $fill_{prop}" in query, source_id
                assert f"n.{prop} = ${prop}" not in query and params[f"fill_{prop}"] == value

    def test_the_merge_drops_attacks_none_platform(self, bolt):
        """B57 at the input boundary: a MITRE record whose platforms hold ATT&CK's None (a MISP copy the sync did not
        clean) writes the other platforms only, and no list when None is the only one."""
        server, client = bolt()
        data = dict(MERGES["Technique"][1], platforms=["None", "Windows"], tag="mitre_attck")
        assert client.merge_technique(data, source_id="mitre_attck") is True
        assert _node_write(server, "Technique")[1]["platforms"] == ["Windows"]
        server, client = bolt()
        assert client.merge_technique(dict(data, platforms=["None"]), source_id="mitre_attck") is True
        query, params = _node_write(server, "Technique")
        assert "n.platforms" not in query and "platforms" not in params

    def test_an_attack_url_that_is_not_the_ids_page_is_not_written(self, bolt):
        server, client = bolt()
        data = dict(MERGES["Tool"][1], attack_url="https://example.org/software/S0039", tag="mitre_attck")
        assert client.merge_tool(data, source_id="mitre_attck") is True
        assert "n.attack_url" not in _node_write(server, "Tool")[0]

    def test_no_ghost_field_is_sent(self, bolt):
        server, client = bolt()
        assert client.merge_technique(dict(MERGES["Technique"][1], detection="text"), source_id="mitre_attck")
        query, params = _node_write(server, "Technique")
        assert "detection" not in params and "n.detection" not in query
        server, client = bolt()
        ghosts = {"sophistication": "expert", "primary_motivation": "x", "resource_level": "government"}
        assert client.merge_actor(dict(MERGES["ThreatActor"][1], **ghosts), source_id="mitre_attck")
        query, params = _node_write(server, "ThreatActor")
        assert not set(ghosts) & set(params) and all(f"n.{g}" not in query for g in ghosts)

    def test_tool_aliases_accumulate(self, bolt):
        server, client = bolt()
        assert client.merge_tool(dict(MERGES["Tool"][1], tag="mitre_attck"), source_id="mitre_attck")
        query, params = _node_write(server, "Tool")
        assert f"n.aliases = {nc._dedup_concat_clause('n.aliases', '$aliases')}" in query
        assert params["aliases"] == ["Net", "net.exe"]


# ------------------------------------------------------------------------------------------ T13-15 revoked_ids
class TestPredecessors:
    def test_the_real_map(self):
        revoked = attack_revoked.load_revoked_ids()
        assert revoked.loaded and revoked.version == "2026.10.15"
        techniques = revoked.predecessors("techniques")
        assert techniques["T1059.001"] == ["T1086"]
        assert techniques["T1685"] == ["T1054", "T1089", "T1562", "T1562.001", "T1562.006"]
        assert len(techniques) == 180 and max(len(v) for v in techniques.values()) == 6 == len(techniques["T1638"])
        assert revoked.predecessors("groups")["G0040"] == ["G0042"] and len(revoked.predecessors("groups")) == 6
        assert revoked.predecessors("software")["S0508"] == ["S9000"] and len(revoked.predecessors("software")) == 2
        with pytest.raises(ValueError):
            revoked.predecessors("tactics")

    def test_an_unloaded_map_gives_nothing(self, tmp_path):
        assert attack_revoked.load_revoked_ids(tmp_path / "missing.json").predecessors("techniques") == {}


class _StepClient:
    """``build_relationships``' client: every link step answers as an empty graph; the revoked-ids statements answer
    as ``answer`` says (a row, no row, or an exception)."""

    def __init__(self, answer: str = "row"):
        self.answer = answer
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    def connect(self):
        return True

    def read_link_levels(self):
        # 2026-11-30: the build reads the levels map of feed links before step 1 (``link_tlp``).
        import link_tlp

        return link_tlp.EMPTY_LINK_LEVELS

    def close(self):
        pass

    def run(self, query, parameters=None):
        self.calls.append((query, parameters))
        if "revoked_ids" in query and "apoc.periodic.iterate" not in query:
            if self.answer == "none" and "SET n.revoked_ids" in query:
                return []
            if self.answer == "raise" and "SET n.revoked_ids" in query:
                raise RuntimeError("constructed")
            return [{"c": 2}]
        if "apoc.periodic.iterate" in query:
            return [
                {"batches": 0, "total": 0, "errorMessages": {}, "failedBatches": 0, "failedOperations": 0,
                 "wasTerminated": False, "batch": {"errors": {}}, "operations": {"errors": {}}, "updateStatistics": {}}
            ]  # fmt: skip
        import build_relationships

        # (and step 1c's counts: nothing to recompute)
        return [{"c": 0, "count": 0, **dict.fromkeys(build_relationships._NODE_LIST_COUNT_KEYS, 0)}]


class TestTheStep:
    @pytest.fixture
    def run(self, monkeypatch):
        import build_relationships as br

        monkeypatch.setattr(br, "query_pause", lambda: None)

        def go(answer: str = "row"):
            client = _StepClient(answer)
            monkeypatch.setattr(br, "Neo4jClient", lambda: client)
            return br.build_relationships(), client

        return go

    def test_it_runs_before_step_one_and_the_run_succeeds(self, run, caplog):
        with caplog.at_level(logging.INFO):
            ok, client = run()
        assert ok is True
        revoked = [i for i, (q, _) in enumerate(client.calls) if "revoked_ids" in q]
        import build_relationships as br

        node_lists = client.calls.index((br._node_list_count_query("Malware"), {"link_levels": {}}))
        assert len(revoked) == 8 and max(revoked) < node_lists, "two statements per label, before step 1c"
        assert caplog.text.index("[ATTACK-REVOKED-IDS] set") < caplog.text.index("[LINK] 2d ")
        sets = [p for q, p in client.calls if "SET n.revoked_ids" in q]
        assert {p["mitre_source"] for p in sets} == {"mitre_attck"}
        pairs = {pair["successor"]: pair["ids"] for p in sets for pair in p["pairs"]}
        assert pairs["T1685"] == ["T1054", "T1089", "T1562", "T1562.001", "T1562.006"] and pairs["G0040"] == ["G0042"]
        (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[ATTACK-REVOKED-IDS] set")]
        assert line == "[ATTACK-REVOKED-IDS] set 8, removed 8 (map 2026.10.15)"
        (summary,) = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("[BUILD_RELATIONSHIPS SUMMARY]")
        ]
        assert " failures=0/22 " in summary and summary.endswith("revoked_ids=ok")

    @pytest.mark.parametrize("answer", ["none", "raise"])
    def test_a_failed_statement_fails_the_run_but_not_the_link_steps(self, run, caplog, answer):
        with caplog.at_level(logging.INFO):
            ok, client = run(answer)
        assert ok is False
        # every link step is the link compiler's (step 2d), which this client, without strict reads, does not run
        assert "[LINK] 2d " in caplog.text, "the build went on to its last step"
        (summary,) = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("[BUILD_RELATIONSHIPS SUMMARY]")
        ]
        assert " failures=0/22 " in summary and summary.endswith("revoked_ids=failed")
        assert any(
            r.levelno == logging.ERROR and "[ATTACK-REVOKED-IDS] Technique" in r.getMessage() for r in caplog.records
        )

    def test_the_pairs_keep_the_bounds_and_say_so(self, run, caplog, monkeypatch):
        """``revoked_ids`` hold at most 16 ids of at most 16 characters (B52; the real map gives at most 6 of at most
        9). Constructed map, built directly (``_parse`` rejects a malformed id): 17 predecessors of T1685 and one of
        17 characters, which sorts first."""
        import build_relationships as br

        long_id = "T0000.00000000000"
        assert len(long_id) == br._REVOKED_IDS_MAX_CHARS + 1
        short = [f"T9{i:03d}" for i in range(br._REVOKED_IDS_MAX_ITEMS + 1)]
        revoked = attack_revoked.RevokedAttackIds(
            loaded=True, version="constructed", techniques={i: "T1685" for i in [long_id] + short}
        )
        monkeypatch.setattr(br, "_load_revoked_ids", lambda: revoked)
        with caplog.at_level(logging.WARNING):
            ok, client = run()
        assert ok is True
        sets = [p for q, p in client.calls if "SET n.revoked_ids" in q and "MATCH (n:Technique)" in q]
        (pair,) = [pair for p in sets for pair in p["pairs"]]
        assert pair == {"successor": "T1685", "ids": short[: br._REVOKED_IDS_MAX_ITEMS]}
        warnings = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[ATTACK-REVOKED-IDS]")]
        assert warnings == ["[ATTACK-REVOKED-IDS] Technique T1685: 16 of 18 revoked ids kept (bound)"]

    def test_without_the_map_nothing_is_set_or_removed(self, run, caplog, monkeypatch):
        import build_relationships as br

        monkeypatch.setattr(br, "_load_revoked_ids", lambda: attack_revoked.RevokedAttackIds(problem="file not found"))
        with caplog.at_level(logging.INFO):
            ok, client = run()
        assert ok is True and not [q for q, _ in client.calls if "revoked_ids" in q]
        (summary,) = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("[BUILD_RELATIONSHIPS SUMMARY]")
        ]
        assert summary.endswith("revoked_ids=skipped")
        assert sum(1 for r in caplog.records if "[ATTACK-REVOKED-IDS]" in r.getMessage()) == 1
