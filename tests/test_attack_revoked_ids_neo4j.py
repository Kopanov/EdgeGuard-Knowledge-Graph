"""``revoked_ids`` and the ATT&CK node properties on a real Neo4j (2026-11-28).

``build_relationships`` writes ``revoked_ids`` (the ids ATT&CK revoked in favour of a node's id) from the pinned map
before its first link step, on the nodes EdgeGuard manages from MITRE's record only, and removes it where the node's
id is no successor any more; a map that cannot be read changes nothing. The MITRE merges replace ``platforms``,
``attack_domains`` and ``attack_url`` on each write, and another source's record leaves them. The maps here are
constructed from the real map's entries (T1086 -> T1059.001, G0042 -> G0040, S9000 -> S0508).

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only
nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import attack_revoked  # noqa: E402
import build_relationships as br  # noqa: E402
import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=["mitre_attck", "alienvault_otx"]
        )
        session.run(
            f"""
            CREATE (:Technique:{LABEL} {{mitre_id: 'T1059.001', edgeguard_managed: true, source: ['mitre_attck']}})
            CREATE (:Technique:{LABEL} {{mitre_id: 'T1685', edgeguard_managed: true, source: ['mitre_attck'],
                    revoked_ids: ['T9999']}})
            CREATE (:Technique:{LABEL} {{mitre_id: 'T1003', edgeguard_managed: true, source: ['mitre_attck'],
                    revoked_ids: ['T1000']}})
            CREATE (:ThreatActor:{LABEL} {{name: 'sidewinder', mitre_id: 'G0040', edgeguard_managed: true,
                    source: ['mitre_attck', 'alienvault_otx']}})
            CREATE (:ThreatActor:{LABEL} {{name: 'partner', mitre_id: 'G0040x', revoked_ids: ['G0001']}})
            CREATE (:Malware:{LABEL} {{name: 'otx twin', mitre_id: 'S0508', edgeguard_managed: true,
                    source: ['alienvault_otx']}})
            CREATE (:Tool:{LABEL} {{mitre_id: 'S0508', edgeguard_managed: true, source: ['mitre_attck']}})
            CREATE (:Technique:{LABEL} {{mitre_id: 'T1555.003', edgeguard_enriched: true, source: ['mitre_attck']}})
            """
        ).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _map(tmp_path: Path, name: str, techniques: dict, groups: dict, software: dict) -> attack_revoked.RevokedAttackIds:
    def section(entries):
        return {revoked: {"successor": successor} for revoked, successor in entries.items()}

    path = tmp_path / name
    path.write_text(
        json.dumps(
            {
                "version": name,
                "techniques": section(techniques),
                "groups": section(groups),
                "software": section(software),
            }
        )
    )
    revoked = attack_revoked.load_revoked_ids(path)
    assert revoked.loaded
    return revoked


def _revoked(driver) -> dict:
    with driver.session() as session:
        return {
            (r["label"], r["key"]): r["ids"]
            for r in session.run(
                f"MATCH (n:{LABEL}) WHERE NOT n:Source "
                "RETURN [l IN labels(n) WHERE l <> $label][0] AS label, coalesce(n.mitre_id, n.name) AS key, "
                "n.revoked_ids AS ids",
                label=LABEL,
            )
        }


def test_values_are_set_replaced_and_removed_as_the_map_changes(client, raw_driver, tmp_path, monkeypatch):
    first = _map(
        tmp_path,
        "m1",
        {"T1086": "T1059.001", "T1089": "T1685", "T1054": "T1685", "T1503": "T1555.003"},
        {"G0042": "G0040"},
        {"S9000": "S0508"},
    )
    monkeypatch.setattr(br, "_load_revoked_ids", lambda: first)
    assert br._revoked_ids_step(client) == "ok"
    got = _revoked(raw_driver)
    assert got[("Technique", "T1059.001")] == ["T1086"]
    assert got[("Technique", "T1685")] == ["T1054", "T1089"], "replaced"
    assert got[("Technique", "T1003")] is None, "an id that is no successor loses its value"
    assert got[("ThreatActor", "G0040")] == ["G0042"]
    assert got[("Tool", "S0508")] == ["S9000"]
    assert got[("Malware", "S0508")] is None, "a node without MITRE's record is not touched"
    assert got[("ThreatActor", "G0040x")] == ["G0001"], "a partner node (not managed) is never touched"
    # a partner's node that MITRE's record enriched (edgeguard_enriched, not managed) is not written either
    assert got[("Technique", "T1555.003")] is None

    second = _map(tmp_path, "m2", {"T1086": "T1059.001"}, {}, {})
    monkeypatch.setattr(br, "_load_revoked_ids", lambda: second)
    assert br._revoked_ids_step(client) == "ok"
    got = _revoked(raw_driver)
    assert got[("Technique", "T1059.001")] == ["T1086"]
    assert (
        got[("Technique", "T1685")] is None and got[("ThreatActor", "G0040")] is None and got[("Tool", "S0508")] is None
    )
    assert got[("ThreatActor", "G0040x")] == ["G0001"]


def test_without_the_map_nothing_is_removed(client, raw_driver, monkeypatch):
    monkeypatch.setattr(br, "_load_revoked_ids", lambda: attack_revoked.RevokedAttackIds(problem="file not found"))
    before = _revoked(raw_driver)
    assert br._revoked_ids_step(client) == "skipped"
    assert _revoked(raw_driver) == before


def test_the_real_map_on_the_nodes(client, raw_driver, monkeypatch):
    monkeypatch.setattr(br, "_load_revoked_ids", attack_revoked.load_revoked_ids)
    assert br._revoked_ids_step(client) == "ok"
    got = _revoked(raw_driver)
    assert got[("Technique", "T1685")] == ["T1054", "T1089", "T1562", "T1562.001", "T1562.006"]
    assert got[("ThreatActor", "G0040")] == ["G0042"] and got[("Tool", "S0508")] == ["S9000"]
    assert got[("Technique", "T1555.003")] is None, "the real map names it (T1503), but EdgeGuard does not manage it"


def test_a_mitre_write_replaces_the_attack_properties_and_another_source_leaves_them(client, raw_driver):
    tool = {"mitre_id": "S0508", "name": "Ngrok", "tag": "mitre_attck", "source": ["mitre_attck"]}
    first = dict(
        tool,
        platforms=["Windows", "Linux"],
        attack_domains=["enterprise"],
        attack_url="https://attack.mitre.org/software/S0508",
    )
    assert client.merge_tool(first, source_id="mitre_attck")
    assert client.merge_tool(dict(first, platforms=["macOS"]), source_id="mitre_attck")
    assert client.merge_tool(
        dict(first, platforms=["Android"], attack_domains=["mobile"], tag="alienvault_otx"), source_id="alienvault_otx"
    )
    with raw_driver.session() as session:
        node = session.run("MATCH (t:Tool {mitre_id: 'S0508'}) RETURN properties(t) AS p").single()["p"]
    assert node["platforms"] == ["macOS"], "replaced, never accumulated; another source's record leaves it"
    assert node["attack_domains"] == ["enterprise"] and node["attack_url"] == "https://attack.mitre.org/software/S0508"
