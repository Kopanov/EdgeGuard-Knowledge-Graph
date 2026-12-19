"""Two graph-data corrections of 2026-10 on a real Neo4j with APOC.

* ``Technique.is_subtechnique`` follows the ATT&CK id. Every sync wrote ``false`` onto every
  sub-technique, because the MISP round trip carries no flag (all 506 dotted Technique nodes of the
  hosted graph on 2026-10-16); the next merge of a sub-technique now sets ``true`` on the stored node
  (the baseline or a full sync; an incremental sync merges only the attributes MISP changed).
* ``Indicator → Malware`` by family names in ``r.sources`` only the feeds that state the indicator's
  family. OTX was listed among them although its collector never writes one, so a family-labelled IOC
  an OTX pulse also listed got OTX, with that pulse and its MISP event, on its link. OTX is still
  credited where the pulse names the family by the node's name, that name with an ATT&CK software id,
  or a name the twin merge folded into the node (``merged_from``); a pulse that names it only by
  another alias, which the family label matches, does not.

2026-12-19 (S2c): the link compiler's K6 writes these links (generators ``g9``, the family label of a record,
``mf``, and ``g9b``, the families an OTX record's pulse names, ``pf``), as the build's step 2d and the sync's
settle run it; the fixture holds the record entries the sync writes (``SOURCED_FROM.record_tlps``), where it
held the node lists and the edge refs that build steps 9 and 9b read.
Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``,
writes only nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)
from test_attack_revoked_objects import _parse, _technique  # noqa: E402
from test_entity_description_source import mitre_items, synced, written  # noqa: E402

import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

FIXTURE = f"""
CREATE (tf:Source:{LABEL} {{source_id: 'threatfox'}})
CREATE (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}})
CREATE (:Source:{LABEL} {{source_id: 'mitre_attck'}})
CREATE (:Malware:{LABEL} {{name: 'emotet', uuid: 'u-emotet', source: ['threatfox'], aliases: ['Heodo', 'geodo'],
        merged_from: ['geodo']}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1059.001', uuid: 'u-ps', is_subtechnique: false}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1059', uuid: 'u-csi', is_subtechnique: false}})
"""
# Per indicator: its value, the ThreatFox record (ref, event, family label) and the OTX record (ref, event, the
# families its pulse names).
INDICATORS = [
    ("listed", "198.51.100.7", ("threatfox:1001", "21", "Emotet"), ("alienvault_otx:p1", "31", [])),
    ("named", "198.51.100.8", ("threatfox:1002", "22", "Emotet"), ("alienvault_otx:p2", "32", ["Emotet"])),
    ("alias", "198.51.100.9", ("threatfox:1003", "23", "Heodo"), ("alienvault_otx:p3", "33", ["Heodo"])),
    ("folded", "198.51.100.10", ("threatfox:1004", "24", "Geodo"), ("alienvault_otx:p4", "34", ["Geodo"])),
]


def _write_indicators(session) -> None:
    for n, (name, value, (tf_ref, tf_event, family), (otx_ref, otx_event, pulse)) in enumerate(INDICATORS, 1):
        tf_record = {"a": f"{tf_event}/{n}", "e": tf_event, "l": "white", "r": [tf_ref], "mf": family}
        otx_record = {"a": f"{otx_event}/{n}", "e": otx_event, "l": "white", "r": [otx_ref]}
        if pulse:
            otx_record["pf"] = pulse
        session.run(
            f"MATCH (tf:Source:{LABEL} {{source_id: 'threatfox'}}), (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
            f"CREATE (i:Indicator:{LABEL} {{value: $v, indicator_type: 'ipv4', uuid: $u}}) "
            "CREATE (i)-[:SOURCED_FROM {record_tlps: [$tf], source_refs: [$tf_ref], misp_event_ids: [$tf_event]}]->(tf) "
            "CREATE (i)-[:SOURCED_FROM {record_tlps: [$otx], source_refs: [$otx_ref], misp_event_ids: [$otx_event]}]->(otx)",
            v=value,
            u=f"u-{name}",
            tf=link_records.record_entry(tf_record),
            tf_ref=tf_ref,
            tf_event=tf_event,
            otx=link_records.record_entry(otx_record),
            otx_ref=otx_ref,
            otx_event=otx_event,
        ).consume()


# ``listed``: ThreatFox labels the IOC and an OTX pulse lists it without naming the family.
# ``named``: the OTX pulse names the family too (the shape of all 12 Q9 links crediting OTX on the
# hosted graph of 2026-10-16). ``alias`` / ``folded``: ThreatFox and the pulse name the family by an
# alias of the node (Q9 matches ``m.aliases``); ``geodo`` is also a name the twin merge folded into the
# node (``merged_from``, which step 9b reads), ``Heodo`` is not. The Techniques are stored as the sync
# left them before 2026-10.


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(FIXTURE).consume()
        _write_indicators(session)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _q9(client):
    """The family-label links: K6 compiled (its ``g9`` and ``g9b`` together, as the build's step 2d runs it)."""
    result = lc.compile_kind(client, link_kinds.K6, {"link_levels": client.read_link_levels()})
    assert result.ok, result
    return result


_q9b = _q9


def _indicates(driver) -> dict:
    with driver.session() as session:
        rows = session.run(
            f"MATCH (i:Indicator:{LABEL})-[r:INDICATES]->(m:Malware:{LABEL} {{name: 'emotet'}}) "
            "RETURN i.value AS ioc, r.sources AS sources, r.source_refs AS refs, r.misp_event_ids AS events, "
            "r.match_type AS match_type, r.confidence_score AS confidence"
        ).data()
    links: dict = {}
    for row in rows:
        assert row["ioc"] not in links, f"one INDICATES link per indicator expected: {row['ioc']}"
        links[row["ioc"]] = {
            "sources": sorted(row["sources"]),
            "refs": sorted(row["refs"]),
            "events": sorted(row["events"]),
            "match_type": row["match_type"],
            "confidence": row["confidence"],
        }
    return links


THREATFOX_ONLY = {
    "sources": ["threatfox"],
    "refs": ["threatfox:1001"],
    "events": ["21"],
    "match_type": "malware_family",
    "confidence": 0.8,
}


def test_q9_names_only_the_feeds_that_state_the_family(client, raw_driver):
    _q9(client)
    links = _indicates(raw_driver)
    assert links["198.51.100.7"] == THREATFOX_ONLY, "OTX listed the IOC but stated no family"
    rows = lc.debug_kind(client, link_kinds.K6, {"link_levels": client.read_link_levels()})
    (named,) = [r for r in rows if r["start_uuid"] == "u-named"]
    assert {a["feed"] for a in named["assertions"] if a["g"] == "g9"} == {"threatfox"}, "g9 credits the label feed"
    assert {a["feed"] for a in named["assertions"] if a["g"] == "g9b"} == {"alienvault_otx"}, "g9b the pulse's"


def test_9b_still_credits_otx_where_its_pulse_names_the_family(client, raw_driver):
    _q9(client)
    _q9b(client)
    links = _indicates(raw_driver)
    assert links["198.51.100.8"] == {
        "sources": ["alienvault_otx", "threatfox"],
        "refs": ["alienvault_otx:p2", "threatfox:1002"],
        "events": ["22", "32"],
        "match_type": "malware_family",
        "confidence": 0.8,
    }, "the pulse names the family: 9b adds OTX's provenance and keeps Q9's evidence and confidence"
    assert links["198.51.100.7"] == THREATFOX_ONLY, "9b links only the families a pulse names"
    # A second compile changes nothing.
    assert _q9(client).stats["written"] == 0
    assert _indicates(raw_driver) == links


def test_9b_credits_otx_for_a_folded_name_and_not_for_another_alias(client, raw_driver):
    # The limit the documentation states: Q9 matches every alias of the node, 9b only the node's name,
    # that name with an ATT&CK software id, or a folded name; before 2026-10 Q9 itself credited OTX.
    _q9(client)
    _q9b(client)
    links = _indicates(raw_driver)
    assert links["198.51.100.9"] == {
        "sources": ["threatfox"],
        "refs": ["threatfox:1003"],
        "events": ["23"],
        "match_type": "malware_family",
        "confidence": 0.8,
    }, "the pulse names the family only by an alias 9b does not read: no OTX credit"
    assert links["198.51.100.10"] == {
        "sources": ["alienvault_otx", "threatfox"],
        "refs": ["alienvault_otx:p4", "threatfox:1004"],
        "events": ["24", "34"],
        "match_type": "malware_family",
        "confidence": 0.8,
    }, "the pulse names a name the twin merge folded into the node: 9b credits OTX"


def _technique_flags(driver) -> dict:
    with driver.session() as session:
        rows = session.run(f"MATCH (t:Technique:{LABEL}) RETURN t.mitre_id AS id, t.is_subtechnique AS flag").data()
    return {row["id"]: row["flag"] for row in rows}


def test_the_next_sync_marks_a_stored_sub_technique_and_leaves_its_parent(client, raw_driver):
    sub = synced(written("technique", mitre_items()["technique"]))  # T1059.001, as the sync reads it from MISP
    parent_record = _parse(
        [
            _technique(
                "attack-pattern--7385dfaf-6886-4229-9ecd-6fd678040830", "T1059", "Command and Scripting Interpreter"
            )
        ]
    )["techniques"][0]
    parent = synced(written("technique", parent_record))
    assert "is_subtechnique" not in sub and "is_subtechnique" not in parent, "MISP carries no flag"
    assert client.merge_technique(sub, source_id="mitre_attck")
    assert client.merge_technique(parent, source_id="mitre_attck")
    assert _technique_flags(raw_driver) == {"T1059.001": True, "T1059": False}
