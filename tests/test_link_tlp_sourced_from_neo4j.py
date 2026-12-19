"""``SOURCED_FROM.tlp`` and the statement shape of the feed-link writers on a real Neo4j (2026-11-29, build spec L1-3,
O-D).

``SOURCED_FROM.tlp`` of an edge without record entries keeps the most restrictive level of the items a source gave a
node, and only tightens; the build reads it as the level of that source's assertion (kind F). 2026-12-19 (S1b, build
spec 0.2.2, O-D1): an edge with record entries takes its level from them, so it may loosen when a record is re-tagged
(``tests/test_link_records_writers_neo4j.py``). The sync's items always carry their records since S1b, so the three
"legacy edge" tests here pin the rule of an edge without entries only: one written before S1b, or by a write without
records; their items carry no record. It is written by the three writers of the edge: the
single write (``merge_node_with_source``), the batched indicator write and the batched CVE write. The node's own
``tlp`` keeps its rule. The levels of the statement shape the writers rely on are checked too: two rows of one link in
one batch both reach the link (each runs in its own ``CALL`` subquery), and the stored lists are what the next row
reads. Same guards as ``tests/test_actor_alias_merge_neo4j.py``.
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

import neo4j_client  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _label_all(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "misp", "nvd", "mitre_attck", "threatfox"):
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _label_all(raw_driver)


def _edge(raw_driver, label, key, value, source):
    with raw_driver.session() as session:
        record = session.run(
            f"MATCH (n:{label} {{{key}: $v}})-[r:SOURCED_FROM]->(:Source {{source_id: $s}}) "
            "RETURN r.tlp AS edge, n.tlp AS node",
            v=value,
            s=source,
        ).single()
    return (record["edge"], record["node"]) if record else None


def test_a_legacy_edge_on_the_single_write_keeps_the_most_restrictive_item_level(client, raw_driver):
    # L1-T14; 2026-12-19 (S1b): items without records, so an edge without entries
    data = {"name": "itmalware", "tag": "alienvault_otx", "source": ["alienvault_otx"], "confidence_score": 0.6}
    assert client.merge_malware(dict(data, tlp="green"), source_id="alienvault_otx")
    _label_all(raw_driver)
    assert _edge(raw_driver, "Malware", "name", "itmalware", "alienvault_otx") == ("green", "green")
    assert client.merge_malware(dict(data, tlp="amber"), source_id="alienvault_otx")
    assert _edge(raw_driver, "Malware", "name", "itmalware", "alienvault_otx") == ("amber", "amber")
    assert client.merge_malware(dict(data, tlp="white"), source_id="alienvault_otx")
    assert _edge(raw_driver, "Malware", "name", "itmalware", "alienvault_otx") == ("amber", "amber")
    # Another source's edge has its own level; the node keeps its most restrictive one.
    assert client.merge_malware(
        dict(data, tag="mitre_attck", source=["mitre_attck"], tlp="white"), source_id="mitre_attck"
    )
    _label_all(raw_driver)
    assert _edge(raw_driver, "Malware", "name", "itmalware", "mitre_attck") == ("white", "amber")
    # An item without a level leaves the edge as it is; an unknown level counts as amber on the edge only.
    assert client.merge_malware({k: v for k, v in data.items()}, source_id="alienvault_otx")
    assert _edge(raw_driver, "Malware", "name", "itmalware", "alienvault_otx") == ("amber", "amber")
    assert client.merge_malware(dict(data, tag="threatfox", source=["threatfox"], tlp="tlp:ex"), source_id="threatfox")
    _label_all(raw_driver)
    assert _edge(raw_driver, "Malware", "name", "itmalware", "threatfox")[0] == "amber"


def test_a_legacy_edge_on_the_batched_indicator_write_keeps_the_most_restrictive_item_level(client, raw_driver):
    # 2026-12-19 (S1b): items without records, so an edge without entries keeps only tightening
    item = {"indicator_type": "domain", "value": "it.example", "tag": "alienvault_otx", "confidence_score": 0.6}
    ok, errors = client.merge_indicators_batch([dict(item, tlp="green")], source_id="alienvault_otx")
    assert (ok, errors) == (1, 0)
    _label_all(raw_driver)
    assert _edge(raw_driver, "Indicator", "value", "it.example", "alienvault_otx") == ("green", "green")
    client.merge_indicators_batch([dict(item, tlp="amber")], source_id="alienvault_otx")
    client.merge_indicators_batch([dict(item, tlp="white")], source_id="alienvault_otx")
    assert _edge(raw_driver, "Indicator", "value", "it.example", "alienvault_otx") == ("amber", "amber")


def test_a_legacy_edge_on_the_batched_cve_write_keeps_the_most_restrictive_item_level(client, raw_driver):
    # 2026-12-19 (S1b): items without records, so an edge without entries keeps only tightening
    record = {"cve_id": "CVE-2024-0001", "tag": "nvd", "source": ["nvd"], "confidence_score": 0.9, "description": "x"}
    assert client.merge_cves_batch([(dict(record, tlp="green"), "nvd")]) == [True]
    _label_all(raw_driver)
    assert _edge(raw_driver, "CVE", "cve_id", "CVE-2024-0001", "nvd") == ("green", "green")
    assert client.merge_cves_batch([(dict(record, tlp="amber"), "nvd"), (dict(record, tlp="white"), "nvd")]) == [
        True,
        True,
    ]
    assert _edge(raw_driver, "CVE", "cve_id", "CVE-2024-0001", "nvd") == ("amber", "amber")


def test_two_rows_of_one_link_in_one_batch_both_reach_it(client, raw_driver):
    # O-D: a statement that reads a link's lists in a WITH and writes them in a SET gets an Eager; each row runs in
    # its own CALL subquery, so the second row reads what the first wrote. Ten records of one link in one batch.
    # 2026-12-19 (S2c): a Malware -> Technique link (the sync no longer writes Indicator -> Malware, the compiler does).
    with raw_driver.session() as session:
        session.run(
            f"CREATE (:Technique:{LABEL} {{mitre_id: 'T1566', uuid: 'u-t'}}) "
            f"CREATE (:Malware:{LABEL} {{name: 'itmalware', uuid: 'u-m'}})"
        ).consume()
    rows = [
        {
            "rel_type": "IMPLEMENTS_TECHNIQUE",
            "from_type": "Malware",
            "from_key": {"name": "itmalware"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1566"},
            "confidence": 0.6,
            "match_type": "otx_pulse",
            "source": "alienvault_otx",
            "source_refs": [f"alienvault_otx:p{n}"],
            "misp_event_id": str(n),
            "tlp": "amber" if n % 2 else "white",
        }
        for n in range(10)
    ]
    written = client.create_misp_relationships_batch(rows)
    assert (int(written), written.failed) == (10, 0)
    with raw_driver.session() as session:
        r = dict(session.run("MATCH ()-[r:IMPLEMENTS_TECHNIQUE]->() RETURN properties(r) AS p").single()["p"])
    assert r["source_refs"] == sorted(f"alienvault_otx:p{n}" for n in range(0, 10, 2))
    assert r["restricted_refs"] == sorted(f"amber|alienvault_otx:p{n}" for n in range(1, 10, 2))
    assert r["misp_event_ids"] == [str(n) for n in (8, 6, 4, 2, 0)]
    assert r["restricted_event_ids"] == [str(n) for n in (9, 7, 5, 3, 1)]
    assert r.get("tlp") is None


def _raw_data(raw_driver, label, key, value, source):
    import json

    with raw_driver.session() as session:
        record = session.run(
            f"MATCH (n:{label} {{{key}: $v}})-[r:SOURCED_FROM]->(:Source {{source_id: $s}}) RETURN r.raw_data AS raw",
            v=value,
            s=source,
        ).single()
    return json.loads(record["raw"])


def test_the_edge_holds_the_f_level_of_the_attribute_and_its_event(client, raw_driver):
    # Build spec 0.1, O-2, O-9: a partner's attribute without a tlp: tag in an event tagged tlp:amber is an F
    # assertion at amber. Its SOURCED_FROM edge holds amber (the level the build reads for the feed), the node keeps its
    # own rule (white, the attribute has no tag), and the item key stays out of raw_data.
    from unittest.mock import MagicMock

    import link_tlp
    import relationship_provenance as rp
    from run_misp_to_neo4j import MISPToNeo4jSync

    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.stats = {}
    event = {"id": "901", "info": "EdgeGuard-misp-2026-11-29", "Tag": [{"name": "tlp:amber"}]}
    attribute = {
        "type": "domain",
        "value": "amber-event.it.example",
        "uuid": "22222222-2222-4222-8222-000000000011",
        "category": "Network activity",
        "Tag": [],
    }
    item, _rows = sync.parse_attribute(attribute, event)
    assert (item["tag"], item["tlp"], item[link_tlp.F_TLP_KEY]) == ("misp", "white", "amber")
    assert client.merge_indicators_batch([item], source_id="misp") == (1, 0)
    _label_all(raw_driver)
    assert _edge(raw_driver, "Indicator", "value", "amber-event.it.example", "misp") == ("amber", "white")
    raw = _raw_data(raw_driver, "Indicator", "value", "amber-event.it.example", "misp")
    assert link_tlp.F_TLP_KEY not in raw and "records" not in raw
    # 2026-12-19 (S1b): the parsed item carries its record; the edge's one entry holds the attribute's F level.
    with raw_driver.session() as session:
        entries = session.run(
            "MATCH (:Indicator {value: $v})-[r:SOURCED_FROM]->(:Source {source_id: 'misp'}) RETURN r.record_tlps AS e",
            v="amber-event.it.example",
        ).single()["e"]
    assert [json.loads(e)["l"] for e in entries] == ["amber"]
    # The build reads the feed's assertion at that level (``prov_with``'s candidate).
    with raw_driver.session() as session:
        cands = session.run(
            "MATCH (n:Indicator {value: $v}) " + rp.prov_with("n", '["misp"]') + "RETURN _prov_cands AS c",
            v="amber-event.it.example",
        ).single()["c"]
    assert [(c["feed"], c["kind"], c["level"]) for c in cands] == [("misp", "F", "amber")]
    # The single write and the batched CVE write store the item's F level too, and keep it out of raw_data.
    malware = {"name": "itmalware", "tag": "misp", "source": ["misp"], "confidence_score": 0.5, "tlp": "white"}
    assert client.merge_malware(dict(malware, **{link_tlp.F_TLP_KEY: "red"}), source_id="misp")
    record = {"cve_id": "CVE-2024-0002", "tag": "misp", "source": ["misp"], "confidence_score": 0.5, "tlp": "white"}
    assert client.merge_cves_batch([(dict(record, **{link_tlp.F_TLP_KEY: "amber"}), "misp")]) == [True]
    _label_all(raw_driver)
    assert _edge(raw_driver, "Malware", "name", "itmalware", "misp") == ("red", "white")
    assert _edge(raw_driver, "CVE", "cve_id", "CVE-2024-0002", "misp") == ("amber", "white")
    for label, key, value in (("Malware", "name", "itmalware"), ("CVE", "cve_id", "CVE-2024-0002")):
        assert link_tlp.F_TLP_KEY not in _raw_data(raw_driver, label, key, value, "misp")
