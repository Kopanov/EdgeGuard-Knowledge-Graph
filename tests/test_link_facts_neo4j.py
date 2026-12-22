"""The facts of ``SOURCED_FROM`` on a real Neo4j (2026-12-19, build spec S1b: 0.2.3, S1-4, S1-T6, S1-T7, S1-T15).

An attribute's tag rows are facts (``link_facts``) on its node's edge to its feed, written in the node's own write: a
re-read replaces all facts of the attribute on every ``SOURCED_FROM`` edge of the node (GC-OB-retag, GC-MOVED), and an
edge left with no fact and no record entry is deleted. A curated package attribute's claims are facts on its subject's
curated claim edge to each curated ``Source`` (``MATCH`` the source, ``MERGE`` the edge, never a ``Source`` created),
whose ``tlp`` is the strictest level of its facts. The sync runs through ``MISPToNeo4jSync`` with the real
``Neo4jClient`` (``sync_to_neo4j`` or one event's ``_process_event_attributes``). Same guards as
``tests/test_actor_alias_merge_neo4j.py``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from pathlib import Path

import neo4j
import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS.parent / "scripts", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_records  # noqa: E402
import neo4j_client  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402
from source_registry import curated_source_ids  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

CURATED, CURATED_2 = curated_source_ids()[0], curated_source_ids()[1]
SOURCES = ("alienvault_otx", "misp", "nvd", "mitre_attck", "threatfox", CURATED, CURATED_2)
# Actor names as the importer writes them: the canonical lower-case name, which a claim matches exactly.
ACTOR = "example group 7"


def _uuid(n: int) -> str:
    return f"55555555-5555-4555-8555-{n:012d}"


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
        for source_id in SOURCES:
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


@pytest.fixture
def sync(client):
    s = rm.MISPToNeo4jSync(neo4j_client=client)
    s.neo4j = client
    return s


def _tag_of(source_id: str) -> str:
    return next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == source_id)


def _event(event_id, tags=(), info="EdgeGuard-test-2026-12-19"):
    return {"id": str(event_id), "info": info, "Tag": [{"name": t} for t in tags]}


def _attr(n, attr_type, value, tags=(), comment=""):
    return {
        "type": attr_type,
        "value": value,
        "uuid": _uuid(n),
        "id": str(8000 + n),
        "category": "Other",
        "comment": comment,
        "Tag": [{"name": t} for t in tags],
    }


def _write(sync, raw_driver, pairs):
    """Parse ``(attribute, event)`` pairs and write them as one sync pass (``sync_to_neo4j``)."""
    items = [sync.parse_attribute(a, e)[0] for a, e in pairs]
    sync.sync_to_neo4j(rm._dedupe_parsed_items([i for i in items if i]))
    _label_all(raw_driver)


def _removed_at(raw_driver, label, key, value):
    """The node's ``sourced_removed_at`` (2026-12-19, S2c): set when a write deleted one of its ``SOURCED_FROM``
    edges, so the settle's touched read finds the node (0.7.2)."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{label} {{{key}: $v}}) RETURN n.{link_records.SOURCED_REMOVED_AT} AS t", v=value
        ).data()
    return rows[0]["t"]


def _edges(raw_driver, label, key, value):
    """The node's SOURCED_FROM edges by source: their properties, the facts read as maps under ``_facts``."""
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (n:{label} {{{key}: $v}})-[r:SOURCED_FROM]->(s:Source) RETURN s.source_id AS s, properties(r) AS p",
            v=value,
        ).data()
    out = {}
    for row in rows:
        props = dict(row["p"])
        props["_facts"] = [json.loads(x) for x in props.get("link_facts") or []]
        out[row["s"]] = props
    return out


def _keys(edge):
    return sorted((f["a"], f["t"], f["k"], f["l"]) for f in edge["_facts"])


def _claims(claims):
    return "CURATED_CLAIMS:" + json.dumps({"c": claims})


def _package_attr(n, claims, name=ACTOR, tags=("tlp:white",), source=CURATED):
    return _attr(n, "threat-actor", name, tags=[_tag_of(source), *tags], comment=_claims(claims))


def _package_event(event_id="178", tags=("tlp:white",), source=CURATED):
    return _event(event_id, [_tag_of(source), *tags])


def _actor(sync, raw_driver, name=ACTOR, n=900, tags=("tlp:white",)):
    _write(sync, raw_driver, [(_attr(n, "threat-actor", name, tags=[_tag_of("misp"), *tags]), _event(1))])


# ----------------------------------------------------------------------------------- S1-T6: tag facts replaced
def test_a_reread_replaces_the_attribute_s_facts(client, raw_driver, sync):
    # GC-MOVED: the tag edited from one family to another; GC-OB-retag: the attribute re-tagged amber
    v = "moved.it.example"
    first = _attr(1, "domain", v, tags=[_tag_of("misp"), "tlp:white", 'misp-galaxy:malware="Family One"'])
    _write(sync, raw_driver, [(first, _event(52))])
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert _keys(edge) == [(_uuid(1), "INDICATES", "family one", "white")]
    assert edge["link_facts"][0].startswith(link_records.fact_prefix(_uuid(1)))

    moved = _attr(1, "domain", v, tags=[_tag_of("misp"), "tlp:amber", 'misp-galaxy:malware="Family Two"'])
    _write(sync, raw_driver, [(moved, _event(52))])
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert _keys(edge) == [(_uuid(1), "INDICATES", "family two", "amber")], "exactly the re-read's facts"

    untagged = _attr(1, "domain", v, tags=[_tag_of("misp"), "tlp:amber"])
    _write(sync, raw_driver, [(untagged, _event(52))])
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert "link_facts" not in edge or edge["link_facts"] is None, "no fact left: null, never []"


def test_a_copy_re_read_alone_replaces_only_its_own_facts(client, raw_driver, sync):
    v = "copies.it.example"
    a = _attr(2, "domain", v, tags=[_tag_of("misp"), "sector:energy"])
    b = _attr(3, "domain", v, tags=[_tag_of("misp"), 'misp-galaxy:malware="Family One"'])
    _write(sync, raw_driver, [(a, _event(60)), (b, _event(60))])
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert [(x[0], x[1]) for x in _keys(edge)] == [(_uuid(2), "TARGETS"), (_uuid(3), "INDICATES")]
    _write(sync, raw_driver, [(_attr(3, "domain", v, tags=[_tag_of("misp")]), _event(60))])
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert [(x[0], x[1]) for x in _keys(edge)] == [(_uuid(2), "TARGETS")]


def test_a_fact_follows_its_attribute_to_another_feed_and_the_old_edge_goes(client, raw_driver, sync):
    v = "feedmove.it.example"
    tags = ['misp-galaxy:malware="Family One"', "exploits:CVE-2026-0101"]
    _write(sync, raw_driver, [(_attr(4, "domain", v, tags=[_tag_of("misp"), *tags]), _event(70))])
    assert set(_edges(raw_driver, "Indicator", "value", v)) == {"misp"}
    assert _removed_at(raw_driver, "Indicator", "value", v) is None
    _write(sync, raw_driver, [(_attr(4, "domain", v, tags=[_tag_of("threatfox"), *tags]), _event(70))])
    edges = _edges(raw_driver, "Indicator", "value", v)
    assert set(edges) == {"threatfox"}, "the old edge held only this attribute's entry and facts"
    assert _removed_at(raw_driver, "Indicator", "value", v) is not None, "the deletion stamps the node (S2c)"
    assert [(x[1], x[2]) for x in _keys(edges["threatfox"])] == [
        ("EXPLOITS", "CVE-2026-0101"),
        ("INDICATES", "family one"),
    ]
    assert {f["f"] for f in edges["threatfox"]["_facts"]} == {"threatfox"}


def test_an_old_edge_keeps_another_attribute_s_facts(client, raw_driver, sync):
    v = "feedmove2.it.example"
    keep = _attr(5, "domain", v, tags=[_tag_of("misp"), "sector:energy"])
    move = _attr(6, "domain", v, tags=[_tag_of("misp"), 'misp-galaxy:malware="Family One"'])
    _write(sync, raw_driver, [(keep, _event(71)), (move, _event(71))])
    _write(
        sync,
        raw_driver,
        [(_attr(6, "domain", v, tags=[_tag_of("threatfox"), 'misp-galaxy:malware="Family One"']), _event(71))],
    )
    edges = _edges(raw_driver, "Indicator", "value", v)
    assert [x[0] for x in _keys(edges["misp"])] == [_uuid(5)]
    assert [x[0] for x in _keys(edges["threatfox"])] == [_uuid(6)]


def test_the_single_write_and_the_cve_batch_carry_facts(client, raw_driver, sync):
    _write(
        sync,
        raw_driver,
        [
            (
                _attr(
                    7,
                    "threat-actor",
                    ACTOR,
                    tags=[_tag_of("misp"), "tlp:green", 'misp-galaxy:mitre-attack-pattern="X - T1001"'],
                ),
                _event(80),
            ),
            (
                _attr(8, "malware-type", "family-three", tags=[_tag_of("misp"), "threat-actor:Example Group 8"]),
                _event(80),
            ),
            (_attr(9, "vulnerability", "CVE-2026-0102", tags=[_tag_of("nvd"), "sector:healthcare"]), _event(81)),
        ],
    )
    actor = _edges(raw_driver, "ThreatActor", "name", ACTOR)["misp"]
    assert _keys(actor) == [(_uuid(7), "EMPLOYS_TECHNIQUE", "T1001", "green")]
    malware = _edges(raw_driver, "Malware", "name", "family-three")["misp"]
    assert [(x[1], x[2]) for x in _keys(malware)] == [("ATTRIBUTED_TO", "example group 8")]
    cve = _edges(raw_driver, "CVE", "cve_id", "CVE-2026-0102")["nvd"]
    assert [(f["t"], f["to"], f["k"], f["e"]) for f in cve["_facts"]] == [("AFFECTS", "Sector", "healthcare", "81")]
    # a re-read of the CVE attribute without the tag removes its fact (the batch's prefix list)
    _write(sync, raw_driver, [(_attr(9, "vulnerability", "CVE-2026-0102", tags=[_tag_of("nvd")]), _event(81))])
    assert _edges(raw_driver, "CVE", "cve_id", "CVE-2026-0102")["nvd"]["_facts"] == []


def test_a_cve_fact_follows_its_attribute_to_another_feed(client, raw_driver, sync):
    # S1-3 / S1-4.1 on the CVE batch: the sector fact moves with its attribute; the old edge keeps the other
    # attribute's entry and fact, then goes when its last attribute moves.
    cve = "CVE-2026-0104"
    keep = _attr(13, "vulnerability", cve, tags=[_tag_of("nvd"), "sector:energy"])
    move = _attr(14, "vulnerability", cve, tags=[_tag_of("nvd"), "sector:healthcare"])
    _write(sync, raw_driver, [(keep, _event(82)), (move, _event(82))])
    assert set(_edges(raw_driver, "CVE", "cve_id", cve)) == {"nvd"}
    _write(
        sync, raw_driver, [(_attr(14, "vulnerability", cve, tags=[_tag_of("misp"), "sector:healthcare"]), _event(82))]
    )
    edges = _edges(raw_driver, "CVE", "cve_id", cve)
    assert [(f["a"], f["k"]) for f in edges["nvd"]["_facts"]] == [(_uuid(13), "energy")]
    assert [(f["a"], f["k"], f["f"]) for f in edges["misp"]["_facts"]] == [(_uuid(14), "healthcare", "misp")]
    _write(sync, raw_driver, [(_attr(13, "vulnerability", cve, tags=[_tag_of("misp"), "sector:energy"]), _event(82))])
    edges = _edges(raw_driver, "CVE", "cve_id", cve)
    assert set(edges) == {"misp"} and sorted(f["a"] for f in edges["misp"]["_facts"]) == [_uuid(13), _uuid(14)]


def test_a_fact_whose_end_node_is_missing_stays(client, raw_driver, sync):
    v = "missing-end.it.example"
    _write(
        sync,
        raw_driver,
        [(_attr(10, "domain", v, tags=[_tag_of("misp"), 'misp-galaxy:malware="Family Absent"']), _event(90))],
    )
    with raw_driver.session() as session:
        assert session.run("MATCH (m:Malware {name: 'family absent'}) RETURN count(m) AS c").single()["c"] == 0
    (edge,) = _edges(raw_driver, "Indicator", "value", v).values()
    assert [(x[1], x[2]) for x in _keys(edge)] == [("INDICATES", "family absent")]


def test_a_tool_sector_tag_is_counted_not_stored(client, raw_driver, sync):
    _write(
        sync,
        raw_driver,
        [(_attr(11, "text", "S0002 - Tool Two", tags=[_tag_of("mitre_attck"), "sector:energy"]), _event(91))],
    )
    assert sync.stats["tool_sector_tag_rows_dropped"] == 1
    edge = _edges(raw_driver, "Tool", "mitre_id", "S0002")["mitre_attck"]
    assert edge["_facts"] == [] and edge["record_tlps"]
    with raw_driver.session() as session:
        assert session.run("MATCH (:Tool)-[r:TARGETS]->() RETURN count(r) AS c").single()["c"] == 0


def test_an_item_write_strips_its_attribute_s_facts_from_a_curated_edge(client, raw_driver, sync):
    # 0.2.3: the strip reaches every SOURCED_FROM edge of the node, curated claim edges included, and recomputes or
    # deletes them. A fact of the attribute is planted on two curated edges beside another attribute's fact.
    _actor(sync, raw_driver, n=12)
    other = link_records.fact_entry(
        {
            "a": _uuid(99),
            "t": "EMPLOYS_TECHNIQUE",
            "to": "Technique",
            "k": "T1001",
            "q": "C",
            "f": CURATED,
            "l": "white",
            "e": "1",
        }
    )
    planted = link_records.fact_entry(
        {
            "a": _uuid(12),
            "t": "EMPLOYS_TECHNIQUE",
            "to": "Technique",
            "k": "T1002",
            "q": "C",
            "f": CURATED,
            "l": "red",
            "e": "1",
        }
    )
    with raw_driver.session() as session:
        session.run(
            "MATCH (n:ThreatActor {name: $n}), (a:Source {source_id: $c1}), (b:Source {source_id: $c2}) "
            "CREATE (n)-[:SOURCED_FROM {link_facts: $two, tlp: 'red'}]->(a), (n)-[:SOURCED_FROM {link_facts: [$p], tlp: 'red'}]->(b)",
            n=ACTOR,
            c1=CURATED,
            c2=CURATED_2,
            two=sorted([other, planted]),
            p=planted,
        ).consume()
    _actor(sync, raw_driver, n=12)
    edges = _edges(raw_driver, "ThreatActor", "name", ACTOR)
    assert set(edges) == {"misp", CURATED}, "the edge left with no fact and no record is deleted"
    assert edges[CURATED]["link_facts"] == [other] and edges[CURATED]["tlp"] == "white", "tlp recomputed"


# ----------------------------------------------------------------------------------- S1-T6/T7: curated claims
CLAIM_PROPS = {
    "edgeguard_managed",
    "source",
    "source_refs",
    "misp_event_ids",
    "link_facts",
    "tlp",
    "updated_at",
    "src_uuid",
    "trg_uuid",
}


def test_the_curated_claim_edge_has_exactly_its_form(client, raw_driver, sync):
    _actor(sync, raw_driver)
    with raw_driver.session() as session:
        sources_before = session.run("MATCH (s:Source) RETURN count(s) AS c").single()["c"]
    claims = [{"p": "uses_technique", "o": "T1001", "id": "c1"}, {"p": "uses_malware", "o": "family-one", "id": "c2"}]
    _write(sync, raw_driver, [(_package_attr(20, claims), _package_event())])
    edges = _edges(raw_driver, "ThreatActor", "name", ACTOR)
    claim = edges[CURATED]
    assert set(claim) - {"_facts"} == CLAIM_PROPS
    assert (claim["edgeguard_managed"], claim["source"], claim["source_refs"], claim["misp_event_ids"]) == (
        True,
        CURATED,
        [],
        [],
    )
    assert claim["src_uuid"] == compute_node_uuid("ThreatActor", {"name": ACTOR})
    assert claim["trg_uuid"] == compute_node_uuid("Source", {"source_id": CURATED})
    assert sorted((f["t"], f["k"], f["q"], f["f"], tuple(f["r"]), f["e"], f["a"]) for f in claim["_facts"]) == [
        ("EMPLOYS_TECHNIQUE", "T1001", "C", CURATED, (f"{CURATED}:c1",), "178", _uuid(20)),
        ("USES_MALWARE", "family-one", "C", CURATED, (f"{CURATED}:c2",), "178", _uuid(20)),
    ]
    assert claim["tlp"] == "white"
    with raw_driver.session() as session:
        assert session.run("MATCH (s:Source) RETURN count(s) AS c").single()["c"] == sources_before
        # S1-4.6: no node lists a curated source in n.source
        listed = session.run(
            "MATCH (n) WHERE any(s IN coalesce(n.source, []) WHERE s IN $c) RETURN count(n) AS c",
            c=list(curated_source_ids()),
        ).single()["c"]
        assert listed == 0


def _curated_listed(raw_driver):
    """S1-4.6: the number of nodes that list a curated source in n.source."""
    with raw_driver.session() as session:
        return session.run(
            "MATCH (n) WHERE any(s IN coalesce(n.source, []) WHERE s IN $c) RETURN count(n) AS c",
            c=list(curated_source_ids()),
        ).single()["c"]


def test_an_attribute_of_a_curated_source_without_claims_writes_no_node_and_no_record(client, raw_driver, sync):
    # S1-4.6 / 0.2.1 guard: an attribute tagged with a curated source whose comment holds no claims (hand-made or
    # edited MISP data) writes no node, so n.source never lists the curated source and the curated edge never holds a
    # record entry; claims that arrive later for the same subject keep the edge's exact form.
    plain = _attr(40, "threat-actor", "example group 10", tags=[_tag_of(CURATED), "tlp:white"])
    sync._process_event_attributes("178", _package_event(), [plain])
    _label_all(raw_driver)
    with raw_driver.session() as session:
        assert session.run("MATCH (n:ThreatActor {name: 'example group 10'}) RETURN count(n) AS c").single()["c"] == 0
    assert sync.stats["curated_source_items_skipped"] == 1 and _curated_listed(raw_driver) == 0
    # the subject exists through a feed: the curated attribute without claims still adds no edge to the curated Source
    _actor(sync, raw_driver, name="example group 10", n=41)
    sync._process_event_attributes("178", _package_event(), [plain])
    _label_all(raw_driver)
    assert set(_edges(raw_driver, "ThreatActor", "name", "example group 10")) == {"misp"}
    assert _curated_listed(raw_driver) == 0
    # its claims arrive: the curated edge has exactly the claim edge's form (facts only, no record_tlps)
    claimed = _package_attr(40, [{"p": "uses_technique", "o": "T1001", "id": "c1"}], name="example group 10")
    sync._process_event_attributes("178", _package_event(), [claimed])
    _label_all(raw_driver)
    claim = _edges(raw_driver, "ThreatActor", "name", "example group 10")[CURATED]
    assert set(claim) - {"_facts"} == CLAIM_PROPS and [f["k"] for f in claim["_facts"]] == ["T1001"]
    assert _curated_listed(raw_driver) == 0


def test_gc_r4c_a_ref_claim_and_a_bare_claim_on_one_curated_edge(client, raw_driver, sync):
    # GC-R4C (curated facts): #1 the ATT&CK edge record X1 (white, event 21); #2 claim coreideas:c1 (green) and #3 a
    # bare claim of the same source (no ref, green), two package attributes of one subject in event 31; #2' c1
    # re-tagged amber+strict. The facts keep their own identities (r=[ref] and r=[]) and the curated edge's tlp is
    # the strictest of its facts.
    technique = 'misp-galaxy:mitre-attack-pattern="X - T1001"'
    attack = _attr(50, "threat-actor", ACTOR, tags=[_tag_of("mitre_attck"), "tlp:white", technique])
    _write(sync, raw_driver, [(attack, _event(21))])
    ref = _package_attr(51, [{"p": "uses_technique", "o": "T1001", "id": "c1"}], tags=("tlp:green",))
    bare = _package_attr(52, [{"p": "uses_technique", "o": "T1001"}], tags=("tlp:green",))
    event = _package_event("31", tags=())
    _write(sync, raw_driver, [(ref, event), (bare, event)])

    def facts():
        edges = _edges(raw_driver, "ThreatActor", "name", ACTOR)
        return edges, sorted(
            (f["a"], f["t"], f["k"], f["q"], tuple(f["r"]), f["l"], f["e"]) for f in edges[CURATED]["_facts"]
        )

    edges, got = facts()
    assert got == [
        (_uuid(51), "EMPLOYS_TECHNIQUE", "T1001", "C", (f"{CURATED}:c1",), "green", "31"),
        (_uuid(52), "EMPLOYS_TECHNIQUE", "T1001", "C", (), "green", "31"),
    ]
    assert edges[CURATED]["tlp"] == "green"
    attack_facts = [(f["a"], f["k"], f["l"], f["e"]) for f in edges["mitre_attck"]["_facts"]]
    assert attack_facts == [(_uuid(50), "T1001", "white", "21")]
    # #2' alone: c1 re-tagged amber+strict; the bare claim keeps its own fact and level
    retagged = _package_attr(51, [{"p": "uses_technique", "o": "T1001", "id": "c1"}], tags=("tlp:amber+strict",))
    _write(sync, raw_driver, [(retagged, event)])
    edges, got = facts()
    assert got == [
        (_uuid(51), "EMPLOYS_TECHNIQUE", "T1001", "C", (f"{CURATED}:c1",), "amber+strict", "31"),
        (_uuid(52), "EMPLOYS_TECHNIQUE", "T1001", "C", (), "green", "31"),
    ]
    assert edges[CURATED]["tlp"] == "amber+strict"
    assert [(f["a"], f["l"]) for f in edges["mitre_attck"]["_facts"]] == [(_uuid(50), "white")], "the ATT&CK edge stays"
    assert "record_tlps" not in edges[CURATED] and _curated_listed(raw_driver) == 0


def test_checks_8_and_12b_pass_on_the_curated_edge(client, raw_driver, sync):
    import verify_fresh_baseline as vfb

    _actor(sync, raw_driver)
    _write(
        sync, raw_driver, [(_package_attr(21, [{"p": "uses_technique", "o": "T1001", "id": "c1"}]), _package_event())]
    )
    with raw_driver.session() as session:
        unmarked = session.run(
            "MATCH ()-[r:SOURCED_FROM]->(s:Source) WHERE s.source_id IN $c AND r.edgeguard_managed IS NULL RETURN count(r) AS c",
            c=list(curated_source_ids()),
        ).single()["c"]
        rows = {r["type"]: r for r in session.run(vfb._REL_PROVENANCE_SCAN).data()}
    assert unmarked == 0
    row = rows["SOURCED_FROM"]
    assert row["managed"] == row["edges"] == 2
    for prop in vfb.REL_PROVENANCE_CONTRACT["SOURCED_FROM"]:
        assert row[f"with_{prop}"] == row["managed"], prop


def test_updated_at_moves_and_tlp_follows_each_write(client, raw_driver, sync):
    _actor(sync, raw_driver)
    claims = [{"p": "uses_technique", "o": "T1001", "id": "c1"}]
    _write(sync, raw_driver, [(_package_attr(22, claims, tags=("tlp:amber",)), _package_event(tags=("tlp:amber",)))])
    first = _edges(raw_driver, "ThreatActor", "name", ACTOR)[CURATED]
    assert first["tlp"] == "amber"
    # a second package attribute, white, on the same edge: the strictest stays amber
    _write(
        sync,
        raw_driver,
        [(_package_attr(23, [{"p": "uses_technique", "o": "T1002", "id": "c2"}]), _package_event("179"))],
    )
    both = _edges(raw_driver, "ThreatActor", "name", ACTOR)[CURATED]
    assert both["tlp"] == "amber" and len(both["_facts"]) == 2 and both["updated_at"] > first["updated_at"]
    # the amber attribute re-read at white: the edge's tlp loosens to white, as an all-white item edge's does
    _write(sync, raw_driver, [(_package_attr(22, claims), _package_event())])
    claim = _edges(raw_driver, "ThreatActor", "name", ACTOR)[CURATED]
    item = _edges(raw_driver, "ThreatActor", "name", ACTOR)["misp"]
    assert claim["tlp"] == item["tlp"] == "white" and {f["l"] for f in claim["_facts"]} == {"white"}


def test_the_claim_level_is_the_strictest_tag(client, raw_driver, sync):
    # review finding 22: the attribute's white tag came first and used to be the level; the event is amber
    _actor(sync, raw_driver)
    _write(
        sync,
        raw_driver,
        [(_package_attr(24, [{"p": "uses_technique", "o": "T1001", "id": "c1"}]), _package_event(tags=("tlp:amber",)))],
    )
    claim = _edges(raw_driver, "ThreatActor", "name", ACTOR)[CURATED]
    assert [f["l"] for f in claim["_facts"]] == ["amber"] and claim["tlp"] == "amber"


@pytest.mark.parametrize("how", ["{not json", "repeated level"])
def test_a_fact_not_of_the_entry_form_reads_the_claim_edge_red_and_the_write_goes_ahead(
    client, raw_driver, sync, caplog, how
):
    """2026-12-20 (S2c follow-up): a curated claim edge's ``tlp`` reads the facts of the entry form only, as the link
    compiler does. The edge's amber fact is replaced by hand by one APOC cannot parse (``{not json``) or one APOC
    reads otherwise (the fact with ``"l":"white"`` appended: APOC keeps the last value); a second package attribute
    then writes a white claim to the same edge. The write goes ahead (before, the unparseable fact failed it) and the
    edge reads red (before, the repeated level folded it to white), as an item edge with a skipped entry does."""
    _actor(sync, raw_driver)
    claims = [{"p": "uses_technique", "o": "T1001", "id": "c1"}]
    _write(sync, raw_driver, [(_package_attr(22, claims, tags=("tlp:amber",)), _package_event(tags=("tlp:amber",)))])
    (fact,) = _edges(raw_driver, "ThreatActor", "name", ACTOR)[CURATED]["link_facts"]
    bad = "{not json" if how == "{not json" else fact[:-1] + ',"l":"white"}'
    assert not link_records.has_entry_form(bad, link_records.LINK_FACTS)
    edge = "MATCH (:ThreatActor {name: $n})-[sf:SOURCED_FROM]->(:Source {source_id: $s}) "
    with raw_driver.session() as session:
        session.run(edge + "SET sf.link_facts = [$x]", n=ACTOR, s=CURATED, x=bad).consume()
    with caplog.at_level(logging.ERROR):
        _write(
            sync,
            raw_driver,
            [(_package_attr(23, [{"p": "uses_technique", "o": "T1002", "id": "c2"}]), _package_event("179"))],
        )
    assert not [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    with raw_driver.session() as session:
        row = session.run(edge + "RETURN sf.link_facts AS x, sf.tlp AS tlp", n=ACTOR, s=CURATED).single()
    assert bad in row["x"] and len(row["x"]) == 2 and row["tlp"] == "red", dict(row)


def test_a_claim_moved_to_another_curated_source_leaves_the_old_edge(client, raw_driver, sync):
    _actor(sync, raw_driver)
    _write(
        sync, raw_driver, [(_package_attr(25, [{"p": "uses_technique", "o": "T1001", "id": "c1"}]), _package_event())]
    )
    assert CURATED in _edges(raw_driver, "ThreatActor", "name", ACTOR)
    assert _removed_at(raw_driver, "ThreatActor", "name", ACTOR) is None
    moved = [{"p": "uses_technique", "o": "T1001", "src": CURATED_2, "id": "g1"}]
    _write(sync, raw_driver, [(_package_attr(25, moved), _package_event())])
    edges = _edges(raw_driver, "ThreatActor", "name", ACTOR)
    assert CURATED not in edges, "the old curated edge, left empty, is deleted"
    assert _removed_at(raw_driver, "ThreatActor", "name", ACTOR) is not None, "the deletion stamps the node (S2c)"
    assert [(f["f"], f["r"]) for f in edges[CURATED_2]["_facts"]] == [(CURATED_2, [f"{CURATED_2}:g1"])]


def _runbook_curated_edge_removal():
    """Step 3 of the RUNBOOK's "Removing the layer without a re-feed" (2026-12-19, S1b), as the document gives it."""
    text = (TESTS.parent / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
    start = text.index("**Removing the layer without a re-feed.**")
    block = re.search(r"```cypher\n(.*?)```", text[start:], re.S)
    assert block is not None
    statements = [x.strip() for x in block.group(1).split(";") if x.strip()]
    step = [x for x in statements if "SOURCED_FROM" in x]
    assert len(step) == 1, statements
    return step[0]


def test_the_runbook_layer_removal_deletes_the_curated_claim_edges(client, raw_driver, sync):
    """Removing the curated layer by hand also deletes the claim edges (their facts would otherwise stay, since a
    deleted package event is never read again), names every registered curated source, and keeps the item edges."""
    statement = _runbook_curated_edge_removal()
    named = set(re.findall(r"'([a-z_]+)'", statement))
    assert named == set(curated_source_ids()), "the step names exactly the registered curated sources"

    _actor(sync, raw_driver)
    claims = [
        {"p": "uses_technique", "o": "T1001", "id": "c1"},
        {"p": "uses_technique", "o": "T1002", "src": CURATED_2, "id": "g1"},
    ]
    _write(sync, raw_driver, [(_package_attr(27, claims), _package_event())])
    assert {CURATED, CURATED_2, "misp"} <= set(_edges(raw_driver, "ThreatActor", "name", ACTOR))

    with raw_driver.session() as session:
        session.run(statement).consume()
    edges = _edges(raw_driver, "ThreatActor", "name", ACTOR)
    assert set(edges) == {"misp"}, "the curated claim edges are gone, the feed's item edge stays"
    assert edges["misp"]["record_tlps"], "the item edge keeps its record entry"


def test_a_claim_under_an_unregistered_source_or_a_missing_source_writes_nothing(client, raw_driver, sync):
    _actor(sync, raw_driver)
    with raw_driver.session() as session:
        session.run("MATCH (s:Source {source_id: $s}) DETACH DELETE s", s=CURATED_2).consume()
    claims = [
        {"p": "uses_technique", "o": "T1001", "src": "other_intel", "id": "o1"},
        {"p": "uses_technique", "o": "T1002", "src": CURATED_2, "id": "g1"},
    ]
    _write(sync, raw_driver, [(_package_attr(26, claims), _package_event())])
    assert sync.stats["curated_claims_unregistered_source"] == 1
    assert set(_edges(raw_driver, "ThreatActor", "name", ACTOR)) == {"misp"}
    with raw_driver.session() as session:
        assert (
            session.run(
                "MATCH (s:Source) WHERE s.source_id IN ['curated_other', $s] RETURN count(s) AS c", s=CURATED_2
            ).single()["c"]
            == 0
        )


def test_a_claim_whose_subject_a_later_run_creates_lands_in_that_run(client, raw_driver, sync):
    later = "example group 9"
    package = (_package_attr(27, [{"p": "uses_technique", "o": "T1001", "id": "c1"}], name=later), _package_event())
    # run 1: only the package; its subject is not in the graph
    sync._process_event_attributes("178", package[1], [package[0]])
    _label_all(raw_driver)
    assert sync.stats["curated_claims_subject_missing"] == 1
    with raw_driver.session() as session:
        assert session.run("MATCH (n:ThreatActor {name: $n}) RETURN count(n) AS c", n=later).single()["c"] == 0
    # run 2: a feed event creates the subject; the package, re-read after it, lands
    feed = _attr(28, "threat-actor", later, tags=[_tag_of("misp")])
    sync._process_event_attributes("2", _event(2), [feed])
    sync._process_event_attributes("178", package[1], [package[0]])
    _label_all(raw_driver)
    edges = _edges(raw_driver, "ThreatActor", "name", later)
    assert set(edges) == {"misp", CURATED} and [f["k"] for f in edges[CURATED]["_facts"]] == ["T1001"]
    assert sync.stats["curated_claims_subject_missing"] == 1


# ----------------------------------------------------------------------------------- S1-T15: logs
MARKERS = ("MKTITLE7Q", "MKDESC7Q", "MKNAME7Q")


def test_the_sync_logs_no_marker_and_no_fact_or_entry_text(client, raw_driver, sync, caplog):
    title, desc, name = MARKERS
    event = _event(301, ["tlp:amber"], info=f"Report {title} 2026-12-19")
    attrs = [
        _attr(
            30,
            "threat-actor",
            f"Group {name}",
            tags=[_tag_of("misp"), "tlp:amber", 'misp-galaxy:mitre-attack-pattern="X - T1001"'],
            comment=f"{desc} text",
        ),
        _attr(
            31,
            "malware-type",
            f"family {name}",
            tags=[_tag_of("misp"), "tlp:amber", f"threat-actor:Group {name}"],
            comment=f"{desc} text",
        ),
        _attr(
            32,
            "domain",
            f"{name.lower()}.example",
            tags=[_tag_of("misp"), "tlp:amber", f'misp-galaxy:malware="family {name}"', "sector:energy"],
            comment=desc,
        ),
        _attr(
            33, "vulnerability", "CVE-2026-0103", tags=[_tag_of("nvd"), "tlp:amber", "sector:healthcare"], comment=desc
        ),
        _attr(
            34, "text", "S0002 - Tool Two", tags=[_tag_of("mitre_attck"), "tlp:amber", "sector:energy"], comment=desc
        ),
    ]
    package_event = _package_event("302", tags=("tlp:amber",))
    package = [
        _package_attr(
            35,
            [{"p": "uses_technique", "o": "T1001", "id": "c1"}, {"p": "uses_tool", "o": "S0002", "src": "other_intel"}],
            name=f"group {name.lower()}",
            tags=("tlp:amber",),
        ),
        _package_attr(
            36, [{"p": "uses_technique", "o": "T1002", "id": "c2"}], name=f"absent {name.lower()}", tags=("tlp:amber",)
        ),
    ]
    caplog.set_level(logging.DEBUG)
    sync._process_event_attributes("301", event, attrs)
    sync._process_event_attributes("302", package_event, package)
    sync._log_record_inputs()
    _label_all(raw_driver)
    # the writes happened (so the logs are of a real sync), at amber
    assert _edges(raw_driver, "ThreatActor", "name", f"group {name.lower()}")[CURATED]["tlp"] == "amber"
    assert sync.stats["curated_claims_subject_missing"] == 1 and sync.stats["curated_claims_unregistered_source"] == 1
    ours = [r for r in caplog.records if not (r.name == "neo4j" or r.name.startswith("neo4j."))]
    assert ours, "the sync logged"
    leaks = [
        (record.name, record.levelname, record.getMessage()[:160])
        for record in ours
        if any(m in record.getMessage() for m in MARKERS + (name.lower(),))
        or '{"a":' in record.getMessage()
        or '"to":' in record.getMessage()
    ]
    assert leaks == [], "\n".join(map(str, leaks))


def test_a_failed_write_logs_no_marker_and_no_name(client, raw_driver, sync, caplog, monkeypatch):
    # S1-T15, the failure paths (B3 rule 6): an amber node whose edge write fails and a record the writer refuses (a
    # fact that is not JSON, D3). The failure lines name the node by its uuid and the attribute by its record key,
    # never by the name, and print the error's class and code, never the server's message (which can quote a stored
    # value). 2026-12-20 (S2c follow-up): a stored entry that does not parse no longer fails the edge write (the fold
    # skips it), so the edge statement's failure is the server's error, quoting the names, raised in its place.
    _title, desc, name = MARKERS
    family = f"family {name}"
    event = _event(303, ["tlp:amber"])
    malware = _attr(37, "malware-type", family, tags=[_tag_of("misp"), "tlp:amber"], comment=desc)
    sync._process_event_attributes("303", event, [malware])
    _label_all(raw_driver)
    quoted = f'Failed to invoke function `apoc.convert.fromJsonMap`: ["{name} {desc}"]'

    class _Session:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._session = self._inner.__enter__()
            return self

        def __exit__(self, *exc):
            return self._inner.__exit__(*exc)

        def run(self, query, *args, **kwargs):
            if "MERGE (n)-[r:SOURCED_FROM]->(s)" in query:
                code = "Neo.ClientError.Procedure.ProcedureCallFailed"
                raise neo4j.exceptions.Neo4jError._hydrate_neo4j(code=code, message=quoted)
            return self._session.run(query, *args, **kwargs)

        def __getattr__(self, attr):
            return getattr(self._session, attr)

    real_driver = client.driver

    class _Driver:
        def session(self, *args, **kwargs):
            return _Session(real_driver.session(*args, **kwargs))

        def __getattr__(self, attr):
            return getattr(real_driver, attr)

    monkeypatch.setattr(client, "driver", _Driver())
    caplog.clear()
    caplog.set_level(logging.DEBUG)
    sync._process_event_attributes("303", event, [malware])
    monkeypatch.setattr(client, "driver", real_driver)
    node = compute_node_uuid("Malware", {"name": family.lower()})
    lines = [r.getMessage() for r in caplog.records if r.name.startswith(("neo4j_client", "run_misp_to_neo4j"))]
    assert any("SOURCED_FROM relationship error (terminal)" in m and node in m for m in lines), lines
    assert any("[MERGE-RETURNED-FALSE] Malware" in m and _uuid(37) in m for m in lines), lines
    # the refused record: a fact that is not JSON fails the write before anything is stored
    bad_fact = {"a": _uuid(38), "t": "INDICATES", "to": "Malware", "k": "x", "q": "F", "f": "misp", "l": "amber"}
    bad_fact.update(e="303", c=float("nan"))
    refused = {"name": f"refused {name}", "tag": "misp", "source": ["misp"], "confidence_score": 0.5}
    refused.update(records=[{"a": _uuid(38), "e": "303", "l": "amber", "r": []}], facts=[bad_fact])
    assert client.merge_malware(refused, source_id="misp") is False
    lines = [r.getMessage() for r in caplog.records if r.name.startswith(("neo4j_client", "run_misp_to_neo4j"))]
    refused_node = compute_node_uuid("Malware", {"name": f"refused {name}".lower()})
    assert any("merge_node_with_source FAILED" in m and refused_node in m and "ValueError" in m for m in lines), lines
    ours = [r for r in caplog.records if not (r.name == "neo4j" or r.name.startswith("neo4j."))]
    leaks = [
        (record.name, record.levelname, record.getMessage()[:160])
        for record in ours
        if any(m in record.getMessage() for m in MARKERS + (name.lower(),)) or '{"a":' in record.getMessage()
    ]
    assert leaks == [], "\n".join(map(str, leaks))
