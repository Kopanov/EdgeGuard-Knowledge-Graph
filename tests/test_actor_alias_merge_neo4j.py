"""The actor alias merge on a real Neo4j with APOC (2026-10).

Mocked sessions cannot show what ``apoc.refactor.mergeNodes`` does to property types. Its
``combine`` stores equal values as one string: two OTX names of one actor, both with ``source =
["alienvault_otx"]``, came out of the merge with ``source`` as a string, and ``apoc.coll.toSet`` on
it rolled back every batch. This module runs ``merge_alias_duplicate_actors`` on a database and
checks the node, its edges and their property types afterwards.

It runs only when ``EDGEGUARD_IT_NEO4J_URI`` is set (``EDGEGUARD_IT_NEO4J_USER``,
``EDGEGUARD_IT_NEO4J_PASSWORD``); the CI job ``neo4j-integration`` starts a throwaway Neo4j with
APOC for it. Every node it writes carries the label ``EdgeGuardIT``, and it refuses a database that
holds any other node.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

URI = os.getenv("EDGEGUARD_IT_NEO4J_URI", "")
if not URI and os.getenv("EDGEGUARD_IT_NEO4J_REQUIRED") == "1":  # the CI job: a skip would pass vacuously
    raise RuntimeError("EDGEGUARD_IT_NEO4J_REQUIRED=1 but EDGEGUARD_IT_NEO4J_URI is not set")
pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

if URI:
    os.environ.setdefault("NEO4J_PASSWORD", "integration-test")
    os.environ.setdefault("MISP_API_KEY", "integration-test")

from neo4j import GraphDatabase  # noqa: E402

import enrichment_jobs  # noqa: E402
import neo4j_client  # noqa: E402

LABEL = "EdgeGuardIT"

# Live cases from the 730-day graph (2026-10-15): an ATT&CK alias, two OTX names of one actor (the
# blocker), a never_merge name, and two ATT&CK nodes that are never merged.
FIXTURE = f"""
CREATE (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}})
CREATE (mitre:Source:{LABEL} {{source_id: 'mitre_attck'}})
CREATE (apt28:ThreatActor:{LABEL} {{name: 'apt28', uuid: 'u-apt28', source: ['mitre_attck', 'alienvault_otx'],
        aliases: ['APT28', 'Fancy Bear'], zone: ['global']}})
CREATE (fb:ThreatActor:{LABEL} {{name: 'fancy bear', uuid: 'u-fb', source: ['alienvault_otx'], zone: ['global']}})
CREATE (clop:ThreatActor:{LABEL} {{name: 'clop', uuid: 'u-clop', source: ['alienvault_otx'], zone: ['global'],
        pulse_ids: ['p1'], uses_malware: ['clop ransomware']}})
CREATE (cl0p:ThreatActor:{LABEL} {{name: 'cl0p', uuid: 'u-cl0p', source: ['alienvault_otx'], zone: ['global'],
        pulse_ids: ['p1'], uses_malware: ['clop dropper'], uses_tools: ['S0002']}})
CREATE (medusa:ThreatActor:{LABEL} {{name: 'medusa', uuid: 'u-medusa', source: ['alienvault_otx']}})
CREATE (mg:ThreatActor:{LABEL} {{name: 'medusa group', uuid: 'u-mg', source: ['mitre_attck'], aliases: ['Medusa']}})
CREATE (apt29:ThreatActor:{LABEL} {{name: 'apt29', uuid: 'u-apt29', source: ['mitre_attck'], aliases: ['UNC2452']}})
CREATE (unc:ThreatActor:{LABEL} {{name: 'unc2452', uuid: 'u-unc', source: ['mitre_attck']}})
CREATE (m:Malware:{LABEL} {{name: 'clop ransomware', uuid: 'u-m'}})
CREATE (t:Technique:{LABEL} {{mitre_id: 'T1486', uuid: 'u-t'}})
CREATE (m)-[:ATTRIBUTED_TO {{sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p1'],
        misp_event_ids: ['1'], match_type: 'otx_pulse', confidence: 0.5, src_uuid: 'u-m', trg_uuid: 'u-clop'}}]->(clop)
CREATE (m)-[:ATTRIBUTED_TO {{sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p1'],
        misp_event_ids: ['1'], match_type: 'otx_pulse', confidence: 0.5, src_uuid: 'u-m', trg_uuid: 'u-cl0p'}}]->(cl0p)
CREATE (cl0p)-[:USES_TECHNIQUE {{sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p2'],
        misp_event_ids: ['2'], src_uuid: 'u-cl0p', trg_uuid: 'u-t'}}]->(t)
CREATE (clop)-[:SOURCED_FROM {{source: 'alienvault_otx', src_uuid: 'u-clop'}}]->(otx)
CREATE (cl0p)-[:SOURCED_FROM {{source: 'alienvault_otx', src_uuid: 'u-cl0p'}}]->(otx)
CREATE (ps:Technique:{LABEL} {{mitre_id: 'T1059.001', uuid: 'u-ps'}})
CREATE (clop)-[:EMPLOYS_TECHNIQUE {{match_type: 'otx_pulse', confidence_score: 0.6, sources: ['alienvault_otx'],
        source_refs: ['alienvault_otx:p3'], src_uuid: 'u-clop', trg_uuid: 'u-ps'}}]->(ps)
CREATE (cl0p)-[:EMPLOYS_TECHNIQUE {{match_type: 'coreideas_curated', confidence_score: 0.85, sources: ['coreideas'],
        source_refs: ['coreideas:c1'], cited_ids: ['T1086'], src_uuid: 'u-cl0p', trg_uuid: 'u-ps'}}]->(ps)
CREATE (dropper:Malware:{LABEL} {{name: 'clop dropper', uuid: 'u-dropper'}})
CREATE (dropper)-[:ATTRIBUTED_TO {{match_type: 'otx_pulse', confidence_score: 0.6, sources: ['alienvault_otx'],
        src_uuid: 'u-dropper', trg_uuid: 'u-clop'}}]->(clop)
CREATE (dropper)-[:ATTRIBUTED_TO {{match_type: 'malware_family', confidence_score: 0.7, sources: ['threatfox'],
        src_uuid: 'u-dropper', trg_uuid: 'u-cl0p'}}]->(cl0p)
CREATE (fb)-[:SOURCED_FROM {{source: 'alienvault_otx', src_uuid: 'u-fb'}}]->(otx)
CREATE (apt28)-[:SOURCED_FROM {{source: 'mitre_attck', src_uuid: 'u-apt28'}}]->(mitre)
"""


# The times of an open and of an amber assertion (the open-view rule of the merge, 2026-11-29).
OPEN_TIME = "2026-11-01T00:00:00Z"
AMBER_TIME = "2020-01-01T00:00:00Z"
# A link of a kind the link compiler does not write: the statement that gives an actor one, and the canonical's.
TARGETS_SECTOR_CREATE = (
    f"MATCH (a:ThreatActor {{{{name: '{{actor}}'}}}}) MERGE (s:Sector:{LABEL} {{{{name: 'itsector'}}}}) "
    "CREATE (a)-[r:TARGETS]->(s)"
)
TARGETS_SECTOR = "(:ThreatActor {name: 'clop'})-[r:TARGETS]->(:Sector {name: 'itsector'})"


def _actor(key, synonyms=(), attack=None):
    return {"name": key, "key": key, "mitre_attack": attack, "origins": [], "records": [], "synonyms": list(synonyms)}


REFERENCE = {
    "schema_version": 1,
    "version": "2026.10.15",
    "actors": [
        _actor("apt28", ["fancy bear"], "G0007"),
        _actor("apt29", ["unc2452"], "G0016"),
        _actor("clop", ["cl0p"]),
        _actor("medusa group", [], "G1051"),
    ],
    "ambiguous": [{"key": "medusa", "actors": ["medusa group"], "never_merge": {"reason": "test"}}],
}


def open_test_database():
    """The throwaway database's driver, for a module-scoped fixture (shared by the Neo4j integration
    tests): waits up to 120 s for the server, refuses a database that holds a node this suite did not
    write or has no APOC, and removes the suite's nodes when the module is done."""
    driver = GraphDatabase.driver(
        URI, auth=(os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", ""))
    )
    deadline = time.monotonic() + 120
    while True:
        try:
            driver.verify_connectivity()
            break
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
    with driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
        if foreign:
            driver.close()
            pytest.fail(f"refusing to run: the database holds {foreign} nodes this test did not write")
        try:
            session.run("RETURN apoc.version() AS v").single()
        except Exception as exc:
            driver.close()
            pytest.fail(f"APOC is not installed on the test database: {exc}")
    yield driver
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
    driver.close()


def fail_after_the_merge(label: str) -> str:
    """A normalisation statement for ``label`` that fails once the batch's merge statement has run in
    the same transaction (the canonical then carries ``merged_from``), as a lost lock or a dropped
    connection after the merge would (2026-10-16)."""
    return (
        "UNWIND $canonicals AS cname\n"
        f"MATCH (c:{label} {{name: cname}})\n"
        "CALL apoc.util.validate(c.merged_from IS NOT NULL, 'failure after the merge of %s', [cname])\n"
        "RETURN count(c) AS normalised_edges"
    )


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def graph(raw_driver, monkeypatch, tmp_path):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(FIXTURE)
    path = tmp_path / "canonical_threat_actors.json"
    path.write_text(json.dumps(REFERENCE), encoding="utf-8")
    monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(path))
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    # 2026-12-19 (S2c, build spec S2-14): the job compiles the merged nodes' links after its last batch, through the
    # client's reads (``run_strict``, ``read_link_levels``): a Neo4jClient on the test database.
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    yield client, raw_driver
    client.close()


def _one(driver, query, **params):
    with driver.session() as session:
        record = session.run(query, **params).single()
        return record.data() if record else None


def _rows(driver, query, **params):
    with driver.session() as session:
        return [r.data() for r in session.run(query, **params)]


def _names(driver):
    with driver.session() as session:
        return sorted(r["name"] for r in session.run(f"MATCH (a:ThreatActor:{LABEL}) RETURN a.name AS name"))


class TestMergeOnNeo4j:
    def test_apoc_combine_stores_two_equal_lists_as_one_string(self, graph):
        """Why the merge statement wraps lists: on this database, ``combine`` turns two equal
        single-element lists into a string, which ``apoc.coll.toSet`` cannot take. If APOC changes
        this, the test says so; the wrapping stays correct either way."""
        _, driver = graph
        with driver.session() as session:
            record = session.run(
                "MATCH (c:ThreatActor {name: 'clop'}), (d:ThreatActor {name: 'cl0p'}) "
                "CALL apoc.refactor.mergeNodes([c, d], {properties: {source: 'combine', `.*`: 'discard'}, "
                "mergeRels: true, produceSelfRel: false}) YIELD node "
                "RETURN apoc.meta.cypher.type(node.source) AS source_type, node.source AS source"
            ).single()
        assert (record["source_type"], record["source"]) == ("STRING", "alienvault_otx")

    def test_two_names_with_the_same_single_source_merge_and_keep_lists(self, graph):
        client, driver = graph
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert res["errors"] == 0 and res["apoc_missing"] == 0
        assert res["merged"] == 2  # fancy bear -> apt28 (both rules), cl0p -> clop (reference)
        assert res["skipped_blocked"] == 1  # medusa: never_merge in the reference
        assert _names(driver) == ["apt28", "apt29", "clop", "medusa", "medusa group", "unc2452"]

        clop = _one(
            driver,
            "MATCH (a:ThreatActor {name: 'clop'}) RETURN a.source AS source, a.zone AS zone, "
            "a.aliases AS aliases, a.pulse_ids AS pulse_ids, a.uuid AS uuid, a.merged_from AS merged_from, "
            "a.uses_malware AS uses_malware, a.uses_tools AS uses_tools",
        )
        clop["uses_malware"] = sorted(clop["uses_malware"])  # APOC keeps the canonical's entries first
        assert clop == {
            "source": ["alienvault_otx"],
            "zone": ["global"],
            "aliases": ["cl0p"],
            "pulse_ids": ["p1"],
            "uuid": "u-clop",
            "merged_from": ["cl0p"],  # explainability: the nodes this job folded in, apart from aliases
            "uses_malware": ["clop dropper", "clop ransomware"],  # the duplicate's claims are kept
            "uses_tools": ["S0002"],  # a single list ("combine" of one side) stays a list
        }
        apt28 = _one(
            driver,
            "MATCH (a:ThreatActor {name: 'apt28'}) RETURN a.aliases AS aliases, a.source AS source, "
            "a.merged_from AS merged_from",
        )
        assert set(apt28["aliases"]) == {"APT28", "Fancy Bear", "fancy bear"}
        assert sorted(apt28["source"]) == ["alienvault_otx", "mitre_attck"]
        assert apt28["merged_from"] == ["fancy bear"]
        untouched = _one(driver, "MATCH (a:ThreatActor {name: 'apt29'}) RETURN a.merged_from AS merged_from")
        assert untouched == {"merged_from": None}

    def test_edges_move_collapse_and_keep_their_types(self, graph):
        client, driver = graph
        enrichment_jobs.merge_alias_duplicate_actors(client)
        attributed = _one(
            driver,
            "MATCH (:Malware {name: 'clop ransomware'})-[r:ATTRIBUTED_TO]->(a:ThreatActor) "
            "RETURN count(r) AS n, collect(a.name) AS actors, head(collect(r.sources)) AS sources, "
            "head(collect(r.source_refs)) AS refs, head(collect(r.misp_event_ids)) AS events, "
            "head(collect(r.trg_uuid)) AS trg",
        )
        assert attributed == {
            "n": 1,
            "actors": ["clop"],
            "sources": ["alienvault_otx"],
            "refs": ["alienvault_otx:p1"],
            "events": ["1"],
            "trg": "u-clop",
        }
        technique = _one(
            driver,
            "MATCH (a:ThreatActor)-[r:USES_TECHNIQUE]->(:Technique {mitre_id: 'T1486'}) "
            "RETURN a.name AS actor, r.src_uuid AS src, r.sources AS sources",
        )
        assert technique == {"actor": "clop", "src": "u-clop", "sources": ["alienvault_otx"]}
        sourced = _one(
            driver,
            "MATCH (:ThreatActor {name: 'clop'})-[r:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
            "RETURN count(r) AS n, head(collect(r.source)) AS source",
        )
        assert sourced == {"n": 1, "source": "alienvault_otx"}  # the scalar source id stays a scalar

    def test_collapsed_edges_keep_the_strongest_evidence_and_every_cited_id(self, graph):
        """Parallel edges of the canonical and a duplicate collapse into one: it keeps the union of
        their provenance lists, cited ids included, and the strongest evidence's label and
        confidence, here the duplicate's (outgoing and incoming alike)."""
        client, driver = graph
        enrichment_jobs.merge_alias_duplicate_actors(client)
        employs = _one(
            driver,
            "MATCH (:ThreatActor {name: 'clop'})-[r:EMPLOYS_TECHNIQUE]->(:Technique {mitre_id: 'T1059.001'}) "
            "RETURN count(r) AS n, head(collect(r.match_type)) AS match_type, head(collect(r.confidence_score)) AS confidence, "
            "head(collect(r.sources)) AS sources, head(collect(r.source_refs)) AS refs, head(collect(r.cited_ids)) AS cited",
        )
        assert employs["n"] == 1
        assert (employs["match_type"], employs["confidence"]) == ("coreideas_curated", 0.85)
        assert sorted(employs["sources"]) == ["alienvault_otx", "coreideas"]
        assert sorted(employs["refs"]) == ["alienvault_otx:p3", "coreideas:c1"]
        assert employs["cited"] == ["T1086"]
        attributed = _one(
            driver,
            "MATCH (:Malware {name: 'clop dropper'})-[r:ATTRIBUTED_TO]->(:ThreatActor {name: 'clop'}) "
            "RETURN count(r) AS n, head(collect(r.match_type)) AS match_type, head(collect(r.confidence_score)) AS confidence, "
            "head(collect(r.sources)) AS sources",
        )
        assert (attributed["n"], attributed["match_type"], attributed["confidence"]) == (1, "malware_family", 0.7)
        assert sorted(attributed["sources"]) == ["alienvault_otx", "threatfox"]

    def test_the_merge_keeps_the_most_restrictive_node_tlp_and_the_least_restrictive_feed_link_tlp(self, graph):
        """TLP is never loosened on a node by a merge (2026-10): an amber duplicate folded into a white
        canonical leaves it amber, a canonical stricter than its duplicate keeps its level. A collapsed feed link
        (2026-11-29, ``link_tlp``) takes the least restrictive ``r.tlp`` of its group, since each edge is one record's
        statement of the same fact; a campaign link keeps the most restrictive. An edge group without one stays
        without."""
        client, driver = graph
        with driver.session() as session:
            session.run("MATCH (a:ThreatActor {name: 'clop'}) SET a.tlp = 'white'")
            session.run("MATCH (a:ThreatActor {name: 'cl0p'}) SET a.tlp = 'amber'")
            session.run("MATCH (a:ThreatActor {name: 'apt28'}) SET a.tlp = 'amber+strict'")
            session.run("MATCH (a:ThreatActor {name: 'fancy bear'}) SET a.tlp = 'green'")
            session.run(
                "MATCH (:ThreatActor {name: 'clop'})-[r:EMPLOYS_TECHNIQUE]->(:Technique {mitre_id: 'T1059.001'}) "
                "SET r.tlp = 'green'"
            )
            session.run(
                "MATCH (:ThreatActor {name: 'cl0p'})-[r:EMPLOYS_TECHNIQUE]->(:Technique {mitre_id: 'T1059.001'}) "
                "SET r.tlp = 'amber'"
            )
            session.run(
                f"MATCH (c:ThreatActor {{name: 'clop'}}), (d:ThreatActor {{name: 'cl0p'}}) "
                f"CREATE (k:Campaign:{LABEL} {{name: 'it campaign', uuid: 'u-k'}}) "
                "CREATE (c)-[:RUNS {tlp: 'green', sources: ['alienvault_otx']}]->(k) "
                "CREATE (d)-[:RUNS {tlp: 'amber', sources: ['coreideas']}]->(k)"
            )
        enrichment_jobs.merge_alias_duplicate_actors(client)
        tlp = {r["name"]: r["tlp"] for r in _rows(driver, "MATCH (a:ThreatActor) RETURN a.name AS name, a.tlp AS tlp")}
        assert (tlp["clop"], tlp["apt28"]) == ("amber", "amber+strict")
        assert "cl0p" not in tlp and "fancy bear" not in tlp
        employs = _one(
            driver,
            "MATCH (:ThreatActor {name: 'clop'})-[r:EMPLOYS_TECHNIQUE]->(:Technique {mitre_id: 'T1059.001'}) "
            "RETURN count(r) AS n, head(collect(r.tlp)) AS tlp",
        )
        assert employs == {"n": 1, "tlp": "green"}
        runs = _one(
            driver,
            "MATCH (:ThreatActor {name: 'clop'})-[r:RUNS]->(:Campaign) RETURN count(r) AS n, head(collect(r.tlp)) AS tlp",
        )
        assert runs == {"n": 1, "tlp": "amber"}
        attributed = _one(
            driver,
            "MATCH (:Malware {name: 'clop dropper'})-[r:ATTRIBUTED_TO]->(:ThreatActor {name: 'clop'}) RETURN r.tlp AS tlp",
        )
        assert attributed == {"tlp": None}

    def test_an_amber_only_link_and_an_open_link_collapse_into_an_open_link(self, graph):
        """L1-T18: the duplicate's link rests only on an amber claim, the canonical's on an open OTX record. The
        collapsed link keeps both splits (lists combined, one entry per key), has no ``tlp``, takes the least
        ``attribute_tlp``, and its label and confidence are the open edge's although the amber one is stronger. Two
        equal one-entry lists come out of APOC's ``combine`` as a string and are wrapped again; two entries of one key
        keep the most restrictive. The merge combines no own link of a kind the link compiler writes (the compile after
        the merge writes it from its inputs), so the rule is shown on one it does not write, an actor's ``TARGETS``. No writer
        gives this kind cited ids; the test sets them, since the rule covers them."""
        client, driver = graph
        with driver.session() as session:
            session.run(
                f"{TARGETS_SECTOR_CREATE.format(actor='clop')} "
                "SET r.match_type = 'otx_pulse', r.confidence_score = 0.6, r.sources = ['alienvault_otx'], "
                "r.source_refs = ['alienvault_otx:p3'], r.misp_event_ids = ['3'], r.attribute_tlp = 'green', "
                "r.edgeguard_managed = true, r.restricted_refs = ['amber|coreideas:c8', 'amber|coreideas:c9'], "
                "r.restricted_event_ids = ['9'], r.claim_tlps = ['amber|coreideas:c8', 'amber|coreideas:c9'], "
                "r.cited_ids = ['T1193'], r.created_at = datetime($open), r.imported_at = datetime($open)",
                open=OPEN_TIME,
            )
            session.run(
                f"{TARGETS_SECTOR_CREATE.format(actor='cl0p')} "
                "SET r.sources = [], r.source_refs = [], r.misp_event_ids = [], r.tlp = 'amber', r.edgeguard_managed = true, "
                "r.restricted_refs = ['red|coreideas:c9', 'amber|alienvault_otx:p9'], r.restricted_event_ids = ['9'], "
                "r.claim_tlps = ['amber|coreideas:c9'], r.confidence_score = 0.95, r.match_type = 'coreideas_curated', "
                "r.cited_ids = ['T9999'], r.created_at = datetime($amber), r.imported_at = datetime($amber)",
                amber=AMBER_TIME,
            )
        enrichment_jobs.merge_alias_duplicate_actors(client)
        uses = _rows(driver, f"MATCH {TARGETS_SECTOR} RETURN properties(r) AS p")
        assert len(uses) == 1
        r = uses[0]["p"]
        assert (r["match_type"], r["confidence_score"]) == ("otx_pulse", 0.6)
        assert r.get("tlp") is None and r["attribute_tlp"] == "green"
        assert r["sources"] == ["alienvault_otx"] and r["source_refs"] == ["alienvault_otx:p3"]
        # The entries are united, one per key at the most restrictive level, sorted.
        assert r["restricted_refs"] == ["amber|alienvault_otx:p9", "amber|coreideas:c8", "red|coreideas:c9"]
        assert r["claim_tlps"] == ["amber|coreideas:c8", "amber|coreideas:c9"] and r["restricted_event_ids"] == ["9"]
        # 0.5, the open-view rule: the cited ids and the times are the open edge's, never the amber edge's.
        assert r["cited_ids"] == ["T1193"]
        assert (r["created_at"].iso_format()[:10], r["imported_at"].iso_format()[:10]) == (
            OPEN_TIME[:10],
            OPEN_TIME[:10],
        )
        # L1-T17: 17z1, 17z2, 18a and 18b find no defect on the collapsed link.
        from link_tlp_fixtures import assert_link_checks_pass

        assert_link_checks_pass(driver, TARGETS_SECTOR)

    def test_an_amber_only_canonical_link_takes_the_open_duplicate_s_cited_ids_and_times(self, graph):
        """0.5: the roles of the test above swapped. The canonical's link rests only on an amber record, the duplicate's
        on an open one: the collapsed link has the open edge's label, cited ids (none) and times."""
        client, driver = graph
        with driver.session() as session:
            session.run(
                f"{TARGETS_SECTOR_CREATE.format(actor='clop')} "
                "SET r.match_type = 'coreideas_curated', r.confidence_score = 0.95, "
                "r.sources = [], r.source_refs = [], r.misp_event_ids = [], r.tlp = 'amber', r.edgeguard_managed = true, "
                "r.restricted_refs = ['amber|alienvault_otx:pa'], r.restricted_event_ids = ['7'], "
                "r.cited_ids = ['T9999'], r.created_at = datetime($amber), r.imported_at = datetime($amber)",
                amber=AMBER_TIME,
            )
            session.run(
                f"{TARGETS_SECTOR_CREATE.format(actor='cl0p')} "
                "SET r.match_type = 'otx_pulse', r.confidence_score = 0.6, "
                "r.sources = ['alienvault_otx'], r.source_refs = ['alienvault_otx:pw'], r.misp_event_ids = ['8'], "
                "r.edgeguard_managed = true, "
                "r.created_at = datetime($open), r.imported_at = datetime($open)",
                open=OPEN_TIME,
            )
        enrichment_jobs.merge_alias_duplicate_actors(client)
        (row,) = _rows(driver, f"MATCH {TARGETS_SECTOR} RETURN properties(r) AS p")
        r = row["p"]
        assert r.get("tlp") is None and r["sources"] == ["alienvault_otx"]
        assert (r["match_type"], r["confidence_score"]) == ("otx_pulse", 0.6)
        assert r.get("cited_ids") is None
        assert (r["created_at"].iso_format()[:10], r["imported_at"].iso_format()[:10]) == (
            OPEN_TIME[:10],
            OPEN_TIME[:10],
        )

    def test_the_merged_node_keeps_the_ranked_description_with_its_source(self, graph):
        """2026-10-16: the merged node keeps the description the source ranking keeps among the group, with
        its ``description_source``: Core Ideas' text of the duplicate cl0p over the canonical clop's MISP text;
        the canonical apt28's text written before the ranking (no source, counted as MITRE's) over the
        duplicate's MISP text, without the duplicate's source (``discard`` took it, since apt28 had none)."""
        client, driver = graph
        with driver.session() as session:
            session.run(
                "MATCH (a:ThreatActor {name: 'clop'}) SET a.description = 'MISP text', a.description_source = 'misp', "
                "a.description_truncated = false, a.description_length = 9"
            )
            session.run(
                "MATCH (a:ThreatActor {name: 'cl0p'}) SET a.description = 'Core Ideas text', "
                "a.description_source = 'coreideas', a.description_truncated = true, a.description_length = 812"
            )
            session.run("MATCH (a:ThreatActor {name: 'apt28'}) SET a.description = 'legacy text'")
            session.run(
                "MATCH (a:ThreatActor {name: 'fancy bear'}) SET a.description = 'other MISP text', "
                "a.description_source = 'misp', a.description_truncated = false, a.description_length = 15"
            )
        assert enrichment_jobs.merge_alias_duplicate_actors(client)["merged"] == 2
        rows = _rows(
            driver,
            "MATCH (a:ThreatActor) WHERE a.name IN ['clop', 'apt28'] "
            "RETURN a.name AS name, a.description AS description, a.description_source AS source, "
            "a.description_truncated AS truncated, a.description_length AS length",
        )
        # 2026-11-28: the description's flags are those of the kept description, here a duplicate's (cl0p), and a
        # kept description written before the flags has none (apt28: the duplicate's flags are not taken).
        assert {r["name"]: (r["description"], r["source"], r["truncated"], r["length"]) for r in rows} == {
            "clop": ("Core Ideas text", "coreideas", True, 812),
            "apt28": ("legacy text", None, None, None),
        }

    def test_a_failure_after_the_merge_rolls_the_batch_back_and_the_next_run_merges(self, graph, monkeypatch):
        """2026-10-16: a batch is one transaction. Its statements were auto-commit transactions of their
        own, so a failure after the merge left the duplicates deleted and their moved edges with the
        duplicates' uuids, and no later run named the canonical again."""
        client, driver = graph
        statements = enrichment_jobs._ACTOR_ALIAS_MERGE_STATEMENTS
        monkeypatch.setattr(
            enrichment_jobs,
            "_ACTOR_ALIAS_MERGE_STATEMENTS",
            statements._replace(normalise=fail_after_the_merge("ThreatActor")),
        )
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert (res["merged"], res["restamped_edges"], res["errors"]) == (0, 0, 1)
        assert _names(driver) == ["apt28", "apt29", "cl0p", "clop", "fancy bear", "medusa", "medusa group", "unc2452"]
        assert _one(driver, "MATCH (a:ThreatActor) WHERE a.merged_from IS NOT NULL RETURN count(a) AS n") == {"n": 0}
        moved = (
            "MATCH (:Malware {name: 'clop ransomware'})-[r:ATTRIBUTED_TO]->(a:ThreatActor) "
            "RETURN collect([a.name, r.trg_uuid]) AS links"
        )
        assert sorted(_one(driver, moved)["links"]) == [["cl0p", "u-cl0p"], ["clop", "u-clop"]]

        monkeypatch.setattr(enrichment_jobs, "_ACTOR_ALIAS_MERGE_STATEMENTS", statements)
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert (res["merged"], res["errors"]) == (2, 0)
        assert _names(driver) == ["apt28", "apt29", "clop", "medusa", "medusa group", "unc2452"]
        assert _one(driver, moved)["links"] == [["clop", "u-clop"]]

    def test_a_second_run_merges_nothing(self, graph):
        client, driver = graph
        enrichment_jobs.merge_alias_duplicate_actors(client)
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert res["merged"] == 0 and res["errors"] == 0

    def test_without_the_reference_only_attack_aliases_merge(self, graph, monkeypatch, tmp_path):
        client, driver = graph
        monkeypatch.setenv("EDGEGUARD_CANONICAL_THREAT_ACTORS", str(tmp_path / "missing.json"))
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
        assert res["merged"] == 2  # fancy bear -> apt28, medusa -> medusa group
        assert _names(driver) == ["apt28", "apt29", "cl0p", "clop", "medusa group", "unc2452"]
        # 2026-12-19 (S2c, build spec S2-14, 0.8): without the reference K5 cannot plan (its several-actor set and
        # canonical names need it), so the compile after the merge fails for K5 and the job counts it.
        assert (res["errors"], res["link_compile_failed"]) == (1, 1)

    def test_the_merge_statement_refuses_a_canonical_that_is_neither_attack_nor_named(self, graph):
        _, driver = graph
        with driver.session() as session:
            record = session.run(
                enrichment_jobs._ACTOR_ALIAS_MERGE_APPLY_CYPHER,
                groups=[
                    {"canonical": "clop", "duplicates": ["cl0p"]},
                    {"canonical": "apt29", "duplicates": ["unc2452"]},
                ],
                strategy=enrichment_jobs._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY,
                mitre_source="mitre_attck",
                reference_canonicals=[],
                report_citations={},  # 2026-11-28: the report links' names, from the batch's citation read
            ).single()
        assert record["merged"] == 0  # clop is not ATT&CK-sourced and not named; unc2452 is ATT&CK-sourced
        assert "cl0p" in _names(driver) and "unc2452" in _names(driver)
