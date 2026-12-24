"""A partner's link through a node merge, on a real Neo4j (2026-12-24, build spec P-1, P-2, P-T1 to P-T3).

Another system's link carries no ``edgeguard_managed``. When the alias merge or the twin merge folds a node into its
canonical, such a link ends at the merged node with every property as its writer left it: it is not combined with
EdgeGuard's link or with a second partner link of the pair, and gets no marker, level, label or list of ours. EdgeGuard's
own link of a pair a partner's link joins is gone afterwards."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import MITRE, A, Edge, W, World, fact, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import build, compile_, own  # noqa: E402
from test_link_merge_compile_neo4j import _no_defect, _quiet, _run  # noqa: E402, F401

import enrichment_jobs  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import stix_exporter  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

CASES = {
    "ThreatActor": (link_kinds.K13, ("turla", "snake"), "REPORTS_ACTOR", enrichment_jobs.merge_alias_duplicate_actors),
    "Malware": (
        link_kinds.K15,
        ("cobalt strike", "cobalt strike - s0154"),
        "REPORTS_MALWARE",
        enrichment_jobs.merge_malware_attack_twins,
    ),
}


def _graph(client, driver, label: str) -> None:
    """The canonical ``n1`` has technique ``t1`` of ATT&CK's list; its duplicate ``n2`` has ``t2`` of report W and
    ``t3`` of a curated package. The partner states ``t1`` for the duplicate, ``t2`` for the canonical and ``t4`` for
    both. Report W names the duplicate; of report A, the link to the canonical is EdgeGuard's, to the duplicate the
    partner's."""
    kind, names, reports, _job = CASES[label]
    world = World()
    listed = Edge(MITRE, records=[record("21", "white", ["mitre_attck:fuzz"])])
    world.add(label, "n1", names[0], edges=[listed], props={"uses_techniques": ["T9301"]})
    claim = fact(kind[0], "Technique", "T9303", "coreideas", "white", "61", ["coreideas:c1"], q="C")
    world.add(label, "n2", names[1], edges=[Edge("coreideas", facts=[{**claim, "m": "coreideas_curated", "c": 0.85}])])
    for n in (1, 2, 3, 4):
        world.add("Technique", f"t{n}", f"Fuzz t{n}", props={"mitre_id": f"T930{n}"})
    world.report(W, "white", ["501"], ["n2", "t2"])
    world.report(A, "white", ["506"], ["n1"])
    build(driver, world)
    _run(driver, f"MATCH (n:{label}:{LABEL}) SET n.edgeguard_managed = true")
    if label == "Malware":
        _run(
            driver,
            f"MATCH (m:Malware:{LABEL} {{uuid: 'n1'}}) SET m.source = ['mitre_attck'], m.mitre_id = 'S0154' "
            f"WITH m MATCH (t:Malware:{LABEL} {{uuid: 'n2'}}) SET t.source = ['alienvault_otx']",
        )
    _run(
        driver,
        # a scalar where ours is a list, an unsorted list with a repeat, a level, a time, a uuid of the duplicate
        "UNWIND [['n2', 't1', 'p1'], ['n1', 't2', 'p2'], ['n1', 't4', 'p3'], ['n2', 't4', 'p4']] AS row "
        f"MATCH (n:{label}:{LABEL} {{uuid: row[0]}}), (t:Technique:{LABEL} {{uuid: row[1]}}) "
        f"CREATE (n)-[:{kind[0]} {{id: row[2], sources: 'partner', cited_ids: ['b', 'a', 'b'], tlp: 'amber', "
        "match_type: 'seen in a case', confidence_score: 0.99, created_at: datetime('2020-01-01T00:00:00.123456789Z'), "
        "src_uuid: row[0]}]->(t) "
        "WITH DISTINCT 1 AS one "
        f"MATCH (n:{label}:{LABEL} {{uuid: 'n2'}}), (t:Technique:{LABEL} {{uuid: 't3'}}) "
        "CREATE (n)-[:DISCUSSED_WITH {id: 'p5', src_uuid: 'n2'}]->(t)",
    )
    _run(
        driver,
        f"MATCH (rep:ThreatReport:{LABEL} {{record_ref: '{A}'}}), (d:{label}:{LABEL} {{uuid: 'n2'}}) "
        f"CREATE (rep)-[:{reports} {{id: 'p6', tlp: 'red', cited_names: 'as the partner wrote it'}}]->(d)",
    )


def _partner(driver) -> Dict[str, Dict[str, Any]]:
    """The partner's links by their ``id``: the uuids of the two ends, the type and every property."""
    with driver.session() as session:
        rows = session.run(
            f"MATCH (s:{LABEL})-[r]->(e:{LABEL}) WHERE coalesce(r.edgeguard_managed, false) <> true "
            "RETURN coalesce(s.uuid, s.record_ref) AS s, e.uuid AS e, type(r) AS t, "
            "apoc.map.removeKeys(properties(r), ['early']) AS p"
        ).data()
    assert len({row["p"].get("id") for row in rows}) == len(rows), rows
    return {row["p"]["id"]: row for row in rows}


@pytest.mark.parametrize("label", sorted(CASES))
def test_a_merge_leaves_the_partner_s_links_as_their_writer_wrote_them(client, raw_driver, label):
    kind, _names, reports, job = CASES[label]
    _graph(client, raw_driver, label)
    compile_(client, kind)
    assert set(own(raw_driver, kind)) == {("n1", "t1"), ("n2", "t2"), ("n2", "t3")}
    before = _partner(raw_driver)
    assert sorted(before) == ["p1", "p2", "p3", "p4", "p5", "p6"]
    _run(raw_driver, "MATCH (rep:ThreatReport) SET rep.links_updated_at = datetime('2020-01-01T00:00:00Z')")
    res = job(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    after = _partner(raw_driver)
    moved = {"n1": "n1", "n2": "n1"}
    want = {
        i: {**row, "s": moved.get(row["s"], row["s"]), "e": moved.get(row["e"], row["e"])} for i, row in before.items()
    }
    assert after == want, "every property as written, at the merged node"
    # EdgeGuard's own links: only where no partner's link holds the pair.
    assert set(own(raw_driver, kind)) == {("n1", "t3")}
    _no_defect(client, kind)
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (rep:ThreatReport)-[r:{reports}]->(n) RETURN rep.record_ref AS ref, n.uuid AS n, r.id AS id"
        ).data()
    links = {row["ref"]: (row["n"], row["id"]) for row in rows}
    assert len(rows) == 2 and links == {W: ("n1", None), A: ("n1", "p6")}, "report A's own link yields to the partner's"
    with raw_driver.session() as session:
        stamped = session.run(
            "MATCH (rep:ThreatReport) WHERE rep.links_updated_at > datetime('2026-01-01T00:00:00Z') "
            "RETURN collect(rep.record_ref) AS refs"
        ).single()["refs"]
    assert set(stamped) == {W, A}, "the links of both reports now end at another node"
    # A later build and a second run of the merge change nothing.
    compile_(client, kind)
    assert job(client)["merged"] == 0
    assert _partner(raw_driver) == want and set(own(raw_driver, kind)) == {("n1", "t3")}


@pytest.mark.parametrize("label", sorted(CASES))
def test_a_merge_leaves_the_partner_s_links_between_two_nodes_of_the_label(client, raw_driver, label):
    """Two pairs merge in one batch: ``n2`` into ``n1`` and ``n4`` into ``n3``; ``n5`` stays."""
    _kind, (canonical, duplicate), _reports, job = CASES[label]
    other = {"ThreatActor": ("apt28", "fancy bear"), "Malware": ("mimikatz", "mimikatz - s0002")}[label]
    world = World()
    for uuid, name in (("n1", canonical), ("n2", duplicate), ("n3", other[0]), ("n4", other[1]), ("n5", "fuzz five")):
        feed = MITRE if uuid in ("n1", "n3") else "alienvault_otx"
        edges = [Edge(feed, records=[record("21", "white", [])])]
        world.add(label, uuid, name, props={"edgeguard_managed": True}, edges=edges)
    build(raw_driver, world)
    if label == "Malware":
        _run(
            raw_driver,
            f"MATCH (m:Malware:{LABEL}) SET m.source = ['alienvault_otx'] WITH m WHERE m.uuid IN ['n1', 'n3'] "
            "SET m.source = ['mitre_attck'], m.mitre_id = CASE m.uuid WHEN 'n1' THEN 'S0154' ELSE 'S0002' END",
        )
    pairs = [("n1", "n5"), ("n2", "n5"), ("n1", "n5"), ("n5", "n2"), ("n2", "n4"), ("n1", "n3"), ("n4", "n1")]
    pairs += [("n1", "n2"), ("n2", "n2"), ("n5", "n5")]
    rows = ", ".join(f"['{s}', '{e}', 'q{k}']" for k, (s, e) in enumerate(pairs))
    _run(
        raw_driver,
        f"UNWIND [{rows}] AS row MATCH (s:{label}:{LABEL} {{uuid: row[0]}}), (e:{label}:{LABEL} {{uuid: row[1]}}) "
        "CREATE (s)-[:RELATED_TO {id: row[2], confidence_score: 0.4, sources: 'partner', tlp: 'red', "
        "seen: datetime('2020-01-01T00:00:00.123456789+02:00'), took: duration('P1DT2H'), at: point({x: 1, y: 2}), "
        "utc: datetime('2020-01-01T00:00:00Z'), early: date('-0044-03-15')}]->(e)",
    )
    before = _partner(raw_driver)
    assert len(before) == len(pairs)
    res = job(client)
    assert (res["merged"], res["errors"]) == (2, 0)
    into = {"n1": "n1", "n2": "n1", "n3": "n3", "n4": "n3", "n5": "n5"}
    assert _partner(raw_driver) == {i: {**row, "s": into[row["s"]], "e": into[row["e"]]} for i, row in before.items()}
    # Compared in the database: the driver reads a UTC time as another value, and cannot carry a date before year 1.
    with raw_driver.session() as session:
        found = session.run(
            "MATCH ()-[r:RELATED_TO {utc: datetime('2020-01-01T00:00:00Z'), early: date('-0044-03-15')}]->() "
            "RETURN count(r) AS links, COUNT { MATCH (t) WHERE size(labels(t)) = 0 } AS left"
        ).single()
    assert (found["links"], found["left"]) == (len(pairs), 0)


@pytest.mark.parametrize("label", sorted(CASES))
def test_a_partner_s_node_without_a_name_stops_no_merge(client, raw_driver, label):
    """The constraint on ``name`` allows a node without one; its link to the duplicate moves like any other."""
    _kind, (canonical, duplicate), _reports, job = CASES[label]
    world = World()
    for uuid, name, feed in (("n1", canonical, MITRE), ("n2", duplicate, "alienvault_otx")):
        edges = [Edge(feed, records=[record("21", "white", [])])]
        world.add(label, uuid, name, props={"edgeguard_managed": True}, edges=edges)
    build(raw_driver, world)
    attack = ", n.mitre_id = 'S0154'" if label == "Malware" else ""
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n1'}}) SET n.source = ['mitre_attck']{attack}")
    _run(
        raw_driver,
        f"MATCH (n:{label}:{LABEL} {{uuid: 'n2'}}) CREATE (p:{label}:{LABEL} {{uuid: 'p', title: 'no name'}}) "
        "CREATE (p)-[:RELATED_TO {id: 'q1'}]->(n) CREATE (n)-[:RELATED_TO {id: 'q2'}]->(p)",
    )
    res = job(client)
    assert (res["merged"], res["errors"]) == (1, 0)
    links = {i: (row["s"], row["e"], row["p"]) for i, row in _partner(raw_driver).items()}
    assert links == {"q1": ("p", "n1", {"id": "q1"}), "q2": ("n1", "p", {"id": "q2"})}


@pytest.mark.parametrize("holder", ["n1", "n2", "alone"])
@pytest.mark.parametrize("label", sorted(CASES))
def test_a_record_is_written_beside_a_partner_s_source_link(client, raw_driver, label, holder):
    """Another system's ``SOURCED_FROM`` to a feed stays as written, beside EdgeGuard's own that holds the records: on
    either node of a merge, and on a node EdgeGuard has no record of from that feed (``alone``)."""
    _kind, (canonical, duplicate), _reports, job = CASES[label]
    world = World()
    listed = record("21", "white", [])
    world.add(label, "n1", canonical, props={"edgeguard_managed": True}, edges=[Edge(MITRE, records=[listed])])
    if holder != "alone":
        ours = [Edge("alienvault_otx", records=[record("22", "white", [])])]
        world.add(label, "n2", duplicate, props={"edgeguard_managed": True}, edges=ours)
    world.add("Indicator", "i1", edges=[Edge("alienvault_otx", records=[record("23", "white", [])])])
    build(raw_driver, world)
    attack = ", n.mitre_id = 'S0154'" if label == "Malware" else ""
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n1'}}) SET n.source = ['mitre_attck']{attack}")
    at = "n1" if holder == "alone" else holder
    _run(
        raw_driver,
        f"MATCH (n:{label}:{LABEL} {{uuid: '{at}'}}), (s:Source {{source_id: 'alienvault_otx'}}) "
        "CREATE (n)-[:SOURCED_FROM {id: 'q1', tlp: 'amber', source: 'partner'}]->(s)",
    )
    if holder != "alone":
        res = job(client)
        assert (res["merged"], res["errors"]) == (1, 0)
    write = client.merge_actor if label == "ThreatActor" else client.merge_malware
    for event in ("31", "31", "32"):
        assert write({"name": canonical, "records": [record(event, "white", [])]}, source_id="alienvault_otx")
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (:{label} {{name: $name}})-[r:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
            "RETURN r.edgeguard_managed AS own, properties(r) AS p",
            name=canonical,
        ).data()
    ((theirs,), (ours,)) = ([r["p"] for r in rows if r["own"] is own_link] for own_link in (None, True))
    assert theirs == {"id": "q1", "tlp": "amber", "source": "partner"}
    events = {json.loads(entry[entry.index("{") :])["e"] for entry in ours[link_records.RECORD_TLPS]}
    assert events == {"31", "32"} | ({"22"} if holder != "alone" else set())


@pytest.mark.parametrize("partner_at", ["n1", "n2"])
@pytest.mark.parametrize("label", sorted(CASES))
def test_a_report_counts_a_link_that_yields_to_a_partner_s_as_unresolved(client, raw_driver, label, partner_at):
    """The merge deletes EdgeGuard's report link of a pair the partner's link joins, and the acceptance check compares a
    report's links with its counters."""
    _kind, (canonical, duplicate), reports, job = CASES[label]
    kind = {"ThreatActor": "actors", "Malware": "malware"}[label]
    world = World()
    for uuid, name, feed in (("n1", canonical, MITRE), ("n2", duplicate, "alienvault_otx")):
        edges = [Edge(feed, records=[record("21", "white", [])])]
        world.add(label, uuid, name, props={"edgeguard_managed": True}, edges=edges)
    world.add(label, "n3", "zz third", props={"edgeguard_managed": True})
    ours = "n2" if partner_at == "n1" else "n1"
    world.report(W, "white", ["501"], [ours])
    world.report(A, "white", ["506"], [ours, "n3"])
    build(raw_driver, world)
    attack = ", n.mitre_id = 'S0154'" if label == "Malware" else ""
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n1'}}) SET n.source = ['mitre_attck']{attack}")
    counters = rgc.links_follow_counters_params()["counters"]
    _run(
        raw_driver,
        "MATCH (rep:ThreatReport) SET rep.links_pending = false "
        + "".join(f"SET rep.{name} = 0 " for name in counters)
        + f"SET rep.{kind}_linked = COUNT {{ (rep)-[:{reports}]->() }} "
        + f"WITH rep MATCH (n:{label}:{LABEL} {{uuid: '{partner_at}'}}) CREATE (rep)-[:{reports} {{by: 'partner'}}]->(n)",
    )

    def state() -> tuple:
        with raw_driver.session() as session:
            query = rgc.LINKS_FOLLOW_COUNTERS_QUERIES["ThreatReport"]
            check = session.run(query, rgc.links_follow_counters_params()).single()
            rows = session.run(
                f"MATCH (r:ThreatReport) RETURN r.record_ref AS ref, r.{kind}_linked AS linked, "
                f"r.unresolved_{kind} AS unresolved, r.unresolved_total AS total"
            ).data()
        assert (check["nodes"], check["links_pending"], check["null_counters"]) == (2, 0, 0)
        return check["counter_mismatch"], {r["ref"]: (r["linked"], r["unresolved"], r["total"]) for r in rows}

    assert state() == (0, {W: (1, 0, 0), A: (2, 0, 0)})
    assert job(client)["merged"] == 1
    assert state() == (0, {W: (0, 1, 1), A: (1, 1, 1)})


@pytest.mark.parametrize("label", sorted(CASES))
def test_the_stix_export_takes_the_partner_s_link_alone(client, raw_driver, label):
    """P-T3: also while EdgeGuard's link of the pair still stands beside it (until the next compile), here a white one:
    the relationship object is the partner's statement at its own level, amber."""
    kind = CASES[label][0]
    _graph(client, raw_driver, label)
    compile_(client, kind)
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n2'}}) REMOVE n.edgeguard_managed")  # not in the bundle
    _run(
        raw_driver,
        f"MATCH (n:{label}:{LABEL} {{uuid: 'n1'}}), (t:Technique:{LABEL} {{uuid: 't1'}}) "
        "SET n.edgeguard_managed = true, n.tlp = 'white', t.edgeguard_managed = true, t.tlp = 'white' "
        f"CREATE (n)-[:{kind[0]} {{sources: 'partner', tlp: 'amber', confidence_score: 0.2}}]->(t)",
    )
    for own_link_stands in (True, False):
        assert (("n1", "t1") in own(raw_driver, kind)) is own_link_stands
        bundle = stix_exporter.StixExporter(client).export_technique("T9301")
        (sro,) = [o for o in bundle["objects"] if o["type"] == "relationship" and o["relationship_type"] == "uses"]
        assert sro["confidence"] == 20 and "mitre" not in str(sro.get("x_edgeguard_sources"))
        assert sro["object_marking_refs"] == ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"], "TLP:AMBER"
        compile_(client, kind)
