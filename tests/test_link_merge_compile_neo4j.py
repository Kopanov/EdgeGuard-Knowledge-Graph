"""S2-T19 (2026-12-19, build spec S2-14) on a real Neo4j: the alias merge and the twin merge on nodes with own links of
the compiled kinds.

Before ``apoc.refactor.mergeNodes``, in the batch's transaction, the canonical node's own links of K5-K7 take the
closed form (0.6.3) and the duplicate's are deleted, so the merge strategies never combine an own link. After the
job's last batch the kinds that start or end at the label compile over the merged nodes and the start nodes of their
former links: the links then equal the derive of the merged inputs (the debug entry), and check 18e finds nothing. A
compile that fails leaves the links closed (the merged nodes compile at the next build) and the job counts it.

Same guards as ``tests/test_actor_alias_merge_neo4j.py`` (through ``test_link_kinds_neo4j``'s fixtures).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_link_kinds_neo4j as k57t  # noqa: E402
from link_kinds_model import MITRE, A, Edge, W, World, fact, pid, record  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI  # noqa: E402  (same guards)
from test_link_kinds_neo4j import assert_fields, compile_, debug, own, params  # noqa: E402

import enrichment_jobs  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402
from canonical_threat_actors import ReferenceUnavailable  # noqa: E402

raw_driver, client = k57t.raw_driver, k57t.client  # the fixtures

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

K5, K6, K7 = link_kinds.K5, link_kinds.K6, link_kinds.K7
Pair = Tuple[str, str]


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    monkeypatch.delenv(enrichment_jobs._ACTOR_ALIAS_MERGE_ENV_FLAG, raising=False)
    monkeypatch.delenv(enrichment_jobs._MALWARE_TWIN_MERGE_ENV_FLAG, raising=False)


def _run(driver, query: str, **kw: Any) -> None:
    with driver.session() as session:
        session.run(query, **kw).consume()


def _closed(stored: Dict[str, Any]) -> Dict[str, Any]:
    """The fields of the closed form of *stored* (``link_tlp.closed_form``, the model of the Cypher form)."""
    return {f: v for f, v in link_tlp.closed_form(stored).items() if f in link_tlp.CLOSED_FORM_FIELDS}


def build(driver, world: World) -> None:
    """The world, its actors and malware nodes EdgeGuard created: only those take part in a merge (2026-12-24)."""
    k57t.build(driver, world)
    with driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE n:ThreatActor OR n:Malware SET n.edgeguard_managed = true").consume()


def _closed_fields(stored: Dict[str, Any]) -> Dict[str, Any]:
    return {f: stored.get(f) for f in link_tlp.CLOSED_FORM_FIELDS}


def _between_merge_and_compile(monkeypatch, kinds) -> Dict[Any, Dict[Pair, Dict[str, Any]]]:
    """The own links of *kinds* when the job has merged and not compiled yet (the compile after the merge, wrapped)."""
    seen: Dict[Any, Dict[Pair, Dict[str, Any]]] = {}
    real = lc.compile_after_merge

    def wrapped(neo4j_client, label, canonicals, starts):
        for kind in kinds:
            seen[kind] = own(neo4j_client.driver, kind)
        return real(neo4j_client, label, canonicals, starts)

    monkeypatch.setattr(lc, "compile_after_merge", wrapped)
    return seen


def _no_defect(client, *kinds) -> None:
    for kind in kinds:
        row = lc.check_kind(client, kind, params(client))
        assert not any(row[d] for d in lc.LINK_CHECK_DEFECTS), (kind, row)


# --------------------------------------------------------------------------- #
# The alias merge: K5 links that end at the actors
# --------------------------------------------------------------------------- #


def _alias_world() -> World:
    """kazuar is attributed to turla by pulse W and to snake (a name of turla in the committed reference) by pulse A;
    each pulse names one actor and has its report node."""
    world = k57t.pair_world()
    world.add("ThreatActor", "a2", "snake")
    world.report(W, "white", ["501"])
    world.report(A, "white", ["506"])
    world.add("Indicator", "i1", edges=[k57t.otx(record("72", "white", [W], pp=[f"kazuar::turla::{pid(W)}"]))])
    world.add("Indicator", "i2", edges=[k57t.otx(record("73", "white", [A], pp=[f"kazuar::snake::{pid(A)}"]))])
    return world


def _alias_compiled(client, raw_driver) -> Dict[str, Any]:
    build(raw_driver, _alias_world())
    compile_(client, K5)
    stored = own(raw_driver, K5)
    assert set(stored) == {("m1", "a1"), ("m1", "a2")}
    return stored[("m1", "a1")]


def test_s2_t19_alias_merge_closes_before_and_compiles_after(client, raw_driver, monkeypatch):
    before = _alias_compiled(client, raw_driver)
    seen = _between_merge_and_compile(monkeypatch, (K5,))
    res = enrichment_jobs.merge_alias_duplicate_actors(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    # Between the merge and the compile: the canonical's link closed, the duplicate's deleted (never combined).
    assert set(seen[K5]) == {("m1", "a1")}
    assert _closed_fields(seen[K5][("m1", "a1")]) == _closed(before)
    # After the compile: the derive of the merged inputs (both pulses now name turla).
    stored = own(raw_driver, K5)
    entries = debug(client, K5)
    assert set(stored) == set(entries) == {("m1", "a1")}
    assert_fields(stored[("m1", "a1")], entries[("m1", "a1")]["derived"])
    assert stored[("m1", "a1")]["source_refs"] == sorted([W, A])
    _no_defect(client, K5)


def test_s2_t19_a_failed_compile_after_the_alias_merge_leaves_the_links_closed(client, raw_driver, monkeypatch):
    """0.8: K5 cannot plan (its per-run read fails): the canonical's link stays in the closed form, the job counts
    the failure, and the next build compiles it."""
    before = _alias_compiled(client, raw_driver)

    def unreadable():
        raise ReferenceUnavailable("the reference cannot be read")

    readable = link_kinds._actor_reference
    monkeypatch.setattr(link_kinds, "_actor_reference", unreadable)
    res = enrichment_jobs.merge_alias_duplicate_actors(client)
    assert res["merged"] == 1 and (res["errors"], res["link_compile_failed"]) == (1, 1)
    stored = own(raw_driver, K5)
    assert set(stored) == {("m1", "a1")}
    assert _closed_fields(stored[("m1", "a1")]) == _closed(before)
    monkeypatch.setattr(link_kinds, "_actor_reference", readable)
    compile_(client, K5)
    entries = debug(client, K5)
    assert_fields(own(raw_driver, K5)[("m1", "a1")], entries[("m1", "a1")]["derived"])
    _no_defect(client, K5)


def test_a_failed_compile_fails_the_enrichment_run_and_a_second_run_would_hide_it(client, raw_driver, monkeypatch):
    """2026-12-21: why the DAG tasks fail without a retry (``enrichment_jobs.LinkCompileFailed``): a second run, with
    the cause fixed, finds no pair to merge, compiles nothing and succeeds, and the link stays closed."""
    _alias_compiled(client, raw_driver)
    for job in ("decay_ioc_confidence", "build_campaign_nodes"):
        monkeypatch.setattr(enrichment_jobs, job, lambda _client: {})
    monkeypatch.setattr(enrichment_jobs.config, "ENABLE_EPSS", False)

    def unreadable():
        raise ReferenceUnavailable("the reference cannot be read")

    with monkeypatch.context() as broken:
        broken.setattr(link_kinds, "_actor_reference", unreadable)
        with pytest.raises(enrichment_jobs.LinkCompileFailed, match="actor_alias_merge: 1 kind"):
            enrichment_jobs.run_all_enrichment_jobs(client)
    closed = own(raw_driver, K5)
    second = enrichment_jobs.run_all_enrichment_jobs(client)
    assert (second["actor_alias_merge"]["merged"], second["actor_alias_merge"]["errors"]) == (0, 0)
    assert own(raw_driver, K5) == closed
    assert _closed_fields(closed[("m1", "a1")]) == _closed(closed[("m1", "a1")]), "still in the closed form"


# --------------------------------------------------------------------------- #
# The twin merge: K6 links that end at the malware, K5 links that start at it
# --------------------------------------------------------------------------- #


def _twin_world() -> World:
    """The ATT&CK node cobalt strike (S0154) and its OTX twin: a MISP tag on i1 names each (two K6 links), and the
    twin's MISP edge attributes it to apt29 (a K5 link that starts at the twin)."""
    world = World()
    tags = [
        fact("INDICATES", "Malware", name, "misp", "white", e, m="misp_attribute_tag", c=0.5)
        for name, e in (("cobalt strike", "52"), ("cobalt strike - s0154", "53"))
    ]
    world.add("Indicator", "i1", "198.51.100.7", edges=[Edge("misp", facts=tags)])
    world.add("Malware", "m1", "cobalt strike")
    world.add(
        "Malware",
        "m2",
        "cobalt strike - s0154",
        edges=[
            Edge(
                "misp",
                facts=[fact("ATTRIBUTED_TO", "ThreatActor", "apt29", "misp", "white", "54", m="misp_attribute_tag")],
            )
        ],
    )
    world.add("ThreatActor", "a1", "apt29")
    return world


def _twin_compiled(client, raw_driver) -> Dict[Pair, Dict[str, Any]]:
    build(raw_driver, _twin_world())
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL} {{uuid: 'm1'}}) SET m.source = ['mitre_attck'], m.mitre_id = 'S0154' "
        f"WITH m MATCH (t:Malware:{LABEL} {{uuid: 'm2'}}) SET t.source = ['alienvault_otx']",
    )
    compile_(client, K6)
    compile_(client, K5)
    k6 = own(raw_driver, K6)
    assert set(k6) == {("i1", "m1"), ("i1", "m2")} and set(own(raw_driver, K5)) == {("m2", "a1")}
    return k6


def test_s2_t19_twin_merge_closes_before_and_compiles_after(client, raw_driver, monkeypatch):
    before = _twin_compiled(client, raw_driver)
    seen = _between_merge_and_compile(monkeypatch, (K5, K6))
    res = enrichment_jobs.merge_malware_attack_twins(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    # Between the merge and the compile: the canonical's K6 link closed; the twin's K6 and K5 links deleted.
    assert set(seen[K6]) == {("i1", "m1")} and seen[K5] == {}
    assert _closed_fields(seen[K6][("i1", "m1")]) == _closed(before[("i1", "m1")])
    # After the compile: both tags name the merged node (the twin's name is its alias now), and the twin's MISP edge,
    # moved to the merged node, attributes it to apt29: the K5 link starts at the merged node.
    for kind, pair in ((K6, ("i1", "m1")), (K5, ("m1", "a1"))):
        stored = own(raw_driver, kind)
        entries = debug(client, kind)
        assert set(stored) == set(entries) == {pair}, kind
        assert_fields(stored[pair], entries[pair]["derived"], kind)
    assert sorted(own(raw_driver, K6)[("i1", "m1")]["misp_event_ids"]) == ["52", "53"]
    _no_defect(client, K5, K6)


# --------------------------------------------------------------------------- #
# An open record that states a name only restricted records give its node (2026-12-24)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("report", ["white", "amber"])
@pytest.mark.parametrize("label", ["ThreatActor", "Malware"])
def test_an_open_record_that_names_the_folded_node_keeps_its_link(client, raw_driver, label, report):
    """The only record of the duplicate is white and cites *report*. With the report amber the duplicate's name goes to
    ``merged_from_restricted`` and to no alias, but an open family label or tag states the same name: its link moves to
    the kept node, as with the report white, also for an indicator or a malware the sync writes after the merge."""
    kind, (kept, folded), job = {
        "ThreatActor": (K5, ("turla", "snake"), enrichment_jobs.merge_alias_duplicate_actors),
        "Malware": (K6, ("cobalt strike", "cobalt strike - s0154"), enrichment_jobs.merge_malware_attack_twins),
    }[label]
    start = kind[1]
    tag = Edge("misp", facts=[fact(kind[0], label, folded, "misp", "white", "53", m="misp_attribute_tag", c=0.5)])
    starts = {"by a tag": [tag]}
    if label == "Malware":
        starts["by a label"] = [Edge("malwarebazaar", records=[record("54", "white", [], mf=folded.title())])]
    world = World()
    for name, edges in starts.items():
        world.add(start, name, name, edges=edges)
    ours = {"edgeguard_managed": True}
    world.add(label, "n1", kept, props=ours, edges=[Edge("mitre_attck", records=[record("21", "white", [])])])
    world.add(label, "n2", folded, props=ours, edges=[k57t.otx(record("22", "white", [W]))])
    world.report(W, report)
    build(raw_driver, world)
    attack = ", n.mitre_id = 'S0154'" if label == "Malware" else ""
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n1'}}) SET n.source = ['mitre_attck']{attack}")
    assert node_view.compile_nodes(client, client.read_link_levels()).ok
    compile_(client, kind)
    assert set(own(raw_driver, kind)) == {(name, "n2") for name in starts}
    res = job(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    with raw_driver.session() as session:
        node = session.run(f"MATCH (n:{label} {{name: $n}}) RETURN properties(n) AS p", n=kept).single()["p"]
    assert folded in (node.get("merged_from" if report == "white" else "merged_from_restricted") or [])
    assert (folded in node["aliases"]) == (report == "white")
    assert set(own(raw_driver, kind)) == {(name, "n1") for name in starts}
    _no_defect(client, kind)
    # The settle finds the starts of a touched node by its folded names too.
    with raw_driver.session() as session:
        node_id = session.run(f"MATCH (n:{label} {{name: $n}}) RETURN elementId(n) AS i", n=kept).single()["i"]
    assert folded in link_kinds._names(client, [node_id])


@pytest.mark.parametrize("prop", ["merged_from", "merged_from_restricted"])
@pytest.mark.parametrize("label", ["ThreatActor", "Malware"])
def test_a_node_that_has_a_folded_name_again_is_the_one_it_names(client, raw_driver, label, prop):
    """``n2`` was folded into ``n1``, and a later record gives the name a node of its own: a tag, a family label and a
    pulse's pair link to that node, not also to ``n1``. Without it they link to ``n1``, and to neither when a second
    node holds the folded name. (A merge gives ``n1`` the name of an open record as an alias too: then a tag links to
    both until the next merge, as in a fresh build before its merge.)"""
    kind = {"ThreatActor": K5, "Malware": K6}[label]
    tag = Edge("misp", facts=[fact(kind[0], label, "zz again", "misp", "white", "53", m="misp_attribute_tag", c=0.5)])
    world = World()
    world.add(kind[1], "by a tag", "by a tag", edges=[tag])
    if label == "Malware":
        by_label = Edge("malwarebazaar", records=[record("54", "white", [], mf="Zz Again")])
        world.add("Indicator", "by a label", "by a label", edges=[by_label])
    else:
        world.add("Malware", "by a pair", "kazuar")
        pair = k57t.otx(record("72", "white", [W], pp=[f"kazuar::zz again::{pid(W)}"]))
        world.add("Indicator", "i1", edges=[pair])
    world.add(label, "n1", "zz kept", props={prop: ["zz again"]})
    world.add(label, "n2", "zz again")
    build(raw_driver, world)
    compile_(client, kind)
    starts = {n.uuid for n in world.of(kind[1])}
    assert set(own(raw_driver, kind)) == {(start, "n2") for start in starts}
    _run(raw_driver, f"MATCH (n:{label}:{LABEL} {{uuid: 'n2'}}) DETACH DELETE n")
    compile_(client, kind)
    assert set(own(raw_driver, kind)) == {(start, "n1") for start in starts}
    _run(raw_driver, f"CREATE (:{label}:{LABEL} {{uuid: 'n4', name: 'zz other', {prop}: ['zz again']}})")
    _run(raw_driver, f"MATCH (:{kind[1]})-[r:{kind[0]}]->(:{label}) DELETE r")  # a fresh build
    compile_(client, kind)
    assert set(own(raw_driver, kind)) == set()


def test_a_pulse_s_pair_follows_a_name_only_attack_folds(client, raw_driver):
    """ATT&CK lists ``zz unlisted`` as an alias of turla and the reference does not: the pair an open pulse states moves
    to the kept actor, as it does for a name the reference has."""
    world = k57t.pair_world()
    world.add("ThreatActor", "a2", "zz unlisted")
    pair = k57t.otx(record("72", "white", [W], pp=[f"kazuar::zz unlisted::{pid(W)}"]))
    world.add("Indicator", "i1", edges=[pair])
    build(raw_driver, world)
    _run(
        raw_driver,
        f"MATCH (n:ThreatActor:{LABEL} {{uuid: 'a1'}}) SET n.source = ['mitre_attck'], n.aliases = ['Zz Unlisted']",
    )
    compile_(client, K5)
    assert set(own(raw_driver, K5)) == {("m1", "a2")}
    res = enrichment_jobs.merge_alias_duplicate_actors(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    assert set(own(raw_driver, K5)) == {("m1", "a1")}
    _no_defect(client, K5)


# --------------------------------------------------------------------------- #
# The technique links of the merged node (2026-12-23)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("label", ["ThreatActor", "Malware"])
def test_the_merged_node_holds_the_technique_links_its_joined_inputs_state(client, raw_driver, monkeypatch, label):
    """The canonical node has a technique of ATT&CK's list; its duplicate one that a report states and one that a curated
    package claims. Between the merge and the compile the canonical's link is closed and the duplicate's are gone; after
    the compile the merged node holds all three, each with its own input's label."""
    kind, names, job = {
        "ThreatActor": (link_kinds.K13, ("turla", "snake"), enrichment_jobs.merge_alias_duplicate_actors),
        "Malware": (
            link_kinds.K15,
            ("cobalt strike", "cobalt strike - s0154"),
            enrichment_jobs.merge_malware_attack_twins,
        ),
    }[label]
    world = World()
    listed = Edge(MITRE, records=[record("21", "white", ["mitre_attck:fuzz"])])
    world.add(label, "n1", names[0], edges=[listed], props={"uses_techniques": ["T9301"]})
    claim = fact(kind[0], "Technique", "T9303", "coreideas", "white", "61", ["coreideas:c1"], q="C")
    world.add(label, "n2", names[1], edges=[Edge("coreideas", facts=[{**claim, "m": "coreideas_curated", "c": 0.85}])])
    for n in (1, 2, 3):
        world.add("Technique", f"t{n}", f"Fuzz t{n}", props={"mitre_id": f"T930{n}"})
    world.report(W, "white", ["501"], ["n2", "t2"])
    build(raw_driver, world)
    if label == "Malware":
        _run(
            raw_driver,
            f"MATCH (m:Malware:{LABEL} {{uuid: 'n1'}}) SET m.source = ['mitre_attck'], m.mitre_id = 'S0154' "
            f"WITH m MATCH (t:Malware:{LABEL} {{uuid: 'n2'}}) SET t.source = ['alienvault_otx']",
        )
    compile_(client, kind)
    before = own(raw_driver, kind)
    assert set(before) == {("n1", "t1"), ("n2", "t2"), ("n2", "t3")}
    seen = _between_merge_and_compile(monkeypatch, (kind,))
    res = job(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    assert set(seen[kind]) == {("n1", "t1")}
    assert _closed_fields(seen[kind][("n1", "t1")]) == _closed(before[("n1", "t1")])
    stored, entries = own(raw_driver, kind), debug(client, kind)
    assert set(stored) == set(entries) == {("n1", "t1"), ("n1", "t2"), ("n1", "t3")}
    for pair, link in stored.items():
        assert_fields(link, entries[pair]["derived"], str(pair))
    labels = {pair[1]: (link["match_type"], link["confidence_score"]) for pair, link in stored.items()}
    assert labels == {"t1": ("mitre_explicit", 0.95), "t2": ("otx_pulse", 0.6), "t3": ("coreideas_curated", 0.85)}
    _no_defect(client, kind)


# --------------------------------------------------------------------------- #
# A merge that joins a corrupt entry to more refs (2026-12-21)
# --------------------------------------------------------------------------- #


def _joined_refs_world(label: str, corrupt: bool) -> World:
    """Two nodes of *label* a merge joins: the canonical's OTX edge carries pulse W, the duplicate's pulse A and, when
    *corrupt*, an entry the compiler skips. Report W (white) states a link of each compiled kind between nodes the
    merge does not touch, and no other item edge carries W. No ATTRIBUTED_TO link when *label* is ThreatActor: W is on
    the canonical actor's edge, so a second actor in its report would make it name several."""
    names = {"Malware": ("cobalt strike", "cobalt strike - s0154"), "ThreatActor": ("turla", "snake")}[label]
    world = World()
    world.add(label, "x1", names[0], edges=[k57t.otx(record("501", "white", [W]))])
    world.add(label, "x2", names[1], edges=[k57t.otx(record("506", "white", [A]))])
    world.nodes["x2"].edges[0].corrupt = [k57t.BAD_ENTRY] if corrupt else []
    world.add("Indicator", "i1", "198.51.100.7")
    world.add("CVE", "c1", "CVE-2026-0001")
    world.add("Malware", "m1", "emotet")
    ends = ["i1", "c1", "m1"]
    if label == "Malware":
        world.add("ThreatActor", "a1", "apt29")
        ends.append("a1")
    world.report(W, "white", ["501"], ends)
    world.report(A, "white", ["506"])
    return world


@pytest.mark.parametrize("corrupt", [True, False], ids=["corrupt entry", "no corrupt entry"])
@pytest.mark.parametrize("label", ["Malware", "ThreatActor"])
def test_a_merge_that_joins_a_corrupt_entry_to_more_refs_reads_their_links_red(
    client, raw_driver, monkeypatch, label, corrupt
):
    """The merged OTX edge carries the refs of both nodes, so the duplicate's corrupt entry reads W red in the whole
    graph (D3). The compile after the merge visits the own links that cite a forced ref, for every compiled kind, those
    *label* is no end of included: each is red, as the next build writes it (check 18e finds nothing). Without a
    corrupt entry the links stay open and only the kinds of *label* compile."""
    build(raw_driver, _joined_refs_world(label, corrupt))
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL} {{uuid: 'x1'}}) SET m.source = ['mitre_attck'], m.mitre_id = 'S0154' "
        f"WITH m MATCH (t:Malware:{LABEL} {{uuid: 'x2'}}) SET t.source = ['alienvault_otx']",
    )
    pairs = {K6: ("i1", "m1"), K7: ("i1", "c1"), **({K5: ("m1", "a1")} if label == "Malware" else {})}
    for kind, pair in pairs.items():
        compile_(client, kind)
        link = own(raw_driver, kind)[pair]
        assert (link.get("tlp"), link["source_refs"]) == (None, [W]), kind
    assert client.read_link_levels().forced == ((A,) if corrupt else ())
    compiled = []
    real = lc.compile_kind

    def spy(neo4j_client, kind, *args, **kw):
        compiled.append(lc.get_kind(kind).label)
        return real(neo4j_client, kind, *args, **kw)

    with monkeypatch.context() as m:
        m.setattr(lc, "compile_kind", spy)
        merge = {
            "Malware": enrichment_jobs.merge_malware_attack_twins,
            "ThreatActor": enrichment_jobs.merge_alias_duplicate_actors,
        }[label]
        res = merge(client)
    assert (res["merged"], res["errors"], res["link_compile_failed"]) == (1, 0, 0)
    assert client.read_link_levels().forced == (tuple(sorted([A, W])) if corrupt else ())
    want = ("red", [], [f"red|{W}"]) if corrupt else (None, [W], None)
    for kind, pair in pairs.items():
        link = own(raw_driver, kind)[pair]
        assert (link.get("tlp"), link["source_refs"], link.get("restricted_refs")) == want, kind
    _no_defect(client, *pairs)
    assert compiled == [s.label for s in (lc.registered_kinds() if corrupt else lc.merged_kinds(label))]


def test_s2_t19_the_merge_strategies_never_combine_an_own_link(client, raw_driver):
    """The statements: ``_strongest_on_parallel_edges`` leaves own links of the compiled kinds out of its groups, and
    the close runs in the batch before the merge statement."""
    for direction in ("out", "in"):
        block = enrichment_jobs._strongest_on_parallel_edges(direction)
        assert lc.own_compiled_link("r", "n", "x", direction) in block
    for statements, label in (
        (enrichment_jobs._ACTOR_ALIAS_MERGE_STATEMENTS, "ThreatActor"),
        (enrichment_jobs._MALWARE_TWIN_MERGE_STATEMENTS, "Malware"),
    ):
        assert statements.label == label and statements.compiled_close
        assert lc.merge_close_part(label) in statements.compiled_close
    k = link_kinds
    of_actor = (K5, k.K13, k.K3, k.K4, k.K10, k.K18)
    of_malware = (K5, K6, k.K15, k.K3, k.K11, k.K19)
    assert {s.label for s in lc.merged_kinds("ThreatActor")} == {lc.get_kind(kind).label for kind in of_actor}
    assert {s.label for s in lc.merged_kinds("Malware")} == {lc.get_kind(kind).label for kind in of_malware}


def test_a_canonical_own_link_that_yields_at_the_merge_is_deleted_counted_and_logged(
    client, raw_driver, monkeypatch, caplog
):
    """A partner link kazuar -> snake beside the own link kazuar -> turla: at the merge of snake into turla the
    canonical's own link yields (O-C8) and is deleted before ``mergeNodes``, whatever the share guard says (here 0,
    which would close a stale link, not delete it). The deletion is counted (``link_canonical_deleted``) and logged at
    WARNING with counts only (2026-12-19, S2c review: whether the share guard should hold it is an owner question)."""
    build(raw_driver, _alias_world())
    compile_(client, K5)
    _run(
        raw_driver,
        f"MATCH (m:Malware:{LABEL} {{uuid: 'm1'}})-[r:ATTRIBUTED_TO]->(a:ThreatActor:{LABEL} {{uuid: 'a2'}}) DELETE r "
        "WITH DISTINCT 1 AS one "
        f"MATCH (m:Malware:{LABEL} {{uuid: 'm1'}}), (a:ThreatActor:{LABEL} {{uuid: 'a2'}}) "
        "CREATE (m)-[:ATTRIBUTED_TO {source: 'partner'}]->(a)",
    )
    monkeypatch.setenv("EDGEGUARD_LINK_REMOVAL_MAX_SHARE", "0")
    seen = _between_merge_and_compile(monkeypatch, (K5,))
    with caplog.at_level("INFO", logger="enrichment_jobs"):
        res = enrichment_jobs.merge_alias_duplicate_actors(client)
    assert (res["merged"], res["errors"]) == (1, 0)
    assert seen[K5] == {}, "the canonical's own link was deleted before the merge"
    assert res["link_canonical_deleted"] == 1
    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.name == "enrichment_jobs" and r.levelname == "WARNING" and "canonical" in r.getMessage()
    ]
    assert len(warnings) == 1 and "EDGEGUARD_LINK_REMOVAL_MAX_SHARE" in warnings[0], warnings
    assert "kazuar" not in warnings[0] and "turla" not in warnings[0]
