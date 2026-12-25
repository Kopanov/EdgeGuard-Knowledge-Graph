"""Attribution from a source report on a real Neo4j (2026-10): ``build_relationships`` step 2d and
the campaign membership that rests on it.

A graph as an earlier run left it: same-pulse attributions from a pulse that names one actor
(``p1``), from one that names two groups (``p2``, Gamaredon and Turla) and from one that names two
names of one actor (``p3``, The Gentlemen and Storm-2697), with the pulses in ``r.source_refs``
(2026-11-02: step 2d no longer reads ``r.report_ids``, the form of graphs built before 2026-10-14, a
property dropped from relationships that no current graph carries). The indicators carry pairs in both
forms: ``family::adversary::pulse`` (the OTX
collector since 2026-10, which writes them only for a pulse naming one actor; ``p5`` is a later pulse
the nodes do not record, naming Turla as Venomous Bear, a name the actor alias merge folds into Turla)
and ``family::adversary`` (written before). ``snake`` is a name of Turla the alias merge has not
folded yet: a pair naming it is judged by that node's pulses, not by Turla's (2026-12-19, S2c: the pulses its OTX
record cites, as the malware's). ``p6`` (2026-10) named Turla
alone when its pair ``crutch::turla::p6`` was written and an earlier run linked ``tinyturla`` to Turla from
it; it was then edited to name several actors. MISP held those actors already, so no actor node records
``p6``: only the OTX collector's mark says so, on another indicator of the pulse (``four.it.example``,
``several_actor_pulses``: a new IOC of the edited pulse, whose pushed attribute carries the mark; the MISP
writer adds no mark to a stored copy, 2026-10, so the indicator carrying the pair does not carry it).
``unc-it-test``
loses its only attribution, and with it its campaign (2026-10-16; its ``RUNS`` before). ``strmal`` / ``strmal2`` and ``unc-it-test`` hold
lists as plain strings, as the actor alias merge's APOC ``combine`` leaves them until its normalising
statement runs. Step 2d runs as production runs it (its statements, through
``_safe_run_batched``, with the pulses ``_reports_naming_several_actors`` reads from the actor nodes and
the indicator marks, the committed reference and ``_attribution_params``), twice; the acceptance check
runs before and after, on the same pulses. The campaign builder
then drops the malware membership whose attribution is gone, and its links name only the evidence
that remains.

2026-12-19 (S2c, build spec S2-9): the link compiler's K5 (``link_kinds``) replaces step 2d: it recomputes the
attributions from their inputs and removes an own link without one, so the trim is gone. The indicators hold their
pairs and marks as the sync writes them now, in their OTX record (``pp`` and ``sa`` in ``SOURCED_FROM.record_tlps``),
and "step 2d" below is K5's compile (with the several-actor pulses ``read_k5_params`` reads). 2026-12-21: ThreatFox
asserts lockbit to Gamaredon in a tag fact, and ``six.it.example`` carries p3's pairs, one per name of its actor.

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

import canonical_threat_actors  # noqa: E402
import enrichment_jobs  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402
import link_records  # noqa: E402
import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

OTX = "{match_type: 'otx_pulse', confidence_score: 0.6, edgeguard_managed: true"
FIXTURE = f"""
CREATE (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}})
CREATE (:Source:{LABEL} {{source_id: 'threatfox'}})
CREATE (turla:ThreatActor:{LABEL} {{name: 'turla', uuid: 'u-turla', source: ['alienvault_otx'], pulse_ids: ['p1', 'p2']}})
CREATE (gam:ThreatActor:{LABEL} {{name: 'gamaredon group', uuid: 'u-gam', source: ['alienvault_otx'], pulse_ids: ['p2']}})
CREATE (tg:ThreatActor:{LABEL} {{name: 'the gentlemen', uuid: 'u-tg', source: ['alienvault_otx'], pulse_ids: ['p3']}})
CREATE (st:ThreatActor:{LABEL} {{name: 'storm-2697', uuid: 'u-st', source: ['alienvault_otx'], pulse_ids: ['p3']}})
CREATE (unc:ThreatActor:{LABEL} {{name: 'unc-it-test', uuid: 'u-unc', source: ['alienvault_otx'], pulse_ids: 'p2'}})
CREATE (snake:ThreatActor:{LABEL} {{name: 'snake', uuid: 'u-snake', source: ['alienvault_otx'], pulse_ids: ['p2']}})
CREATE (kaz:Malware:{LABEL} {{name: 'kazuar', uuid: 'u-kaz', pulse_ids: ['p1', 'p2']}})
CREATE (ptero:Malware:{LABEL} {{name: 'pterolnk', uuid: 'u-ptero', pulse_ids: ['p2']}})
CREATE (lb:Malware:{LABEL} {{name: 'lockbit', uuid: 'u-lb', pulse_ids: ['p2']}})
CREATE (gent:Malware:{LABEL} {{name: 'gentlemen', uuid: 'u-gent', pulse_ids: ['p3']}})
CREATE (norefs:Malware:{LABEL} {{name: 'norefs', uuid: 'u-norefs'}})
CREATE (partner:Malware:{LABEL} {{name: 'partner tool', uuid: 'u-partner'}})
CREATE (carbon:Malware:{LABEL} {{name: 'carbon', uuid: 'u-carbon', pulse_ids: ['p1', 'p2']}})
CREATE (loader:Malware:{LABEL} {{name: 'loader', uuid: 'u-loader', pulse_ids: ['p1', 'p2']}})
CREATE (strmal:Malware:{LABEL} {{name: 'strmal', uuid: 'u-strmal', pulse_ids: 'p2'}})
CREATE (strmal2:Malware:{LABEL} {{name: 'strmal2', uuid: 'u-strmal2'}})
CREATE (tiny:Malware:{LABEL} {{name: 'tinyturla', uuid: 'u-tiny', pulse_ids: ['p6']}})
CREATE (crutch:Malware:{LABEL} {{name: 'crutch', uuid: 'u-crutch', pulse_ids: ['p6']}})
CREATE (turla)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p1', 'alienvault_otx:p2']}}]->(otx)
CREATE (kaz)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p1', 'alienvault_otx:p2']}}]->(otx)
CREATE (gam)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p2']}}]->(otx)
CREATE (ptero)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p2']}}]->(otx)
CREATE (loader)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p1', 'alienvault_otx:p2']}}]->(otx)
CREATE (snake)-[:SOURCED_FROM {{source_refs: ['alienvault_otx:p2']}}]->(otx)
CREATE (kaz)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p1', 'alienvault_otx:p2']}}]->(turla)
CREATE (kaz)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p2']}}]->(gam)
CREATE (ptero)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p2']}}]->(gam)
CREATE (ptero)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p2']}}]->(turla)
CREATE (lb)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx', 'threatfox'],
        source_refs: ['alienvault_otx:p2', 'threatfox:1']}}]->(gam)
CREATE (gent)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p3']}}]->(tg)
CREATE (gent)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p3']}}]->(st)
CREATE (norefs)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: []}}]->(gam)
CREATE (partner)-[:ATTRIBUTED_TO {{match_type: 'otx_pulse', source_refs: ['alienvault_otx:p2']}}]->(gam)
CREATE (carbon)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'],
        source_refs: ['alienvault_otx:p1', 'alienvault_otx:p2']}}]->(turla)
CREATE (ptero)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p2']}}]->(unc)
CREATE (strmal)-[:ATTRIBUTED_TO {OTX}, sources: 'alienvault_otx', source_refs: 'alienvault_otx:p2'}}]->(gam)
CREATE (strmal2)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx', 'threatfox'], source_refs: 'alienvault_otx:p2'}}]->(gam)
CREATE (tiny)-[:ATTRIBUTED_TO {OTX}, sources: ['alienvault_otx'], source_refs: ['alienvault_otx:p6']}}]->(turla)
CREATE (i1:Indicator:{LABEL} {{indicator_type: 'domain', value: 'one.it.example', uuid: 'u-i1', active: true}})
CREATE (i2:Indicator:{LABEL} {{indicator_type: 'domain', value: 'two.it.example', uuid: 'u-i2', active: true}})
CREATE (i3:Indicator:{LABEL} {{indicator_type: 'domain', value: 'three.it.example', uuid: 'u-i3', active: true}})
CREATE (i4:Indicator:{LABEL} {{indicator_type: 'domain', value: 'four.it.example', uuid: 'u-i4', active: true}})
CREATE (i5:Indicator:{LABEL} {{indicator_type: 'domain', value: 'five.it.example', uuid: 'u-i5', active: true}})
CREATE (i6:Indicator:{LABEL} {{indicator_type: 'domain', value: 'six.it.example', uuid: 'u-i6', active: true}})
CREATE (i4)-[:INDICATES {{match_type: 'malware_family', confidence_score: 0.8, sources: 'threatfox',
        source_refs: 'threatfox:9'}}]->(strmal2)
CREATE (i1)-[:INDICATES {{match_type: 'otx_pulse', confidence_score: 0.6}}]->(kaz)
CREATE (i2)-[:INDICATES {{match_type: 'otx_pulse', confidence_score: 0.6}}]->(ptero)
CREATE (i3)-[:INDICATES {{match_type: 'otx_pulse', confidence_score: 0.6}}]->(lb)
"""
# The OTX record of each indicator (2026-12-19, S2c): its event, its pulse, the pulse's malware-actor pairs (``pp``)
# and the pulses the collector marked as naming several actors (``sa``). 2026-12-21: also the OTX records of p3's
# malware and of both names it gives its one actor, which the pair without a pulse id is judged by.
RECORDS = {
    "u-i1": ("71", "p1", {"pp": ["kazuar::turla::p1", "loader::snake"]}),
    "u-i2": (
        "72",
        "p2",
        {
            "pp": [
                "kazuar::turla",
                "kazuar::gamaredon group",
                "pterolnk::turla",
                "pterolnk::gamaredon group",
                "pterolnk::gamaredon group::p2",
            ]
        },
    ),
    "u-i3": ("73", "p5", {"pp": ["lockbit::venomous bear::p5"]}),
    "u-i4": ("74", "p6", {"sa": ["p6"]}),
    "u-i5": ("75", "p6", {"pp": ["crutch::turla::p6"]}),
    "u-i6": ("76", "p3", {"pp": ["gentlemen::the gentlemen::p3", "gentlemen::storm-2697"]}),
    "u-gent": ("76", "p3", {}),
    "u-tg": ("76", "p3", {}),
    "u-st": ("76", "p3", {}),
}
# 2026-12-21: another feed's assertion of an attribution, a tag fact on the malware's ThreatFox edge.
LOCKBIT_FACT = {
    "a": "81/99",
    "t": "ATTRIBUTED_TO",
    "to": "ThreatActor",
    "k": "gamaredon group",
    "q": "F",
    "f": "threatfox",
    "r": ["threatfox:1"],
    "l": "white",
    "e": "81",
    "m": "misp_attribute_tag",
    "c": 0.5,
}


# The OTX report nodes the sync writes for the pulses (with no report links here: the pairs are the input); without
# them the compile would refuse to remove a link citing an OTX pulse (input health, no report nodes).
REPORTS = {"p1": ["71"], "p2": ["72"], "p3": ["76"], "p5": ["73"], "p6": ["74", "75"]}


def _write_records(session) -> None:
    for pulse, events in sorted(REPORTS.items()):
        session.run(
            f"CREATE (:ThreatReport:{LABEL} {{record_ref: $ref, tlp: 'white', misp_event_ids: $e}})",
            ref=f"alienvault_otx:{pulse}",
            e=events,
        ).consume()
    for n, (uuid, (event, pulse, extra)) in enumerate(sorted(RECORDS.items()), 1):
        entry = link_records.record_entry(
            {"a": f"{event}/{n}", "e": event, "l": "white", "r": [f"alienvault_otx:{pulse}"], **extra}
        )
        session.run(
            f"MATCH (n:{LABEL} {{uuid: $u}}), (otx:Source:{LABEL} {{source_id: 'alienvault_otx'}}) "
            "CREATE (n)-[:SOURCED_FROM {record_tlps: [$entry], source_refs: [$ref], misp_event_ids: [$e], "
            "tlp: 'white'}]->(otx)",
            u=uuid,
            entry=entry,
            ref=f"alienvault_otx:{pulse}",
            e=event,
        ).consume()
    session.run(
        f"MATCH (lb:Malware:{LABEL} {{uuid: 'u-lb'}}), (tf:Source:{LABEL} {{source_id: 'threatfox'}}) "
        "CREATE (lb)-[:SOURCED_FROM {record_tlps: [$record], link_facts: [$fact], source_refs: ['threatfox:1'], "
        "misp_event_ids: ['81'], tlp: 'white'}]->(tf)",
        record=link_records.record_entry({"a": "81/99", "e": "81", "l": "white", "r": ["threatfox:1"]}),
        fact=link_records.fact_entry(LOCKBIT_FACT),
    ).consume()


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver, monkeypatch):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(FIXTURE).consume()
        _write_records(session)
    monkeypatch.setattr(enrichment_jobs, "query_pause", lambda: None)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


def _pids(refs) -> list:
    prefix = canonical_threat_actors.OTX_REPORT_REF_PREFIX
    return sorted(r[len(prefix) :] for r in refs)


def _step_2d(client) -> dict:
    """Step 2d as the build runs it since S2c: K5's compile (its per-run values read by the compile)."""
    several = _pids(link_kinds.read_k5_params(client)["k5_several_refs"])
    result = lc.compile_kind(client, link_kinds.K5, {"link_levels": client.read_link_levels()})
    assert result.ok, result
    return {"several": several, "stats": result.stats}


def test_an_actor_left_without_a_source_does_not_make_a_pulse_name_several(client, raw_driver):
    """2026-12-25: MISP no longer holds the second actor's record. Its node stays in the graph and the report still links
    it; a graph built today would not have it, so the pulse names one actor. A partner's node counts, enriched by
    EdgeGuard or not, one whose records are not all gone, and one with a name (its own or one the report states for
    it) that leads to another actor."""
    removed = "a.edgeguard_managed = true, a.sourced_removed_at = datetime()"
    entry = link_records.record_entry({"a": "9/1", "e": "9", "l": "white", "r": ["alienvault_otx:q0"]})
    cases = {
        "q1": (removed, None),
        "q2": (removed, "link_facts: ['{}']"),  # a curated claim alone is no record
        "q3": ("a.sourced_removed_at = datetime()", None),  # a partner's node
        "q4": (removed, "record_tlps: [$entry]"),
        "q5": (removed, "source_refs: ['misp:1']"),  # an edge from before the record lists
        "q6": ("a.edgeguard_managed = true", None),
        "q7": ("a.edgeguard_enriched = true, a.sourced_removed_at = datetime()", None),  # a partner's node too
        "q8": (removed + ", a.name = 'storm-2697'", None),  # an alias of an actor the graph has
        "q9": (removed, None),  # a name folded into an actor the graph has
        "q10": (removed, None),  # the report states another name for it, which leads to an actor the graph has
        "q11": (removed, None),  # ... and one that leads to none
        "q12": (removed, None),  # a name folded into two actors
    }
    cited = {"q10": ["Storm-2697"], "q11": ["Nobody Knows"]}
    with raw_driver.session() as session:
        session.run(f"CREATE (:ThreatActor:{LABEL} {{name: 'the gentlemen', edgeguard_managed: true}})").consume()
        session.run(f"CREATE (:ThreatActor:{LABEL} {{name: 'kept', merged_from: ['gone q9', 'gone q12']}})").consume()
        session.run(f"CREATE (:ThreatActor:{LABEL} {{name: 'kept too', merged_from: 'gone q12'}})").consume()
        for pulse, (state, edge) in cases.items():
            session.run(
                f"CREATE (rp:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:{pulse}', tlp: 'white'}}) "
                f"CREATE (a:ThreatActor:{LABEL} {{name: 'gone {pulse}'}}) SET {state} "
                f"CREATE (b:ThreatActor:{LABEL} {{name: 'named {pulse}', edgeguard_managed: true}}) "
                "CREATE (rp)-[:REPORTS_ACTOR {edgeguard_managed: true, cited_names: $cited}]->(a) "
                "CREATE (rp)-[:REPORTS_ACTOR {edgeguard_managed: true}]->(b) "
                + (
                    f"CREATE (a)-[:SOURCED_FROM {{{edge}}}]->(:Source:{LABEL} {{source_id: 's-{pulse}'}})"
                    if edge
                    else ""
                ),
                entry=entry,
                cited=cited.get(pulse),
            ).consume()
    several = _pids(link_kinds.read_k5_params(client)["k5_several_refs"])
    assert {p for p in several if p in cases} == set(cases) - {"q1", "q2", "q11"}


def test_the_settle_follows_an_actor_of_an_otx_report_whichever_feed_wrote_it(client, raw_driver):
    """2026-12-25: a record of another feed makes an actor left without a source count again, so the pulses its reports
    name change; a new actor may be the one such an actor's name leads to. Both settle the whole kind."""
    with raw_driver.session() as session:
        row = session.run(
            f"CREATE (rp:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:q1', tlp: 'white'}}) "
            f"CREATE (a:ThreatActor:{LABEL} {{name: 'linked'}}) CREATE (b:ThreatActor:{LABEL} {{name: 'other'}}) "
            f"CREATE (ics:ThreatReport:{LABEL} {{record_ref: 'cisa_ics:q1', tlp: 'white'}}) "
            "CREATE (rp)-[:REPORTS_ACTOR]->(a) CREATE (ics)-[:REPORTS_ACTOR]->(b) "
            "RETURN elementId(a) AS linked, elementId(b) AS other"
        ).single()

    def whole(**touched) -> bool:
        return link_kinds.k5_otx_inputs_touched(client, lc.Touched(sync_run=True, **touched))

    assert whole(nodes={"ThreatActor": frozenset({row["linked"]})})
    assert not whole(nodes={"ThreatActor": frozenset({row["other"]})})
    assert whole(created={"ThreatActor": frozenset({row["other"]})})


def _attributions(driver) -> dict:
    """``source_refs`` of each attribution, sorted (``None`` when the link has none)."""
    with driver.session() as session:
        return {
            (r["m"], r["a"]): sorted(r["refs"]) if r["refs"] is not None else None
            for r in session.run(
                "MATCH (m:Malware)-[r:ATTRIBUTED_TO]->(a:ThreatActor) "
                "RETURN m.name AS m, a.name AS a, r.source_refs AS refs"
            )
        }


def _acceptance(driver, several) -> dict:
    """The acceptance check ``attribution_from_single_actor_reports``, as the script runs it."""
    with driver.session() as session:
        row = session.run(
            canonical_threat_actors.ATTRIBUTION_CHECK_QUERY,
            several=several,
            otx_ref_prefix=canonical_threat_actors.OTX_REPORT_REF_PREFIX,
            feeds=list(canonical_threat_actors.REPORT_ATTRIBUTION_FEEDS),
        ).single()
        return dict(row)


def _campaign_refs(driver, actor: str = "turla") -> dict:
    """``source_refs`` of the campaign links of an actor's campaign."""
    with driver.session() as session:
        return {
            (r["n"], r["t"]): sorted(r["refs"] or [])
            for r in session.run(
                "MATCH (n)-[r:RUNS|PART_OF_CAMPAIGN]->(:Campaign {actor_name: $actor}) "
                "RETURN coalesce(n.name, n.value) AS n, type(r) AS t, r.source_refs AS refs",
                actor=actor,
            )
        }


def _runs(driver) -> set:
    with driver.session() as session:
        return {r["a"] for r in session.run("MATCH (a:ThreatActor)-[:RUNS]->(:Campaign) RETURN a.name AS a")}


def _campaign_malware(client, driver) -> set:
    enrichment_jobs.build_campaign_nodes(client)
    with driver.session() as session:
        session.run(f"MATCH (c:Campaign) SET c:{LABEL}")  # the suite removes only its own label
        return {
            (r["m"], r["c"])
            for r in session.run(
                "MATCH (m:Malware)-[:PART_OF_CAMPAIGN]->(c:Campaign) RETURN m.name AS m, c.actor_name AS c"
            )
        }


def test_step_2d_links_and_removes_by_the_pulses_naming_several_actors(client, raw_driver):
    # The pulses naming several actors: p2 from the actor nodes, p6 from the indicator mark only.
    several = _pids(link_kinds.read_k5_params(client)["k5_several_refs"])
    assert several == ["p2", "p6"], "p3 names two names of one actor; p6 is on no actor node"
    before = _campaign_malware(client, raw_driver)
    assert ("pterolnk", "turla") in before and ("kazuar", "gamaredon group") in before
    assert ("tinyturla", "turla") in before
    assert "alienvault_otx:p2" in _campaign_refs(raw_driver)[("turla", "RUNS")]
    assert "unc-it-test" in _runs(raw_driver)
    # An indicator path whose two links both hold a list as a plain string: two entries, never one
    # concatenated value.
    assert _campaign_refs(raw_driver, "gamaredon group")[("four.it.example", "PART_OF_CAMPAIGN")] == [
        "alienvault_otx:p2",
        "threatfox:9",
    ]
    # The acceptance check, by hand from the fixture: thirteen same-pulse links (the partner's is not
    # EdgeGuard's); six rest only on p2 or p6 (kazuar, pterolnk and strmal to gamaredon, pterolnk to
    # turla and to unc-it-test, tinyturla to turla), ten name one of them (strmal2 too), norefs names no
    # pulse.
    assert _acceptance(raw_driver, several) == {
        "links": 13,
        "resting_on_several_actor_reports": 6,
        "naming_several_actor_reports": 10,
        "without_reports": 1,
    }

    first = _step_2d(client)
    assert first["several"] == several
    stats = first["stats"]
    assert (stats["own"], stats["lost"], stats["deleted"], stats["written"]) == (13, 9, 9, 5)
    links = _attributions(raw_driver)
    # p2 names two groups and p6 (only the indicator mark shows it) several actors: no link rests on them, and the
    # pairs carrying them are not linked; 'loader::snake' (no pulse id) is judged by the pulses both nodes name (p2
    # only), so nothing links. A pulse naming one actor (p1) and a pair with its pulse (p5, Venomous Bear, a name of
    # Turla) link the canonical actor, their pulse as provenance. ThreatFox asserts lockbit to gamaredon, so the link
    # stays without p2. p3 names two names of one actor: both links stay, one through a pair with its pulse, one
    # through a pair without one (no ref; every pulse both nodes name is judged, and p3 is the only one). Since S2c an
    # own link without an input goes (the trim of step 2d is gone): the link naming no pulse rests on no record here.
    # The partner's link stays.
    assert links == {
        ("kazuar", "turla"): ["alienvault_otx:p1"],
        ("lockbit", "turla"): ["alienvault_otx:p5"],
        ("lockbit", "gamaredon group"): ["threatfox:1"],
        ("gentlemen", "the gentlemen"): ["alienvault_otx:p3"],
        ("gentlemen", "storm-2697"): [],
        ("partner tool", "gamaredon group"): ["alienvault_otx:p2"],
    }

    second = _step_2d(client)
    assert (second["stats"]["written"], second["stats"]["deleted"]) == (0, 0), "a second run changes nothing"
    assert _attributions(raw_driver) == links, "the pairs on the indicators bring nothing back"
    assert _acceptance(raw_driver, several) == {
        "links": 5,
        "resting_on_several_actor_reports": 0,
        "naming_several_actor_reports": 0,
        "without_reports": 2,
    }, "lockbit to gamaredon (ThreatFox) and gentlemen to storm-2697 (no pulse id) name no pulse"

    # Campaign membership follows: malware no longer attributed to an actor leaves its campaign.
    after = _campaign_malware(client, raw_driver)
    assert ("pterolnk", "turla") not in after and ("kazuar", "gamaredon group") not in after
    assert ("tinyturla", "turla") not in after
    assert ("kazuar", "turla") in after and ("lockbit", "turla") in after
    assert ("carbon", "turla") not in after and ("lockbit", "gamaredon group") in after
    # An actor with no attribution left keeps no RUNS; 2026-10-16: its campaign, resting on nothing,
    # is deleted with its links (it was kept, inactive, before).
    assert "unc-it-test" not in _runs(raw_driver) and "turla" in _runs(raw_driver)
    with raw_driver.session() as session:
        actors = {r["a"] for r in session.run("MATCH (c:Campaign) RETURN c.actor_name AS a")}
    assert "unc-it-test" not in actors and "turla" in actors
    # ... and the campaign links name only the evidence that remains (replaced, not added to).
    refs = _campaign_refs(raw_driver)
    assert refs[("turla", "RUNS")] == ["alienvault_otx:p1", "alienvault_otx:p5"]
    assert refs[("kazuar", "PART_OF_CAMPAIGN")] == ["alienvault_otx:p1"]
    assert refs[("one.it.example", "PART_OF_CAMPAIGN")] == ["alienvault_otx:p1"]


@pytest.mark.parametrize(
    "props, judged",
    [
        # The compiler's link without the old writer's label, its pulse not open: judged, resting on the pulse.
        ("{edgeguard_managed: true, sources: [], source_refs: [], restricted_refs: ['amber|alienvault_otx:p9']}", 1),
        # The same with an amber ThreatFox record beside it: named, not resting on the pulse only.
        (
            "{edgeguard_managed: true, sources: [], source_refs: [], "
            "restricted_refs: ['amber|alienvault_otx:p9', 'amber|threatfox:4']}",
            0,
        ),
    ],
)
def test_the_check_judges_every_own_link_and_reads_both_lists(raw_driver, props, judged):
    """S2-11 (2026-12-19, S2c; GAP-16, GC-R4): 13b counts every EdgeGuard ``ATTRIBUTED_TO`` link, whatever its
    ``match_type``, and reads the pulses and feeds of ``restricted_refs`` too. A partner link stays out."""
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"CREATE (m:Malware:{LABEL} {{name: 'm9'}}) CREATE (a:ThreatActor:{LABEL} {{name: 'a9'}}) "
            f"CREATE (m)-[:ATTRIBUTED_TO {props}]->(a) "
            "CREATE (m)-[:ATTRIBUTED_TO {source_refs: ['alienvault_otx:p9']}]->(a)"
        ).consume()
    row = _acceptance(raw_driver, ["p9"])
    assert row == {
        "links": 1,
        "resting_on_several_actor_reports": judged,
        "naming_several_actor_reports": 1,
        "without_reports": 0,
    }


def test_10a6_reads_a_restricted_otx_report(raw_driver):
    """S2-11 (GC-R4): an Indicator->CVE link whose OTX report is not open cites it in ``restricted_refs`` only; 10a6
    finds its report there, and a link with no OTX report in either list is counted."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_fresh_baseline_attribution_checks",
        Path(__file__).resolve().parent.parent / "scripts" / "verify_fresh_baseline.py",
    )
    assert spec is not None and spec.loader is not None
    vfb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vfb)
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"CREATE (i:Indicator:{LABEL} {{value: '198.51.100.9'}}) CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2024-9'}}) "
            "CREATE (i)-[:INDICATES {match_type: 'otx_pulse', edgeguard_managed: true, sources: [], source_refs: [], "
            "restricted_refs: ['amber|alienvault_otx:p9']}]->(c) "
            f"CREATE (j:Indicator:{LABEL} {{value: '198.51.100.10'}}) "
            "CREATE (j)-[:INDICATES {match_type: 'otx_pulse', edgeguard_managed: true, sources: [], source_refs: [], "
            "restricted_refs: ['amber|threatfox:4']}]->(c)"
        ).consume()
        row = dict(session.run(vfb.INDICATOR_CVE_LINKS_QUERY).single())
    assert (row["indicator_cve_links"], row["not_otx_pulse"], row["without_otx_report"]) == (2, 0, 1)
