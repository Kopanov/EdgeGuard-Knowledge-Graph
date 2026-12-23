"""Feed-link levels on a real Neo4j (2026-11-29, build spec L1): the sync's link rows, curated claims and the
single-item writers.

A link keeps its open and its restricted assertions apart (``link_tlp``): ``sources``, ``source_refs`` and
``misp_event_ids`` name the open records only, a record that is not open goes to ``restricted_refs`` as
``"<level>|<ref>"`` with its events in ``restricted_event_ids``, a curated claim's level goes to ``claim_tlps``, and
``tlp`` is the least level among the link's assertions (null for white or clear, green kept). The report records
are written as the sync writes them (``merge_reports_batch``); the amber, amber+strict and red records are real
records rebuilt at that level (``tests/fixtures/link_tlp_amber_2026_11_29.json``, derived). The levels map is read
from the graph (``Neo4jClient.read_link_levels``). Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs
only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``.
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

from build_rel_queries import assigned_queries  # noqa: E402
from link_tlp_fixtures import (  # noqa: E402
    GREEN_OTX,
    WHITE_ICS,
    WHITE_OTX,
    assert_link_checks_pass,
    assert_split_invariants,
    derived_record,
    link_check_counts,
    link_report,
    node_row,
    real_record,
    rel_props,
    write_report_nodes,
)
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import build_relationships  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

WHITE, _we, _wt = real_record(WHITE_OTX)
GREEN, _ge, _gt = real_record(GREEN_OTX)
ICS_WHITE, _ie, _it = real_record(WHITE_ICS)
AMBER, _ae, _at = derived_record("otx_amber")
AMBER2, _a2e, _a2t = derived_record("otx_amber_twin")
STRICT, _se, _st = derived_record("otx_amber_strict")
RED, _re, _rt = derived_record("otx_red")
ICS_AMBER, _iae, _iat = derived_record("ics_amber")
W, G, A, A2, S, R = (x["record_ref"] for x in (WHITE, GREEN, AMBER, AMBER2, STRICT, RED))
IW, IA = ICS_WHITE["record_ref"], ICS_AMBER["record_ref"]

FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'it.example', uuid: 'u-i', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware', uuid: 'u-m', tlp: 'white'}})
CREATE (:ThreatActor:{LABEL} {{name: 'itactor', uuid: 'u-a', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1566', uuid: 'u-t', tlp: 'white'}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'u-c', tlp: 'white'}})
CREATE (:Vulnerability:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'u-v', tlp: 'white'}})
CREATE (:Tool:{LABEL} {{mitre_id: 'S0002', name: 'ittool', uuid: 'u-tool', tlp: 'white'}})
CREATE (:Campaign:{LABEL} {{name: 'itcampaign', uuid: 'u-camp', tlp: 'white'}})
CREATE (:Sector:{LABEL} {{name: 'energy', uuid: '{compute_node_uuid("Sector", {"name": "energy"})}'}})
"""


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in ("alienvault_otx", "cisa_ics", "misp", "mitre_attck", "threatfox", "coreideas", "misp_galaxy"):
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
                s=source_id,
                u=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
        session.run(FIXTURE).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


@pytest.fixture
def reports(client, raw_driver):
    """The report nodes: white W, green G, amber A and A2, amber+strict S, red R (OTX) and a white and an amber
    CISA ICS advisory, each with report links to the indicator, the malware, the actor and the technique (the CVE
    for the advisories)."""
    write_report_nodes(
        client,
        raw_driver,
        "ThreatReport",
        [
            node_row(WHITE, _we, _wt),
            node_row(GREEN, _ge, _gt),
            node_row(AMBER, _ae, _at),
            node_row(AMBER2, _a2e, _a2t),
            node_row(STRICT, _se, _st),
            node_row(RED, _re, _rt),
        ],
        LABEL,
    )
    write_report_nodes(
        client,
        raw_driver,
        "VulnerabilityAdvisory",
        [node_row(ICS_WHITE, _ie, _it), node_row(ICS_AMBER, _iae, _iat)],
        LABEL,
    )
    for ref in (W, G, A, A2, S, R):
        link_report(raw_driver, ref, "REPORTS_INDICATOR", f"(x:Indicator:{LABEL} {{value: 'it.example'}})")
        link_report(raw_driver, ref, "REPORTS_MALWARE", f"(x:Malware:{LABEL} {{name: 'itmalware'}})")
        link_report(raw_driver, ref, "REPORTS_ACTOR", f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})")
        link_report(raw_driver, ref, "REPORTS_TECHNIQUE", f"(x:Technique:{LABEL} {{mitre_id: 'T1566'}})")
        link_report(raw_driver, ref, "REPORTS_CVE", f"(x:CVE:{LABEL} {{cve_id: 'CVE-2024-0001'}})")
    for ref in (IW, IA):
        link_report(raw_driver, ref, "ADVISES_ON_CVE", f"(x:CVE:{LABEL} {{cve_id: 'CVE-2024-0001'}})")
    levels = client.read_link_levels()
    return levels


# Rows of a campaign's technique link: every report-joined kind (``link_tlp.STATING_JOIN``) the sync wrote is the link
# compiler's now, and the writer drops its rows (``test_the_writer_drops_the_rows_of_the_compiled_kinds``).
def _camp_tech(ref, event, tlp, **extra):
    row = {
        "rel_type": "EMPLOYS_TECHNIQUE",
        "from_type": "Campaign",
        "from_key": {"name": "itcampaign"},
        "to_type": "Technique",
        "to_key": {"mitre_id": "T1566"},
        "confidence": 0.6,
        "match_type": "otx_pulse",
        "source": "alienvault_otx",
        "source_refs": [ref],
        "misp_event_id": event,
        "tlp": tlp,
    }
    row.update(extra)
    return row


def _write(client, rows, levels):
    written = client.create_misp_relationships_batch([dict(r) for r in rows], link_levels=levels.as_param())
    assert written.failed == 0
    return written


CAMP_TECH = f"(:Campaign:{LABEL} {{name: 'itcampaign'}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})"
# A link these tests write by hand (the fragments, not the writer).
IND_MAL_LINK = f"(:Indicator:{LABEL} {{value: 'it.example'}})-[r:INDICATES]->(:Malware:{LABEL})"


def _one(raw_driver, pattern):
    props = rel_props(raw_driver, pattern)
    assert len(props) == 1, props
    assert_split_invariants(props[0])
    return props[0]


def test_the_levels_map_holds_the_report_nodes_above_white(reports):
    assert reports.levels == {G: "green", A: "amber", A2: "amber", S: "amber+strict", R: "red", IA: "amber"}
    assert reports.missing == {"alienvault_otx": [], "cisa_ics": []}
    assert reports.feeds_without_nodes == ()


def test_a_white_and_an_amber_pulse_in_two_events_split_the_link(client, raw_driver, reports):
    # L1-T3
    _write(client, [_camp_tech(W, "11", "white"), _camp_tech(A, "12", "amber")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert r["source_refs"] == [W]
    assert r["restricted_refs"] == [f"amber|{A}"]
    assert r["sources"] == ["alienvault_otx"]
    assert r["misp_event_ids"] == ["11"]
    assert r["restricted_event_ids"] == ["12"]
    assert r.get("tlp") is None
    assert r["match_type"] == "otx_pulse" and r["confidence_score"] == 0.6


def test_the_order_of_the_rows_does_not_change_the_link(client, raw_driver, reports):
    _write(client, [_camp_tech(A, "12", "amber")], reports)
    _write(client, [_camp_tech(W, "11", "white")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["sources"]) == ([W], [f"amber|{A}"], ["alienvault_otx"])
    assert (r["misp_event_ids"], r["restricted_event_ids"], r.get("tlp")) == (["11"], ["12"], None)


@pytest.mark.parametrize(
    "rows, refs, entries, sources, tlp",
    [
        # L1-T4: amber only, green only, white and green, green and amber
        ([(A, "12", "amber")], [], [f"amber|{A}"], [], "amber"),
        ([(G, "13", "green")], [G], None, ["alienvault_otx"], "green"),
        ([(W, "11", "white"), (G, "13", "green")], sorted([W, G]), None, ["alienvault_otx"], None),
        ([(G, "13", "green"), (A, "12", "amber")], [G], [f"amber|{A}"], ["alienvault_otx"], "green"),
        (
            [(S, "14", "amber+strict"), (R, "15", "red")],
            [],
            sorted([f"amber+strict|{S}", f"red|{R}"]),
            [],
            "amber+strict",
        ),
    ],
)
def test_the_link_level_is_the_least_restrictive_stating_level(
    client, raw_driver, reports, rows, refs, entries, sources, tlp
):
    _write(client, [_camp_tech(ref, ev, lvl) for ref, ev, lvl in rows], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert r["source_refs"] == refs
    assert r.get("restricted_refs") == entries
    assert r["sources"] == sources
    assert r.get("tlp") == tlp
    if not sources:
        assert r["misp_event_ids"] == []
        assert sorted(r["restricted_event_ids"]) == sorted(ev for _ref, ev, _lvl in rows)


def test_a_provisional_row_level_only_tightens(client, raw_driver, reports):
    # L1-T5, at the write (the settler is not run here): a row whose pulse is amber but whose report node is white is
    # restricted; a row whose pulse is white but whose report node is amber is restricted too.
    _write(client, [_camp_tech(W, "11", "amber")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r.get("tlp")) == ([], [f"amber|{W}"], "amber")
    with raw_driver.session() as session:
        session.run("MATCH ()-[r:EMPLOYS_TECHNIQUE]->() DELETE r").consume()
    _write(client, [_camp_tech(A, "12", "white")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r.get("tlp")) == ([], [f"amber|{A}"], "amber")


def test_the_open_view_rule_keeps_label_confidence_and_times_to_open_assertions(client, raw_driver, reports):
    # L1-T11: a partner amber row creates the link at 0.8; a white OTX row resets the label, the confidence and the
    # time; a later amber row at 0.9 changes none of them. (The sync writes no ``created_at`` on a link.)
    partner = _camp_tech(
        None, "21", "amber", source="misp", source_refs=[], match_type="misp_attribute_tag", confidence=0.8
    )
    _write(client, [partner], reports)
    first = _one(raw_driver, CAMP_TECH)
    assert (first["match_type"], first["confidence_score"]) == ("misp_attribute_tag", 0.8)
    assert first["restricted_refs"] == ["amber|misp"] and first["sources"] == [] and first["tlp"] == "amber"
    _write(client, [_camp_tech(W, "11", "white")], reports)
    second = _one(raw_driver, CAMP_TECH)
    assert (second["match_type"], second["confidence_score"]) == ("otx_pulse", 0.6)
    assert second["imported_at"] > first["imported_at"]
    assert second.get("tlp") is None and second["restricted_refs"] == ["amber|misp"]
    _write(client, [_camp_tech(A, "12", "amber", match_type="malware_family", confidence=0.9)], reports)
    third = _one(raw_driver, CAMP_TECH)
    assert (third["match_type"], third["confidence_score"]) == ("otx_pulse", 0.6)
    assert third["imported_at"] == second["imported_at"]
    assert third["restricted_refs"] == sorted([f"amber|{A}", "amber|misp"])


def test_cited_ids_come_from_open_assertions(client, raw_driver, reports):
    # L1-T11, the cited ids: an amber row's cited id stays only while no open assertion exists; the first open one
    # replaces them; a later amber row adds none.
    _write(client, [_camp_tech(A, "12", "amber", cited_ids=["T1086"])], reports)
    assert _one(raw_driver, CAMP_TECH)["cited_ids"] == ["T1086"]
    _write(client, [_camp_tech(W, "11", "white", cited_ids=["T1193"])], reports)
    assert _one(raw_driver, CAMP_TECH)["cited_ids"] == ["T1193"]
    _write(client, [_camp_tech(A2, "16", "amber", cited_ids=["T1059"])], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert r["cited_ids"] == ["T1193"]
    assert r["restricted_refs"] == sorted([f"amber|{A}", f"amber|{A2}"])
    _write(client, [_camp_tech(G, "13", "green", cited_ids=[])], reports)
    assert _one(raw_driver, CAMP_TECH)["cited_ids"] == ["T1193"]


def test_an_open_write_keeps_the_stronger_evidence_rule(client, raw_driver, reports):
    _write(client, [_camp_tech(W, "11", "white", confidence=0.8, match_type="malware_family")], reports)
    _write(client, [_camp_tech(G, "13", "green", confidence=0.6, match_type="otx_pulse")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["match_type"], r["confidence_score"]) == ("malware_family", 0.8)


# The object of a curated claim of each predicate, and its subject by label (a claim of ``implements_technique`` is a
# malware's; ``exploits`` may be an actor's or a malware's).
_CLAIM_OBJECTS = {
    "USES_MALWARE": ("Malware", {"name": "itmalware"}),
    "USES_TOOL": ("Tool", {"mitre_id": "S0002"}),
    "EXPLOITS": ("CVE", {"cve_id": "CVE-2024-0001"}),
}
_CLAIM_SUBJECTS = {"ThreatActor": {"name": "itactor"}, "Malware": {"name": "itmalware"}}


def _claim(ref_source, claim_id, tlp, package="coreideas", rel_type="USES_MALWARE", event="31", subject=None):
    from source_registry import curated_label_for, format_source_ref

    to_type, to_key = _CLAIM_OBJECTS[rel_type]
    from_type = subject or "ThreatActor"
    ref = format_source_ref(ref_source, claim_id) if claim_id else None
    return {
        "rel_type": rel_type,
        "from_type": from_type,
        "from_key": dict(_CLAIM_SUBJECTS[from_type]),
        "to_type": to_type,
        "to_key": to_key,
        "confidence": 0.85,
        "match_type": curated_label_for(package),
        "source": ref_source,
        "source_refs": [ref] if ref else [],
        "misp_event_id": event,
        "tlp": tlp,
        "kind": "C",
        "cited_ids": [],
    }


ACTOR_MALWARE = f"(:ThreatActor:{LABEL})-[r:USES_MALWARE]->(:Malware:{LABEL})"


def test_a_white_galaxy_claim_and_an_amber_curated_claim_give_an_open_link(client, raw_driver, reports):
    # L1-T9: the 35 mixed links.
    _write(client, [_claim("misp_galaxy", "g1", "white"), _claim("coreideas", "c1", "amber")], reports)
    r = _one(raw_driver, ACTOR_MALWARE)
    assert r["claim_tlps"] == sorted(["white|misp_galaxy:g1", "amber|coreideas:c1"])
    assert r["source_refs"] == ["misp_galaxy:g1"]
    assert r["restricted_refs"] == ["amber|coreideas:c1"]
    assert r["sources"] == ["misp_galaxy"]
    assert r.get("tlp") is None
    assert (r["match_type"], r["confidence_score"]) == ("coreideas_curated", 0.85)
    assert r["misp_event_ids"] == ["31"] and r["restricted_event_ids"] == ["31"]


@pytest.mark.parametrize("stated_by", ["attack_step", "weaker_label"])
def test_a_curated_claim_never_relabels_a_link_with_an_open_assertion(client, raw_driver, reports, stated_by):
    """A link another source states openly keeps its label and confidence when a white or an amber curated claim reaches
    it; the claim adds its provenance. The two open assertions: ATT&CK's, written by the build's own step
    (``mitre_explicit`` 0.95), and one written by hand with a confidence below the claim's 0.85. No writer gives this
    kind the second one; it tells the rule from the feed templates' rule (the stronger evidence sets the label)."""
    if stated_by == "attack_step":
        with raw_driver.session() as session:
            session.run(
                f"MATCH (a:ThreatActor:{LABEL} {{name: 'itactor'}}), (s:Source:{LABEL} {{source_id: 'mitre_attck'}}) "
                "SET a.uses_malware = ['itmalware'] CREATE (a)-[:SOURCED_FROM {source: 'mitre_attck', tlp: 'white', "
                "source_refs: ['mitre_attck:G0001'], misp_event_ids: ['21'], edgeguard_managed: true}]->(s)"
            ).consume()
        (outer,), (inner,) = assigned_queries("_q2b_outer"), assigned_queries("_q2b_inner")
        levels = {"link_levels": reports.as_param()}
        assert build_relationships._safe_run_batched(client, "it", outer, inner, {}, "uses_malware", params=levels)
        feed, ref, event, label = "mitre_attck", "mitre_attck:G0001", "21", ("mitre_explicit", 0.95)
    else:
        feed, ref, event, label = "alienvault_otx", W, "11", ("otx_pulse", 0.6)
        with raw_driver.session() as session:
            session.run(
                f"MATCH (a:ThreatActor:{LABEL} {{name: 'itactor'}}), (m:Malware:{LABEL} {{name: 'itmalware'}}) "
                "CREATE (a)-[:USES_MALWARE {edgeguard_managed: true, match_type: $label, confidence_score: $confidence, "
                "sources: [$feed], source_refs: [$ref], misp_event_ids: [$event]}]->(m)",
                feed=feed,
                ref=ref,
                event=event,
                label=label[0],
                confidence=label[1],
            ).consume()
    before = _one(raw_driver, ACTOR_MALWARE)
    assert ((before["match_type"], before["confidence_score"]), before["sources"]) == (label, [feed])
    _write(client, [_claim("coreideas", "c5", "white"), _claim("coreideas", "c6", "amber")], reports)
    r = _one(raw_driver, ACTOR_MALWARE)
    assert (r["match_type"], r["confidence_score"]) == label
    assert r["sources"] == sorted([feed, "coreideas"])
    assert r["source_refs"] == sorted([ref, "coreideas:c5"]) and r["restricted_refs"] == ["amber|coreideas:c6"]
    assert r["claim_tlps"] == sorted(["white|coreideas:c5", "amber|coreideas:c6"]) and r.get("tlp") is None
    assert sorted(r["misp_event_ids"]) == sorted([event, "31"])


def test_a_reimport_at_white_moves_the_claim_ref(client, raw_driver, reports):
    _write(client, [_claim("coreideas", "c1", "amber", event="31")], reports)
    amber = _one(raw_driver, ACTOR_MALWARE)
    assert (amber["sources"], amber["source_refs"], amber["tlp"]) == ([], [], "amber")
    assert (amber["misp_event_ids"], amber["restricted_event_ids"]) == ([], ["31"])
    _write(client, [_claim("coreideas", "c1", "white", event="32")], reports)
    white = _one(raw_driver, ACTOR_MALWARE)
    assert white["claim_tlps"] == ["white|coreideas:c1"]
    assert (white["sources"], white["source_refs"], white.get("restricted_refs")) == (
        ["coreideas"],
        ["coreideas:c1"],
        None,
    )
    assert white.get("tlp") is None
    assert white["misp_event_ids"] == ["32", "31"] and white.get("restricted_event_ids") is None


def test_a_claim_without_a_ref_is_keyed_by_its_source_at_the_most_restrictive_level(client, raw_driver, reports):
    _write(client, [_claim("coreideas", None, "amber")], reports)
    _write(client, [_claim("coreideas", None, "white")], reports)
    r = _one(raw_driver, ACTOR_MALWARE)
    assert r["claim_tlps"] == ["amber|coreideas"]
    assert r["restricted_refs"] == ["amber|coreideas"]
    assert (r["sources"], r["tlp"]) == ([], "amber")


def test_no_template_writes_the_most_restrictive_curated_level(client):
    import inspect

    source = inspect.getsource(neo4j_client.Neo4jClient.create_misp_relationships_batch)
    assert "_tlp_most_restrictive_clause('r.tlp'" not in source
    assert '_tlp_most_restrictive_clause("r.tlp"' not in source


# Every template of the batch writer, with one amber row (L1-T17, the sync part): the ref goes to the restricted list
# only, the open lists stay empty, the level is amber.
_TEMPLATES = {
    "campaign_employs": (
        {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "itcampaign"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1566"},
        },
        f"(:Campaign:{LABEL})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})",
    ),
    "targets_indicator": (
        {
            "rel_type": "TARGETS",
            "from_type": "Indicator",
            "from_key": {"value": "it.example", "indicator_type": "domain"},
            "to_type": "Sector",
            "to_key": {"name": "energy"},
        },
        f"(:Indicator:{LABEL})-[r:TARGETS]->(:Sector:{LABEL})",
    ),
    "affects": (
        {
            "rel_type": "AFFECTS",
            "from_type": "Vulnerability",
            "from_key": {"cve_id": "CVE-2024-0001"},
            "to_type": "Sector",
            "to_key": {"name": "energy"},
        },
        f"()-[r:AFFECTS]->(:Sector:{LABEL})",
    ),
    "exploits_indicator": (
        {
            "rel_type": "EXPLOITS",
            "from_type": "Indicator",
            "from_key": {"value": "it.example", "indicator_type": "domain"},
            "to_type": "CVE",
            "to_key": {"cve_id": "CVE-2024-0001"},
        },
        f"(:Indicator:{LABEL})-[r:EXPLOITS]->()",
    ),
}
_CURATED_TEMPLATES = {
    "uses_malware_curated": ("USES_MALWARE", None, ACTOR_MALWARE),
    "uses_tool_curated": ("USES_TOOL", None, f"(:ThreatActor:{LABEL})-[r:USES_TOOL]->(:Tool:{LABEL})"),
    "actor_exploits_curated": ("EXPLOITS", "ThreatActor", f"(:ThreatActor:{LABEL})-[r:EXPLOITS]->(:CVE:{LABEL})"),
    "malware_exploits_curated": ("EXPLOITS", "Malware", f"(:Malware:{LABEL})-[r:EXPLOITS]->(:CVE:{LABEL})"),
}


@pytest.mark.parametrize("template", sorted(_TEMPLATES))
def test_every_feed_template_keeps_an_amber_record_out_of_the_open_lists(client, raw_driver, reports, template):
    shape, pattern = _TEMPLATES[template]
    ref, feed = (IA, "cisa_ics") if template == "affects" else (A, "alienvault_otx")
    row = dict(
        shape, confidence=0.6, match_type="otx_pulse", source=feed, source_refs=[ref], misp_event_id="12", tlp="amber"
    )
    _write(client, [row], reports)
    props = rel_props(raw_driver, pattern)
    assert props, template
    for r in props:
        assert_split_invariants(r)
        assert r["source_refs"] == [] and r["sources"] == [] and r["misp_event_ids"] == []
        assert r["restricted_refs"] == [f"amber|{ref}"] and r["restricted_event_ids"] == ["12"]
        assert r["tlp"] == "amber" and r["edgeguard_managed"] is True
    expected_label = "cve_tag" if template == "exploits_indicator" else "otx_pulse"
    assert {r["match_type"] for r in props} == {expected_label}
    assert_link_checks_pass(raw_driver, pattern)  # L1-T17: 17z1, 17z2, 18a, 18b on the amber link
    # Then an open record: the link opens, the amber ref stays restricted.
    open_ref, open_feed = (IW, "cisa_ics") if template == "affects" else (W, "alienvault_otx")
    _write(client, [dict(row, source=open_feed, source_refs=[open_ref], misp_event_id="11", tlp="white")], reports)
    for r in rel_props(raw_driver, pattern):
        assert_split_invariants(r)
        assert r["source_refs"] == [open_ref] and r["restricted_refs"] == [f"amber|{ref}"] and r.get("tlp") is None
    assert_link_checks_pass(raw_driver, pattern)


@pytest.mark.parametrize("template", sorted(_CURATED_TEMPLATES))
def test_every_curated_template_keeps_an_amber_claim_out_of_the_open_lists(client, raw_driver, reports, template):
    rel_type, subject, pattern = _CURATED_TEMPLATES[template]
    _write(client, [_claim("coreideas", "c9", "amber", rel_type=rel_type, subject=subject)], reports)
    r = _one(raw_driver, pattern)
    assert (r["source_refs"], r["sources"], r["misp_event_ids"]) == ([], [], [])
    assert r["restricted_refs"] == ["amber|coreideas:c9"] and r["claim_tlps"] == ["amber|coreideas:c9"]
    assert r["tlp"] == "amber" and r["restricted_event_ids"] == ["31"]
    assert_link_checks_pass(raw_driver, pattern)  # L1-T17
    # A white claim of the galaxy on the same link opens it; the amber claim stays restricted.
    _write(client, [_claim("misp_galaxy", "g9", "white", rel_type=rel_type, subject=subject, event="32")], reports)
    r = _one(raw_driver, pattern)
    assert (r["source_refs"], r["sources"], r["restricted_refs"]) == (
        ["misp_galaxy:g9"],
        ["misp_galaxy"],
        ["amber|coreideas:c9"],
    )
    assert r.get("tlp") is None and r["claim_tlps"] == sorted(["amber|coreideas:c9", "white|misp_galaxy:g9"])
    assert_link_checks_pass(raw_driver, pattern)


# 2026-12-19 (S1b, S1-7): the single-item link writers are gone; a partner row without a ref (``misp``) reaches the same
# three links through the batch writer.
_PARTNER_ROW_KINDS = {
    "indicator_sector": "targets_indicator",
    "vulnerability_sector": "affects",
}


def _partner_row(template, tlp):
    shape, _ = _TEMPLATES[template]
    return dict(shape, confidence=0.5, match_type="zone_classification", source="misp", source_refs=[], tlp=tlp)


@pytest.mark.parametrize("writer", sorted(_PARTNER_ROW_KINDS))
def test_a_partner_row_without_a_ref_takes_a_level(client, raw_driver, reports, writer):
    # L1-5.7 on the batch path: a row without a ref takes ``tlp``.
    template = _PARTNER_ROW_KINDS[writer]
    pattern = _TEMPLATES[template][1]
    _write(client, [_partner_row(template, "amber")], reports)
    props = rel_props(raw_driver, pattern)
    assert props
    for r in props:
        assert_split_invariants(r)
        assert (r["sources"], r["restricted_refs"], r["tlp"]) == ([], ["amber|misp"], "amber")
    assert_link_checks_pass(raw_driver, pattern)  # L1-T17
    _write(client, [_partner_row(template, None)], reports)  # EDGEGUARD_DEFAULT_TLP, white in the tests
    for r in rel_props(raw_driver, pattern):
        assert_split_invariants(r)
        assert (r["sources"], r["restricted_refs"], r.get("tlp"), r["attribute_tlp"]) == (
            ["misp"],
            ["amber|misp"],
            None,
            "white",
        )


@pytest.mark.parametrize("writer", sorted(_PARTNER_ROW_KINDS))
@pytest.mark.parametrize("level", ["green", "amber"])
def test_a_partner_row_reads_the_levels_of_the_records_a_link_cites(client, raw_driver, reports, writer, level):
    # L1-5.7 on the batch path: a link a green record already states stays green when a partner's assertion at green
    # or amber reaches it (not open at white).
    template = _PARTNER_ROW_KINDS[writer]
    shape, pattern = _TEMPLATES[template]
    if writer == "vulnerability_sector":  # the row also reaches the CVE of that id: read the Vulnerability's link
        pattern = f"(:Vulnerability:{LABEL})-[r:AFFECTS]->(:Sector:{LABEL})"
    green = dict(
        shape, confidence=0.6, match_type="otx_pulse", source="alienvault_otx", source_refs=[G], misp_event_id="13"
    )
    _write(client, [dict(green, tlp="green")], reports)
    assert _one(raw_driver, pattern)["tlp"] == "green"
    _write(client, [_partner_row(template, level)], reports)
    r = _one(raw_driver, pattern)
    assert r["source_refs"] == [G] and r["tlp"] == "green", (writer, level, r)
    assert r["tlp"] == link_tlp.expected_level(
        r, reports.as_param(), [G] if writer == "indicator_vulnerability" else None
    )
    assert all(c["defects"] == 0 for c in link_check_counts(raw_driver, pattern).values())


def test_a_green_partner_attribute_keeps_the_link_green(client, raw_driver, reports):
    # O-3: without ``attribute_tlp`` a green F assertion would read as white.
    row = _camp_tech(
        None, "21", "green", source="threatfox", source_refs=["threatfox:42"], match_type="x", confidence=0.5
    )
    _write(client, [row], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["sources"], r["attribute_tlp"], r["tlp"]) == (
        ["threatfox:42"],
        ["threatfox"],
        "green",
        "green",
    )
    # A white report states it too: the least level is white, so the link has no ``tlp``; ``attribute_tlp`` stays.
    _write(client, [_camp_tech(W, "11", "white")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r.get("tlp"), r["attribute_tlp"]) == (None, "green")
    # A white partner attribute lowers ``attribute_tlp`` (it only falls); an amber one does not raise it.
    _write(
        client,
        [_camp_tech(None, "22", "white", source="misp", source_refs=[], match_type="x", confidence=0.5)],
        reports,
    )
    _write(
        client,
        [
            _camp_tech(
                None, "23", "amber", source="threatfox", source_refs=["threatfox:43"], match_type="x", confidence=0.5
            )
        ],
        reports,
    )
    r = _one(raw_driver, CAMP_TECH)
    assert r["attribute_tlp"] == "white" and r["restricted_refs"] == ["amber|threatfox:43"]


def test_the_python_rule_gives_the_stored_level(client, raw_driver, reports):
    # ``link_tlp.expected_level`` (the rule 18c applies) agrees with the Cypher on the links written above.
    _write(
        client,
        [_camp_tech(W, "11", "white"), _camp_tech(A, "12", "amber"), _camp_tech(S, "14", "amber+strict")],
        reports,
    )
    r = _one(raw_driver, CAMP_TECH)
    joined = [W, A, S]
    assert link_tlp.expected_level(r, reports.as_param(), joined) == r.get("tlp") is None
    with raw_driver.session() as session:
        session.run("MATCH ()-[r:EMPLOYS_TECHNIQUE]->() DELETE r").consume()
    _write(client, [_camp_tech(G, "13", "green"), _camp_tech(R, "15", "red")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert r["tlp"] == "green" == link_tlp.expected_level(r, reports.as_param(), [G, R])


def test_the_fragments_hold_no_single_quote_and_plan_inside_periodic_iterate(raw_driver):
    # L1-T2: every new fragment runs inside ``apoc.periodic.iterate('outer', 'inner', ...)``.
    kind = ("INDICATES", "Indicator", "Malware")
    inner = (
        "WITH $i AS i MATCH (m:Malware) MERGE (i)-[r:INDICATES]->(m) "
        + rp.split_with(
            '[{feed: "alienvault_otx", refs: ["alienvault_otx:x"], events: ["1"], kind: "R", level: "white"}]',
            "r",
            "i, m",
        )
        + "SET "
        + rp.open_view_set("r", '"otx_pulse"', "0.6", "max", cited="[]", times=("created_at",))
        + ", "
        + rp.split_prov_set("r")
        + ", "
        + rp.attribute_tlp_set("r")
        + " SET "
        + rp.link_tlp_set("r", kind, "i", "m")
    )
    prov = "WITH $i AS i " + rp.prov_with("i", rp.OTX_FEEDS) + "RETURN _prov_cands"
    zone = "WITH $i AS i " + rp.zone_prov_with("i", '["energy"]') + "RETURN _prov_cands"
    # The restricted unions of a derived link (L1-2.8), and a write wrapped in ``per_row`` (a CALL subquery per row,
    # which the build steps of later changes run inside ``apoc.periodic.iterate`` too).
    inherited = (
        "WITH $i AS i MATCH (i)-[_x:INDICATES]->(m:Malware) MERGE (i)-[r:REFERS_TO]->(m) SET "
        + rp.inherited_prov_set("r", ["_x"], replace=True, restricted=True)
    )
    aggregated = "WITH $i AS i MATCH (m:Malware) MERGE (i)-[r:REFERS_TO]->(m) SET " + rp.aggregated_prov_set(
        "r", "(i)-[_z:INDICATES]->(m)", "_z", replace=True, restricted=True
    )
    wrapped = "WITH $i AS i MATCH (m:Malware) " + rp.per_row(
        "i, m",
        "MERGE (i)-[r:INDICATES]->(m) "
        + rp.split_with(
            '[{feed: "threatfox", refs: ["threatfox:1"], events: ["2"], kind: "F", level: "amber"}]', "r", "i, m"
        )
        + "SET "
        + rp.split_prov_set("r")
        + " SET "
        + rp.link_tlp_set("r", kind, "i", "m"),
    )
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"CREATE (:Indicator:{LABEL} {{value: 'it.example', zone: ['energy'], source: ['alienvault_otx'], tlp: 'white'}}) "
            f"CREATE (:Malware:{LABEL} {{name: 'itmalware'}})"
        ).consume()
    for statement in (inner, prov, zone, wrapped, inherited, aggregated):
        assert "'" not in statement
        with raw_driver.session() as session:
            session.run(f"EXPLAIN {statement}", i=None, link_levels={}).consume()
            result = session.run(
                "CALL apoc.periodic.iterate($outer, $inner, {batchSize: 10, params: {link_levels: {}}}) "
                "YIELD failedBatches, errorMessages RETURN failedBatches, errorMessages",
                outer=f"MATCH (i:Indicator:{LABEL}) RETURN i",
                inner=statement,
            ).single()
            assert (result["failedBatches"], result["errorMessages"]) == (0, {}), result
    with raw_driver.session() as session:
        rows = session.run(
            f"MATCH (:Indicator:{LABEL})-[r]->(:Malware:{LABEL}) RETURN type(r) AS t, properties(r) AS p ORDER BY t"
        ).data()
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
    # Each statement ran in the iterate: the link the first one wrote, the restricted write of the wrapped one, and the
    # derived link with the union of its restricted lists.
    by_type = {row["t"]: row["p"] for row in rows}
    assert by_type["INDICATES"]["source_refs"] == ["alienvault_otx:x"]
    assert by_type["INDICATES"]["restricted_refs"] == ["amber|threatfox:1"]
    assert by_type["REFERS_TO"]["restricted_refs"] == ["amber|threatfox:1"]


def test_a_write_that_replaces_a_feed_recomputes_that_feed_alone(client, raw_driver, reports):
    # L1-2.3: ``split_with(replace_feeds=[feed])`` first drops the stored refs and restricted entries of that feed, so
    # the write recomputes its part (a later change recomputes the OTX part of a technique link from the report
    # links); the other feeds' assertions stay. ``drop_events`` drops the stored events it names.
    kind = ("INDICATES", "Indicator", "Malware")
    statement = (
        f"MATCH (i:Indicator:{LABEL})-[r:INDICATES]->(m:Malware:{LABEL}) "
        'WITH i, m, r, [{feed: "alienvault_otx", refs: $refs, events: ["13"], kind: "R", level: "white"}] AS cands '
        + rp.split_with("cands", "r", "i, m", replace_feeds=["alienvault_otx"], drop_events="$drop")
        + "SET "
        + rp.split_prov_set("r")
        + " SET "
        + rp.link_tlp_set("r", kind, "i", "m")
    )
    assert "'" not in statement
    for refs, open_refs, entries, sources in (
        ([G], sorted([G, "threatfox:1"]), ["amber|threatfox:2"], ["alienvault_otx", "threatfox"]),
        ([A2], ["threatfox:1"], sorted([f"amber|{A2}", "amber|threatfox:2"]), ["threatfox"]),
    ):
        with raw_driver.session() as session:
            session.run("MATCH ()-[r:INDICATES]->() DELETE r").consume()
            session.run(
                f"MATCH (i:Indicator:{LABEL}), (m:Malware:{LABEL}) CREATE (i)-[:INDICATES {{edgeguard_managed: true, "
                "sources: ['alienvault_otx', 'threatfox'], source_refs: [$w, 'threatfox:1'], "
                "misp_event_ids: ['11', '5'], restricted_refs: [$ra, 'amber|threatfox:2'], "
                "restricted_event_ids: ['12', '6'], attribute_tlp: 'white', src_uuid: 'u-i', trg_uuid: 'u-m'}]->(m)",
                w=W,
                ra=f"amber|{A}",
            ).consume()
            session.run(statement, refs=refs, drop=["11", "12"], link_levels=reports.as_param()).consume()
        r = _one(raw_driver, IND_MAL_LINK)
        assert (r["source_refs"], r["restricted_refs"], r["sources"]) == (open_refs, entries, sources), refs
        assert "11" not in r["misp_event_ids"] + r["restricted_event_ids"]
        assert "12" not in r["misp_event_ids"] + r["restricted_event_ids"]
        assert {"5", "6"} <= set(r["misp_event_ids"] + r["restricted_event_ids"])
        # threatfox's open ref (``attribute_tlp`` white) keeps the link open in both cases.
        assert r.get("tlp") is None
        assert all(c["defects"] == 0 for c in link_check_counts(raw_driver, IND_MAL_LINK).values())


def test_a_derived_link_inherits_the_restricted_lists_apart(client, raw_driver, reports):
    # L1-2.8: ``inherited_prov_set`` / ``aggregated_prov_set`` with ``restricted=True`` unite the restricted lists;
    # a ref restricted on one of the links leaves the open refs, and a feed left with no open ref leaves ``sources``.
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL}), (m:Malware:{LABEL}), (a:ThreatActor:{LABEL}) "
            "CREATE (i)-[:INDICATES {sources: ['alienvault_otx', 'threatfox'], source_refs: ['threatfox:1', $w, $a], "
            "misp_event_ids: ['1']}]->(m) "
            "CREATE (m)-[:ATTRIBUTED_TO {sources: [], source_refs: [], misp_event_ids: [], restricted_refs: [$ra], "
            "restricted_event_ids: ['2']}]->(a)",
            w=W,
            a=A,
            ra=f"amber|{A}",
        ).consume()
        inherited = rp.inherited_prov_set("r", ["_x", "_y"], replace=True, restricted=True)
        session.run(
            f"MATCH (i:Indicator:{LABEL})-[_x:INDICATES]->(m:Malware)-[_y:ATTRIBUTED_TO]->(a:ThreatActor) "
            f"MERGE (i)-[r:REFERS_TO]->(a) SET {inherited}"
        ).consume()
        aggregated = rp.aggregated_prov_set("r", "(m)-[_z:ATTRIBUTED_TO]->(a)", "_z", replace=True, restricted=True)
        session.run(
            f"MATCH (m:Malware:{LABEL})-[:ATTRIBUTED_TO]->(a:ThreatActor) MERGE (a)-[r:REFERS_TO]->(m) SET {aggregated}"
        ).consume()
    r = _one(raw_driver, f"(:Indicator:{LABEL})-[r:REFERS_TO]->(:ThreatActor:{LABEL})")
    assert r["source_refs"] == sorted(["threatfox:1", W]) and r["restricted_refs"] == [f"amber|{A}"]
    assert r["sources"] == ["alienvault_otx", "threatfox"]
    assert (r["misp_event_ids"], r["restricted_event_ids"]) == (["1"], ["2"])
    r = _one(raw_driver, f"(:ThreatActor:{LABEL})-[r:REFERS_TO]->(:Malware:{LABEL})")
    assert (r["sources"], r["source_refs"], r["misp_event_ids"]) == ([], [], [])
    assert (r["restricted_refs"], r["restricted_event_ids"]) == ([f"amber|{A}"], ["2"])


def test_a_later_stricter_row_moves_the_ref_and_the_events(client, raw_driver, reports):
    # A ref written open and written again at amber (a provisional level only tightens) leaves the open lists; the
    # feed leaves ``sources`` when no open ref of it is left, and a link left with no open assertion keeps all of its
    # events in the restricted list.
    _write(client, [_camp_tech(W, "11", "white")], reports)
    _write(client, [_camp_tech(W, "12", "amber")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["sources"]) == ([], [f"amber|{W}"], [])
    assert (r["misp_event_ids"], r["restricted_event_ids"], r["tlp"]) == ([], ["12", "11"], "amber")
    # A partner's open attribute keeps its feed in ``sources`` when another feed's ref moves.
    _write(
        client,
        [_camp_tech(None, "21", "white", source="misp", source_refs=[], match_type="x", confidence=0.5)],
        reports,
    )
    _write(client, [_camp_tech(G, "13", "green"), _camp_tech(G, "14", "amber")], reports)
    r = _one(raw_driver, CAMP_TECH)
    assert r["sources"] == ["misp"] and r["source_refs"] == []
    assert r["restricted_refs"] == sorted([f"amber|{G}", f"amber|{W}"])
    assert r.get("tlp") is None and r["attribute_tlp"] == "white"


# The link compiler writes these kinds; the batch writer has no template for them and drops their rows.
_COMPILED_ROWS = {
    "actor_technique": (
        "EMPLOYS_TECHNIQUE",
        "ThreatActor",
        {"name": "itactor"},
        "Technique",
        {"mitre_id": "T1566"},
    ),
    "malware_technique": (
        "IMPLEMENTS_TECHNIQUE",
        "Malware",
        {"name": "itmalware"},
        "Technique",
        {"mitre_id": "T1566"},
    ),
    "tool_technique": ("IMPLEMENTS_TECHNIQUE", "Tool", {"mitre_id": "S0002"}, "Technique", {"mitre_id": "T1566"}),
    "attributed_to": ("ATTRIBUTED_TO", "Malware", {"name": "itmalware"}, "ThreatActor", {"name": "itactor"}),
    "indicates_malware": (
        "INDICATES",
        "Indicator",
        {"value": "it.example", "indicator_type": "domain"},
        "Malware",
        {"name": "itmalware"},
    ),
    "indicates_cve": (
        "INDICATES",
        "Indicator",
        {"value": "it.example", "indicator_type": "domain"},
        "CVE",
        {"cve_id": "CVE-2024-0001"},
    ),
}


@pytest.mark.parametrize("name", sorted(_COMPILED_ROWS))
def test_the_writer_drops_the_rows_of_the_compiled_kinds(client, raw_driver, reports, name):
    rel_type, from_type, from_key, to_type, to_key = _COMPILED_ROWS[name]
    row = {
        "rel_type": rel_type,
        "from_type": from_type,
        "from_key": from_key,
        "to_type": to_type,
        "to_key": to_key,
        "confidence": 0.6,
        "match_type": "otx_pulse",
        "source": "alienvault_otx",
        "source_refs": [W],
        "misp_event_id": "11",
        "tlp": "white",
    }
    client.create_misp_relationships_batch([row], link_levels=reports.as_param())
    pattern = f"(:{from_type}:{LABEL})-[r:{rel_type}]->(:{to_type}:{LABEL})"
    assert rel_props(raw_driver, pattern) == []
