"""The settler of feed-link levels and checks 17z1, 17z2, 18a and 18b on a real Neo4j (2026-11-29, build spec L1-6,
L1-7, L1-10).

After the sync's report phase the settler carries each report record's current level to the feed and campaign links
that cite it: a record that turned amber leaves ``source_refs`` for ``restricted_refs``, one that turned white comes
back, a ref on a ``SOURCED_FROM`` edge without a report node counts as amber (for a feed that has report nodes), and
the report node is stamped ``link_tlp_settled``. The links are written by the sync's own writer
(``create_misp_relationships_batch``), the report nodes by ``merge_reports_batch``; the amber, amber+strict and red
records are real records rebuilt at that level (``tests/fixtures/link_tlp_amber_2026_11_29.json``, derived). The
acceptance checks run as the script runs them, their statements sent to this database. Same guards as
``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled
``EdgeGuardIT``.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import re
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from link_tlp_fixtures import (  # noqa: E402
    GREEN_OTX,
    WHITE_ICS,
    WHITE_OTX,
    assert_split_invariants,
    derived_record,
    link_report,
    node_row,
    real_record,
    rel_props,
    write_report_nodes,
)
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import relationship_provenance as rp  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_nodes as rn  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"

WHITE, _we, _wt = real_record(WHITE_OTX)
GREEN, _ge, _gt = real_record(GREEN_OTX)
ICS_WHITE, _ie, _it = real_record(WHITE_ICS)
AMBER, _ae, _at = derived_record("otx_amber")
AMBER2, _a2e, _a2t = derived_record("otx_amber_twin")
ICS_AMBER, _iae, _iat = derived_record("ics_amber")
W, G, A, A2 = (x["record_ref"] for x in (WHITE, GREEN, AMBER, AMBER2))
IW, IA = ICS_WHITE["record_ref"], ICS_AMBER["record_ref"]
# A pulse ref with no report node (a record deleted in MISP, or one whose node was never written).
X = "alienvault_otx:" + "f" * 24

# Marker strings (L1-T16): a node name and a report text that no log line may hold.
MARKER_NAME = "zz-marker-node-name-7f3a"
MARKER_TEXT = "zz-marker-report-text-91c2"

FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'it.example', uuid: 'u-i', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: 'itmalware', uuid: 'u-m', tlp: 'white'}})
CREATE (:Malware:{LABEL} {{name: '{MARKER_NAME}', uuid: 'u-mk', tlp: 'amber'}})
CREATE (:ThreatActor:{LABEL} {{name: 'itactor', uuid: 'u-a', tlp: 'white'}})
CREATE (:Technique:{LABEL} {{mitre_id: 'T1566', uuid: 'u-t', tlp: 'white'}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2024-0001', uuid: 'u-c', tlp: 'white'}})
CREATE (:Campaign:{LABEL} {{name: 'itcampaign', uuid: 'u-camp'}})
CREATE (:Campaign:{LABEL} {{name: 'itcampaign2', uuid: 'u-camp2'}})
CREATE (:Campaign:{LABEL} {{name: '{MARKER_NAME}', uuid: 'u-mkc'}})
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


def _reports(client, raw_driver, otx=None, ics=None):
    """Write report nodes (white W, green G, amber A by default; white and amber advisories) with report links to
    every node of the fixture, and the items' SOURCED_FROM edges that cite them."""
    otx = otx if otx is not None else [(WHITE, _we, _wt, None), (GREEN, _ge, _gt, None), (AMBER, _ae, _at, None)]
    ics = ics if ics is not None else [(ICS_WHITE, _ie, _it, None), (ICS_AMBER, _iae, _iat, None)]
    if otx:
        write_report_nodes(client, raw_driver, "ThreatReport", [node_row(r, e, t, tlp) for r, e, t, tlp in otx], LABEL)
    if ics:
        write_report_nodes(
            client, raw_driver, "VulnerabilityAdvisory", [node_row(r, e, t, tlp) for r, e, t, tlp in ics], LABEL
        )
    for record, *_rest in otx:
        ref = record["record_ref"]
        link_report(raw_driver, ref, "REPORTS_INDICATOR", f"(x:Indicator:{LABEL} {{value: 'it.example'}})")
        link_report(raw_driver, ref, "REPORTS_MALWARE", f"(x:Malware:{LABEL} {{name: 'itmalware'}})")
        link_report(raw_driver, ref, "REPORTS_ACTOR", f"(x:ThreatActor:{LABEL} {{name: 'itactor'}})")
        link_report(raw_driver, ref, "REPORTS_TECHNIQUE", f"(x:Technique:{LABEL} {{mitre_id: 'T1566'}})")


def _sourced_from(raw_driver, match, feed, refs):
    """The items' SOURCED_FROM edge to *feed* citing *refs* (where the levels map finds refs without a node). At white
    (2026-12-19, S2c): the settle compiles the link compiler's kinds too, and a pre-S1 edge without a level reads as
    amber there (build spec 0.2.4), which would raise the INDICATES links it builds from these report links."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH {match} MATCH (s:Source:{LABEL} {{source_id: $feed}}) MERGE (x)-[e:SOURCED_FROM]->(s) "
            "SET e.source_refs = $refs, e.edgeguard_managed = true, e.tlp = 'white'",
            feed=feed,
            refs=list(refs),
        ).consume()


def _row(rel_type, frm, to, ref, event, tlp, source="alienvault_otx", **extra):
    """A row of the sync's writer. ``frm`` names the start node of a type with several in the fixture (a campaign;
    None is ``itcampaign``)."""
    shapes = {
        "EMPLOYS_TECHNIQUE": ("Campaign", {"name": frm or "itcampaign"}),
        "TARGETS": ("Indicator", {"value": "it.example", "indicator_type": "domain"}),
        "USES_MALWARE": ("ThreatActor", {"name": "itactor"}),
    }
    from_type, from_key = shapes[rel_type]
    row = {
        "rel_type": rel_type,
        "from_type": from_type,
        "from_key": from_key,
        "to_type": to[0],
        "to_key": to[1],
        "confidence": 0.6,
        "match_type": "otx_pulse",
        "source": source,
        "source_refs": [ref] if ref else [],
        "misp_event_id": event,
        "tlp": tlp,
    }
    row.update(extra)
    return row


MALWARE = ("Malware", {"name": "itmalware"})
TECHNIQUE = ("Technique", {"mitre_id": "T1566"})
SECTOR = ("Sector", {"name": "energy"})
# The links under test. The link compiler writes the technique links of actors and malware and the sync's writer drops
# their rows, so the rows go to types the writer and the settler handle: a campaign's EMPLOYS_TECHNIQUE and an
# indicator's TARGETS. Neither is report-joined: USES_TECHNIQUE is the one kind of ``link_tlp.STATING_JOIN`` left to the
# settler, and ``_uses_technique`` writes it. A curated claim of a package is an actor's USES_MALWARE.
CAMP_TECH = f"(:Campaign:{LABEL} {{name: 'itcampaign'}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})"
CAMP2_TECH = f"(:Campaign:{LABEL} {{name: 'itcampaign2'}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL})"
IND_TECH = f"(:Indicator:{LABEL})-[r:USES_TECHNIQUE]->(:Technique:{LABEL})"
ACTOR_MAL = f"(:ThreatActor:{LABEL})-[r:USES_MALWARE]->(:Malware:{LABEL} {{name: 'itmalware'}})"
IND_SEC = f"(:Indicator:{LABEL})-[r:TARGETS]->(:Sector:{LABEL})"


def _uses_technique(raw_driver, refs, events, sources=("alienvault_otx",)):
    """An Indicator -> Technique link as build step 8 leaves it (the sync has no template for the type): open lists
    only, no level."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL}), (t:Technique:{LABEL}) MERGE (i)-[r:USES_TECHNIQUE]->(t) "
            "SET r.edgeguard_managed = true, r.sources = $sources, r.source_refs = $refs, r.misp_event_ids = $events, "
            "r.match_type = 'otx_pulse', r.src_uuid = i.uuid, r.trg_uuid = t.uuid",
            refs=sorted(refs),
            events=list(events),
            sources=list(sources),
        ).consume()


def _write(client, rows, levels=None):
    """Write *rows* with the sync's writer, every one of them: it drops a row of a kind it does not write without
    counting it as failed, and a test on a link that was never written proves nothing."""
    param = levels.as_param() if levels is not None else client.read_link_levels().as_param()
    written = client.create_misp_relationships_batch([dict(r) for r in rows], link_levels=param)
    assert (int(written), written.failed, written.unknown_type) == (len(rows), 0, 0)
    return written


def _campaign_claim(ref_source, claim_id, tlp, event="31", campaign="itcampaign"):
    """A curated claim on a campaign's technique link, so that one link holds records, partner attributes and claims (a
    package names no campaign; on the links its claims do name, only the link compiler mixes them with records). Its
    confidence is below a record's row: the writer gives a campaign's link the label of its strongest open assertion."""
    from test_link_tlp_sync_neo4j import _claim

    shape = _row("EMPLOYS_TECHNIQUE", campaign, TECHNIQUE, None, event, tlp)
    ends = {key: shape[key] for key in ("rel_type", "from_type", "from_key", "to_type", "to_key")}
    return {**_claim(ref_source, claim_id, tlp, event=event), **ends, "confidence": 0.5}


def _one(raw_driver, pattern):
    props = rel_props(raw_driver, pattern)
    assert len(props) == 1, props
    assert_split_invariants(props[0])
    return props[0]


def _sync(client):
    import run_misp_to_neo4j

    sync = run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=client)
    sync.stats = dict(run_misp_to_neo4j._report_phase_stats())
    sync._run_start = sync._read_run_start()  # 2026-12-19 (S2c): as the run reads it at its start
    return sync


def _settle(client):
    sync = _sync(client)
    sync._settle_link_tlp()
    assert sync.stats["link_tlp_errors"] == 0
    return sync.stats


def _retag(client, raw_driver, label, record, event, ts, tlp):
    """Write the report node again at *tlp*, as the sync's node write does after a TLP change in MISP."""
    write_report_nodes(client, raw_driver, label, [node_row(record, event, ts, tlp)], LABEL)


def _stamp(raw_driver, ref):
    with raw_driver.session() as session:
        return session.run("MATCH (n {record_ref: $ref}) RETURN n.link_tlp_settled AS s, n.tlp AS t", ref=ref).single()


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_link_levels", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _checks(raw_driver, monkeypatch):
    """Checks 17z1, 17z2, 18a and 18b as the script runs them, their statements sent to this database."""
    vfb = _script()

    def post(statement, params=None, timeout=180):
        with raw_driver.session() as session:
            return [dict(r) for r in session.run(statement, params or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    return {c["check"]: c for c in rep.checks}


def assert_checks_pass(raw_driver, monkeypatch):
    """L1-T17: after a converted writer ran on an amber fixture, 17z1, 17z2, 18a and 18b do not fail and no amber ref
    is in ``source_refs``."""
    checks = _checks(raw_driver, monkeypatch)
    for name in ("feed_links_rest_on_an_open_record", "source_refs_name_open_records_only"):
        assert checks[name]["ok"] is not False, (name, checks[name]["detail"])
    for name in ("restricted_lists_well_formed", "curated_claim_levels"):
        assert checks[name]["ok"] is not False, (name, checks[name]["detail"])

    def run(query, params):
        with raw_driver.session() as session:
            return [dict(r) for r in session.run(query, params)]

    levels = link_tlp.load_link_levels(run)
    amber = {ref for ref, level in levels.as_param().items() if level not in link_tlp.PUBLIC_TLP}
    with raw_driver.session() as session:
        named = session.run(
            "MATCH ()-[r]->() WHERE r.edgeguard_managed = true AND NOT type(r) IN $skip "
            "AND any(x IN coalesce(r.source_refs, []) WHERE x IN $amber) RETURN count(r) AS c",
            skip=["SOURCED_FROM", *rgc.REPORT_REL_TYPES],
            amber=sorted(amber),
        ).single()["c"]
    assert named == 0
    return checks


# --------------------------------------------------------------------------- L1-T6: the settler tightens


def test_a_record_that_turns_amber_leaves_the_open_lists_of_every_link(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W, G])
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white"),
            _row("TARGETS", None, SECTOR, W, "11", "white"),
            _row("TARGETS", None, SECTOR, "threatfox:77", "21", "white", source="threatfox", match_type="x"),
        ],
    )
    _uses_technique(raw_driver, [W, G], ["13", "11"])
    first = _settle(client)
    assert first["link_tlp_refs_restricted"] == 0 and first["link_tlp_refs_opened"] == 0
    assert _stamp(raw_driver, W)["s"] == "white" and _stamp(raw_driver, G)["s"] == "green"
    assert _one(raw_driver, IND_TECH).get("tlp") is None
    # W turns amber in MISP: the sync writes its node again at amber; the settler carries the level to the links.
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
    stats = _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["sources"]) == ([], [f"amber|{W}"], [])
    # A link left with no open assertion moves all of its events to the restricted list.
    assert (r["misp_event_ids"], r["restricted_event_ids"], r["tlp"]) == ([], ["11"], "amber")
    r = _one(raw_driver, IND_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["sources"]) == ([G], [f"amber|{W}"], ["alienvault_otx"])
    # Events are not keyed by record: the open list keeps them while an open assertion is left, and the restricted list
    # takes them all, the moved record's among them. Both reports state it: green.
    assert (r["misp_event_ids"], r.get("restricted_event_ids"), r["tlp"]) == (["13", "11"], ["13", "11"], "green")
    r = _one(raw_driver, IND_SEC)
    assert r["source_refs"] == ["threatfox:77"] and r["restricted_refs"] == [f"amber|{W}"]
    assert (r["sources"], r["attribute_tlp"], r.get("tlp")) == (["threatfox"], "white", None)
    assert stats["link_tlp_refs_restricted"] == 3 and stats["link_tlp_refs_opened"] == 0
    assert (
        stats["link_tlp_links_settled"]["EMPLOYS_TECHNIQUE"] == 1
        and stats["link_tlp_links_settled"]["USES_TECHNIQUE"] == 1
    )
    assert _stamp(raw_driver, W)["s"] == "amber"
    assert_checks_pass(raw_driver, monkeypatch)
    # The next settle visits every link that keeps a restricted record (here the links the settler itself restricted)
    # and changes nothing on them.
    before = rel_props(raw_driver, f"(:{LABEL})-[r]->(:{LABEL})")
    again = _settle(client)
    assert (
        again["link_tlp_links_settled"]["EMPLOYS_TECHNIQUE"] == 1
        and again["link_tlp_links_settled"]["USES_TECHNIQUE"] == 1
    )
    assert again["link_tlp_refs_restricted"] == 0 and again["link_tlp_refs_opened"] == 0
    assert rel_props(raw_driver, f"(:{LABEL})-[r]->(:{LABEL})") == before


def test_a_record_that_turns_amber_before_its_first_settle_is_carried(client, raw_driver, monkeypatch):
    # The node has no stamp yet: a level above white makes it a changed node by itself.
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W])
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white")])
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
    assert _stamp(raw_driver, W)["s"] is None
    _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [f"amber|{W}"], "amber")
    assert_checks_pass(raw_driver, monkeypatch)


def test_the_settler_reads_the_report_join(client, raw_driver):
    # A link cites a white and a green record; only the green one's report states the pair through its report links:
    # the link is green (the least level of the stating records), not open at white.
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run("MATCH (rp {record_ref: $w})-[e:REPORTS_TECHNIQUE]->() DELETE e", w=W).consume()
    _uses_technique(raw_driver, [W, G], ["11", "13"])
    stats = _settle(client)
    assert _one(raw_driver, IND_TECH)["tlp"] == "green"
    assert stats["link_tlp_unjoined"] == 0
    # No report among the cited ones states it: the most restrictive cited level, counted as unjoined.
    with raw_driver.session() as session:
        session.run("MATCH (rp {record_ref: $g})-[e:REPORTS_TECHNIQUE]->() DELETE e", g=G).consume()
        session.run(f"MATCH {IND_TECH} REMOVE r.tlp").consume()
        # Without its stamp the green node counts as changed again, so the settler visits the link.
        session.run("MATCH (rp {record_ref: $g}) REMOVE rp.link_tlp_settled", g=G).consume()
    stats = _settle(client)
    assert _one(raw_driver, IND_TECH)["tlp"] == "green" and stats["link_tlp_unjoined"] == 1


def test_a_restricted_record_raised_to_red_or_back_is_re_levelled(client, raw_driver, monkeypatch):
    # A record that stays restricted but changes level (amber to red, red to amber; a writer edit moves the event):
    # its entry takes the new level, and a link it alone states follows, with the report join (USES_TECHNIQUE) and
    # without (EMPLOYS_TECHNIQUE of a campaign, TARGETS).
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [A])
    _write(
        client,
        [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber"), _row("TARGETS", None, SECTOR, A, "12", "amber")],
    )
    _uses_technique(raw_driver, [A], ["12"])
    _settle(client)
    for pattern in (IND_TECH, CAMP_TECH, IND_SEC):
        assert (_one(raw_driver, pattern)["restricted_refs"], _one(raw_driver, pattern)["tlp"]) == (
            [f"amber|{A}"],
            "amber",
        )
    for level in ("red", "amber"):
        _retag(client, raw_driver, "ThreatReport", AMBER, _ae, _at, level)
        stats = _settle(client)
        for pattern in (IND_TECH, CAMP_TECH, IND_SEC):
            r = _one(raw_driver, pattern)
            assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [f"{level}|{A}"], level), (level, pattern)
        assert stats["link_tlp_refs_restricted"] == 0 and stats["link_tlp_refs_opened"] == 0
        assert_checks_pass(raw_driver, monkeypatch)


def test_an_open_report_feed_row_without_a_ref_keeps_its_feed_when_a_record_turns_amber(
    client, raw_driver, monkeypatch
):
    # Build spec L1-4, 0.3: a report feed's row without a ref of its feed is an open F assertion (its attribute's
    # level). When the feed's only record on the link turns amber, the feed stays in ``sources``: that assertion still
    # states the link openly, so no open fact is hidden and 17z1 passes. The settler, then the sync's writer.
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W])
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white"),
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, None, "19", "white"),
        ],
    )
    _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["sources"], r["source_refs"], r["misp_event_ids"], r["attribute_tlp"]) == (
        ["alienvault_otx"],
        [W],
        ["19", "11"],
        "white",
    )
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
    _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["sources"], r["source_refs"], r["restricted_refs"]) == (["alienvault_otx"], [], [f"amber|{W}"])
    assert (r["misp_event_ids"], r["restricted_event_ids"], r["attribute_tlp"], r.get("tlp")) == (
        ["19", "11"],
        ["19", "11"],
        "white",
        None,
    )
    assert_checks_pass(raw_driver, monkeypatch)
    # The same through the sync's writer: a later row of the amber record moves its ref; the feed stays.
    with raw_driver.session() as session:
        session.run(f"MATCH {CAMP_TECH} DELETE r").consume()
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, None, "19", "white")])
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white")], link_tlp.EMPTY_LINK_LEVELS)
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "12", "amber")])
    r = _one(raw_driver, CAMP_TECH)
    assert (r["sources"], r["source_refs"], r["restricted_refs"], r.get("tlp")) == (
        ["alienvault_otx"],
        [],
        [f"amber|{W}"],
        None,
    )
    assert "19" in r["misp_event_ids"]
    assert_checks_pass(raw_driver, monkeypatch)


# --------------------------------------------------------------------------- L1-T7: the settler loosens


def test_a_record_that_turns_white_comes_back_and_a_second_settle_changes_nothing(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [A, G])
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber")])
    _uses_technique(raw_driver, [G], ["13"])
    _settle(client)
    assert _one(raw_driver, CAMP_TECH)["restricted_refs"] == [f"amber|{A}"]
    assert _one(raw_driver, IND_TECH)["tlp"] == "green"
    _retag(client, raw_driver, "ThreatReport", AMBER, _ae, _at, "white")
    _retag(client, raw_driver, "ThreatReport", GREEN, _ge, _gt, "white")
    stats = _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r.get("restricted_refs"), r["sources"]) == ([A], None, ["alienvault_otx"])
    assert (r["misp_event_ids"], r.get("restricted_event_ids"), r.get("tlp")) == (["12"], None, None)
    assert _one(raw_driver, IND_TECH).get("tlp") is None
    assert stats["link_tlp_refs_opened"] == 1
    assert (_stamp(raw_driver, A)["s"], _stamp(raw_driver, G)["s"]) == ("white", "white")
    before = rel_props(raw_driver, f"(:{LABEL})-[r]->(:{LABEL})")
    again = _settle(client)
    assert rel_props(raw_driver, f"(:{LABEL})-[r]->(:{LABEL})") == before
    assert sum(again["link_tlp_links_settled"].values()) == 0
    assert_checks_pass(raw_driver, monkeypatch)


def test_a_provisional_amber_row_of_a_white_record_opens_at_the_settle(client, raw_driver, monkeypatch):
    # L1-T5 after the settler: a row written amber (its pulse copy amber) whose report node is white ends open.
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W])
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "amber")])
    assert _one(raw_driver, CAMP_TECH)["restricted_refs"] == [f"amber|{W}"]
    stats = _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r.get("restricted_refs"), r.get("tlp"), r["misp_event_ids"]) == ([W], None, None, ["11"])
    assert stats["link_tlp_refs_opened"] == 1
    assert_checks_pass(raw_driver, monkeypatch)


# --------------------------------------------------------------------------- L1-T8: refs without a node


def test_a_ref_without_a_node_counts_as_amber(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, X, "17", "white")], link_tlp.EMPTY_LINK_LEVELS)
    assert _one(raw_driver, CAMP_TECH)["source_refs"] == [X]
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W, X])
    stats = _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [f"amber|{X}"], "amber")
    assert stats["link_tlp_missing_refs"] == {"alienvault_otx": 1, "cisa_ics": 0}
    assert_checks_pass(raw_driver, monkeypatch)


def test_a_feed_without_report_nodes_keeps_its_write_level(client, raw_driver, caplog, monkeypatch):
    _reports(client, raw_driver, ics=[])
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "cisa_ics", [IW, IA])
    _write(
        client,
        [
            _row("TARGETS", None, SECTOR, IW, "41", "amber", source="cisa_ics"),
            _row("TARGETS", None, SECTOR, IA, "42", "white", source="cisa_ics"),
        ],
    )
    before = _one(raw_driver, IND_SEC)
    assert before["restricted_refs"] == [f"amber|{IW}"] and before["source_refs"] == [IA]
    with caplog.at_level(logging.INFO):
        stats = _settle(client)
    assert "[LINK-TLP-NO-REPORT-NODES] cisa_ics: its refs keep their write level" in caplog.text
    assert "[LINK-TLP-NO-REPORT-NODES] alienvault_otx" not in caplog.text
    after = _one(raw_driver, IND_SEC)
    assert (after["source_refs"], after["restricted_refs"]) == ([IA], [f"amber|{IW}"])
    assert stats["link_tlp_missing_refs"]["cisa_ics"] == 0
    # 18a judges an R entry's level only for a feed that has report nodes (O-7): the write level stands here.
    checks = assert_checks_pass(raw_driver, monkeypatch)
    assert checks["restricted_lists_well_formed"]["ok"] is True
    assert checks["restricted_lists_well_formed"]["detail"]["feeds_without_report_nodes"] == ["cisa_ics"]


def test_a_node_the_reconcile_deleted_counts_as_amber_at_the_same_settle(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W, G])
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white")])
    _uses_technique(raw_driver, [W, G], ["13", "11"])
    _settle(client)
    # The record is deleted in MISP: the report phase's reconcile deletes its node; the ref stays on SOURCED_FROM.
    deleted = client.delete_report_nodes("ThreatReport", [W], "row_deleted")
    assert deleted.ok and list(deleted.deleted) == [W]
    _settle(client)
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["sources"], r["tlp"]) == ([], [f"amber|{W}"], [], "amber")
    r = _one(raw_driver, IND_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([G], [f"amber|{W}"], "green")
    assert_checks_pass(raw_driver, monkeypatch)


def test_campaign_links_take_lists_only_and_their_level_only_tightens(client, raw_driver):
    _reports(client, raw_driver)
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W])
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL}), (c:Campaign:{LABEL} {{name: 'itcampaign'}}), (a:ThreatActor:{LABEL}) "
            "CREATE (i)-[:PART_OF_CAMPAIGN {edgeguard_managed: true, sources: ['alienvault_otx'], source_refs: [$w], "
            "misp_event_ids: ['11']}]->(c) "
            "CREATE (a)-[:RUNS {edgeguard_managed: true, sources: ['alienvault_otx'], source_refs: [$w], "
            "misp_event_ids: ['11'], tlp: 'red'}]->(c)",
            w=W,
        ).consume()
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
    _settle(client)
    r = _one(raw_driver, f"(:Indicator:{LABEL})-[r:PART_OF_CAMPAIGN]->(:Campaign:{LABEL})")
    assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [f"amber|{W}"], "amber")
    r = _one(raw_driver, f"(:ThreatActor:{LABEL})-[r:RUNS]->(:Campaign:{LABEL})")
    assert (r["restricted_refs"], r["tlp"]) == ([f"amber|{W}"], "red"), "a campaign link's level never falls here"


def test_curated_and_partner_entries_are_never_re_levelled(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _write(
        client,
        [
            _campaign_claim("coreideas", "c1", "amber"),
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, None, "22", "amber", source="misp", match_type="x"),
            # A report feed's row without a ref is an F assertion, keyed by its feed: never re-levelled either.
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, None, "23", "amber", source="alienvault_otx", match_type="x"),
        ],
    )
    before = _one(raw_driver, CAMP_TECH)
    assert before["restricted_refs"] == sorted(["amber|coreideas:c1", "amber|misp", "amber|alienvault_otx"])
    stats = _settle(client)
    # (2026-12-19, S2c: the settle's count holds the link compiler's kinds too, compiled here from the fixture's report
    # links, each under its own name; the settler's are counted per type.)
    compiled = {link_tlp.kind_label(kind) for kind in link_tlp.COMPILED_KINDS}
    settled = {k: v for k, v in stats["link_tlp_links_settled"].items() if k not in compiled}
    assert sum(settled.values()) == 0, "no R entry: not visited"
    after = _one(raw_driver, CAMP_TECH)
    assert after == before
    assert_checks_pass(raw_driver, monkeypatch)


# --------------------------------------------------------------------------- L1-T13: the stamp survives a node write


def test_a_node_write_and_the_restricted_rewrite_keep_the_stamp(client, raw_driver):
    _reports(client, raw_driver)
    _settle(client)
    assert _stamp(raw_driver, W)["s"] == "white"
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "white")  # an open row
    assert _stamp(raw_driver, W)["s"] == "white"
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "red")  # a restricted row
    assert dict(_stamp(raw_driver, W)) == {"s": "white", "t": "red"}, "kept until the settler stamps it again"
    with raw_driver.session() as session:
        keys = session.run("MATCH (n {record_ref: $ref}) RETURN keys(n) AS k", ref=W).single()["k"]
    assert rn.LINK_TLP_SETTLED in keys
    assert set(keys) <= rgc.RESTRICTED_NODE_KEYS["ThreatReport"] <= rgc.ALLOWED_NODE_KEYS["ThreatReport"]
    _settle(client)
    assert _stamp(raw_driver, W)["s"] == "red"


def test_only_edgeguard_report_nodes_are_stamped(client, raw_driver):
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            f"CREATE (:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:{'9' * 24}', tlp: 'amber'}})"
        ).consume()
    _settle(client)
    with raw_driver.session() as session:
        rows = session.run(
            "MATCH (n:ThreatReport) RETURN n.edgeguard_managed AS m, n.link_tlp_settled AS s ORDER BY n.record_ref"
        ).data()
    assert {(r["m"], r["s"] is not None) for r in rows} == {(True, True), (None, False)}


# --------------------------------------------------------------------------- L1-T16: no text in the logs


def test_no_title_description_or_node_name_reaches_the_logs(client, raw_driver, caplog):
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            "MATCH (n:ThreatReport) SET n.title = $m, n.summary = $m, n.description = $m", m=MARKER_TEXT
        ).consume()
    _sourced_from(raw_driver, f"(x:Indicator:{LABEL})", "alienvault_otx", [W, A, X])
    link_report(raw_driver, W, "REPORTS_MALWARE", f"(x:Malware:{LABEL} {{name: $marker}})", marker=MARKER_NAME)
    with caplog.at_level(logging.DEBUG):
        _write(
            client,
            [
                _row("EMPLOYS_TECHNIQUE", MARKER_NAME, TECHNIQUE, A, "12", "amber"),
                _row("EMPLOYS_TECHNIQUE", MARKER_NAME, TECHNIQUE, X, "17", "white"),
            ],
        )
        _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
        _settle(client)
    # A node of that name went through each writer: the campaign's link through the sync's writer and the settler, the
    # malware's through the link compiler.
    marked = {}
    for label, rel_type in (("Campaign", "EMPLOYS_TECHNIQUE"), ("Malware", "IMPLEMENTS_TECHNIQUE")):
        pattern = f"(:{label}:{LABEL} {{name: '{MARKER_NAME}'}})-[r:{rel_type}]->(:Technique:{LABEL})"
        marked[label] = _one(raw_driver, pattern)["restricted_refs"]
    assert marked == {"Campaign": sorted([f"amber|{A}", f"amber|{X}"]), "Malware": [f"amber|{W}"]}
    # EdgeGuard's own log lines (the driver's bolt trace at DEBUG, logger ``neo4j.*``, holds the query parameters).
    text = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("neo4j."))
    assert MARKER_NAME not in text and MARKER_TEXT not in text
    assert "[LINK-TLP] settled" in text and "missing ref(s) by feed (alienvault_otx 1, cisa_ics 0)" in text


# --------------------------------------------------------------------------- statements


def _operators(plan):
    """Every operator type of an ``EXPLAIN`` plan."""
    out = [plan["operatorType"]]
    for child in plan.get("children", []):
        out.extend(_operators(child))
    return out


def test_an_advisory_s_entry_opens_while_the_advisory_is_white_and_stays_once_it_is_deleted(client, raw_driver):
    """The same rule for the second report feed (2026-12-22): the settler looks for a ``cisa_ics`` ref's report among
    the advisories, not among the OTX reports. IW's advisory is white, so its entry (written stricter) opens; IA's
    is amber and then deleted, and nothing the levels map reads names it, so its entry stays."""
    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("TARGETS", None, SECTOR, IW, "41", "amber", source="cisa_ics"),
            _row("TARGETS", None, SECTOR, IA, "42", "amber", source="cisa_ics"),
            _row("TARGETS", None, SECTOR, "77", "45", "white", source="threatfox"),
        ],
        levels=link_tlp.LinkLevels({IW: "amber", IA: "amber"}, {}, ()),
    )
    assert _one(raw_driver, IND_SEC)["restricted_refs"] == sorted([f"amber|{IA}", f"amber|{IW}"])
    assert _settle(client)["link_tlp_refs_opened"] == 1
    link = _one(raw_driver, IND_SEC)
    assert (link["restricted_refs"], IW in link["source_refs"]) == ([f"amber|{IA}"], True)
    assert client.delete_report_nodes("VulnerabilityAdvisory", [IA], "row_deleted").ok
    assert IA not in client.read_link_levels().as_param(), "nothing in the levels map names IA"
    assert _settle(client)["link_tlp_refs_opened"] == 0
    after = _one(raw_driver, IND_SEC)
    assert after["restricted_refs"] == [f"amber|{IA}"] and IA not in after["source_refs"]


def test_the_settler_statements_seek_by_element_id_and_hold_no_single_quote(raw_driver):
    with raw_driver.session() as session:
        for rel_type in link_tlp.FEED_LINK_TYPES + link_tlp.CAMPAIGN_LINK_TYPES:
            write = rp.settle_write_statement(rel_type)
            read = rp.settle_visit_query(rel_type)
            assert "'" not in write and "'" not in read
            plan = (
                session.run(
                    "EXPLAIN UNWIND $ids AS _id " + write, ids=["x"], link_levels={}, settle_feeds=[], kept_refs=[]
                )
                .consume()
                .plan
            )
            ops = _operators(plan)
            assert any(op.startswith("DirectedRelationshipByElementIdSeek") for op in ops), (rel_type, ops)
            session.run("EXPLAIN " + read, link_levels={}, visit_refs=[], settle_feeds=[]).consume()


# --------------------------------------------------------------------------- 17z1, 17z2, 18a, 18b on real links

_CHECK_NAMES = (
    "feed_links_rest_on_an_open_record",
    "source_refs_name_open_records_only",
    "restricted_lists_well_formed",
    "curated_claim_levels",
)


def test_the_checks_pass_on_written_links_and_are_informational_on_an_empty_graph(client, raw_driver, monkeypatch):
    checks = _checks(raw_driver, monkeypatch)
    assert [checks[n]["ok"] for n in _CHECK_NAMES] == [None, None, None, None]
    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white"),
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber"),
            _campaign_claim("coreideas", "c1", "amber"),
            _campaign_claim("misp_galaxy", "g1", "white"),
        ],
    )
    # A campaign link carries its evidence's curated sources, not claims of its own: 18b does not judge it.
    with raw_driver.session() as session:
        session.run(
            f"MATCH (a:ThreatActor:{LABEL}), (c:Campaign:{LABEL} {{name: 'itcampaign'}}) "
            "CREATE (a)-[:RUNS {edgeguard_managed: true, sources: ['coreideas'], source_refs: ['coreideas:c1'], "
            "misp_event_ids: []}]->(c)"
        ).consume()
    checks = assert_checks_pass(raw_driver, monkeypatch)
    assert [checks[n]["ok"] for n in _CHECK_NAMES] == [True, True, True, True]
    # One link holds the rows (open, A restricted) and the claims: 17z1 judges it.
    assert checks["feed_links_rest_on_an_open_record"]["detail"]["judged_edges"] == 1
    assert checks["curated_claim_levels"]["detail"]["judged_edges"] == 1
    # A and the amber advisory are not open.
    assert checks["source_refs_name_open_records_only"]["detail"]["records_not_open"] == 2


# Links that break each rule, set by hand on top of the written ones. Each (name, Cypher, checks that fail).
_BROKEN = [
    # 17z1: an open link left with no open assertion (its only open ref went amber, the lists were not split).
    ("open_without_open_assertion", "SET r.sources = [], r.source_refs = []", {"z1"}),
    # 17z1, its second rule: a feed left in sources while every record the link cites is not open, with no other
    # open assertion (no attribute_tlp, no open claim). Only 17z1 catches this shape.
    ("stale_feed_in_sources", "SET r.source_refs = []", {"z1"}),
    # 17z2 and 18a: an amber record named in source_refs, and a key in both lists.
    ("amber_in_source_refs", "SET r.source_refs = r.source_refs + $a", {"z2", "a"}),
    # 18a: an entry of no known restricted level, an R entry more open than its node's level (the node raised to red
    # under its amber entry), an empty list, events without refs, two entries of one key. An R entry stricter than its
    # node's level passes (2026-12-19, S2c, owner decision: the compiler raises a report join to its record's level).
    ("white_entry", "SET r.restricted_refs = ['white|' + $a]", {"a"}),
    ("level_mismatch", "WITH r MATCH (rep:ThreatReport {record_ref: $a}) SET rep.tlp = 'red'", {"a"}),
    ("stricter_entry", "SET r.restricted_refs = ['red|' + $a]", set()),
    ("empty_list", "SET r.claim_tlps = []", {"a"}),
    ("events_without_refs", "SET r.restricted_refs = null", {"a"}),
    ("duplicate_key", "SET r.restricted_refs = ['amber|' + $a, 'red|' + $a]", {"a"}),
    # 18a, each rule alone (L1-10.3): an entry that does not parse, an empty restricted list of either kind, more than
    # 200 events, a claim entry of no known level, two entries of one claim key.
    ("unparseable_entry", "SET r.restricted_refs = ['amber' + $a]", {"a"}),
    ("empty_restricted_refs", "SET r.restricted_refs = []", {"a"}),
    ("empty_restricted_event_ids", "SET r.restricted_event_ids = []", {"a"}),
    ("too_many_events", "SET r.restricted_event_ids = [x IN range(1, 201) | toString(x)]", {"a"}),
    ("bad_claim", "SET r.claim_tlps = ['bogus|coreideas:c1']", {"a"}),
    ("duplicate_claim_key", "SET r.claim_tlps = ['amber|coreideas:c1', 'red|coreideas:c1']", {"a"}),
    # 17z2 and 18a: a partner's key in both lists (no record level involved).
    (
        "partner_key_in_both_lists",
        "SET r.source_refs = r.source_refs + 'threatfox:9', "
        "r.restricted_refs = r.restricted_refs + 'amber|threatfox:9'",
        {"z2", "a"},
    ),
]


@pytest.mark.parametrize("name, change, fails", _BROKEN, ids=[b[0] for b in _BROKEN])
def test_each_rule_fails_its_check(client, raw_driver, monkeypatch, name, change, fails):
    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white"),
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber"),
        ],
    )
    assert all(c["ok"] is True for n, c in _checks(raw_driver, monkeypatch).items() if n in _CHECK_NAMES[:3])
    with raw_driver.session() as session:
        session.run(f"MATCH {CAMP_TECH} {change}", a=A).consume()
    checks = _checks(raw_driver, monkeypatch)
    prefix = {"z1": _CHECK_NAMES[0], "z2": _CHECK_NAMES[1], "a": _CHECK_NAMES[2]}
    failed = {key for key, check in prefix.items() if checks[check]["ok"] is False}
    assert failed == fails, (name, {k: checks[v]["detail"] for k, v in prefix.items()})
    for key in failed:
        detail = checks[prefix[key]]["detail"]
        assert detail["defects"] == 1 and detail["examples"] == ["u-camp -> u-t"]


_BROKEN_CLAIMS = [
    # An open claim whose ref is not in source_refs; a claim without its entry; a curated source in sources without
    # an open claim; two entries of one claim.
    ("open_claim_not_open", "SET r.source_refs = []", "misplaced_claims"),
    ("claim_without_entry", "SET r.claim_tlps = ['white|misp_galaxy:g1']", "unclaimed"),
    ("source_without_open_claim", "SET r.sources = r.sources + 'coreideas'", "curated_sources_disagree"),
    ("duplicate_claim", "SET r.claim_tlps = r.claim_tlps + 'amber|misp_galaxy:g1'", None),
    # Each rule's other part (L1-10.4): an open curated ref without its entry; a claim that is not open outside
    # restricted_refs; an open claim whose source is not in sources.
    ("open_ref_without_entry", "SET r.claim_tlps = ['amber|coreideas:c1']", "unclaimed"),
    ("closed_claim_not_restricted", "SET r.restricted_refs = null, r.restricted_event_ids = null", "misplaced_claims"),
    ("open_claim_source_missing", "SET r.sources = []", "curated_sources_disagree"),
]


@pytest.mark.parametrize("name, change, counter", _BROKEN_CLAIMS, ids=[b[0] for b in _BROKEN_CLAIMS])
def test_each_curated_rule_fails_18b(client, raw_driver, monkeypatch, name, change, counter):
    from test_link_tlp_sync_neo4j import _claim

    _reports(client, raw_driver)
    _write(client, [_claim("coreideas", "c1", "amber"), _claim("misp_galaxy", "g1", "white")])
    assert _checks(raw_driver, monkeypatch)["curated_claim_levels"]["ok"] is True
    with raw_driver.session() as session:
        session.run(f"MATCH {ACTOR_MAL} {change}").consume()
    detail = _checks(raw_driver, monkeypatch)["curated_claim_levels"]["detail"]
    assert detail["defects"] == 1, (name, detail)
    if counter:
        assert detail[counter] >= 1, (name, detail)


def test_17z1_judges_a_green_link_as_open(client, raw_driver, monkeypatch):
    # L1-10.1: an open link is one whose tlp is null, white, clear or green. A green link (a green record states it,
    # an amber one too) is judged, and fails when it is left with no open assertion.
    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, G, "13", "green"),
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber"),
        ],
    )
    assert _one(raw_driver, CAMP_TECH)["tlp"] == "green"
    z1 = _checks(raw_driver, monkeypatch)["feed_links_rest_on_an_open_record"]
    assert (z1["ok"], z1["detail"]["judged_edges"], z1["detail"]["defects"]) == (True, 1, 0), z1
    with raw_driver.session() as session:
        session.run(f"MATCH {CAMP_TECH} SET r.sources = [], r.source_refs = []").consume()
    z1 = _checks(raw_driver, monkeypatch)["feed_links_rest_on_an_open_record"]
    assert (z1["ok"], z1["detail"]["defects"], z1["detail"]["examples"]) == (False, 1, ["u-camp -> u-t"]), z1


def test_18a_judges_a_link_that_carries_claim_levels_only(client, raw_driver, monkeypatch):
    # A white curated link carries ``claim_tlps`` and no restricted list: 18a judges it too, so a claim entry of no
    # known level fails it there.
    from test_link_tlp_sync_neo4j import _claim

    _reports(client, raw_driver)
    _write(client, [_claim("misp_galaxy", "g1", "white")])
    r = _one(raw_driver, ACTOR_MAL)
    assert (r.get("restricted_refs"), r["claim_tlps"]) == (None, ["white|misp_galaxy:g1"])
    a = _checks(raw_driver, monkeypatch)["restricted_lists_well_formed"]
    assert (a["ok"], a["detail"]["judged_edges"]) == (True, 1), a
    with raw_driver.session() as session:
        session.run(f"MATCH {ACTOR_MAL} SET r.claim_tlps = ['bogus|misp_galaxy:g1']").consume()
    a = _checks(raw_driver, monkeypatch)["restricted_lists_well_formed"]
    assert (a["ok"], a["detail"]["bad_claims"], a["detail"]["examples"]) == (False, 1, ["u-a -> u-m"]), a


def test_the_checks_print_ids_and_counts_never_text(client, raw_driver, monkeypatch):
    # L1-10 (a sentinel): the checks' output holds link ids, refs, levels and counts. A node name, a report text and a
    # link value marked with a sentinel never appear, also when every check prints its examples.
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            "MATCH (n:ThreatReport) SET n.title = $m, n.summary = $m, n.description = $m", m=MARKER_TEXT
        ).consume()
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", MARKER_NAME, TECHNIQUE, W, "11", "white"),
            _row("EMPLOYS_TECHNIQUE", MARKER_NAME, TECHNIQUE, A, "12", "amber"),
        ],
    )
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:Campaign:{LABEL} {{name: $n}})-[r:EMPLOYS_TECHNIQUE]->(:Technique:{LABEL}) "
            "SET r.sources = [], r.source_refs = r.source_refs + $a, r.tlp = null, r.match_type = $m",
            n=MARKER_NAME,
            a=A,
            m=MARKER_TEXT,
        ).consume()
        breakdown = [dict(x) for x in session.run(link_tlp.CHECK_RESTRICTED_BREAKDOWN_QUERY)]
    checks = _checks(raw_driver, monkeypatch)
    assert [checks[n]["ok"] for n in _CHECK_NAMES[:3]] == [False, False, False]
    text = json.dumps([checks, breakdown], default=str)
    assert MARKER_NAME not in text and MARKER_TEXT not in text
    assert "u-mkc -> u-t" in text


def test_17z1_judges_a_campaign_link_by_its_sources(client, raw_driver, monkeypatch):
    # A campaign link carries no attribute_tlp and no claim_tlps: the sources of the open evidence it rests on tell
    # that an open assertion states it. A RUNS that a partner's open attribute keeps open beside an amber record, and a
    # member link that rests on ATT&CK beside an amber curated claim, have one; a campaign link without sources has
    # none.
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (a:ThreatActor:{LABEL}), (i:Indicator:{LABEL}), (c:Campaign:{LABEL} {{name: 'itcampaign'}}) "
            "CREATE (a)-[:RUNS {edgeguard_managed: true, sources: ['misp'], source_refs: [], misp_event_ids: ['5'], "
            "restricted_refs: ['amber|' + $a], restricted_event_ids: ['12'], src_uuid: 'u-a', "
            "trg_uuid: 'u-camp'}]->(c) "
            "CREATE (i)-[:PART_OF_CAMPAIGN {edgeguard_managed: true, sources: ['mitre_attck'], "
            "source_refs: ['mitre_attck:G0001'], misp_event_ids: [], restricted_refs: ['amber|coreideas:c1'], "
            "restricted_event_ids: ['31'], src_uuid: 'u-i', trg_uuid: 'u-camp'}]->(c)",
            a=A,
        ).consume()
    z1 = _checks(raw_driver, monkeypatch)["feed_links_rest_on_an_open_record"]
    assert (z1["ok"], z1["detail"]["judged_edges"], z1["detail"]["defects"]) == (True, 2, 0), z1
    with raw_driver.session() as session:
        session.run(f"MATCH (:ThreatActor:{LABEL})-[r:RUNS]->() SET r.sources = []").consume()
    z1 = _checks(raw_driver, monkeypatch)["feed_links_rest_on_an_open_record"]
    assert (z1["ok"], z1["detail"]["defects"], z1["detail"]["examples"]) == (False, 1, ["u-a -> u-camp"]), z1


def test_17z2_counts_a_restricted_claim_key_left_in_source_refs(client, raw_driver, monkeypatch):
    # L1-10.2: the keys of non-open claim_tlps entries are restricted keys of 17z2, also when the key is in
    # source_refs only (not in restricted_refs too).
    from test_link_tlp_sync_neo4j import _claim

    _reports(client, raw_driver)
    _write(client, [_claim("coreideas", "c1", "amber"), _claim("misp_galaxy", "g1", "white")])
    assert _checks(raw_driver, monkeypatch)["source_refs_name_open_records_only"]["ok"] is True
    with raw_driver.session() as session:
        session.run(
            f"MATCH {ACTOR_MAL} SET r.source_refs = r.source_refs + 'coreideas:c1', "
            "r.restricted_refs = null, r.restricted_event_ids = null"
        ).consume()
    detail = _checks(raw_driver, monkeypatch)["source_refs_name_open_records_only"]
    assert detail["ok"] is False, detail
    assert (detail["detail"]["restricted_refs_named"], detail["detail"]["refs_in_both_lists"]) == (1, 0)
    assert detail["detail"]["examples"] == ["u-a -> u-m"]


def test_the_checks_judge_edgeguard_links_only(client, raw_driver, monkeypatch):
    # A partner's link (no ``edgeguard_managed``) that names an amber record is not judged; the same link written by
    # EdgeGuard is (17z1, 17z2).
    _reports(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL}), (m:Malware:{LABEL} {{name: 'itmalware'}}) "
            "CREATE (i)-[:INDICATES {sources: ['alienvault_otx'], source_refs: [$a], misp_event_ids: ['12']}]->(m)",
            a=A,
        ).consume()
    checks = _checks(raw_driver, monkeypatch)
    assert checks["feed_links_rest_on_an_open_record"]["ok"] is None
    assert checks["source_refs_name_open_records_only"]["ok"] is None
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:Indicator:{LABEL})-[r:INDICATES]->(:Malware:{LABEL}) SET r.edgeguard_managed = true"
        ).consume()
    checks = _checks(raw_driver, monkeypatch)
    assert checks["feed_links_rest_on_an_open_record"]["ok"] is False
    assert checks["source_refs_name_open_records_only"]["ok"] is False


def test_a_link_citing_open_records_only_is_not_judged_and_one_citing_an_amber_advisory_fails_both(
    client, raw_driver, monkeypatch
):
    # A feed link that cites only open records (a white pulse, a white advisory) carries nothing for 17z1 or 17z2 to
    # judge. An open link whose only cited record is an advisory that is not open (its level read from the
    # VulnerabilityAdvisory node) has no open assertion (17z1) and names that record (17z2).
    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white"),
            _row("TARGETS", None, SECTOR, IW, "41", "white", source="cisa_ics"),
        ],
    )
    checks = _checks(raw_driver, monkeypatch)
    for name in _CHECK_NAMES[:2]:
        assert (checks[name]["ok"], checks[name]["detail"]["judged_edges"]) == (None, 0), checks[name]
    with raw_driver.session() as session:
        session.run(f"MATCH {IND_SEC} SET r.source_refs = [$ref]", ref=IA).consume()
    checks = _checks(raw_driver, monkeypatch)
    z1, z2 = checks["feed_links_rest_on_an_open_record"], checks["source_refs_name_open_records_only"]
    assert (z1["ok"], z1["detail"]["judged_edges"], z1["detail"]["defects"]) == (False, 1, 1), z1
    assert (z2["ok"], z2["detail"]["judged_edges"], z2["detail"]["restricted_refs_named"]) == (False, 1, 1), z2
    assert len(z1["detail"]["examples"]) == 1 and z1["detail"]["examples"] == z2["detail"]["examples"]


def test_a_report_node_without_a_level_counts_as_amber(client, raw_driver, monkeypatch):
    # 0.1: an unknown level counts as amber. A report node without ``tlp`` is in the levels map at amber, so the
    # sync's writer keeps its ref out of the open lists and 17z2 counts it as not open.
    _reports(client, raw_driver)
    bare = "alienvault_otx:" + "e" * 24
    with raw_driver.session() as session:
        session.run(f"CREATE (:ThreatReport:{LABEL} {{record_ref: $ref}})", ref=bare).consume()
    assert client.read_link_levels().levels[bare] == "amber"
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, bare, "18", "white")])
    r = _one(raw_driver, CAMP_TECH)
    assert (r["source_refs"], r["restricted_refs"], r["tlp"]) == ([], [f"amber|{bare}"], "amber")
    with raw_driver.session() as session:
        session.run(
            f"MATCH {CAMP_TECH} SET r.source_refs = [$ref], r.sources = ['alienvault_otx'], r.restricted_refs = null, "
            "r.restricted_event_ids = null, r.tlp = null",
            ref=bare,
        ).consume()
    checks = _checks(raw_driver, monkeypatch)
    assert checks["source_refs_name_open_records_only"]["ok"] is False
    assert checks["source_refs_name_open_records_only"]["detail"]["restricted_refs_named"] == 1


def test_check_12_accepts_a_link_whose_only_assertions_are_restricted(client, raw_driver, monkeypatch):
    _reports(client, raw_driver)
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, A, "12", "amber")])
    vfb = _script()
    with raw_driver.session() as session:
        unsourced = session.run(vfb.UNSOURCED_RELATIONSHIPS_QUERY, types=list(vfb.PROVENANCE_REL_TYPES)).data()
        # Without restricted_refs the same link has no source.
        session.run(f"MATCH {CAMP_TECH} SET r.restricted_refs = null").consume()
        bare = session.run(vfb.UNSOURCED_RELATIONSHIPS_QUERY, types=list(vfb.PROVENANCE_REL_TYPES)).data()
        session.run(f"MATCH {CAMP_TECH} SET r.restricted_refs = [$e]", e=f"amber|{A}").consume()
        breakdown = [dict(r) for r in session.run(link_tlp.CHECK_RESTRICTED_BREAKDOWN_QUERY)]
    # (The fixture's report links carry no sources; only the EMPLOYS_TECHNIQUE link is judged here.)
    assert [r for r in unsourced if r["type"] == "EMPLOYS_TECHNIQUE"] == []
    assert [r for r in bare if r["type"] == "EMPLOYS_TECHNIQUE"] == [{"type": "EMPLOYS_TECHNIQUE", "c": 1}]
    assert breakdown == [{"type": "EMPLOYS_TECHNIQUE", "feed": "alienvault_otx", "level": "amber", "c": 1}]


# --------------------------------------------------------------------------- RUNBOOK: removing the curated layer

RUNBOOK = TESTS.parent / "docs" / "RUNBOOK.md"
PACKAGE_EVENT = "31"  # _claim's event


def _runbook_layer_removal():
    """The three statements of the RUNBOOK's "Removing the layer without a re-feed", as the document gives them, for
    the package event of the fixture (the third, since 2026-12-19 (S1b), deletes the curated claim edges)."""
    text = RUNBOOK.read_text(encoding="utf-8")
    start = text.index("**Removing the layer without a re-feed.**")
    block = re.search(r"```cypher\n(.*?)```", text[start:], re.S)
    assert block is not None
    statements = [s.strip() for s in block.group(1).replace("<event id>", PACKAGE_EVENT).split(";") if s.strip()]
    assert len(statements) == 3, statements
    return statements


def _remove_layer(raw_driver):
    with raw_driver.session() as session:
        for statement in _runbook_layer_removal():
            session.run(statement).consume()


def test_removing_the_curated_layer_closes_a_link_left_with_restricted_records_only(client, raw_driver, monkeypatch):
    """A link an open OTX record and a white package claim assert keeps the OTX label. The record then turns amber
    (the settler moves it to the restricted lists; the white claim keeps the link open). After the RUNBOOK removal
    only the amber record is left: the link takes its level, so the API gates and 17z1 see it as restricted. (A link the
    link compiler writes takes the curated label from an open claim, so step 1 deletes it and the next build writes it
    again from its records.)"""
    from campaign_evidence import open_tlp

    _reports(client, raw_driver)
    _write(client, [_row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, W, "11", "white")])
    _write(client, [_campaign_claim("coreideas", "c1", "white", event=PACKAGE_EVENT)])
    before = _one(raw_driver, CAMP_TECH)
    assert before["match_type"] == "otx_pulse" and before.get("tlp") is None
    _retag(client, raw_driver, "ThreatReport", WHITE, _we, _wt, "amber")
    _settle(client)
    settled = _one(raw_driver, CAMP_TECH)
    assert settled["restricted_refs"] == [f"amber|{W}"] and settled["source_refs"] == ["coreideas:c1"]
    assert settled.get("tlp") is None, "the white claim keeps the link open"

    _remove_layer(raw_driver)
    after = _one(raw_driver, CAMP_TECH)
    assert after["tlp"] == "amber"
    assert (after["sources"], after["source_refs"]) == ([], [])
    assert after["restricted_refs"] == [f"amber|{W}"]
    assert "claim_tlps" not in after
    assert PACKAGE_EVENT not in after["misp_event_ids"]
    assert PACKAGE_EVENT not in (after.get("restricted_event_ids") or [])
    with raw_driver.session() as session:
        listed = session.run(f"MATCH {CAMP_TECH} WHERE {open_tlp('r')} RETURN count(r) AS c").single()["c"]
    assert listed == 0, "the API gates leave the link out"
    assert_checks_pass(raw_driver, monkeypatch)


def test_removing_the_curated_layer_stores_no_empty_restricted_list(client, raw_driver, monkeypatch):
    """A restricted record of another source stays, but the package event was the only restricted event left: the
    list is removed, not stored as [] (18a fails an empty list). An open record of another source keeps the link's
    level as it was; a red and an amber+strict record leave amber+strict."""
    from test_link_tlp_sync_neo4j import _claim

    _reports(client, raw_driver)
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", "itcampaign2", TECHNIQUE, A, "12", "amber"),
            _campaign_claim("coreideas", "c1", "amber", event=PACKAGE_EVENT, campaign="itcampaign2"),
        ],
    )
    _write(
        client,
        [
            _row("EMPLOYS_TECHNIQUE", None, TECHNIQUE, G, "13", "green"),
            _campaign_claim("coreideas", "c2", "white", event=PACKAGE_EVENT),
        ],
    )
    partner_rows = [
        _row("USES_MALWARE", None, MALWARE, None, ev, level, source=src, match_type="x")
        for ev, level, src in (("14", "red", "misp"), ("15", "amber+strict", "threatfox"))
    ]
    _write(client, [*partner_rows, _claim("coreideas", "c3", "white", event=PACKAGE_EVENT)])
    with raw_driver.session() as session:
        # The amber record's own event is not on the link (as for a row whose event the writer did not know).
        session.run(f"MATCH {CAMP2_TECH} SET r.restricted_event_ids = [$e]", e=PACKAGE_EVENT).consume()
        # The white claim was the first open assertion, so it gave the curated label; a link another source labelled
        # first keeps that label (step 1 would delete a link with the curated label).
        session.run(f"MATCH {ACTOR_MAL} SET r.match_type = 'x'").consume()
    level_before = _one(raw_driver, CAMP_TECH).get("tlp")

    _remove_layer(raw_driver)
    closed = _one(raw_driver, CAMP2_TECH)
    assert closed["restricted_refs"] == [f"amber|{A}"]
    assert "restricted_event_ids" not in closed, "removed, not stored as []"
    assert closed["tlp"] == "amber"
    kept = _one(raw_driver, CAMP_TECH)
    assert kept["sources"] == ["alienvault_otx"] and kept["source_refs"] == [G]
    assert kept.get("tlp") == level_before, "an open record of another source is left: the level is kept"
    uses = _one(raw_driver, ACTOR_MAL)
    assert uses["tlp"] == "amber+strict"
    assert_checks_pass(raw_driver, monkeypatch)
