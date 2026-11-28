"""The links of a CISA ICS advisory on a real Neo4j (2026-11-28; build spec PR6b-4, PR6b-5, §3.2; tests T6-9, the Neo4j
halves of T6-7 and T6-10).

``Neo4jClient.write_report_links`` writes an advisory's ``ADVISES_ON_CVE`` and ``STATES_DEPLOYMENT_SECTOR`` links from
its plan (``report_links.plan_advisory_links``) in the PR5 writer's transaction: MATCH-only templates (a missing CVE or
Sector writes nothing and is counted unresolved; no node is ever created), the token delete of the advisory's
EdgeGuard links the write did not stamp (a partner's edge is never matched), the advisory's node counters and its link
state. These tests write the advisory node with ``merge_reports_batch``, create the CVE and Sector targets, and read
back the edges and the node. The last T6-9 test goes through ``MISPToNeo4jSync.run()`` (the re-link pass of an advisory
no listed event holds).

Real data: the CISA ICS records of ``tests/fixtures/report_records_live_2026_11_27`` and of
``tests/fixtures/advisory_links_live_2026_11_27`` (TLP:WHITE, public domain) and the recorded view of event 201
(``tests/report_sync_doubles``); revisions and amber copies are constructed through ``report_records.build_record``.
Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes
labelled ``EdgeGuardIT`` (report nodes get the label after each write), refuses a database holding any other node.
"""

from __future__ import annotations

import copy
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportMisp, index_row, view_event  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)
from test_advisory_links import ROWS  # noqa: E402  (the fixture rows by record_id)

import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = [
    pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)"),
    pytest.mark.report_fetch,
]

VA = rn.VULNERABILITY_ADVISORY
AOC, SDS = rl.ADVISES_ON_CVE, rl.STATES_DEPLOYMENT_SECTOR
CTX = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
SINCE = datetime(2026, 1, 1, tzinfo=timezone.utc)
CONTRACT = ("sources", "source_refs", "misp_event_ids", "match_type", "confidence_score", "tlp", "link_version")


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _cypher(raw_driver, query: str, **params: Any) -> List[Dict[str, Any]]:
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(query, **params)]


def _clean(raw_driver) -> None:
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for source_id in rr.REPORT_SOURCES:
        _cypher(
            raw_driver,
            f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
            source_id=source_id,
            uuid=compute_node_uuid("Source", {"source_id": source_id}),
        )


def _new_client() -> neo4j_client.Neo4jClient:
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    return c


@pytest.fixture
def client(raw_driver):
    _clean(raw_driver)
    c = _new_client()
    yield c
    c.close()


def _label_report_nodes(raw_driver) -> None:
    _cypher(raw_driver, f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}")


def _record(record_id: str) -> Dict[str, Any]:
    record = rr.record_from_content(ROWS[record_id]["content"])
    assert record is not None and record["tlp"] == "white"
    return record


def _changed(record: Mapping[str, Any], **fields: Any) -> Dict[str, Any]:
    """Constructed: *record* with *fields* replaced, normalised again (``build_record``)."""
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(rr.SOURCE_CISA_ICS, given)


def _states(client) -> Dict[str, Dict[str, Any]]:
    return {s["record_ref"]: s for s in client.report_node_states() or []}


def _write_node(client, raw_driver, record: Mapping[str, Any], *, tlp: Optional[str] = None, event: str = "152"):
    level = tlp or record["tlp"]
    row = rn.node_row(
        record,
        misp_event_id=event,
        misp_report_timestamp=1764288000,
        tlp=level,
        report_tag_tlp=level,
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(VA, [row], states=_states(client)).written == {record["record_ref"]}
    finally:
        _label_report_nodes(raw_driver)
    return row


def _link(client, record: Mapping[str, Any], *, full: bool = False, tlp: Optional[str] = None, event: str = "152"):
    """The link pass's selection and write for one advisory (``link_rebuild`` on its stored state, as
    ``_write_planned_report_links`` does); None when nothing is due."""
    plan = rl.plan_advisory_links(record, CTX, tlp=tlp, misp_event_ids=[event])
    state = _states(client).get(plan.record_ref)
    types = rl.link_rebuild(
        plan, state, full=full, pending=(state or {}).get("links_pending") is True, now=datetime.now(timezone.utc)
    )
    if types is None:
        return None
    rebuild = {plan.record_ref: types} if types != tuple(plan.types) else None
    return client.write_report_links([plan], rebuild=rebuild)


def _target(raw_driver, label: str, props: Dict[str, Any]) -> None:
    _cypher(
        raw_driver,
        f"MERGE (t:{label}:{LABEL} {{{', '.join(f'{k}: ${k}' for k in props)}}}) SET t.uuid = $uuid",
        uuid=compute_node_uuid(label, props),
        **props,
    )


def _targets(raw_driver, record: Mapping[str, Any], *, skip: Sequence[str] = (), sectors: Sequence[str] = ()) -> None:
    for cve in record["cve_ids"]:
        if cve not in skip:
            _target(raw_driver, "CVE", {"cve_id": cve})
    for zone in sectors:
        _target(raw_driver, "Sector", {"name": zone})


def _edges(raw_driver, ref: str, rel_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """The link edges of the advisory *ref*: type, target key, properties and element id."""
    types = [rel_type] if rel_type else list(rl.VULNERABILITY_ADVISORY_LINK_TYPES)
    return _cypher(
        raw_driver,
        "MATCH (r:VulnerabilityAdvisory {record_ref: $ref})-[e]->(t) WHERE type(e) IN $types "
        "RETURN type(e) AS type, coalesce(t.cve_id, t.name) AS target, properties(e) AS props, elementId(e) AS id "
        "ORDER BY type, target",
        ref=ref,
        types=types,
    )


def _node(raw_driver, ref: str) -> Dict[str, Any]:
    rows = _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}) RETURN properties(r) AS p", ref=ref)
    assert len(rows) == 1, ref
    return dict(rows[0]["p"])


def _counts(raw_driver) -> Dict[str, int]:
    row = _cypher(
        raw_driver,
        "RETURN COUNT { (:CVE) } AS cves, COUNT { (:Sector) } AS sectors, COUNT { (n) } AS nodes",
    )[0]
    return dict(row)


# --------------------------------------------------------------------------- T6-9: write, revise, re-run, delete

# ICSA-26-281-02 (6 CVEs, Energy), constructed with a second deployment sector so that a revision can drop one.
MULTI = "ICSA-26-281-02"
DROPPED_CVE = "CVE-2026-85479"


def _revision_1() -> Dict[str, Any]:
    return _changed(_record(MULTI), deployment_sectors=["Energy", "Healthcare and Public Health"])


def _revision_2() -> Dict[str, Any]:
    rev1 = _revision_1()
    return _changed(
        rev1,
        revision=2,
        deployment_sectors=["Energy"],
        cve_ids=[c for c in rev1["cve_ids"] if c != DROPPED_CVE],
        vulnerabilities=[e for e in rev1["vulnerabilities"] if e["cve_id"] != DROPPED_CVE],
    )


def test_t6_9_write_revise_rerun_and_delete(client, raw_driver):
    """T6-9: revision 1 links its 6 CVEs and 2 deployment zones, every edge stating what its plan row states;
    revision 2 drops a CVE and a sector: those two links are deleted (retracted), the others keep their identity and
    are re-stamped; an incremental re-run writes nothing; a full re-run changes no edge but its ``updated_at`` (and the
    write's token); deleting the node removes its links and leaves the CVEs and Sectors."""
    rev1 = _revision_1()
    ref = rev1["record_ref"]
    _targets(raw_driver, rev1, sectors=["energy", "healthcare"])
    _write_node(client, raw_driver, rev1)
    before = _counts(raw_driver)
    first = _link(client, rev1)
    assert first is not None and first.written == {ref} and first.failed == {} and first.missing == frozenset()
    assert _counts(raw_driver) == before, "a link never creates a node"
    plan = rl.plan_advisory_links(rev1, CTX, misp_event_ids=["152"])
    rows = {row["cve_id"]: row for row in plan.types[AOC].rows}
    edges = _edges(raw_driver, ref)
    assert [(e["type"], e["target"]) for e in edges] == [(AOC, cve) for cve in sorted(rev1["cve_ids"])] + [
        (SDS, "energy"),
        (SDS, "healthcare"),
    ]
    node = _node(raw_driver, ref)
    for e in edges:
        props = e["props"]
        for key in CONTRACT + ("links_write_id", "edgeguard_managed", "imported_at", "updated_at", "src_uuid"):
            assert props.get(key) is not None, (e["type"], key)
        assert props["sources"] == ["cisa_ics"] and props["source_refs"] == [ref] and props["misp_event_ids"] == ["152"]
        assert (props["match_type"], props["confidence_score"], props["tlp"]) == ("source_report", 1.0, "white")
        assert props["link_version"] == plan.version_of(e["type"]) and props["links_write_id"] == first.write_id
        assert props["src_uuid"] == node["uuid"] and props["trg_uuid"] == compute_node_uuid(
            "CVE" if e["type"] == AOC else "Sector", {"cve_id" if e["type"] == AOC else "name": e["target"]}
        )
        assert not {"source", "source_id", "source_ids", "report_ids"} & set(props), "no legacy key"
        if e["type"] == AOC:
            expected = {k: rows[e["target"]][k] for k in rl.ADVISORY_PAIR_PROPS if rows[e["target"]][k] is not None}
            assert {k: props[k] for k in rl.ADVISORY_PAIR_PROPS if k in props} == expected
            assert "cited_sectors" not in props
        else:
            zone_names = {"energy": ["Energy"], "healthcare": ["Healthcare and Public Health"]}
            assert props["cited_sectors"] == zone_names[e["target"]]
            assert not set(rl.ADVISORY_PAIR_PROPS) & set(props)
    assert (node["cves_linked"], node["unresolved_cves"], node["cves_without_entry"]) == (6, 0, 0)
    assert (node["cves_with_several_entries"], node["sectors_linked"], node["unresolved_sectors"]) == (0, 2, 0)
    assert node["unresolved_total"] == 0 and node["links_pending"] is False and node["links_retry_count"] == 0
    assert node["link_versions"] == plan.link_versions and node["link_rules"] == plan.link_rules
    assert node["cve_count"] == node["cves_linked"] + node["unresolved_cves"], "17q's equation"
    assert node["deployment_zones"] == ["energy", "healthcare"]
    assert set(node) <= rn.ALLOWED[VA], set(node) - rn.ALLOWED[VA]
    kept = {(e["type"], e["target"]): e for e in edges}

    rev2 = _revision_2()
    assert rev2["record_ref"] == ref and rev2["digest"] != rev1["digest"]
    _write_node(client, raw_driver, rev2)
    assert _node(raw_driver, ref)["links_pending"] is True
    second = _link(client, rev2)
    assert second is not None and second.written == {ref} and second.deleted == 2 and second.created == 0
    after = _edges(raw_driver, ref)
    assert [(e["type"], e["target"]) for e in after] == [(AOC, c) for c in sorted(rev2["cve_ids"])] + [(SDS, "energy")]
    for e in after:
        old = kept[(e["type"], e["target"])]
        assert e["id"] == old["id"] and e["props"]["imported_at"] == old["props"]["imported_at"], "the same edge"
        assert e["props"]["links_write_id"] == second.write_id
    node = _node(raw_driver, ref)
    assert (node["cves_linked"], node["sectors_linked"], node["cve_count"], node["revision"]) == (5, 1, 5, 2)
    assert node["deployment_zones"] == ["energy"]
    assert _counts(raw_driver) == before, "the CVE and the Sector the revision dropped are kept"

    _write_node(client, raw_driver, rev2)
    assert _link(client, rev2) is None, "an incremental re-run of the same record: nothing due"
    assert _edges(raw_driver, ref) == after

    third = _link(client, rev2, full=True)
    assert third is not None and third.written == {ref} and third.deleted == 0 and third.created == 0
    rerun = _edges(raw_driver, ref)
    assert [(e["type"], e["target"], e["id"]) for e in rerun] == [(e["type"], e["target"], e["id"]) for e in after]
    for new, old in zip(rerun, after, strict=True):
        changed = {k for k in set(new["props"]) | set(old["props"]) if new["props"].get(k) != old["props"].get(k)}
        assert changed == {"updated_at", "links_write_id"}, changed
        assert new["props"]["updated_at"] > old["props"]["updated_at"]

    result = client.delete_report_nodes(VA, [ref], "row_deleted")
    assert result.deleted == (ref,) and result.ok
    assert _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}) RETURN r", ref=ref) == []
    assert _cypher(raw_driver, "MATCH ()-[e:ADVISES_ON_CVE|STATES_DEPLOYMENT_SECTOR]->() RETURN e") == []
    assert _counts(raw_driver)["cves"] == before["cves"] and _counts(raw_driver)["sectors"] == before["sectors"]


def test_a_missing_cve_or_sector_is_unresolved_and_no_node_is_created(client, raw_driver):
    """MATCH-only (PR6b-5): a CVE and a Sector the graph does not hold give no link and no node; they count as
    unresolved and the node's retry time is set (2 days)."""
    record = _revision_1()
    ref = record["record_ref"]
    _targets(raw_driver, record, skip=[DROPPED_CVE], sectors=["energy"])
    _write_node(client, raw_driver, record)
    before = _counts(raw_driver)
    result = _link(client, record)
    assert result is not None and result.written == {ref}
    assert result.unresolved[AOC] == 1 and result.unresolved[SDS] == 1 and result.unresolved_refs == (ref,)
    assert result.unresolved_by_source["cisa_ics"] == {"cves": 1, "sectors": 1}
    assert _counts(raw_driver) == before
    node = _node(raw_driver, ref)
    assert (node["cves_linked"], node["unresolved_cves"], node["sectors_linked"], node["unresolved_sectors"]) == (
        5,
        1,
        1,
        1,
    )
    assert node["unresolved_total"] == 2 and node["links_retry_count"] == 1 and node["links_retry_after"] is not None
    assert DROPPED_CVE not in {e["target"] for e in _edges(raw_driver, ref, AOC)}


def test_a_partner_edge_is_never_changed_or_deleted(client, raw_driver):
    """A partner's ADVISES_ON_CVE (no ``edgeguard_managed``) between the advisory and a CVE it states is left alone:
    the template does not match it (the member counts as unresolved) and the token delete never removes it; nor a
    partner's edge to a CVE the record does not state."""
    record = _record("ICSA-24-326-05")
    ref = record["record_ref"]
    _targets(raw_driver, record, sectors=["energy", "healthcare"])
    _target(raw_driver, "CVE", {"cve_id": "CVE-2026-0099"})
    _write_node(client, raw_driver, record)
    _cypher(
        raw_driver,
        "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}), (c:CVE) WHERE c.cve_id IN ['CVE-2024-10575', 'CVE-2026-0099'] "
        "CREATE (r)-[:ADVISES_ON_CVE {sources: ['partner'], summary: 'Partner text.'}]->(c)",
        ref=ref,
    )
    result = _link(client, record)
    assert result is not None and result.written == {ref} and result.deleted == 0
    edges = _edges(raw_driver, ref, AOC)
    assert [(e["target"], e["props"]) for e in edges] == [
        ("CVE-2024-10575", {"sources": ["partner"], "summary": "Partner text."}),
        ("CVE-2026-0099", {"sources": ["partner"], "summary": "Partner text."}),
    ]
    node = _node(raw_driver, ref)
    assert (node["cves_linked"], node["unresolved_cves"]) == (0, 1)
    again = _link(client, record, full=True)
    assert again is not None and again.deleted == 0 and len(_edges(raw_driver, ref, AOC)) == 2


def test_a_partners_deployment_sector_edge_is_never_changed_or_deleted(client, raw_driver):
    """Review fix 2026-11-28: a partner's STATES_DEPLOYMENT_SECTOR (no ``edgeguard_managed``) to a zone the advisory
    is deployed in stays exactly as created (the template's partner guard: the zone counts as unresolved, no EdgeGuard
    edge beside it), and a partner's edge to a zone the record does not state survives the token delete."""
    record = _record("ICSA-24-326-05")  # energy and healthcare
    ref = record["record_ref"]
    _targets(raw_driver, record, sectors=["energy", "healthcare", "finance"])
    _write_node(client, raw_driver, record)
    _cypher(
        raw_driver,
        "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}), (s:Sector) WHERE s.name IN ['energy', 'finance'] "
        "CREATE (r)-[:STATES_DEPLOYMENT_SECTOR {sources: ['partner'], cited_sectors: ['Partner sector']}]->(s)",
        ref=ref,
    )
    for full in (False, True):
        result = _link(client, record, full=full)
        assert result is not None and result.written == {ref} and result.deleted == 0
        edges = sorted(((e["target"], e["props"]) for e in _edges(raw_driver, ref, SDS)), key=lambda e: e[0])
        partner = {"sources": ["partner"], "cited_sectors": ["Partner sector"]}
        assert [(t, p) for t, p in edges if t in ("energy", "finance")] == [("energy", partner), ("finance", partner)]
        assert [t for t, p in edges if p.get("edgeguard_managed") is True] == ["healthcare"]
        node = _node(raw_driver, ref)
        assert (node["sectors_linked"], node["unresolved_sectors"]) == (1, 1)


# --------------------------------------------------------------------------- T6-7 (Neo4j half): white -> amber


def _stated(edges: List[Dict[str, Any]]) -> List[Any]:
    keys = set().union(*rl.RESTRICTED_EDGE_TEXT.values())
    return [(e["type"], k) for e in edges for k in keys if e["props"].get(k) is not None]


def test_t6_7_white_then_amber_removes_the_text_from_the_node_and_its_links(client, raw_driver):
    """T6-7: the white ICSA-24-326-05 links its CVE (summary, categories, products) and its two zones (with
    ``cited_sectors``); its amber copy (constructed, a new digest) keeps the node's keep-list only, the same links and
    the product count, and no stated text on any link; the link versions change."""
    white = _record("ICSA-24-326-05")
    ref = white["record_ref"]
    _targets(raw_driver, white, sectors=["energy", "healthcare"])
    _write_node(client, raw_driver, white)
    assert _link(client, white).written == {ref}
    before = _edges(raw_driver, ref)
    assert len(before) == 3 and len(_stated(before)) == 7, "summary, 2 flags, categories, names; 2 cited_sectors"

    amber = _changed(white, tlp="amber")
    _write_node(client, raw_driver, amber, tlp="amber")
    node = _node(raw_driver, ref)
    assert node["links_pending"] is True and set(node) <= rn.RESTRICTED_KEEP[VA], set(node) - rn.RESTRICTED_KEEP[VA]
    # 2026-11-28: the node write re-stamps the advisory's links in its own statement, before the link write rebuilds
    # them: amber, no stated text, the product count kept
    stamped = _edges(raw_driver, ref)
    assert len(stamped) == 3 and _stated(stamped) == [] and all(e["props"]["tlp"] == "amber" for e in stamped)
    assert [e["props"]["affected_product_count"] for e in stamped if e["type"] == AOC] == [4]
    result = _link(client, amber, tlp="amber")
    assert result is not None and result.written == {ref} and result.deleted == 0
    after = _edges(raw_driver, ref)
    assert [(e["type"], e["target"], e["id"]) for e in after] == [(e["type"], e["target"], e["id"]) for e in before]
    assert _stated(after) == [] and all(e["props"]["tlp"] == "amber" for e in after)
    (advises,) = [e for e in after if e["type"] == AOC]
    assert advises["props"]["affected_product_count"] == 4
    assert all(a["props"]["link_version"] != b["props"]["link_version"] for a, b in zip(after, before, strict=True))
    node = _node(raw_driver, ref)
    assert node["sectors_linked"] == 2 and node["cves_linked"] == 1 and node["links_pending"] is False
    assert set(node) <= rn.RESTRICTED_KEEP[VA] and "title" not in node and "deployment_sectors" not in node


def test_the_restrict_path_takes_the_text_off_an_advisorys_links(client, raw_driver):
    """2026-11-28: ``restrict_report_nodes`` (a node whose record no longer binds while MISP gives it a stricter TLP)
    re-stamps the advisory's EdgeGuard links in the same statement: ``tlp`` amber, no stated text, the count kept; a
    partner's edge is not touched. The node keeps its re-link hold (``relink_held_at``), a key 17f allows."""
    record = _record("ICSA-24-326-05")
    ref = record["record_ref"]
    _targets(raw_driver, record, sectors=["energy", "healthcare"])
    _target(raw_driver, "CVE", {"cve_id": "CVE-2026-0099"})
    _write_node(client, raw_driver, record)
    _link(client, record)
    _cypher(
        raw_driver,
        "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}), (c:CVE {cve_id: 'CVE-2026-0099'}) "
        "CREATE (r)-[:ADVISES_ON_CVE {summary: 'Partner text.', tlp: 'white'}]->(c)",
        ref=ref,
    )
    # 2026-11-28: the sync holds such a node out of the re-link pass before it restricts it; the restrict keeps it
    _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory {record_ref: $ref}) SET r.relink_held_at = datetime()", ref=ref)
    result = client.restrict_report_nodes(VA, [{"record_ref": ref, "tlp": "amber", "report_tag_tlp": "amber"}])
    assert result.written == {ref}
    assert _node(raw_driver, ref).get(rn.RELINK_HELD_AT) is not None, "a restricted node keeps the hold"
    (restricted,) = _cypher(raw_driver, rgc.RESTRICTED_QUERIES[VA], **rgc.node_params(VA))
    # 17f's node half: the hold is among the keys a restricted node may hold (the partner's edge below states text,
    # which 17f counts apart in ``edges_with_text``)
    assert (restricted["restricted_nodes"], restricted["with_other_keys"]) == (1, 0), restricted
    edges = _edges(raw_driver, ref)
    ours = [e for e in edges if e["props"].get("edgeguard_managed") is True]
    (partner,) = [e for e in edges if e["props"].get("edgeguard_managed") is not True]
    assert len(ours) == 3 and _stated(ours) == [] and all(e["props"]["tlp"] == "amber" for e in ours)
    assert [e["props"]["affected_product_count"] for e in ours if e["type"] == AOC] == [4]
    assert partner["props"] == {"summary": "Partner text.", "tlp": "white"}


# --------------------------------------------------------------------------- T6-10 (Neo4j half)


def test_t6_10_a_cve_whose_item_edge_cites_another_advisory_is_linked(client, raw_driver):
    """T6-10: ICSA-26-321-03 states CVE-2026-111497, whose cisa_ics item edge cites other advisories (on the iMac the
    edge did not cite this one): the link comes from the record's ``cve_ids``; the item edge is not changed."""
    record = _record("ICSA-26-321-03")
    ref = record["record_ref"]
    _targets(raw_driver, record, sectors=["energy"])
    _cypher(
        raw_driver,
        "MATCH (c:CVE {cve_id: 'CVE-2026-111497'}), (s:Source {source_id: 'cisa_ics'}) "
        "CREATE (c)-[:SOURCED_FROM {source: 'cisa_ics', source_refs: ['cisa_ics:ICSA-26-316-02'], "
        "misp_event_ids: ['201'], edgeguard_managed: true}]->(s)",
    )
    _write_node(client, raw_driver, record, event="248")
    result = _link(client, record, event="248")
    assert result is not None and result.written == {ref}
    (edge,) = _edges(raw_driver, ref, AOC)
    assert edge["target"] == "CVE-2026-111497" and edge["props"]["misp_event_ids"] == ["248"]
    (item,) = _cypher(
        raw_driver,
        "MATCH (:CVE {cve_id: 'CVE-2026-111497'})-[sf:SOURCED_FROM]->(:Source) RETURN sf.source_refs AS refs",
    )
    assert item["refs"] == ["cisa_ics:ICSA-26-316-02"]


# --------------------------------------------------------------------------- T6-9: re-link through run()

ICS_ROWS = view_event(201)["EventReport"]
ICS = {rr.record_from_content(r["content"])["record_ref"]: r["uuid"] for r in ICS_ROWS}
LATE_CVE = "CVE-2026-111497"  # stated by ICSA-26-316-02, -03 and -04


def _run(raw_driver, monkeypatch, *, rows, events=None, **run_args) -> rm.MISPToNeo4jSync:
    """One ``run()`` listing the index *rows*; MISP answers *events* (default: the recorded views of 201 and 302)."""
    sync = rm.MISPToNeo4jSync(neo4j_client=_new_client())
    sync.misp_url = MISP_URL
    sync.session = ReportMisp(events or {"201": view_event(201), "302": view_event(302)})
    listed = copy.deepcopy(rows)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(listed))
    monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: (len(items), 0, []))
    monkeypatch.setattr(sync, "_create_relationships", lambda rels, source: 0)
    monkeypatch.setattr(sync, "_write_cross_item_relationships", lambda rels: 0)
    monkeypatch.setattr(sync, "_count_relationship_writes", lambda written: None)
    try:
        assert sync.run(**run_args) is True, sync._last_sync_failure_reason
    finally:
        _label_report_nodes(raw_driver)
        sync.neo4j.close()
    return sync


def test_t6_9_an_unresolved_cve_is_linked_once_it_appears_in_a_later_event(raw_driver, monkeypatch, tmp_path):
    """T6-9 (re-link): run 1 (full, events 201 and 302) links the five advisories of event 201 without
    CVE-2026-111497 (no node yet: three advisories hold it unresolved). The CVE appears (a later event); run 2 lists
    event 302 only: the advisories are not read again (the backoff holds). Once their retry time has passed, run 3
    reads the three through ``/eventReports/view/<uuid>``, binds them and links the CVE; their retry state is reset."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    _clean(raw_driver)
    for cve in ("CVE-2026-109618", "CVE-2026-109619"):
        _target(raw_driver, "CVE", {"cve_id": cve})
    _target(raw_driver, "Sector", {"name": "energy"})
    holders = sorted(ref for ref in ICS if ref.endswith(("-02", "-03", "-04")))

    sync = _run(raw_driver, monkeypatch, rows=[index_row(201), index_row(302)], incremental=False)
    assert sync.stats["report_errors"] == 0
    for ref in ICS:
        node = _node(raw_driver, ref)
        assert node["links_pending"] is False
        assert node["unresolved_cves"] == (1 if ref in holders else 0), ref
        assert node["cves_linked"] + node["unresolved_cves"] == node["cve_count"]
    assert sync.stats["report_members_unresolved"]["cisa_ics"] == {"cves": 3, "sectors": 0}

    _target(raw_driver, "CVE", {"cve_id": LATE_CVE})
    sync = _run(raw_driver, monkeypatch, rows=[index_row(302)], incremental=True, since=SINCE)
    assert not [p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/")], "backoff honoured"
    for ref in holders:
        assert LATE_CVE not in {e["target"] for e in _edges(raw_driver, ref, AOC)}
        assert _node(raw_driver, ref)["unresolved_cves"] == 1

    _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory) SET r.links_retry_after = datetime() - duration('PT1M')")
    sync = _run(raw_driver, monkeypatch, rows=[index_row(302)], incremental=True, since=SINCE)
    views = sorted(p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/"))
    assert views == sorted(f"/eventReports/view/{ICS[ref]}" for ref in holders), "the due advisories only"
    assert sync.stats["report_relink"]["read"] == 3 and sync.stats["report_errors"] == 0
    for ref in holders:
        (edge,) = [e for e in _edges(raw_driver, ref, AOC) if e["target"] == LATE_CVE]
        assert edge["props"]["match_type"] == "source_report" and edge["props"]["tlp"] == "white"
        node = _node(raw_driver, ref)
        assert (node["unresolved_cves"], node["unresolved_total"], node["links_retry_count"]) == (0, 0, 0)
        assert "links_retry_after" not in node and node["cves_linked"] == node["cve_count"]
    assert sync.stats["report_members_unresolved"]["cisa_ics"] == {"cves": 0, "sectors": 0}


def test_a_due_advisory_whose_row_no_longer_binds_is_read_once_held_and_released_by_its_node_write(
    raw_driver, monkeypatch, tmp_path
):
    """2026-11-28 (the advisory links on the reviewed report links): the three advisories holding CVE-2026-111497
    unresolved are due (retry time passed) and their event, which the next runs do not list, is renamed in MISP (the
    rows no longer bind). The first run reads them again, counts them rejected once and holds the nodes out of the
    re-link pass (``relink_held_at`` through the VulnerabilityAdvisory hold statement; 17u allows it); the next run
    neither reads nor counts them. Once their event is listed again under its name, the node write removes the hold
    and the next due re-link reads the records again and links the CVE."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    _clean(raw_driver)
    for cve in ("CVE-2026-109618", "CVE-2026-109619"):
        _target(raw_driver, "CVE", {"cve_id": cve})
    _target(raw_driver, "Sector", {"name": "energy"})
    holders = sorted(ref for ref in ICS if ref.endswith(("-02", "-03", "-04")))
    _run(raw_driver, monkeypatch, rows=[index_row(201), index_row(302)], incremental=False)

    _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory) SET r.links_retry_after = datetime() - duration('PT1M')")
    renamed = {"201": copy.deepcopy(view_event(201)), "302": view_event(302)}
    renamed["201"]["info"] = "Not an EdgeGuard event"
    first = _run(raw_driver, monkeypatch, rows=[index_row(302)], events=renamed, incremental=True, since=SINCE)
    views = sorted(p for p in first.session.paths("GET") if p.startswith("/eventReports/view/"))
    assert views == sorted(f"/eventReports/view/{ICS[ref]}" for ref in holders), "the due advisories only"
    assert first.stats["report_records_rejected"]["cisa_ics"] == {"rejected/event_name": 3}
    assert first.stats["report_relink_held"] == 3 and first.stats["report_errors"] == 0
    held = {ref: _node(raw_driver, ref).get(rn.RELINK_HELD_AT) for ref in ICS}
    assert all(held[ref] is not None for ref in holders)
    assert all(held[ref] is None for ref in ICS if ref not in holders), "an advisory not read is not held"
    rows = {
        lb: _cypher(raw_driver, rgc.CLOSED_SCHEMA_QUERIES[lb], **rgc.node_params(lb))[0]
        for lb in rgc.REPORT_NODE_LABELS
    }
    assert rgc.closed_schema_verdict(rows)[0] is True, rows
    client = _new_client()
    try:
        states = _states(client)
    finally:
        client.close()
    assert isinstance(states[holders[0]][rn.RELINK_HELD_AT], datetime), "the state read gives the hold"

    again = _run(raw_driver, monkeypatch, rows=[index_row(302)], events=renamed, incremental=True, since=SINCE)
    assert not [p for p in again.session.paths("GET") if p.startswith("/eventReports/")], "held: not read again"
    assert again.stats["report_records_rejected"].get("cisa_ics", {}) == {}, "not counted again"
    assert {ref: _node(raw_driver, ref).get(rn.RELINK_HELD_AT) for ref in ICS} == held, "the first hold stays"

    listed = _run(raw_driver, monkeypatch, rows=[index_row(201), index_row(302)], incremental=True, since=SINCE)
    counts = listed.stats["report_records"]["cisa_ics"]
    assert (counts["written"], counts["unchanged"]) == (3, len(ICS) - 3), "the hold is part of the node's state"
    assert all(rn.RELINK_HELD_AT not in _node(raw_driver, ref) for ref in ICS), "the node write removes it"

    _target(raw_driver, "CVE", {"cve_id": LATE_CVE})
    _cypher(raw_driver, "MATCH (r:VulnerabilityAdvisory) SET r.links_retry_after = datetime() - duration('PT1M')")
    sync = _run(raw_driver, monkeypatch, rows=[index_row(302)], incremental=True, since=SINCE)
    views = sorted(p for p in sync.session.paths("GET") if p.startswith("/eventReports/view/"))
    assert views == sorted(f"/eventReports/view/{ICS[ref]}" for ref in holders), "due again: read again"
    for ref in holders:
        assert LATE_CVE in {e["target"] for e in _edges(raw_driver, ref, AOC)}
        assert _node(raw_driver, ref)["unresolved_cves"] == 0
