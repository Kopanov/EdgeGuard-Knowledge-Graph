"""The report link writer on a real Neo4j (2026-11-28, build spec PR5-5 / PR5-6, tests T5-13 and T5-14).

``Neo4jClient.write_report_links`` writes the links a report record states (``report_links.plan_links``) in one
transaction per batch: per link type the template (MATCH-only: a missing target writes nothing and no node is ever
created), for a capped record the join of the members beyond its list, the token delete (the record's EdgeGuard
links of the type the write did not stamp) and the type's node counters, then the node's link state.
``join_capped_report_indicators`` is the capped join outside a rebuild (mode ii). These tests write a report node with
``merge_reports_batch`` (a record of the test MISP, changed through ``report_records.build_record``), create the
targets, and read back what the writer left: which edges exist, what they carry, which were deleted, re-stamped or
left alone, and the node's counters and link state.

Real data: the OTX record ``alienvault_otx_otx_actor_malware_energy`` of ``tests/fixtures/
report_records_live_2026_11_27`` (TLP:WHITE); its members are replaced by constructed ones (documentation IP ranges,
``.test`` domains). Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``,
writes only nodes labelled ``EdgeGuardIT`` (report nodes get the label after each write), refuses a database holding
any other node.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
ENERGY = "alienvault_otx_otx_actor_malware_energy"
TR = rn.THREAT_REPORT
RI, RC, RM, RA, RT, RS = (
    rl.REPORTS_INDICATOR,
    rl.REPORTS_CVE,
    rl.REPORTS_MALWARE,
    rl.REPORTS_ACTOR,
    rl.REPORTS_TECHNIQUE,
    rl.STATES_TARGETED_SECTOR,
)
OTX_SOURCE_UUID = compute_node_uuid("Source", {"source_id": rr.SOURCE_OTX})
# A record that states no member of a type: its other fields stay the real record's.
NOTHING = {"indicators": [], "indicator_count": 0, "cve_ids": [], "attack_ids": [], "malware_families": []}


def _fixture() -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = json.loads((LIVE / f"{ENERGY}.json").read_text(encoding="utf-8"))
    row = payload["event_report_index_row"]["EventReport"]
    record = rr.record_from_content(row["content"])
    assert record is not None
    return record, row


def _record(record_id: Optional[str] = None, **fields: Any) -> Dict[str, Any]:
    """Constructed: the energy record (another ``record_id`` when given) with *fields* replaced, normalised again."""
    record, _row = _fixture()
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update({"adversary": "", "industries": [], **NOTHING})
    if record_id is not None:
        given["record_id"] = record_id
    given.update(fields)
    return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


def _ctx(actors: Sequence[Dict[str, Any]] = (), **changes: Any) -> rl.LinkContext:
    ctx = rl.build_link_context(reference=None, revoked=RevokedAttackIds(), actor_rows=list(actors))
    return dataclasses.replace(ctx, **changes) if changes else ctx


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in rr.REPORT_SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
                source_id=source_id,
                uuid=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


def _run(raw_driver, cypher: str, **params: Any) -> List[Dict[str, Any]]:
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(cypher, **params)]


def _label_report_nodes(raw_driver) -> None:
    _run(raw_driver, f"MATCH (n:ThreatReport) WHERE NOT n:{LABEL} SET n:{LABEL}")


def _write_node(client, raw_driver, record: Dict[str, Any], event: str = "137") -> None:
    """The report node of *record* as the report phase writes it (with the stored states)."""
    states = {s["record_ref"]: s for s in client.report_node_states() or []}
    row = rn.node_row(
        record,
        misp_event_id=event,
        misp_report_timestamp=1764288000,
        tlp=record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(TR, [row], states=states).written == {record["record_ref"]}
    finally:
        _label_report_nodes(raw_driver)


def _link(client, records: Sequence[Dict[str, Any]], ctx: rl.LinkContext, **kw: Any) -> neo4j_client.ReportLinkResult:
    plans = [rl.plan_links(record, ctx, misp_event_ids=["137"]) for record in records]
    return client.write_report_links(plans, **kw)


def _indicator(raw_driver, itype: str, value: str, *, cites: Sequence[str] = ()) -> None:
    """An ``Indicator`` node, with an ``alienvault_otx`` SOURCED_FROM naming the records *cites* when given (the pulse
    attribute the capped join reads)."""
    uuid = compute_node_uuid("Indicator", {"indicator_type": itype, "value": value})
    _run(
        raw_driver,
        f"CREATE (i:Indicator:{LABEL} {{indicator_type: $t, value: $v, uuid: $uuid}})",
        t=itype,
        v=value,
        uuid=uuid,
    )
    if cites:
        _run(
            raw_driver,
            "MATCH (i:Indicator {indicator_type: $t, value: $v}), (s:Source {source_id: 'alienvault_otx'}) "
            "CREATE (i)-[:SOURCED_FROM {source: 'alienvault_otx', source_refs: $refs, misp_event_ids: ['302'], "
            "edgeguard_managed: true}]->(s)",
            t=itype,
            v=value,
            refs=list(cites),
        )


def _node(raw_driver, label: str, key: str, value: str, **props: Any) -> None:
    uuid = compute_node_uuid(label, {key: value})
    _run(raw_driver, f"CREATE (n:{label}:{LABEL} $props)", props={key: value, "uuid": uuid, **props})


def _edges(raw_driver, ref: str, rel_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """The edges of the report *ref*: type, target key, properties and element id."""
    where = "WHERE type(e) = $type" if rel_type else ""
    return _run(
        raw_driver,
        f"MATCH (r:ThreatReport {{record_ref: $ref}})-[e]->(t) {where} "
        "RETURN type(e) AS type, coalesce(t.value, t.cve_id, t.mitre_id, t.name, t.source_id) AS target, "
        "properties(e) AS props, elementId(e) AS id ORDER BY type, target",
        ref=ref,
        type=rel_type,
    )


def _links(raw_driver, ref: str) -> List[Dict[str, Any]]:
    """The report's link edges (``_edges`` without its SOURCED_FROM, which the node write updates)."""
    return [e for e in _edges(raw_driver, ref) if e["type"] != "SOURCED_FROM"]


def _report(raw_driver, ref: str) -> Dict[str, Any]:
    rows = _run(raw_driver, "MATCH (r:ThreatReport {record_ref: $ref}) RETURN properties(r) AS p", ref=ref)
    assert len(rows) == 1
    return dict(rows[0]["p"])


def _counts(raw_driver) -> Tuple[int, int]:
    row = _run(raw_driver, "MATCH (n) RETURN count(n) AS nodes, COUNT { ()-[]->() } AS rels")[0]
    return row["nodes"], row["rels"]


# --------------------------------------------------------------------------- T5-13


def test_a_revision_replaces_links_exactly_and_creates_no_node(client, raw_driver):
    """T5-13: revision 1 links 3 indicators, a CVE and a technique; revision 2 drops one indicator and the CVE: their
    links are deleted, the others re-stamped with the new write's token, and no node is created by either write."""
    for value in ("203.0.113.1", "203.0.113.2"):
        _indicator(raw_driver, "ipv4", value)
    _indicator(raw_driver, "domain", "c2.example.test")
    _node(raw_driver, "CVE", "cve_id", "CVE-2026-0001")
    _node(raw_driver, "Technique", "mitre_id", "T1059")
    rev1 = _record(
        indicators=[["ip-dst", "203.0.113.1"], ["ip-dst", "203.0.113.2"], ["domain", "c2.example.test"]],
        indicator_count=3,
        cve_ids=["CVE-2026-0001"],
        attack_ids=["T1059"],
    )
    ref = rev1["record_ref"]
    _write_node(client, raw_driver, rev1)
    nodes_before, _rels = _counts(raw_driver)
    first = _link(client, [rev1], _ctx())
    assert first.written == {ref} and first.failed == {} and first.missing == frozenset()
    assert _counts(raw_driver)[0] == nodes_before, "a link never creates a node"
    edges = _edges(raw_driver, ref)
    assert [(e["type"], e["target"]) for e in edges] == [
        (RC, "CVE-2026-0001"),
        (RI, "203.0.113.1"),
        (RI, "203.0.113.2"),
        (RI, "c2.example.test"),
        (RT, "T1059"),
        ("SOURCED_FROM", "alienvault_otx"),
    ]
    plan = rl.plan_links(rev1, _ctx(), misp_event_ids=["137"])
    node = _report(raw_driver, rev1["record_ref"])
    for e in edges:
        if e["type"] == "SOURCED_FROM":
            continue
        props = e["props"]
        assert props["links_write_id"] == first.write_id and props["edgeguard_managed"] is True
        assert props["sources"] == [rr.SOURCE_OTX] and props["source_refs"] == [ref]
        assert props["misp_event_ids"] == ["137"] and props["tlp"] == "white"
        assert props["match_type"] == "source_report" and props["confidence_score"] == 1.0
        assert props["link_version"] == plan.version_of(e["type"])
        assert props["src_uuid"] == node["uuid"] and props["trg_uuid"]
        assert not {"source", "source_id", "source_ids", "report_ids"} & set(props), "no legacy key"
    assert node["indicators_linked"] == 3 and node["unresolved_indicators"] == 0 and node["indicator_keys"] == 3
    assert node["cves_linked"] == 1 and node["techniques_linked"] == 1 and node["unresolved_total"] == 0
    assert node["links_pending"] is False and node["link_versions"] == plan.link_versions
    assert node["link_rules"] == plan.link_rules and node["links_write_id_indicators"] == first.write_id
    assert node["indicators_beyond_list"] == 0 and node["indicators_beyond_cap_unlinked"] == 0
    assert node["links_retry_count"] == 0 and "links_retry_after" not in node
    assert set(node) <= rn.ALLOWED[TR], set(node) - rn.ALLOWED[TR]
    kept = {e["target"]: e["id"] for e in edges}

    rev2 = _record(
        indicators=[["ip-dst", "203.0.113.1"], ["domain", "c2.example.test"]],
        indicator_count=2,
        attack_ids=["T1059"],
    )
    assert rev2["record_ref"] == ref and rev2["digest"] != rev1["digest"]
    _write_node(client, raw_driver, rev2)
    assert _report(raw_driver, ref)["links_pending"] is True
    second = _link(client, [rev2], _ctx())
    assert second.written == {ref} and second.deleted == 2 and second.write_id != first.write_id
    assert _counts(raw_driver)[0] == nodes_before
    edges = _edges(raw_driver, ref)
    assert [(e["type"], e["target"]) for e in edges] == [
        (RI, "203.0.113.1"),
        (RI, "c2.example.test"),
        (RT, "T1059"),
        ("SOURCED_FROM", "alienvault_otx"),
    ]
    for e in edges[:3]:
        assert e["id"] == kept[e["target"]], "a link the record still states is the same edge"
        assert e["props"]["links_write_id"] == second.write_id
    node = _report(raw_driver, ref)
    assert node["indicators_linked"] == 2 and node["cves_linked"] == 0 and node["unresolved_cves"] == 0
    assert node["links_pending"] is False
    # the targets of the deleted links are still there
    assert _run(raw_driver, "MATCH (c:CVE {cve_id: 'CVE-2026-0001'}) RETURN count(c) AS c")[0]["c"] == 1
    assert _run(raw_driver, "MATCH (i:Indicator {value: '203.0.113.2'}) RETURN count(i) AS c")[0]["c"] == 1


def test_a_rule_version_change_alone_restamps_that_type_only(client, raw_driver):
    """T5-13: a new rule version of one type (a revoked ATT&CK map update) rebuilds that type: its links get the new
    token and version, the other types' links and node counters are left as they were."""
    _indicator(raw_driver, "ipv4", "203.0.113.1")
    _node(raw_driver, "Technique", "mitre_id", "T1059")
    record = _record(indicators=[["ip-dst", "203.0.113.1"]], indicator_count=1, attack_ids=["T1059"])
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)
    ctx = _ctx()
    first = _link(client, [record], ctx)
    before = {e["type"]: e for e in _edges(raw_driver, ref)}
    node_before = _report(raw_driver, ref)

    newer = dict(ctx.rule_versions, **{RT: "tech-v1+rev:2026-12"})
    ctx2 = _ctx(rule_versions=newer)
    plan2 = rl.plan_links(record, ctx2, misp_event_ids=["137"])
    old_plan = rl.plan_links(record, ctx, misp_event_ids=["137"])
    due = [t for t in rl.THREAT_REPORT_LINK_TYPES if plan2.version_of(t) != old_plan.version_of(t)]
    assert due == [RT]
    second = client.write_report_links([plan2], rebuild={ref: due})
    assert second.written == {ref} and second.deleted == 0
    after = {e["type"]: e for e in _edges(raw_driver, ref)}
    assert after[RT]["id"] == before[RT]["id"]
    assert after[RT]["props"]["links_write_id"] == second.write_id
    assert after[RT]["props"]["link_version"] == plan2.version_of(RT) != before[RT]["props"]["link_version"]
    assert after[RI]["props"] == before[RI]["props"], "the indicator links are not touched"
    node = _report(raw_driver, ref)
    assert node["link_versions"] == plan2.link_versions and node["link_rules"] == plan2.link_rules
    assert node["links_write_id_indicators"] == first.write_id, "REPORTS_INDICATOR was not rebuilt"
    for key in ("indicator_keys", "indicators_linked", "unresolved_indicators", "indicators_beyond_list"):
        assert node[key] == node_before[key], key
    assert node["links_updated_at"] > node_before["links_updated_at"]


def test_a_partner_edge_of_a_report_link_type_is_never_deleted_or_changed(client, raw_driver):
    """T5-13: a partner's REPORTS_INDICATOR (no ``edgeguard_managed``) to a member the record no longer lists is not
    deleted, and one to a listed member is left as it is: the writer adds no edge beside it (the member counts as
    unresolved)."""
    for value in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
        _indicator(raw_driver, "ipv4", value)
    record = _record(indicators=[["ip-dst", "203.0.113.1"], ["ip-dst", "203.0.113.2"]], indicator_count=2)
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)
    _run(
        raw_driver,
        "MATCH (r:ThreatReport {record_ref: $ref}), (i:Indicator) WHERE i.value IN ['203.0.113.2', '203.0.113.3'] "
        "CREATE (r)-[:REPORTS_INDICATOR {partner_note: i.value}]->(i)",
        ref=ref,
    )
    result = _link(client, [record], _ctx())
    assert result.written == {ref}
    edges = _edges(raw_driver, ref, RI)
    assert [(e["target"], e["props"].get("edgeguard_managed"), e["props"].get("partner_note")) for e in edges] == [
        ("203.0.113.1", True, None),
        ("203.0.113.2", None, "203.0.113.2"),
        ("203.0.113.3", None, "203.0.113.3"),
    ]
    assert set(edges[1]["props"]) == {"partner_note"} and set(edges[2]["props"]) == {"partner_note"}
    node = _report(raw_driver, ref)
    assert node["indicators_linked"] == 1 and node["unresolved_indicators"] == 1

    # the record now lists neither: the EdgeGuard link goes, the partner's stay
    revised = _record(indicators=[], indicator_count=0)
    _write_node(client, raw_driver, revised)
    assert _link(client, [revised], _ctx()).deleted == 1
    edges = _edges(raw_driver, ref, RI)
    assert [(e["target"], set(e["props"])) for e in edges] == [
        ("203.0.113.2", {"partner_note"}),
        ("203.0.113.3", {"partner_note"}),
    ]


def test_a_relink_that_finds_a_new_named_actor_replaces_the_old_edge(client, raw_driver):
    """T5-13: an adversary first resolved through ``merged_from`` (no node of its own name) links the node it was
    folded into; once a node of its name exists, the re-link links that node and the token delete removes the old
    edge."""
    _node(raw_driver, "ThreatActor", "name", "wizard spider", merged_from=["grim spider"])
    record = _record(adversary="Grim Spider")
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)
    folded = _ctx(actors=[{"name": "wizard spider", "merged_from": ["grim spider"]}])
    first = _link(client, [record], folded)
    edges = _edges(raw_driver, ref, RA)
    assert [(e["target"], e["props"]["cited_names"]) for e in edges] == [("wizard spider", ["Grim Spider"])]
    assert _report(raw_driver, ref)["actors_linked"] == 1

    _node(raw_driver, "ThreatActor", "name", "grim spider")
    named = _ctx(actors=[{"name": "wizard spider", "merged_from": ["grim spider"]}, {"name": "grim spider"}])
    plan = rl.plan_links(record, named, misp_event_ids=["137"])
    assert plan.version_of(RA) == rl.plan_links(record, folded, misp_event_ids=["137"]).version_of(RA)
    second = client.write_report_links([plan], rebuild={ref: [RA]})
    assert second.deleted == 1 and second.write_id != first.write_id
    edges = _edges(raw_driver, ref, RA)
    assert [(e["target"], e["props"].get("cited_names")) for e in edges] == [("grim spider", None)]
    assert edges[0]["props"]["links_write_id"] == second.write_id
    node = _report(raw_driver, ref)
    assert node["actors_linked"] == 1 and node["unresolved_actors"] == 0 and node["actor_names"] == ["Grim Spider"]


def test_two_records_linking_one_indicator_have_one_edge_each_and_never_touch_the_other(client, raw_driver):
    """Two records that list the same Indicator get one edge each; replacing one record's links (its revision drops
    the indicator) deletes its own edge only, and the other record's edge stays as it was."""
    _indicator(raw_driver, "ipv4", "203.0.113.9")
    _indicator(raw_driver, "domain", "c2.example.test")
    a = _record("aaaaaaaaaaaaaaaaaaaaaaa1", indicators=[["ip-dst", "203.0.113.9"]], indicator_count=1)
    b = _record("bbbbbbbbbbbbbbbbbbbbbbb2", indicators=[["ip-dst", "203.0.113.9"]], indicator_count=1)
    for record in (a, b):
        _write_node(client, raw_driver, record)
    result = _link(client, [a, b], _ctx())
    assert result.written == {a["record_ref"], b["record_ref"]} and result.linked[RI] == 2
    edges = _run(
        raw_driver,
        "MATCH (r:ThreatReport)-[e:REPORTS_INDICATOR]->(:Indicator {value: '203.0.113.9'}) "
        "RETURN r.record_ref AS ref, e.source_refs AS refs, elementId(e) AS id ORDER BY ref",
    )
    assert [(e["ref"], e["refs"]) for e in edges] == [
        (a["record_ref"], [a["record_ref"]]),
        (b["record_ref"], [b["record_ref"]]),
    ]
    b_edge = _edges(raw_driver, b["record_ref"], RI)[0]

    a2 = _record("aaaaaaaaaaaaaaaaaaaaaaa1", indicators=[["domain", "c2.example.test"]], indicator_count=1)
    _write_node(client, raw_driver, a2)
    again = _link(client, [a2], _ctx())
    assert again.deleted == 1 and again.written == {a["record_ref"]}
    assert [e["target"] for e in _edges(raw_driver, a["record_ref"], RI)] == ["c2.example.test"]
    assert _edges(raw_driver, b["record_ref"], RI) == [b_edge], "the other record's link is untouched"


# --------------------------------------------------------------------------- T5-14


def _capped_setup(raw_driver, ref: str) -> None:
    """Five indicators whose OTX SOURCED_FROM cites the capped record *ref* (the record lists two of them)."""
    for n in range(1, 6):
        _indicator(raw_driver, "ipv4", f"198.51.100.{n}", cites=[ref, "alienvault_otx:0000000000000000000000ff"])


def test_the_capped_join_links_the_members_beyond_the_list(client, raw_driver):
    """T5-14: a capped record listing 2 of its 5 indicators, all 5 citing it: the 2 listed are ``source_report`` at
    1.0, the 3 others ``otx_pulse_attribute`` at 0.9; a member moving from the list to beyond it keeps its edge and
    changes its label (no delete); an uncapped record citing the same indicators gets no join edge."""
    capped = _record(
        indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]],
        indicator_count=5,
    )
    ref = capped["record_ref"]
    uncapped = _record("0000000000000000000000ff", indicators=[["ip-dst", "198.51.100.5"]], indicator_count=1)
    _capped_setup(raw_driver, ref)
    for record in (capped, uncapped):
        _write_node(client, raw_driver, record)
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    assert plan.capped and not rl.plan_links(uncapped, _ctx()).capped
    result = _link(client, [capped, uncapped], _ctx())
    assert result.written == {ref, uncapped["record_ref"]} and result.beyond_list == 3
    edges = _edges(raw_driver, ref, RI)
    assert [(e["target"], e["props"]["match_type"], e["props"]["confidence_score"]) for e in edges] == [
        ("198.51.100.1", "source_report", 1.0),
        ("198.51.100.2", "source_report", 1.0),
        ("198.51.100.3", "otx_pulse_attribute", 0.9),
        ("198.51.100.4", "otx_pulse_attribute", 0.9),
        ("198.51.100.5", "otx_pulse_attribute", 0.9),
    ]
    for e in edges[2:]:
        props = e["props"]
        assert props["source_refs"] == [ref] and props["sources"] == [rr.SOURCE_OTX] and props["tlp"] == "white"
        assert props["link_version"] == plan.version_of(RI) and props["links_write_id"] == result.write_id
        assert props["misp_event_ids"] == ["302", "137"], "the report's and the attribute's events, newest first"
        assert props["edgeguard_managed"] is True
    node = _report(raw_driver, ref)
    assert node["indicators_linked"] == 2 and node["indicators_beyond_list"] == 3
    assert node["indicators_beyond_cap_unlinked"] == 0 and node["unresolved_indicators"] == 0
    other = _edges(raw_driver, uncapped["record_ref"], RI)
    assert [(e["target"], e["props"]["match_type"]) for e in other] == [("198.51.100.5", "source_report")]
    assert _report(raw_driver, uncapped["record_ref"])["indicators_beyond_list"] == 0
    ids = {e["target"]: e["id"] for e in edges}

    # the revision lists .1 and .3: .2 moves beyond the list, .3 onto it, both keep their edge
    moved = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.3"]], indicator_count=5)
    _write_node(client, raw_driver, moved)
    again = _link(client, [moved], _ctx())
    assert again.deleted == 0 and again.beyond_list == 3
    edges = _edges(raw_driver, ref, RI)
    assert [(e["target"], e["props"]["match_type"]) for e in edges] == [
        ("198.51.100.1", "source_report"),
        ("198.51.100.2", "otx_pulse_attribute"),
        ("198.51.100.3", "source_report"),
        ("198.51.100.4", "otx_pulse_attribute"),
        ("198.51.100.5", "otx_pulse_attribute"),
    ]
    assert {e["target"]: e["id"] for e in edges} == ids, "no link was deleted and created again"
    assert {e["props"]["links_write_id"] for e in edges} == {again.write_id}


def test_the_capped_join_outside_a_rebuild_adds_new_members_once(client, raw_driver):
    """T5-14, mode (ii): a capped report not rebuilt this run gets a link to a member synced after its rebuild, with
    the token and version of that rebuild and nothing else changed; running it again changes nothing; a report the
    run rebuilt, and an uncapped one, are left out."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=7)
    ref = capped["record_ref"]
    uncapped = _record("0000000000000000000000ff", indicators=[["ip-dst", "198.51.100.5"]], indicator_count=1)
    _capped_setup(raw_driver, ref)
    for record in (capped, uncapped):
        _write_node(client, raw_driver, record)
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    first = client.write_report_links([plan, rl.plan_links(uncapped, _ctx(), misp_event_ids=["137"])])
    assert first.beyond_list == 3 and _report(raw_driver, ref)["indicators_beyond_cap_unlinked"] == 2
    before_edges = _edges(raw_driver, ref, RI)
    before_node = _report(raw_driver, ref)

    nothing = client.join_capped_report_indicators()
    assert nothing == neo4j_client.CappedJoinResult(True, 0, ())
    assert _edges(raw_driver, ref, RI) == before_edges and _report(raw_driver, ref) == before_node

    _indicator(raw_driver, "ipv4", "198.51.100.6", cites=[ref, uncapped["record_ref"]])
    assert client.join_capped_report_indicators(rebuilt=[ref]) == neo4j_client.CappedJoinResult(True, 0, ())
    joined = client.join_capped_report_indicators()
    assert joined == neo4j_client.CappedJoinResult(True, 1, (ref,))
    edges = _edges(raw_driver, ref, RI)
    assert [e for e in edges if e["target"] != "198.51.100.6"] == before_edges, "nothing else changed"
    (new,) = [e for e in edges if e["target"] == "198.51.100.6"]
    props = new["props"]
    assert props["match_type"] == "otx_pulse_attribute" and props["confidence_score"] == 0.9
    assert props["links_write_id"] == first.write_id and props["link_version"] == plan.version_of(RI)
    assert props["source_refs"] == [ref] and props["tlp"] == "white" and props["edgeguard_managed"] is True
    node = _report(raw_driver, ref)
    assert node["indicators_beyond_list"] == 4 and node["indicators_beyond_cap_unlinked"] == 1
    assert node["links_updated_at"] > before_node["links_updated_at"]
    assert node["link_versions"] == before_node["link_versions"] and node["links_pending"] is False
    assert [e["target"] for e in _edges(raw_driver, uncapped["record_ref"], RI)] == ["198.51.100.5"]

    twice = client.join_capped_report_indicators()
    assert twice == neo4j_client.CappedJoinResult(True, 0, ())
    assert _edges(raw_driver, ref, RI) == edges and _report(raw_driver, ref) == node

    # the next rebuild re-stamps the mode (ii) member with its own token: nothing is deleted
    rebuilt = client.write_report_links([plan])
    assert rebuilt.deleted == 0 and rebuilt.beyond_list == 4
    assert {e["props"]["links_write_id"] for e in _edges(raw_driver, ref, RI)} == {rebuilt.write_id}


def test_restricted_records_link_without_stated_text(client, raw_driver):
    """An amber record keeps its links, but its edges and node hold no stated name (``cited_names`` None, the node's
    ``actor_names`` / ``malware_names`` absent) and every edge's ``tlp`` is the node's."""
    _node(raw_driver, "ThreatActor", "name", "wizard spider", merged_from=["grim spider"])
    _node(raw_driver, "Malware", "name", "qbot")
    record = _record(adversary="Grim Spider", malware_families=["QBot"])
    ref = record["record_ref"]
    row = rn.node_row(
        record,
        misp_event_id="137",
        misp_report_timestamp=1764288000,
        tlp="amber",
        report_tag_tlp="amber",
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(TR, [row]).written == {ref}
    finally:
        _label_report_nodes(raw_driver)
    ctx = _ctx(actors=[{"name": "wizard spider", "merged_from": ["grim spider"]}])
    plan = rl.plan_links(record, ctx, tlp="amber", misp_event_ids=["137"])
    assert client.write_report_links([plan]).written == {ref}
    edges = _edges(raw_driver, ref)
    assert {(e["type"], e["target"]) for e in edges if e["type"] != "SOURCED_FROM"} == {
        (RA, "wizard spider"),
        (RM, "qbot"),
    }
    for e in edges:
        if e["type"] != "SOURCED_FROM":
            assert e["props"]["tlp"] == "amber" and "cited_names" not in e["props"]
    node = _report(raw_driver, ref)
    assert set(node) <= rn.RESTRICTED_KEEP[TR], set(node) - rn.RESTRICTED_KEEP[TR]
    assert node["actors_linked"] == 1 and node["malware_linked"] == 1 and node["actor_names_dropped"] == 0


# --------------------------------------------------------------------------- T5-12 on Neo4j


def test_a_record_whose_rebuild_fails_keeps_its_links_and_link_state(client, raw_driver, monkeypatch):
    """T5-12 on Neo4j: the node counters of one record fail inside the batch's transaction (an injected
    ``apoc.util.validate``): the batch rolls back, each record is written alone, the failing record keeps its old
    links, link versions and ``links_pending``, and the other record is linked."""
    monkeypatch.setattr(neo4j_client.time, "sleep", lambda *_a, **_k: None)
    for value in ("203.0.113.1", "203.0.113.2"):
        _indicator(raw_driver, "ipv4", value)
    _node(raw_driver, "Technique", "mitre_id", "T1059")
    pairs = [["ip-dst", "203.0.113.1"], ["ip-dst", "203.0.113.2"]]
    a = _record("aaaaaaaaaaaaaaaaaaaaaaa1", indicators=pairs, indicator_count=2, attack_ids=["T1059"])
    b = _record("bbbbbbbbbbbbbbbbbbbbbbb2", indicators=pairs, indicator_count=2, attack_ids=["T1059"])
    for record in (a, b):
        _write_node(client, raw_driver, record)
    first = _link(client, [a, b], _ctx())
    assert first.written == {a["record_ref"], b["record_ref"]}
    a_edges, a_node = _links(raw_driver, a["record_ref"]), _report(raw_driver, a["record_ref"])

    a2 = _record("aaaaaaaaaaaaaaaaaaaaaaa1", indicators=pairs[:1], indicator_count=1, attack_ids=["T1059"])
    b2 = _record("bbbbbbbbbbbbbbbbbbbbbbb2", indicators=pairs[:1], indicator_count=1, attack_ids=["T1059"])
    for record in (a2, b2):
        _write_node(client, raw_driver, record)
    failing = rl.report_link_counters_query(RT).replace(
        "RETURN count(r) AS nodes",
        f"WITH r, n CALL apoc.util.validate(n.record_ref = '{a['record_ref']}', 'injected failure', [0])\n"
        "RETURN count(r) AS nodes",
    )
    monkeypatch.setitem(rl._REPORT_LINK_COUNTERS_CYPHER, RT, failing)
    second = _link(client, [a2, b2], _ctx())
    assert second.failed == {a["record_ref"]: "non_retryable ClientError"} and second.written == {b["record_ref"]}
    assert _links(raw_driver, a["record_ref"]) == a_edges, "the failed record's links are as they were"
    assert len(a_edges) == 3
    node = _report(raw_driver, a["record_ref"])
    assert node["links_pending"] is True and node["link_versions"] == a_node["link_versions"]
    for key in ("indicators_linked", "links_write_id_indicators", "links_updated_at", "techniques_linked"):
        assert node[key] == a_node[key], key
    assert [e["target"] for e in _edges(raw_driver, b["record_ref"], RI)] == ["203.0.113.1"]
    assert _report(raw_driver, b["record_ref"])["links_pending"] is False


def test_unresolved_members_set_the_retry_backoff_and_a_version_change_resets_it(client, raw_driver):
    """PR5-7 item 3, written by the link state: a rebuild that leaves members unresolved counts
    ``links_retry_count`` up and waits min(2 ** count, 30) days (``links_retry_after``); a rebuild after the node's
    versions changed counts from 1 again; once every member resolves both are cleared."""
    _indicator(raw_driver, "ipv4", "203.0.113.1")
    record = _record(indicators=[["ip-dst", "203.0.113.1"], ["ip-dst", "203.0.113.7"]], indicator_count=2)
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)

    def retry_days() -> Tuple[int, int, float]:
        row = _run(
            raw_driver,
            "MATCH (r:ThreatReport {record_ref: $ref}) RETURN r.links_retry_count AS n, r.unresolved_total AS total, "
            "duration.inSeconds(r.links_updated_at, r.links_retry_after).seconds / 86400.0 AS days",
            ref=ref,
        )[0]
        return row["n"], row["total"], row["days"]

    plan = rl.plan_links(record, _ctx(), misp_event_ids=["137"])
    client.write_report_links([plan])
    assert retry_days() == (1, 1, pytest.approx(2.0, abs=0.01))
    for expected_count, expected_days in ((2, 4.0), (3, 8.0), (4, 16.0), (5, 30.0), (6, 30.0)):
        client.write_report_links([plan], rebuild={ref: [RI]})
        assert retry_days() == (expected_count, 1, pytest.approx(expected_days, abs=0.01))

    revised = _record(indicators=[["ip-dst", "203.0.113.7"]], indicator_count=1)
    _write_node(client, raw_driver, revised)
    client.write_report_links([rl.plan_links(revised, _ctx(), misp_event_ids=["137"])])
    assert retry_days() == (1, 1, pytest.approx(2.0, abs=0.01)), "the record changed: the backoff starts again"

    _indicator(raw_driver, "ipv4", "203.0.113.7")
    client.write_report_links([rl.plan_links(revised, _ctx(), misp_event_ids=["137"])], rebuild={ref: [RI]})
    node = _report(raw_driver, ref)
    assert node["links_retry_count"] == 0 and "links_retry_after" not in node and node["unresolved_total"] == 0
    assert node["indicators_linked"] == 1 and node["unresolved_indicators"] == 0


# --------------------------------------------------------------------------- review fixes 2026-11-28


def _otx_edges(raw_driver, ref: str) -> List[Dict[str, Any]]:
    return [e for e in _edges(raw_driver, ref, RI) if e["props"].get("match_type") == rl.BEYOND_LIST_MATCH_TYPE]


def test_a_listed_member_synced_late_is_never_joined_as_one_beyond_the_list(client, raw_driver):
    """Review fix 2026-11-28: the node does not hold its list, so the join outside a rebuild (mode ii) cannot tell a
    listed member synced after the rebuild from one beyond the list. A capped report with unresolved listed members is
    left to its unresolved retry: that rebuild links the late member from the list (``source_report``); once every
    listed member is linked, a member beyond the list synced later is joined by mode (ii)."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=5)
    ref = capped["record_ref"]
    for n in (1, 3, 4):
        _indicator(raw_driver, "ipv4", f"198.51.100.{n}", cites=[ref])
    _write_node(client, raw_driver, capped)
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    client.write_report_links([plan])
    node = _report(raw_driver, ref)
    assert (node["indicators_linked"], node["unresolved_indicators"], node["indicators_beyond_list"]) == (1, 1, 2)

    _indicator(raw_driver, "ipv4", "198.51.100.2", cites=[ref])  # the listed member arrives late
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 0, ())
    assert "198.51.100.2" not in {e["target"] for e in _edges(raw_driver, ref, RI)}
    assert _report(raw_driver, ref) == node

    again = client.write_report_links([plan], rebuild={ref: [RI]})  # the unresolved retry
    assert again.written == {ref}
    assert [(e["target"], e["props"]["match_type"]) for e in _edges(raw_driver, ref, RI)] == [
        ("198.51.100.1", "source_report"),
        ("198.51.100.2", "source_report"),
        ("198.51.100.3", "otx_pulse_attribute"),
        ("198.51.100.4", "otx_pulse_attribute"),
    ]
    node = _report(raw_driver, ref)
    assert (node["indicators_linked"], node["unresolved_indicators"], node["indicators_beyond_list"]) == (2, 0, 2)

    _indicator(raw_driver, "ipv4", "198.51.100.5", cites=[ref])  # beyond the list, synced later
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 1, (ref,))
    assert {e["target"] for e in _otx_edges(raw_driver, ref)} == {"198.51.100.3", "198.51.100.4", "198.51.100.5"}
    assert _report(raw_driver, ref)["indicators_beyond_list"] == 3


def test_the_capped_join_edges_carry_the_report_s_tlp(client, raw_driver):
    """Review fix 2026-11-28 (a test): an amber capped record's links beyond its list, joined in its rebuild (mode i)
    and outside a rebuild (mode ii), carry the report's TLP like its listed links."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=7)
    ref = capped["record_ref"]
    _capped_setup(raw_driver, ref)
    row = rn.node_row(
        capped,
        misp_event_id="137",
        misp_report_timestamp=1764288000,
        tlp="amber",
        report_tag_tlp="amber",
        description_edited=False,
    )
    try:
        assert client.merge_reports_batch(TR, [row]).written == {ref}
    finally:
        _label_report_nodes(raw_driver)
    plan = rl.plan_links(capped, _ctx(), tlp="amber", misp_event_ids=["137"])
    assert client.write_report_links([plan]).beyond_list == 3
    edges = _edges(raw_driver, ref, RI)
    assert len(edges) == 5 and {e["props"]["tlp"] for e in edges} == {"amber"}
    _indicator(raw_driver, "ipv4", "198.51.100.6", cites=[ref])
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 1, (ref,))
    (new,) = [e for e in _edges(raw_driver, ref, RI) if e["target"] == "198.51.100.6"]
    assert new["props"]["tlp"] == "amber" and new["props"]["match_type"] == "otx_pulse_attribute"


def test_the_capped_join_in_a_rebuild_leaves_a_partner_edge_alone(client, raw_driver):
    """Review fix 2026-11-28 (a test): a partner's REPORTS_INDICATOR from a capped report to a cited member beyond its
    list is never matched by the join's MERGE (which would make it EdgeGuard's and a later token delete could remove
    it): after two rebuilds it is unchanged, no EdgeGuard link stands beside it and it is not counted beyond the
    list."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=5)
    ref = capped["record_ref"]
    _capped_setup(raw_driver, ref)
    _write_node(client, raw_driver, capped)
    _run(
        raw_driver,
        "MATCH (r:ThreatReport {record_ref: $ref}), (i:Indicator {value: '198.51.100.3'}) "
        "CREATE (r)-[:REPORTS_INDICATOR {partner_note: 'kept'}]->(i)",
        ref=ref,
    )
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    for _ in range(2):
        result = client.write_report_links([plan])
        assert result.written == {ref} and result.beyond_list == 2
        to_partner = [e for e in _edges(raw_driver, ref, RI) if e["target"] == "198.51.100.3"]
        assert [e["props"] for e in to_partner] == [{"partner_note": "kept"}]
        assert _report(raw_driver, ref)["indicators_beyond_list"] == 2
        assert {e["target"] for e in _otx_edges(raw_driver, ref)} == {"198.51.100.4", "198.51.100.5"}


def test_a_link_transaction_run_again_with_its_token_counts_the_joined_links_again(client, raw_driver):
    """Review fix 2026-11-28: a transaction retried after a commit whose answer was lost (the driver's
    ``IncompleteCommit``) runs again with the same token. The join skips only the template's own links of that token,
    so it matches its joined links again: ``indicators_beyond_list`` stays the number of links beyond the list (it
    was set to 0 before) and 17i's comparison holds."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=5)
    ref = capped["record_ref"]
    _capped_setup(raw_driver, ref)
    _write_node(client, raw_driver, capped)
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    first = client.write_report_links([plan], write_id="replayed-token")
    replay = client.write_report_links([plan], write_id="replayed-token")
    assert first.beyond_list == replay.beyond_list == 3 and replay.deleted == 0
    node = _report(raw_driver, ref)
    assert node["indicators_beyond_list"] == len(_otx_edges(raw_driver, ref)) == 3
    assert node["indicators_beyond_cap_unlinked"] == 0 and node["indicators_linked"] == 2


def test_a_ref_named_twice_in_source_refs_counts_one_joined_link(client, raw_driver):
    """Review fix 2026-11-28: a SOURCED_FROM whose ``source_refs`` names the report twice (no writer of EdgeGuard's
    does that; a hand edit or a partner could) gives one link, counted once by both joins."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=7)
    ref = capped["record_ref"]
    for n in (1, 2, 3, 4):
        _indicator(raw_driver, "ipv4", f"198.51.100.{n}", cites=[ref])
    _indicator(raw_driver, "ipv4", "198.51.100.5", cites=[ref, ref])
    _write_node(client, raw_driver, capped)
    result = client.write_report_links([rl.plan_links(capped, _ctx(), misp_event_ids=["137"])])
    assert result.beyond_list == 3 and _report(raw_driver, ref)["indicators_beyond_list"] == 3
    _indicator(raw_driver, "ipv4", "198.51.100.6", cites=[ref, ref])
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 1, (ref,))
    assert _report(raw_driver, ref)["indicators_beyond_list"] == len(_otx_edges(raw_driver, ref)) == 4


def _live_record(name: str) -> Tuple[Dict[str, Any], str]:
    payload = json.loads((LIVE / f"{name}.json").read_text(encoding="utf-8"))
    row = payload["event_report_index_row"]["EventReport"]
    record = rr.record_from_content(row["content"])
    assert record is not None
    return record, str(row["event_id"])


def test_t5_5_a_record_revised_to_no_indicators_deletes_its_links_and_leaves_the_items_alone(client, raw_driver):
    """T5-5, the Neo4j half (review fix 2026-11-28): the real record ``alienvault_otx_otx_revised_to_zero_indicators``
    (revision 2: no indicator, ``indicator_count`` 0). Its revision 1 listed nine ipv4 Indicators (constructed, the
    documentation range), each citing the pulse in its ``alienvault_otx`` SOURCED_FROM. After revision 2's link write
    the record has no REPORTS_INDICATOR, every Indicator's SOURCED_FROM is exactly as it was (the citation is the
    items' history, never retracted by a link write) and nothing is joined (the record is not capped)."""
    record, event = _live_record("alienvault_otx_otx_revised_to_zero_indicators")
    assert record["indicators"] == [] and record["indicator_count"] == 0 and record["revision"] == 2
    ref = record["record_ref"]
    values = [f"198.51.100.{n}" for n in range(1, 10)]
    for value in values:
        _indicator(raw_driver, "ipv4", value, cites=[ref])
    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(revision=1, indicators=[["ip-dst", v] for v in values], indicator_count=9)
    revision1 = rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)
    _write_node(client, raw_driver, revision1, event=event)
    plan1 = rl.plan_links(revision1, _ctx(), misp_event_ids=[event])
    assert not plan1.capped
    assert client.write_report_links([plan1]).linked[RI] == 9
    assert len(_edges(raw_driver, ref, RI)) == 9

    def sourced_from() -> List[Dict[str, Any]]:
        return _run(
            raw_driver,
            "MATCH (i:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) WHERE i.value IN $values "
            "RETURN i.value AS value, properties(sf) AS props, elementId(sf) AS id ORDER BY value",
            values=values,
        )

    before = sourced_from()
    assert len(before) == 9 and all(row["props"]["source_refs"] == [ref] for row in before)
    _write_node(client, raw_driver, record, event=event)
    plan2 = rl.plan_links(record, _ctx(), misp_event_ids=[event])
    assert plan2.types[RI].rows == () and not plan2.capped
    second = client.write_report_links([plan2])
    assert second.written == {ref} and second.deleted == 9 and second.beyond_list == 0
    assert _edges(raw_driver, ref, RI) == []
    assert sourced_from() == before, "the items' SOURCED_FROM is untouched"
    node = _report(raw_driver, ref)
    assert (node["indicator_keys"], node["indicators_linked"], node["indicators_beyond_list"]) == (0, 0, 0)
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 0, ())
    assert _edges(raw_driver, ref, RI) == []


@pytest.mark.parametrize("rel_type", rl.THREAT_REPORT_LINK_TYPES)
def test_a_partner_edge_of_every_report_link_type_is_never_deleted_or_changed(client, raw_driver, rel_type):
    """Review fix 2026-11-28 (T5-13 for every type): a partner's edge of the type to the member the record states and
    one to a member it does not state are left exactly as they are by the template and the token delete; the writer
    adds no edge beside them (the member counts as unresolved), and a revision that states nothing keeps both."""
    listed = {
        RI: ("Indicator", "203.0.113.1", {"indicators": [["ip-dst", "203.0.113.1"]], "indicator_count": 1}),
        RC: ("CVE", "CVE-2026-0001", {"cve_ids": ["CVE-2026-0001"]}),
        RM: ("Malware", "qbot", {"malware_families": ["QBot"]}),
        RA: ("ThreatActor", "wizard spider", {"adversary": "Wizard Spider"}),
        RT: ("Technique", "T1059", {"attack_ids": ["T1059"]}),
        RS: ("Sector", "energy", {"industries": ["Energy"]}),
    }
    others = {RI: "203.0.113.3", RC: "CVE-2026-0002", RM: "other family", RA: "other actor", RT: "T1105", RS: "finance"}
    label, value, fields = listed[rel_type]
    key = rl.LINK_TARGETS[rel_type].keys[0][0] if rel_type != RI else "value"
    for target in (value, others[rel_type]):
        if rel_type == RI:
            _indicator(raw_driver, "ipv4", target)
        else:
            _node(raw_driver, label, key, target)
    record = _record(**fields)
    ref = record["record_ref"]
    _write_node(client, raw_driver, record)
    _run(
        raw_driver,
        f"MATCH (r:ThreatReport {{record_ref: $ref}}), (t:{label}) WHERE t.{key} IN $targets "
        f"CREATE (r)-[:{rel_type} {{partner_note: t.{key}}}]->(t)",
        ref=ref,
        targets=[value, others[rel_type]],
    )
    ctx = _ctx(actors=[{"name": "wizard spider"}, {"name": "other actor"}])
    plan = rl.plan_links(record, ctx, misp_event_ids=["137"])
    assert len(plan.types[rel_type].rows) == 1, "the record states the listed member"
    expected = sorted([(value, {"partner_note": value}), (others[rel_type], {"partner_note": others[rel_type]})])
    for revision in (record, _record(**{k: ([] if isinstance(v, list) else "") for k, v in fields.items()})):
        if revision is not record:
            _write_node(client, raw_driver, revision)
            plan = rl.plan_links(revision, ctx, misp_event_ids=["137"])
        assert client.write_report_links([plan]).written == {ref}
        edges = _edges(raw_driver, ref, rel_type)
        assert sorted((e["target"], e["props"]) for e in edges) == expected
        node = _report(raw_driver, ref)
        kind = rl.MEMBER_KINDS[rel_type]
        assert node[f"{kind}_linked"] == 0
        assert node[f"unresolved_{kind}"] == (1 if revision is record else 0), "the member left to the partner"


def test_t5_8_step_9b_s_own_cypher_gives_the_variants_of_family_variants(raw_driver):
    """T5-8, the Neo4j half (review fix 2026-11-28; deviation 26): the names a record holds (one line, single spaces,
    ``report_records`` collapses whitespace) through step 9b's own expression on Neo4j: ``toLower(trim(fam))``, then
    ``attack_software_names.cypher_family_name_variants`` with step 9b's ``$software_id_suffix`` and a
    ``$folded_families`` map, then its WHERE (not blank, no placeholder name) give the names
    ``report_links.family_variants`` gives, for every case of T5-8. 2026-12-19 (S2c): step 9b is K6's ``g9b``, which
    takes the expression and the placeholders (``$placeholders``) from ``link_kinds``."""
    import link_kinds as lk
    from attack_software_names import CYPHER_SOFTWARE_ID_SUFFIX, cypher_family_name_variants

    folded = {"agenttesla - s0331": "agent tesla", "agenttesla": "agent tesla"}
    names = [
        "Cobalt Strike - S0154",
        "Cobalt Strike",
        "FinFisher - S0182",
        "njRAT - S0385",
        "QBot",
        "Qbot",
        "Spyware",
        "Unknown - S0154",
        "Unknown",
        "AgentTesla - S0331",
        "AgentTesla",
        "Cobalt Strike - S0154x",
        "Banking Trojan",
        "QakBot - S0650",
    ]
    statement = (
        "UNWIND $names AS fam WITH fam, toLower(trim(fam)) AS family "
        "UNWIND " + cypher_family_name_variants("family") + " AS fname WITH fam, fname "
        'WHERE fname <> "" AND NOT fname IN $placeholders '
        "RETURN fam, collect(fname) AS variants"
    )
    rows = _run(
        raw_driver,
        statement,
        names=names,
        software_id_suffix=CYPHER_SOFTWARE_ID_SUFFIX,
        folded_families=folded,
        placeholders=sorted(lk._REJECTED_PLACEHOLDER_NAMES),
    )
    cypher = {row["fam"]: sorted(row["variants"]) for row in rows}
    for name in names:
        assert cypher.get(name, []) == sorted(rl.family_variants(name.strip().lower(), folded)), name
    assert cypher["Cobalt Strike - S0154"] == ["cobalt strike", "cobalt strike - s0154"]
    assert "Spyware" not in cypher and cypher["AgentTesla"] == ["agent tesla"]


# --------------------------------------------------------------------------- T9-19: the exported modified


def _exported_modified(client, ref: str) -> str:
    import copy

    import stix2

    from stix_exporter import StixExporter

    bundle = StixExporter(client).export_report(ref)
    stix2.parse(copy.deepcopy(bundle), allow_custom=False)
    (report,) = [o for o in bundle["objects"] if o["type"] == "report"]
    return report["modified"]


def test_t9_19_a_rebuild_and_a_capped_join_move_the_exported_modified(client, raw_driver):
    """T9-19 (link writer): a rebuild (PR5-5) and a mode (ii) join that creates an edge each stamp
    ``links_updated_at``, and the report's exported ``modified`` moves with it (PR9-7 item 1); a join that creates
    nothing leaves both as they are. The node write is not repeated, so only the link stamp can move ``modified``."""
    capped = _record(indicators=[["ip-dst", "198.51.100.1"], ["ip-dst", "198.51.100.2"]], indicator_count=7)
    ref = capped["record_ref"]
    _capped_setup(raw_driver, ref)
    _run(raw_driver, "MATCH (i:Indicator) SET i.edgeguard_managed = true")
    _write_node(client, raw_driver, capped)
    plan = rl.plan_links(capped, _ctx(), misp_event_ids=["137"])
    client.write_report_links([plan])
    node = _report(raw_driver, ref)
    first = _exported_modified(client, ref)
    assert node["links_updated_at"] > node["last_updated"]
    assert first == node["links_updated_at"].to_native().strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"

    client.write_report_links([plan])
    rebuilt = _exported_modified(client, ref)
    assert rebuilt > first and _report(raw_driver, ref)["last_updated"] == node["last_updated"]

    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 0, ())
    assert _exported_modified(client, ref) == rebuilt, "a join that creates nothing leaves modified"
    _indicator(raw_driver, "ipv4", "198.51.100.6", cites=[ref])
    _run(raw_driver, "MATCH (i:Indicator {value: '198.51.100.6'}) SET i.edgeguard_managed = true")
    assert client.join_capped_report_indicators() == neo4j_client.CappedJoinResult(True, 1, (ref,))
    assert _exported_modified(client, ref) > rebuilt
