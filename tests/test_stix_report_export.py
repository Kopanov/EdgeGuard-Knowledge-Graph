"""STIX report SDOs and ``export_report`` (2026-11-28; build spec PR9-4, PR9-7 item 1, the STIX part of PR9-9, B62-B64;
tests T9-10 to T9-17).

A report node (an OTX pulse as ``ThreatReport``, a CISA ICS advisory as ``VulnerabilityAdvisory``) is exported as a
STIX ``report`` whose ``object_refs`` name the EdgeGuard nodes its links reach; its links never become relationship
objects. These tests run the exporter on a fake driver whose answers follow the statements' contract: Query A gives
per link type the first ``cap + 1`` targets in the row's order and the linked total, Query B the full targets, the
first ``$limit`` in the same order. The ordering and the ownership filter themselves are proven on a real Neo4j in
``tests/test_export_paths_neo4j.py`` (T9-12, T9-20).

Real data: the report nodes are ``report_nodes.node_row`` of records read from the test MISP
(``tests/fixtures/report_records_live_2026_11_27/records``: the OTX pulse ``69772b44fe2e1c30ec984e32``, white, with
links of all six types including the revoked ATT&CK id T1562.001 linked to T1685, and the advisory ICSA-26-281-02,
white, Energy, six CVEs, the ``/stix/types`` example); their links are the link writer's plans of those records
(``report_links.plan_links`` / ``plan_advisory_links``). Every amber, red or undated node is derived from them. Every
bundle is parsed strictly (``stix2.parse(..., allow_custom=False)``).
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest
import stix2

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import link_tlp  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import stix_exporter  # noqa: E402
from attack_revoked import load_revoked_ids  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402
from stix_exporter import StixExporter  # noqa: E402

RECORDS = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27" / "records"
TR, VA = rn.THREAT_REPORT, rn.VULNERABILITY_ADVISORY
MARKER = "MARKER-5c1e"
OTX_FIXTURE = "alienvault_otx_otx_cve_revoked_technique.json"
ICS_FIXTURE = "cisa_ics_ics_multi_cve_remediations.json"
FIRST_IMPORTED = datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)
LAST_UPDATED = datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc)
LINKS_UPDATED = datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------------- real-data reports and links


def _fixture(name: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    data = json.loads((RECORDS / name).read_text("utf-8"))
    row = data["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _stored(name: str, **changes: Any) -> Dict[str, Any]:
    """The stored properties of the record's node (``node_row``, the markers, the link stamp), then *changes*."""
    record, row = _fixture(name)
    props = rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp="white",
        report_tag_tlp="white",
        description_edited=False,
    ).props
    props = {k: v for k, v in props.items() if v is not None}
    props.update(
        uuid=row["uuid"],
        edgeguard_managed=True,
        first_imported_at=FIRST_IMPORTED,
        last_updated=LAST_UPDATED,
        links_updated_at=LINKS_UPDATED,
        link_versions=["x"],
        record_digest="d" * 64,
    )
    props.update(changes)
    return {k: v for k, v in props.items() if v is not None}


def _plan(name: str) -> rl.ReportLinkPlan:
    record, _row = _fixture(name)
    if record["source"] == rr.SOURCE_CISA_ICS:
        ctx = rl.build_link_context(reference=None, revoked=load_revoked_ids())
        return rl.plan_advisory_links(record, ctx, misp_event_ids=["152"])
    adversary = str(record.get("adversary") or "").lower()
    ctx = rl.build_link_context(reference=None, revoked=load_revoked_ids(), actor_rows=[{"name": adversary}])
    return rl.plan_links(record, ctx, misp_event_ids=["302"])


def _target(link: stix_exporter._ReportLink, plan_row: Dict[str, Any]) -> Dict[str, Any]:
    """The stored target node a plan row links (EdgeGuard's, with its key properties and times)."""
    props = {node_prop: plan_row[row_field] for node_prop, row_field in rl.LINK_TARGETS[link.relationship].keys}
    props.update(edgeguard_managed=True, first_imported_at=FIRST_IMPORTED, last_updated=LAST_UPDATED, tlp="white")
    props["uuid"] = compute_node_uuid(
        link.target_label, {k: props[k] for k, _ in rl.LINK_TARGETS[link.relationship].keys}
    )
    if link.target_label == "Technique":
        props["name"] = f"technique {props['mitre_id']}"
    return props


def _edge(link: stix_exporter._ReportLink, plan_row: Dict[str, Any]) -> Dict[str, Any]:
    edge = {
        k: plan_row.get(k)
        for k in ("match_type", "confidence", "tlp", "misp_event_ids", "source", "link_version")
        if plan_row.get(k) is not None
    }
    edge["edgeguard_managed"] = True
    if link.relationship in rl.CITED_LISTS:
        edge[rl.CITED_LISTS[link.relationship]] = plan_row.get(rl.CITED_LISTS[link.relationship])
    if link.relationship == rl.ADVISES_ON_CVE:
        edge.update({k: plan_row.get(k) for k in rl.ADVISORY_PAIR_PROPS})
    return edge


class _Graph:
    """One report node and its links: per type a list of ``(target props, edge props)``."""

    def __init__(
        self, label: str, props: Dict[str, Any], links: Dict[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]]
    ):
        self.label = label
        self.props = props
        self.links = links


def _graph(name: str, **changes: Any) -> _Graph:
    plan = _plan(name)
    links = {
        link.relationship: [(_target(link, r), _edge(link, r)) for r in plan.types[link.relationship].rows]
        for link in stix_exporter._REPORT_LINKS_OF[plan.label]
    }
    return _Graph(plan.label, _stored(name, **changes), links)


def _owned(edge: Dict[str, Any]) -> bool:
    """Whether Query A and Query B read the edge's facts: EdgeGuard's own edge (created or enriched) only."""
    return edge.get("edgeguard_managed") is True or edge.get("edgeguard_enriched") is True


def _order_key(link: stix_exporter._ReportLink, target: Dict[str, Any], edge: Dict[str, Any]) -> tuple:
    keys = tuple(str(target.get(p) or "") for p, _ in rl.LINK_TARGETS[link.relationship].keys)
    if link.relationship == rl.REPORTS_INDICATOR:
        return (0 if _owned(edge) and edge.get("match_type") == rl.MATCH_TYPE else 1,) + keys
    return keys


def _ordered(graph: _Graph, link: stix_exporter._ReportLink) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    return sorted(graph.links.get(link.relationship, []), key=lambda te: _order_key(link, te[0], te[1]))


def _refs_row(graph: _Graph) -> Dict[str, Any]:
    """Query A's row of *graph*, as the statement returns it (a report open or not, pair facts only when open)."""
    row: Dict[str, Any] = {"report": dict(graph.props), "labels": [graph.label, "Energy"]}
    report_open = rr.tlp_level(graph.props.get("tlp")) in rr.PUBLIC_TLP
    for link in stix_exporter._REPORT_LINKS:
        if link.label != graph.label:
            row[f"{link.relationship}_refs"] = None
            row[f"{link.relationship}_total"] = None
            continue
        items = []
        for target, edge in _ordered(graph, link)[: link.cap + 1]:
            item = {p: target.get(p) for p in link.key_props}
            if link.relationship == rl.REPORTS_TECHNIQUE:
                item["cited"] = [edge.get("cited_ids")] if _owned(edge) and edge.get("cited_ids") is not None else []
            if link.relationship == rl.ADVISES_ON_CVE:
                facts = {k: edge.get(k) for k in stix_exporter._ADVISES_ON_CVE_FACTS}
                item["pairs"] = [facts] if report_open and _owned(edge) else []
            items.append(item)
        row[f"{link.relationship}_refs"] = items
        row[f"{link.relationship}_total"] = len(graph.links.get(link.relationship, []))
    return row


def _targets_row(graph: _Graph, cypher: str, limit: int) -> Dict[str, Any]:
    row: Dict[str, Any] = {}
    for link in stix_exporter._REPORT_LINKS_OF[graph.label]:
        if f"{link.relationship}_nodes" in cypher:
            row[f"{link.relationship}_nodes"] = [dict(t) for t, _ in _ordered(graph, link)[:limit]]
    return row


class _Session:
    def __init__(self, answer: Callable[[str, Dict[str, Any]], List[Dict[str, Any]]]):
        self.answer = answer
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    def run(self, cypher: str, **params: Any):
        assert "timeout" in params, "every statement passes a timeout"
        self.calls.append((cypher, params))
        return iter(self.answer(cypher, params))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Driver:
    def __init__(self, session: _Session):
        self._session = session

    def session(self, **kwargs: Any) -> _Session:
        assert kwargs.get("default_access_mode") == "READ"
        return self._session


class _Client:
    def __init__(self, session: _Session):
        self.driver = _Driver(session)


def _report_answer(*graphs: _Graph, unknown: bool = False) -> Callable[[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """Answers ``export_report``'s statements over *graphs* (and the advisory statement of ``export_cve``)."""

    def answer(cypher: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        if "SOURCED_FROM" in cypher:
            return []
        if cypher == stix_exporter._CVE_ADVISORY_REFS_STATEMENT:
            found = [g for g in graphs if g.label == VA and params["cve_id"] in _cve_ids(g)]
            found.sort(key=lambda g: g.props["record_ref"])
            return [_refs_row(g) for g in found[: params["limit"]]]
        if cypher == stix_exporter._REPORT_REFS_STATEMENT:
            if unknown:
                return []
            for g in graphs:
                if params["record_ref"] == g.props["record_ref"] or params["uuid"] == g.props.get("uuid"):
                    return [_refs_row(g)]
            return []
        if "_nodes" in cypher:
            for g in graphs:
                if params["record_ref"] == g.props["record_ref"]:
                    return [_targets_row(g, cypher, params["limit"])]
            return []
        raise AssertionError(f"unexpected statement: {cypher[:200]}")

    return answer


def _cve_ids(graph: _Graph) -> List[str]:
    return [t["cve_id"] for t, _ in graph.links.get(rl.ADVISES_ON_CVE, [])]


def _exporter(answer) -> Tuple[StixExporter, _Session]:
    session = _Session(answer)
    return StixExporter(_Client(session)), session


def _strict(bundle: Dict[str, Any]) -> None:
    stix2.parse(copy.deepcopy(bundle), allow_custom=False)


def _report_of(bundle: Dict[str, Any]) -> Dict[str, Any]:
    reports = [o for o in bundle["objects"] if o["type"] == "report"]
    assert len(reports) == 1, [o["type"] for o in bundle["objects"]]
    return reports[0]


def _declared(sdo: Dict[str, Any]) -> None:
    custom = {k for k in sdo if k.startswith("x_edgeguard_")}
    assert custom <= set(stix_exporter.EDGEGUARD_EXTENSION_PROPERTIES), custom - set(
        stix_exporter.EDGEGUARD_EXTENSION_PROPERTIES
    )


@pytest.fixture(autouse=True)
def _no_misp_public_url(monkeypatch):
    monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)


# --------------------------------------------------------------------------- T9-10: the SDO from live-shaped nodes


def test_t9_10_a_white_pulse_with_links_of_all_six_types_parses_strictly():
    graph = _graph(OTX_FIXTURE)
    assert all(graph.links[link.relationship] for link in stix_exporter._REPORT_LINKS_OF[TR]), "all six types"
    record, _row = _fixture(OTX_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(record["record_ref"])
    _strict(bundle)
    report = _report_of(bundle)
    props = graph.props
    assert report["report_types"] == ["threat-report"]
    assert report["name"] == props["title"]
    assert report["description"] == props["summary"]
    assert report["published"] == "2026-01-26T08:52:20.218Z", "the pulse's own date"
    assert report["labels"] == props["report_tags"]
    assert report["object_marking_refs"] == [stix2.TLP_WHITE.id]
    assert report["created_by_ref"] == stix_exporter.EDGEGUARD_IDENTITY_ID
    assert report["external_references"][0] == {
        "source_name": "alienvault_otx",
        "external_id": record["record_id"],
        "url": f"https://otx.alienvault.com/pulse/{record['record_id']}",
    }
    assert [r["url"] for r in report["external_references"][1:]] == props["reference_urls"]
    assert all(r["source_name"] == "reference" for r in report["external_references"][1:])
    assert report["x_edgeguard_object_ref_counts"] == {
        link.relationship: len(graph.links[link.relationship]) for link in stix_exporter._REPORT_LINKS_OF[TR]
    }
    assert report["x_edgeguard_cited_ids"] == ["T1562.001"], "the revoked id the record cited for T1685"
    assert report["x_edgeguard_industries"] == props["industries"]
    assert report["x_edgeguard_indicator_count"] == props["indicator_count"]
    assert report["x_edgeguard_description_length"] == props["description_length"]
    assert report["x_edgeguard_zones"] == props["zone"]
    assert "x_edgeguard_published_estimated" not in report and "x_edgeguard_object_refs_truncated" not in report
    _declared(report)
    # every referenced object of a type up to depth 2 is in the bundle, with the id object_refs names
    included = {o["id"] for o in bundle["objects"] if o["type"] not in ("report", "marking-definition")}
    assert set(report["object_refs"]) <= included
    assert {o["type"] for o in bundle["objects"]} >= {
        "malware",
        "intrusion-set",
        "indicator",
        "vulnerability",
        "attack-pattern",
        "identity",
    }


def test_t9_10_an_ics_advisory_parses_strictly_with_its_pair_facts():
    graph = _graph(ICS_FIXTURE)
    record, _row = _fixture(ICS_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(record["record_ref"])
    _strict(bundle)
    report = _report_of(bundle)
    props = graph.props
    assert record["record_id"] == "ICSA-26-281-02"
    assert report["report_types"] == ["vulnerability"]
    assert report["name"] == props["title"] and report["description"] == props["summary"]
    assert report["published"] == "2026-10-08T06:00:00Z"
    refs = report["external_references"]
    assert refs[0]["url"] == "https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-02"
    assert refs[1] == {"source_name": "cisa_ics", "description": "CSAF document", "url": props["csaf_url"]}
    cves = sorted(_cve_ids(graph))
    assert len(cves) == 6
    pairs = report["x_edgeguard_advises_on_cve"]
    assert [p["cve_id"] for p in pairs] == cves, "one entry per CVE in object_refs, by cve_id"
    assert all("summary" not in p for p in pairs), "the pair summary text stays in REST and GraphQL"
    plan_rows = {r["cve_id"]: r for r in _plan(ICS_FIXTURE).types[rl.ADVISES_ON_CVE].rows}
    for pair in pairs:
        expected = {k: plan_rows[pair["cve_id"]][k] for k in stix_exporter._ADVISES_ON_CVE_FACTS}
        assert pair == {"cve_id": pair["cve_id"], **{k: v for k, v in expected.items() if v is not None}}
    assert any(p.get("remediation_categories") for p in pairs)
    assert report["x_edgeguard_advisory_kind"] == "ICSA" and report["x_edgeguard_cve_count"] == 6
    assert report["x_edgeguard_deployment_zones"] == ["energy"]
    assert report["x_edgeguard_vendors"] == props["vendors"]
    _declared(report)
    vulnerability_ids = {o["id"] for o in bundle["objects"] if o["type"] == "vulnerability"}
    assert vulnerability_ids == {stix_exporter._stix_ref_for("CVE", {"cve_id": c}) for c in cves}


def _marked(props: Dict[str, Any]) -> Dict[str, Any]:
    return {
        **props,
        "title": f"{MARKER} title",
        "summary": f"{MARKER} summary",
        "report_tags": [f"{MARKER}-tag"],
        "industries": [f"{MARKER} industry"],
        "reference_urls": [f"https://{MARKER.lower()}.example/x"],
    }


@pytest.mark.parametrize(
    ("tlp", "marking"),
    [("amber", stix2.TLP_AMBER), ("amber+strict", stix2.TLP_RED), ("red", stix2.TLP_RED), ("purple", stix2.TLP_AMBER)],
)
def test_t9_10_a_restricted_copy_carries_no_text_under_its_marking(tlp, marking):
    """A constructed copy of the white pulse at a restricted level that still holds its text (a missed REMOVE): the
    name fallback, no description, labels, stated lists or reference URLs; the counts and ``object_refs`` stay (B61);
    marked by its level, an unknown one AMBER."""
    graph = _graph(OTX_FIXTURE)
    graph.props = _marked({**graph.props, "tlp": tlp})
    record, _row = _fixture(OTX_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(record["record_ref"])
    _strict(bundle)
    assert MARKER not in json.dumps(bundle) and MARKER.lower() not in json.dumps(bundle)
    report = _report_of(bundle)
    assert report["name"] == f"AlienVault OTX pulse {record['record_id']}"
    for absent in ("description", "labels", "x_edgeguard_industries", "x_edgeguard_description_length"):
        assert absent not in report, absent
    assert [r["source_name"] for r in report["external_references"]] == ["alienvault_otx"]
    assert report["object_marking_refs"] == [marking.id]
    assert report["object_refs"] and report["x_edgeguard_object_ref_counts"][rl.REPORTS_MALWARE] == 1
    assert report["x_edgeguard_indicator_count"] == graph.props["indicator_count"]
    _declared(report)


def test_t9_10_a_restricted_advisory_has_no_pair_list_and_no_csaf_reference():
    graph = _graph(ICS_FIXTURE)
    graph.props = {**graph.props, "tlp": "amber"}
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert report["name"] == "CISA ICS advisory ICSA-26-281-02"
    assert "x_edgeguard_advises_on_cve" not in report and "x_edgeguard_vendors" not in report
    assert [r["source_name"] for r in report["external_references"]] == ["cisa_ics"]
    assert report["object_marking_refs"] == [stix2.TLP_AMBER.id]
    assert len(report["object_refs"]) == 7, "six CVEs and the Energy sector stay referenced"


def test_t9_10_a_missing_tlp_is_marked_amber_even_with_a_white_default(monkeypatch):
    import config

    monkeypatch.setattr(config, "EDGEGUARD_DEFAULT_TLP", "white", raising=False)
    graph = _graph(OTX_FIXTURE)
    graph.props = _marked({k: v for k, v in graph.props.items() if k != "tlp"})
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(graph.props["record_ref"])
    _strict(bundle)
    report = _report_of(bundle)
    assert report["object_marking_refs"] == [stix2.TLP_AMBER.id]
    assert MARKER not in json.dumps(bundle)
    # the same node through the generic marking would be white: the report builder never uses it
    assert stix_exporter._marking_ref_for({}) == stix2.TLP_WHITE.id


@pytest.mark.parametrize(
    ("tlp", "marking"), [("white", stix2.TLP_WHITE), ("amber", stix2.TLP_AMBER), ("red", stix2.TLP_RED)]
)
def test_t9_10_the_report_traces_to_its_misp_events_and_records_its_marking(tlp, marking):
    """PR9-4 item 4: ``_attach_misp_provenance`` runs on the report SDO with the view, so in both TLP states the SDO
    names the MISP events the record came from (``misp_event_ids`` is an API field of both); the marking is recorded
    in ``_marking_by_id``, the map any relationship to the report would take its marking from."""
    graph = _graph(OTX_FIXTURE, tlp=tlp)
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert graph.props["misp_event_ids"], "the stored node names its MISP event"
    assert report["x_edgeguard_misp_event_ids"] == [str(e) for e in graph.props["misp_event_ids"]]
    assert exporter._marking_by_id[report["id"]] == marking.id == report["object_marking_refs"][0]


def test_t9_10_the_misp_report_page_is_a_reference_only_with_the_public_base(monkeypatch):
    graph = _graph(ICS_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    without = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert all(r["source_name"] != "misp" for r in without["external_references"])
    monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", "https://misp.example.test/")
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert report["external_references"][1] == {
        "source_name": "misp",
        "description": "MISP Event Report",
        "url": f"https://misp.example.test/eventReports/view/{graph.props['uuid']}",
    }


def test_t9_10_external_references_are_bounded_and_the_cut_is_logged(caplog):
    graph = _graph(OTX_FIXTURE)
    graph.props = {**graph.props, "reference_urls": [f"https://example.test/{i}" for i in range(20)]}
    exporter, _ = _exporter(_report_answer(graph))
    with caplog.at_level(logging.INFO, logger="stix_exporter"):
        report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert len(report["external_references"]) == stix_exporter._MAX_EXTERNAL_REFERENCES
    assert report["external_references"][-1]["url"] == "https://example.test/18"
    assert any("1 external reference(s) beyond 20 left out" in r.getMessage() for r in caplog.records)


# --------------------------------------------------------------------------- T9-11: ids


@pytest.mark.parametrize(
    ("label", "record_ref"),
    [(TR, "alienvault_otx:69772b44fe2e1c30ec984e32"), (VA, "cisa_ics:ICSA-26-281-02")],
)
def test_t9_11_the_report_id_is_the_node_uuid(label, record_ref):
    stix_id = stix_exporter._report_stix_id(record_ref)
    assert stix_id == "report--" + rr.report_uuid(record_ref, label)
    assert stix_id == "report--" + compute_node_uuid(label, {"record_ref": record_ref})


def test_t9_11_the_sdo_keeps_the_deterministic_id_and_logs_a_differing_node_uuid(caplog):
    graph = _graph(ICS_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    assert _report_of(exporter.export_report(graph.props["record_ref"]))["id"] == f"report--{graph.props['uuid']}"
    graph.props = {**graph.props, "uuid": "00000000-0000-4000-8000-000000000000"}
    exporter, _ = _exporter(_report_answer(graph))
    with caplog.at_level(logging.ERROR, logger="stix_exporter"):
        report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert report["id"] == stix_exporter._report_stix_id(graph.props["record_ref"])
    assert any("node uuid differs from its STIX id" in r.getMessage() for r in caplog.records)


_TARGET_PROPS = {
    "Indicator": {"indicator_type": "domain", "value": "api.notely.fun"},
    "Malware": {"name": "stanley"},
    "ThreatActor": {"name": "stanley"},
    "Technique": {"mitre_id": "T1685", "name": "Disable or Modify Tools"},
    "CVE": {"cve_id": "CVE-2025-14847"},
    "Sector": {"name": "finance"},
}


@pytest.mark.parametrize("label", sorted(_TARGET_PROPS))
def test_t9_11_the_id_in_object_refs_is_the_targets_sdo_id(label):
    exporter = StixExporter.__new__(StixExporter)
    exporter._aggregate_cache = {}
    exporter._marking_by_id = {}
    exporter.client = None
    props = {**_TARGET_PROPS[label], "edgeguard_managed": True}
    link = next(link for link in stix_exporter._REPORT_LINKS if link.target_label == label)
    item = {p: props[p] for p in link.key_props}
    assert stix_exporter._stix_ref_for(label, item) == exporter._node_to_sdo(label, props)["id"]
    assert stix_exporter._stix_ref_for(label, item).split("--")[0] == link.stix_type


def test_t9_11_the_builders_keep_their_fallbacks():
    assert stix_exporter._stix_ref_for("Technique", {"external_id": "T1059"}) == stix_exporter._deterministic_id(
        "attack-pattern", "T1059"
    )
    assert stix_exporter._stix_ref_for("Technique", {"name": "x"}) == stix_exporter._deterministic_id(
        "attack-pattern", "x"
    )
    assert stix_exporter._stix_ref_for("Vulnerability", {"name": "CVE-1"}) == stix_exporter._deterministic_id(
        "vulnerability", "CVE-1"
    )
    assert stix_exporter._stix_ref_for("Sector", {"sector": "energy"}) == stix_exporter._deterministic_id(
        "identity", "energy"
    )
    with pytest.raises(ValueError):
        stix_exporter._stix_ref_for("Tactic", {"mitre_id": "TA0001"})


# --------------------------------------------------------------------------- T9-12: object_refs


def _indicators(n: int, prefix: str, match_type: str) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    return [
        (
            {"indicator_type": "domain", "value": f"{prefix}{i:05d}.example", "edgeguard_managed": True},
            {"match_type": match_type, "edgeguard_managed": True},
        )
        for i in range(n)
    ]


def test_t9_12_the_records_own_list_is_kept_ahead_of_the_join_members():
    """2,000 listed (``source_report``) and 1,000 join (``otx_pulse_attribute``) indicator links whose join members
    sort first by key: all 2,000 listed ones are referenced, the flag is set and the count is 3,000."""
    graph = _graph(OTX_FIXTURE)
    graph.links[rl.REPORTS_INDICATOR] = _indicators(2000, "z", rl.MATCH_TYPE) + _indicators(
        1000, "a", rl.BEYOND_LIST_MATCH_TYPE
    )
    row = _refs_row(graph)
    refs = stix_exporter._report_refs(TR, row)
    listed = {stix_exporter._stix_ref_for("Indicator", t) for t, _ in graph.links[rl.REPORTS_INDICATOR][:2000]}
    joined = {stix_exporter._stix_ref_for("Indicator", t) for t, _ in graph.links[rl.REPORTS_INDICATOR][2000:]}
    assert listed <= set(refs.ids) and not joined & set(refs.ids)
    assert refs.truncated and refs.counts[rl.REPORTS_INDICATOR] == 3000
    assert list(refs.ids) == sorted(refs.ids), "sorted by id"
    # the statements read the listed links first, by (indicator_type, value), in Query A and Query B alike
    order = "ORDER BY listed_rank, t.indicator_type, t.value, t.uuid"
    assert stix_exporter._REPORT_REFS_STATEMENT.count(order) == 1
    assert stix_exporter._REPORT_TARGETS_STATEMENTS[(TR, 2)].count(order) == 1
    # the record's own list is read from EdgeGuard's own edges only (a partner's 'source_report' edge does not rank its
    # target among them), in both statements
    owned_rank = (
        "min(CASE WHEN (e.edgeguard_managed = true OR e.edgeguard_enriched = true) "
        "AND e.match_type = $listed_match_type THEN 0 ELSE 1 END) AS listed_rank"
    )
    assert stix_exporter._REPORT_REFS_STATEMENT.count(owned_rank) == 1
    assert stix_exporter._REPORT_TARGETS_STATEMENTS[(TR, 2)].count(owned_rank) == 1


def test_t9_12_a_type_within_its_cap_is_not_flagged():
    graph = _graph(OTX_FIXTURE)
    graph.links[rl.REPORTS_INDICATOR] = _indicators(2000, "z", rl.MATCH_TYPE)
    refs = stix_exporter._report_refs(TR, _refs_row(graph))
    assert not refs.truncated and refs.counts[rl.REPORTS_INDICATOR] == 2000


def test_t9_12_caps_are_constants_at_least_the_export_maximum():
    caps = {link.relationship: link.cap for link in stix_exporter._REPORT_LINKS}
    assert caps == {
        rl.REPORTS_MALWARE: 500,
        rl.REPORTS_ACTOR: 500,
        rl.REPORTS_INDICATOR: 2000,
        rl.REPORTS_CVE: 1000,
        rl.REPORTS_TECHNIQUE: 500,
        rl.STATES_TARGETED_SECTOR: 500,
        rl.ADVISES_ON_CVE: 1000,
        rl.STATES_DEPLOYMENT_SECTOR: 500,
    }
    assert all(cap >= stix_exporter._MAX_LIMIT for cap in caps.values())
    source = Path(stix_exporter.__file__).read_text("utf-8")
    table = source.split("_REPORT_LINKS: Tuple[_ReportLink, ...] = (", 1)[1].split("\n)\n", 1)[0]
    assert "environ" not in table and "getenv" not in table
    for link in stix_exporter._REPORT_LINKS:
        assert f"LIMIT {link.cap + 1} RETURN" in stix_exporter._REPORT_REFS_STATEMENT


@pytest.mark.parametrize("limit", [1, 2, 3, 500])
def test_t9_12_included_sdos_are_among_object_refs_at_every_limit(limit):
    graph = _graph(OTX_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(graph.props["record_ref"], limit=limit)
    _strict(bundle)
    report = _report_of(bundle)
    included = [
        o for o in bundle["objects"] if o["type"] not in ("report", "marking-definition", "extension-definition")
    ]
    included = [o for o in included if o["id"] != stix_exporter.EDGEGUARD_IDENTITY_ID]
    assert {o["id"] for o in included} <= set(report["object_refs"])
    per_type: Dict[str, int] = {}
    for o in included:
        per_type[o["type"]] = per_type.get(o["type"], 0) + 1
    assert max(per_type.values()) <= limit


def test_t9_12_an_included_object_not_among_object_refs_is_dropped_and_logged(caplog):
    graph = _graph(OTX_FIXTURE)
    base = _report_answer(graph)

    def answer(cypher, params):
        rows = base(cypher, params)
        if "_nodes" in cypher:
            rows[0][f"{rl.REPORTS_MALWARE}_nodes"].append({"name": "not-referenced", "edgeguard_managed": True})
        return rows

    exporter, _ = _exporter(answer)
    with caplog.at_level(logging.ERROR, logger="stix_exporter"):
        bundle = exporter.export_report(graph.props["record_ref"])
    assert stix_exporter._stix_ref_for("Malware", {"name": "not-referenced"}) not in {
        o["id"] for o in bundle["objects"]
    }
    assert any("1 included object(s) not among its object_refs left out" in r.getMessage() for r in caplog.records)


def test_t9_12_every_statement_reads_edgeguard_targets_only_and_no_tactic_or_x_type():
    for statement in (
        stix_exporter._REPORT_REFS_STATEMENT,
        stix_exporter._CVE_ADVISORY_REFS_STATEMENT,
        *stix_exporter._REPORT_TARGETS_STATEMENTS.values(),
    ):
        subqueries = re.findall(r"(?:COLLECT|COUNT) \{ MATCH \(r\)-\[[^\]]*\]->\(t:\w+\) WHERE ([^}]*)", statement)
        assert subqueries, statement[:200]
        # 2026-12-24 (S5): EdgeGuard's targets, and the open ones (``link_tlp.node_served``)
        assert all(s.startswith(link_tlp.node_served("t")) for s in subqueries)
        assert "Tactic" not in statement
    assert not any(link.stix_type.startswith("x-") for link in stix_exporter._REPORT_LINKS)


def test_t9_12_cited_ids_and_pair_facts_are_read_from_edgeguard_s_own_edges_only():
    """Query A collects a technique link's ``cited_ids`` and an open advisory's pair facts from EdgeGuard's own edges
    only: a partner's edge of the type names its target but adds nothing to ``x_edgeguard_cited_ids`` or
    ``x_edgeguard_advises_on_cve`` (as REST and GraphQL, ``report_queries.EDGE_OWNED``)."""
    owned = "(e.edgeguard_managed = true OR e.edgeguard_enriched = true)"
    statement = stix_exporter._REPORT_REFS_STATEMENT
    assert statement.count(f"collect(CASE WHEN {owned} THEN e.cited_ids END) AS cited") == 1
    assert statement.count(f"collect(CASE WHEN r.tlp IN $open AND {owned} THEN e {{") == 1
    assert "collect(e." not in statement and stix_exporter._REPORT_EDGE_OWNED == owned
    assert stix_exporter._CVE_ADVISORY_REFS_STATEMENT.count(f"AND {owned} THEN e {{") == 1


def test_t9_12_cited_ids_and_pair_facts_come_from_the_kept_links_only():
    graph = _graph(OTX_FIXTURE)
    techniques = [
        ({"mitre_id": f"T{1000 + i:04d}", "edgeguard_managed": True}, {"cited_ids": None, "edgeguard_managed": True})
        for i in range(500)
    ]
    techniques.append(({"mitre_id": "T9999", "edgeguard_managed": True}, {"cited_ids": ["T0001"]}))
    graph.links[rl.REPORTS_TECHNIQUE] = techniques
    refs = stix_exporter._report_refs(TR, _refs_row(graph))
    assert refs.truncated and "T0001" not in refs.cited_ids
    advisory = _graph(ICS_FIXTURE)
    cves = [
        (
            {"cve_id": f"CVE-2026-{i:05d}", "edgeguard_managed": True},
            {"edgeguard_managed": True, "summary_truncated": False},
        )
        for i in range(1000)
    ]
    cves.append(({"cve_id": "CVE-2026-99999", "edgeguard_managed": True}, {"edgeguard_managed": True}))
    advisory.links[rl.ADVISES_ON_CVE] = cves
    refs = stix_exporter._report_refs(VA, _refs_row(advisory))
    assert refs.truncated and len(refs.advises_on_cve) == 1000
    assert "CVE-2026-99999" not in {p["cve_id"] for p in refs.advises_on_cve}


# --------------------------------------------------------------------------- T9-13: one SDO per report version


def _report_json(bundle: Dict[str, Any]) -> str:
    return json.dumps(_report_of(bundle), sort_keys=True, separators=(",", ":"))


@pytest.mark.parametrize("fixture", [OTX_FIXTURE, ICS_FIXTURE])
def test_t9_13_the_report_sdo_is_the_same_at_every_limit_and_depth(fixture):
    graph = _graph(fixture)
    outputs = set()
    for depth in (1, 2):
        for limit in (1, 500):
            exporter, _ = _exporter(_report_answer(graph))
            bundle = exporter.export_report(graph.props["record_ref"], depth=depth, limit=limit)
            _strict(bundle)
            outputs.add(_report_json(bundle))
    assert len(outputs) == 1


def test_t9_13_depth_1_includes_the_depth_1_types_only():
    graph = _graph(OTX_FIXTURE)
    exporter, session = _exporter(_report_answer(graph))
    bundle = exporter.export_report(graph.props["record_ref"], depth=1)
    types = {o["type"] for o in bundle["objects"]} - {
        "report",
        "marking-definition",
        "extension-definition",
        "identity",
    }
    assert types == {"malware", "intrusion-set"}
    targets = [c for c, _ in session.calls if "_nodes" in c]
    assert len(targets) == 1 and "REPORTS_INDICATOR_nodes" not in targets[0]


def _cve_export_answer(cve_id: str, advisories: List[_Graph]):
    reports = _report_answer(*advisories)
    seed = {"cve_id": cve_id, "edgeguard_managed": True, "first_imported_at": FIRST_IMPORTED, "tlp": "white"}

    def answer(cypher, params):
        if "MATCH (v)" in cypher and "twins" in cypher:
            return [{"seed": seed, "indicators": [], "threats": [], "sectors": []}]
        return reports(cypher, params)

    return answer


def test_t9_13_the_advisory_in_a_cve_bundle_is_its_own_export_and_read_in_one_statement():
    first = _graph(ICS_FIXTURE)
    cve_id = sorted(_cve_ids(first))[0]
    second = _graph(ICS_FIXTURE, record_ref="cisa_ics:ICSA-26-281-99", record_id="ICSA-26-281-99")
    second.props["uuid"] = rr.report_uuid(second.props["record_ref"], VA)
    third = _graph(ICS_FIXTURE, record_ref="cisa_ics:ICSA-26-281-98", record_id="ICSA-26-281-98", tlp="amber")
    third.props["uuid"] = rr.report_uuid(third.props["record_ref"], VA)
    exporter, session = _exporter(_cve_export_answer(cve_id, [first, second, third]))
    bundle = exporter.export_cve(cve_id, depth=2, limit=100)
    _strict(bundle)
    advisories = {o["id"]: o for o in bundle["objects"] if o["type"] == "report"}
    assert len(advisories) == 3
    assert sum(1 for c, _ in session.calls if c == stix_exporter._CVE_ADVISORY_REFS_STATEMENT) == 1
    for graph in (first, second, third):
        own_exporter, _ = _exporter(_report_answer(graph))
        own = _report_of(own_exporter.export_report(graph.props["record_ref"]))
        assert json.dumps(advisories[own["id"]], sort_keys=True) == json.dumps(own, sort_keys=True)
    # capped at limit, by record_ref
    exporter, _ = _exporter(_cve_export_answer(cve_id, [first, second, third]))
    capped = exporter.export_cve(cve_id, depth=2, limit=1)
    names = [o["name"] for o in capped["objects"] if o["type"] == "report"]
    assert names == [first.props["title"]], "cisa_ics:ICSA-26-281-02 sorts first"
    # depth 1: no advisory
    exporter, session = _exporter(_cve_export_answer(cve_id, [first]))
    assert not [o for o in exporter.export_cve(cve_id, depth=1)["objects"] if o["type"] == "report"]
    assert not any(c == stix_exporter._CVE_ADVISORY_REFS_STATEMENT for c, _ in session.calls)


def test_t9_13_add_keeps_one_object_per_id():
    graph = _graph(ICS_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    sdo = exporter._report_sdo(VA, graph.props, stix_exporter._report_refs(VA, _refs_row(graph)))
    objects: Dict[str, Dict[str, Any]] = {}
    exporter._add(objects, sdo)
    exporter._add(objects, copy.deepcopy(sdo))
    assert list(objects) == [sdo["id"]]


# --------------------------------------------------------------------------- T9-14: unlinked and unknown reports


def test_t9_14_an_unlinked_report_gives_the_empty_bundle_and_says_so(caplog):
    graph = _graph(OTX_FIXTURE)
    graph.links = {}
    exporter, session = _exporter(_report_answer(graph))
    with caplog.at_level(logging.INFO, logger="stix_exporter"):
        result = exporter.report_export(graph.props["record_ref"])
    assert result.unlinked is True
    assert result.bundle == exporter._empty_bundle()
    _strict(result.bundle)
    message = f"[stix-export] report {graph.props['record_ref']}: no linked exported object; not exported"
    assert [r.getMessage() for r in caplog.records if "not exported" in r.getMessage()] == [message]
    assert not any("_nodes" in c for c, _ in session.calls), "no target read for an unlinked report"


@pytest.mark.parametrize("identifier", ["alienvault_otx:000000000000000000000000", "x" * 400])
def test_t9_14_an_unknown_identifier_gives_the_empty_bundle_without_the_flag(identifier):
    exporter, _ = _exporter(_report_answer(_graph(OTX_FIXTURE), unknown=True))
    result = exporter.report_export(identifier)
    assert result.unlinked is False and result.bundle == exporter._empty_bundle()


def test_t9_14_stix2_refuses_a_report_without_object_refs():
    with pytest.raises(stix2.exceptions.MissingPropertiesError):
        stix2.Report(name="x", report_types=["threat-report"], published="2026-01-01T00:00:00Z", object_refs=[])


def test_t9_14_the_identifier_takes_a_uuid_and_report_uuid_forms():
    graph = _graph(ICS_FIXTURE)
    expected = None
    for identifier in (graph.props["record_ref"], graph.props["uuid"], f"report--{graph.props['uuid'].upper()}"):
        exporter, session = _exporter(_report_answer(graph))
        report = _report_of(exporter.export_report(identifier))
        expected = expected or report
        assert report == expected
        params = session.calls[0][1]
        assert (params["record_ref"], params["uuid"]) in (
            (graph.props["record_ref"], None),
            (None, graph.props["uuid"]),
        ), "the identifier is bound, never interpolated"


# --------------------------------------------------------------------------- T9-15: published and modified


def test_t9_15_published_falls_back_to_last_modified_then_created_with_the_flag():
    graph = _graph(ICS_FIXTURE)
    graph.props = {k: v for k, v in graph.props.items() if k != "published"}
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert report["published"] == "2026-10-08T06:00:00Z"
    assert report["x_edgeguard_published_estimated"] is True
    graph.props = {k: v for k, v in graph.props.items() if k != "last_modified"}
    exporter, _ = _exporter(_report_answer(graph))
    bundle = exporter.export_report(graph.props["record_ref"])
    _strict(bundle)
    report = _report_of(bundle)
    assert report["published"] == "2026-11-01T08:00:00Z" and report["created"] == "2026-11-01T08:00:00.000Z"
    assert report["x_edgeguard_published_estimated"] is True


def test_t9_15_modified_is_the_latest_of_created_last_updated_and_links_updated_at():
    graph = _graph(ICS_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert (report["created"], report["modified"]) == ("2026-11-01T08:00:00.000Z", "2026-11-27T08:00:00.000Z")
    later = datetime(2026, 11, 28, 9, 30, tzinfo=timezone.utc)
    graph.props = {**graph.props, "links_updated_at": later}
    exporter, _ = _exporter(_report_answer(graph))
    assert _report_of(exporter.export_report(graph.props["record_ref"]))["modified"] == "2026-11-28T09:30:00.000Z"
    graph.props = {**graph.props, "links_updated_at": None, "last_updated": LAST_UPDATED}
    exporter, _ = _exporter(_report_answer(graph))
    assert _report_of(exporter.export_report(graph.props["record_ref"]))["modified"] == "2026-11-20T08:00:00.000Z"
    assert stix_exporter._report_created_modified({}) == {
        "created": stix_exporter._PROVENANCE_OBJECTS_CREATED,
        "modified": stix_exporter._PROVENANCE_OBJECTS_CREATED,
    }, "no time from the clock"


# --------------------------------------------------------------------------- T9-16: no relationship objects


def test_t9_16_a_report_bundle_holds_no_relationship_object(caplog):
    graph = _graph(OTX_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    with caplog.at_level(logging.WARNING, logger="stix_exporter"):
        bundle = exporter.export_report(graph.props["record_ref"])
    assert not [o for o in bundle["objects"] if o["type"] == "relationship"]
    assert not [r for r in caplog.records if "related-to" in r.getMessage()]
    assert not {edge for edge, _s, _t in stix_exporter._SRO_BY_EDGE} & set(rl.REPORT_LINK_TYPES)


@pytest.mark.parametrize("label", [TR, VA, "threatreport", "VULNERABILITYADVISORY"])
def test_t9_16_the_generic_builder_refuses_a_report_before_any_query(label):
    exporter, session = _exporter(lambda c, p: [])
    with pytest.raises(ValueError):
        exporter._node_to_sdo(label, {"record_ref": "cisa_ics:ICSA-26-281-02"})
    assert session.calls == []
    assert StixExporter._aggregate_cache_key(TR, {"record_ref": "x"}) is None
    assert StixExporter._aggregate_cache_key(VA, {"record_ref": "x"}) is None


# --------------------------------------------------------------------------- T9-17: extension definition 1.8.0


def test_t9_17_extension_definition_1_8_0_declares_every_report_and_node_fact_property():
    definition = stix_exporter._extension_definition()
    assert definition["version"] == "1.8.0"
    assert definition["modified"] > "2026-10-16T18:00:00.000Z"
    declared = set(definition["extension_properties"])
    assert len(declared) == len(definition["extension_properties"]), "each property once"
    assert set(stix_exporter._REPORT_EXTENSION_FIELDS) <= declared
    for name in (
        "x_edgeguard_published_estimated",
        "x_edgeguard_object_refs_truncated",
        "x_edgeguard_object_ref_counts",
        "x_edgeguard_advises_on_cve",
        "x_edgeguard_revision",
        "x_edgeguard_last_modified",
        "x_edgeguard_cited_ids",
        "x_edgeguard_description_length",
        "x_edgeguard_description_truncated",
        "x_edgeguard_platforms",
        "x_edgeguard_attack_domains",
        "x_edgeguard_attack_url",
        "x_edgeguard_revoked_ids",
        "x_edgeguard_file_md5",
        "x_edgeguard_file_sha1",
        "x_edgeguard_file_size",
        "x_edgeguard_nvd_vuln_status",
        "x_edgeguard_exploit_urls",
        "x_edgeguard_cwe_names",
        "x_edgeguard_cvss_scored_by",
        "x_edgeguard_cisa_short_description",
    ):
        assert name in declared, name


# --------------------------------------------------------------------------- PR9-9: node facts in STIX


def _bare_exporter() -> StixExporter:
    exporter, _ = _exporter(lambda c, p: [])
    return exporter


_ATTACK_FACTS = {
    "description_truncated": True,
    "description_length": 812,
    "platforms": ["Linux", "Windows"],
    "attack_domains": ["enterprise-attack"],
    "attack_url": "https://attack.mitre.org/software/S0154",
    "revoked_ids": ["S0001"],
}


@pytest.mark.parametrize(
    ("label", "props", "expected"),
    [
        ("Malware", {"name": "cobalt strike"}, set(_ATTACK_FACTS)),
        ("ThreatActor", {"name": "apt29"}, set(_ATTACK_FACTS) - {"platforms"}),
        ("Technique", {"mitre_id": "T1685", "name": "x"}, set(_ATTACK_FACTS) - {"attack_domains"}),
        ("Tool", {"name": "mimikatz", "mitre_id": "S0002"}, set(_ATTACK_FACTS)),
        (
            "Tactic",
            {"mitre_id": "TA0005", "name": "defense evasion"},
            {"description_truncated", "description_length", "attack_url"},
        ),
    ],
)
def test_pr9_9_attack_and_description_facts_are_extension_properties(label, props, expected):
    sdo = _bare_exporter()._node_to_sdo(label, {**props, **_ATTACK_FACTS, "edgeguard_managed": True})
    assert {k[len("x_edgeguard_") :] for k in sdo if k[len("x_edgeguard_") :] in _ATTACK_FACTS} == expected
    assert sdo.get("x_edgeguard_attack_url") == _ATTACK_FACTS["attack_url"]
    _declared(sdo)


def test_pr9_9_indicator_file_facts_and_cve_source_facts_are_extension_properties():
    exporter = _bare_exporter()
    indicator = exporter._node_to_sdo(
        "Indicator",
        {"indicator_type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "file_md5": "d41d8cd98f00b204e9800998ecf8427e",
         "file_sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "file_size": 0},
    )  # fmt: skip
    assert indicator["x_edgeguard_file_md5"] == "d41d8cd98f00b204e9800998ecf8427e"
    assert indicator["x_edgeguard_file_size"] == 0
    cve = exporter._node_to_sdo(
        "CVE",
        {
            "cve_id": "CVE-2021-44228",
            "nvd_vuln_status": "Analyzed",
            "exploit_urls": ["https://example.test/exploit"],
            "exploit_urls_truncated": False,
            "cwe_names": ["CWE-502 Deserialization of Untrusted Data"],
            "cvss_scored_by": "nvd@nist.gov",
            "cisa_short_description": "Apache Log4j2 contains a deserialization vulnerability.",
            "description_truncated": False,
            "description_length": 220,
        },
    )
    assert cve["x_edgeguard_nvd_vuln_status"] == "Analyzed"
    assert cve["x_edgeguard_cwe_names"] == ["CWE-502 Deserialization of Untrusted Data"]
    assert cve["x_edgeguard_exploit_urls_truncated"] is False
    assert cve["x_edgeguard_description_length"] == 220
    for sdo in (indicator, cve):
        _declared(sdo)
    bundle = exporter._bundle([indicator, cve])
    _strict(bundle)


def test_pr9_9_a_node_without_the_facts_gets_none_of_them():
    sdo = _bare_exporter()._node_to_sdo("Malware", {"name": "x", "platforms": [], "attack_url": ""})
    assert not {k for k in sdo if k.startswith("x_edgeguard_") and k[len("x_edgeguard_") :] in _ATTACK_FACTS}


def test_attack_pages_take_attack_s_own_form_without_a_trailing_slash():
    tool = _bare_exporter()._node_to_sdo("Tool", {"name": "mimikatz", "mitre_id": "S0002"})
    assert tool["external_references"][0]["url"] == "https://attack.mitre.org/software/S0002"
    assert stix_exporter._record_url("mitre_attck", "T1566.001") == "https://attack.mitre.org/techniques/T1566/001"
    assert stix_exporter._record_url("mitre_attck", "not-an-id") is None


# --------------------------------------------------------------------------- T9-14 / T9-18: the route


class _ConnectedClient(_Client):
    def is_connected(self) -> bool:
        return True


def _route(monkeypatch, answer):
    from fastapi.testclient import TestClient

    import query_api

    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(query_api, "neo4j_client", _ConnectedClient(_Session(answer)))
    return TestClient(query_api.app)


def test_t9_14_the_route_flags_an_unlinked_report_and_only_that(monkeypatch):
    linked = _graph(OTX_FIXTURE)
    unlinked = _graph(ICS_FIXTURE)
    unlinked.links = {}
    client = _route(monkeypatch, _report_answer(linked, unlinked))
    resp = client.get(f"/stix/export/report/{unlinked.props['record_ref']}")
    assert resp.status_code == 200 and resp.headers["X-EdgeGuard-Report-Unlinked"] == "true"
    assert resp.headers["content-type"].startswith("application/stix+json")
    assert resp.json() == StixExporter(None)._empty_bundle()
    resp = client.get(f"/stix/export/report/{linked.props['record_ref']}?depth=1&limit=1")
    assert resp.status_code == 200 and "X-EdgeGuard-Report-Unlinked" not in resp.headers
    _strict(resp.json())
    assert _report_of(resp.json())["id"] == f"report--{linked.props['uuid']}"
    resp = client.get("/stix/export/report/report--00000000-0000-4000-8000-000000000000")
    assert resp.status_code == 200 and "X-EdgeGuard-Report-Unlinked" not in resp.headers
    assert resp.json() == StixExporter(None)._empty_bundle()


def test_t9_18_the_route_dispatches_report_with_the_uuid_forms(monkeypatch):
    graph = _graph(ICS_FIXTURE)
    client = _route(monkeypatch, _report_answer(graph))
    ids = set()
    for identifier in (graph.props["record_ref"], graph.props["uuid"], f"report--{graph.props['uuid']}"):
        resp = client.get(f"/stix/export/report/{identifier}")
        assert resp.status_code == 200
        ids.add(_report_of(resp.json())["id"])
    assert ids == {f"report--{graph.props['uuid']}"}


@pytest.mark.parametrize(("given", "bound"), [(0, 1), (10_000, 500), ("x", 100)])
def test_t9_12_the_exporter_clamps_limit_itself(given, bound):
    graph = _graph(OTX_FIXTURE)
    exporter, session = _exporter(_report_answer(graph))
    exporter.export_report(graph.props["record_ref"], limit=given)
    (params,) = [p for c, p in session.calls if "_nodes" in c]
    assert params["limit"] == bound


def test_t9_10_pair_facts_of_a_restricted_advisory_never_leave_even_when_read():
    """Defence in depth behind the statement's open gate: ``_report_sdo`` emits ``x_edgeguard_advises_on_cve`` only
    for an open advisory, whatever refs it is given."""
    graph = _graph(ICS_FIXTURE)
    graph.props = {**graph.props, "tlp": "amber"}
    row = _refs_row(_graph(ICS_FIXTURE))  # read as if open: every link carries its pair facts
    refs = stix_exporter._report_refs(VA, row)
    assert refs.advises_on_cve, "premise: the refs hold pair facts"
    exporter, _ = _exporter(lambda c, p: [])
    sdo = exporter._report_sdo(VA, graph.props, refs)
    assert sdo is not None and "x_edgeguard_advises_on_cve" not in sdo
    assert sdo["object_marking_refs"] == [stix2.TLP_AMBER.id]


@pytest.mark.parametrize(
    ("label", "key_props"),
    [
        ("Indicator", {"indicator_type": "ipv4|x", "value": "y"}),
        ("Indicator", {"indicator_type": "ipv4", "value": "x|y"}),
        ("Indicator", {"indicator_type": "domain", "value": "api.notely.fun"}),
        ("Malware", {"name": "stanley"}),
        ("ThreatActor", {"name": "stanley"}),
        ("Technique", {"mitre_id": "T1685"}),
        ("CVE", {"cve_id": "CVE-2025-14847"}),
        ("Sector", {"name": "finance"}),
    ],
)
def test_t9_11_a_targets_id_carries_its_node_uuid(label, key_props):
    """The id a report's ``object_refs`` name is ``<type>--<n.uuid>`` of the target (each key field escaped before
    the join, so ``ipv4|x`` / ``y`` and ``ipv4`` / ``x|y`` are two ids)."""
    ref = stix_exporter._stix_ref_for(label, key_props)
    assert ref.split("--", 1)[1] == compute_node_uuid(label, key_props)


# --------------------------------------------------------------------------- review fixes (2026-11-28)


def test_t9_13_a_cve_bundle_reads_its_advisories_in_one_statement_whatever_their_number():
    """PR9-4 item 7 (no N+1): ``export_cve`` at depth 2 runs the same statements for one advisory as for three (the
    SOURCED_FROM prefetches of the included nodes aside), the advisories' object_refs all from the one advisory
    statement: no per-advisory Query A and no Query B."""
    first = _graph(ICS_FIXTURE)
    cve_id = sorted(_cve_ids(first))[0]
    second = _graph(ICS_FIXTURE, record_ref="cisa_ics:ICSA-26-281-99", record_id="ICSA-26-281-99")
    second.props["uuid"] = rr.report_uuid(second.props["record_ref"], VA)
    third = _graph(ICS_FIXTURE, record_ref="cisa_ics:ICSA-26-281-98", record_id="ICSA-26-281-98")
    third.props["uuid"] = rr.report_uuid(third.props["record_ref"], VA)

    def statements(advisories: List[_Graph]) -> List[str]:
        exporter, session = _exporter(_cve_export_answer(cve_id, advisories))
        bundle = exporter.export_cve(cve_id, depth=2, limit=100)
        assert len([o for o in bundle["objects"] if o["type"] == "report"]) == len(advisories)
        return [c for c, _ in session.calls if "SOURCED_FROM" not in c]

    one, three = statements([first]), statements([first, second, third])
    assert one == three, "the statements grow with the number of advisories"
    assert three.count(stix_exporter._CVE_ADVISORY_REFS_STATEMENT) == 1
    assert stix_exporter._REPORT_REFS_STATEMENT not in three and not [c for c in three if "_nodes" in c]


def test_t9_11_the_ids_object_refs_name_are_the_targets_sdo_ids_with_escaped_fields():
    """T9-11 through the code under test: the ids ``_report_refs`` puts in ``object_refs`` equal the target's SDO id
    and ``<type>--<node uuid>``, for key values the per-field escaping changes (a ``|`` inside a value, which an
    unescaped join of ``indicator_type|value`` would read as another indicator)."""
    exporter = _bare_exporter()
    items = {
        "Indicator": {"indicator_type": "domain", "value": "evil|domain.example"},
        "Malware": {"name": "stanley"},
        "ThreatActor": {"name": "stanley"},
        "Technique": {"mitre_id": "T1685"},
        "CVE": {"cve_id": "CVE-2025-14847"},
        "Sector": {"name": "finance"},
    }
    for label in (TR, VA):
        row: Dict[str, Any] = {}
        for link in stix_exporter._REPORT_LINKS:
            item = dict(items[link.target_label]) if link.label == label else None
            if item is not None and link.relationship == rl.ADVISES_ON_CVE:
                item["pairs"] = []
            row[f"{link.relationship}_refs"] = [item] if item is not None else None
            row[f"{link.relationship}_total"] = 1 if item is not None else None
        ids = set(stix_exporter._report_refs(label, row).ids)
        expected = set()
        for link in stix_exporter._REPORT_LINKS_OF[label]:
            props = {**items[link.target_label], "edgeguard_managed": True}
            if link.target_label == "Technique":
                props["name"] = "Disable or Modify Tools"
            sdo_id = exporter._node_to_sdo(link.target_label, props)["id"]
            assert sdo_id == f"{link.stix_type}--" + compute_node_uuid(link.target_label, items[link.target_label])
            expected.add(sdo_id)
        assert ids == expected, label
    naive = stix_exporter._deterministic_id("indicator", "domain|evil|domain.example")
    assert naive not in ids and f"indicator--{compute_node_uuid('Indicator', items['Indicator'])}" != naive


def test_t9_10_report_times_take_one_form_on_the_sdo():
    """``x_edgeguard_last_modified`` on a report is the ISO-8601 form of every other ``x_edgeguard_*`` time on it
    (``x_edgeguard_first_imported_at``, ``x_edgeguard_last_updated``), not the STIX timestamp form."""
    graph = _graph(OTX_FIXTURE)
    exporter, _ = _exporter(_report_answer(graph))
    report = _report_of(exporter.export_report(graph.props["record_ref"]))
    assert report["x_edgeguard_last_modified"] == stix_exporter._iso_str(graph.props["last_modified"])
    assert report["x_edgeguard_last_modified"].endswith("+00:00")
    assert report["x_edgeguard_first_imported_at"] == "2026-11-01T08:00:00+00:00"


def test_t9_10_the_misp_reference_follows_the_setting_and_moves_neither_id_nor_modified(monkeypatch):
    """The MISP Event Report reference comes from the deployment's EDGEGUARD_MISP_PUBLIC_URL, not the graph: setting
    or changing it changes the SDO's references while its id and ``modified`` stay (documented in QUICKSTART §4)."""
    graph = _graph(OTX_FIXTURE)
    versions = []
    for base in (None, "https://misp.example.test", "https://other.example.test"):
        if base is None:
            monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
        else:
            monkeypatch.setenv("EDGEGUARD_MISP_PUBLIC_URL", base)
        exporter, _ = _exporter(_report_answer(graph))
        report = _report_of(exporter.export_report(graph.props["record_ref"]))
        misp = [r["url"] for r in report["external_references"] if r["source_name"] == "misp"]
        assert misp == ([] if base is None else [f"{base}/eventReports/view/{graph.props['uuid']}"])
        versions.append((report["id"], report["modified"]))
    assert len(set(versions)) == 1
