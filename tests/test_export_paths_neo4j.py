"""Export paths on a real Neo4j (2026-10).

What Cypher decides cannot be shown with a mocked session: the driver type of a ``datetime()``
property, the direction a pattern matches, ``ORDER BY`` with nulls, ``collect()`` order, ``=~``
and the labels a query reads. This module writes a small graph the way the writers shape it and
runs the export paths against it:

* the STIX exports of nodes whose timestamps were written with ``datetime()`` (they answered
  HTTP 500: the driver's ``isoformat()`` prints nine fractional digits, stix2 accepts six), and
  each export path exported twice: byte-identical bundles whose times come from the graph
  (``modified`` never before ``created``, ``valid_until`` after ``valid_from``);
* the Graph Explorer's default view on ``(Indicator)-[:INDICATES]->(Malware)``;
* ``/search/indicator``: related nodes by kind, typed, directed, bounded per kind, and those of
  the indicator returned when one value is stored under two types; (2026-11-28) the reports that list
  the indicator as their own kind, newest first, through the report projection;
* the Wazuh CDB export: newest entries first under the cap, nulls last, ties by key;
* md5 / sha1 / sha256 / sha512 filters on the stored ``hash`` indicators;
* GraphQL ``vulnerabilities`` on ``:CVE`` (the README example) and ``tlp``; (2026-11-28) the GraphQL report lists
  and lookups on the stored report nodes;
* (2026-10-16) the explorer's choice of a CVE twin's description by the source ranking (at an equal
  rank the twin that names a source), the order of ``/zone/{zone}`` (one clock for every label: an
  indicator's latest report, otherwise when the node entered the graph) and the actor summary's
  ``malware_used``;
* ``process_alert``: the nodes an alert leaves, and that they say whether its enrichment was read.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")


def _api_modules():
    """``query_api`` and ``graphql_api``. Without an API key both refuse to import as production,
    and the CI job sets no ``EDGEGUARD_ENV``: imported as ``dev``, the variable restored after."""
    previous = os.environ.get("EDGEGUARD_ENV")
    os.environ["EDGEGUARD_ENV"] = "dev"
    try:
        import graphql_api
        import query_api
    finally:
        if previous is None:
            os.environ.pop("EDGEGUARD_ENV", None)
        else:
            os.environ["EDGEGUARD_ENV"] = previous
    return query_api, graphql_api


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


# The shapes the writers create: (Indicator)-[:INDICATES]->(Malware), (Indicator)-[:EXPLOITS]->(CVE),
# (Indicator)-[:USES_TECHNIQUE]->(Technique), (Indicator)-[:TARGETS]->(Sector),
# (Indicator)-[:PART_OF_CAMPAIGN]->(Campaign), (Alert)-[:INVOLVES]->(Indicator),
# (Indicator)-[:SOURCED_FROM]->(Source), (Malware)-[:ATTRIBUTED_TO]->(ThreatActor),
# (ThreatActor)-[:EMPLOYS_TECHNIQUE]->(Technique)-[:IN_TACTIC]->(Tactic), (ThreatActor)-[:RUNS]->(Campaign);
# timestamps written with datetime(), as merge_node_with_source and the batch writers do.
FIXTURE = f"""
CREATE (src:Source:{LABEL} {{source_id: 'threatfox', edgeguard_managed: true}})
CREATE (i:Indicator:{LABEL} {{indicator_type: 'ipv4', value: '203.0.113.5', uuid: 'u-i', edgeguard_managed: true,
        source: ['threatfox'],
        zone: ['energy'], tlp: 'green', active: true, confidence_score: 0.8, aging_basis: 'first_imported',
        first_imported_at: datetime('2026-10-15T08:00:00.123456789Z'), last_updated: datetime()}})
CREATE (m:Malware:{LABEL} {{name: 'emotet', uuid: 'u-m', edgeguard_managed: true, malware_types: ['trojan'],
        first_imported_at: datetime(), last_updated: datetime()}})
CREATE (a:ThreatActor:{LABEL} {{name: 'apt28', uuid: 'u-a', edgeguard_managed: true, aliases: ['APT28'],
        first_imported_at: datetime(), last_updated: datetime()}})
CREATE (t:Technique:{LABEL} {{mitre_id: 'T1059', name: 'Command and Scripting Interpreter', uuid: 'u-t',
        edgeguard_managed: true, tactic_phases: ['execution'], first_imported_at: datetime(), last_updated: datetime()}})
CREATE (tac:Tactic:{LABEL} {{mitre_id: 'TA0002', name: 'Execution', shortname: 'execution', uuid: 'u-tac',
        edgeguard_managed: true}})
CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2021-44228', uuid: 'u-c', edgeguard_managed: true, zone: ['healthcare'],
        description: 'Log4Shell', cvss_score: 10.0, severity: 'CRITICAL', cvss_version: '3.1', status: ['active'],
        published: '2021-12-10T10:15:09.143', tlp: 'white',
        first_imported_at: datetime('2026-10-14T07:30:00Z'), last_updated: datetime()}})
CREATE (camp:Campaign:{LABEL} {{name: 'apt28 campaign', uuid: 'u-camp', edgeguard_managed: true,
        first_seen: datetime('2023-01-01T00:00:00.987654321Z'), last_seen: datetime(),
        created_at: datetime('2026-10-15T09:00:00Z'), last_updated: datetime()}})
CREATE (sec:Sector:{LABEL} {{name: 'energy', edgeguard_managed: true,
        created_at: datetime('2026-10-15T07:00:00Z'), last_updated: datetime('2026-10-15T10:00:00Z')}})
CREATE (al:Alert:{LABEL} {{alert_id: 'alert-1', edgeguard_managed: true}})
CREATE (i)-[:INDICATES {{sources: ['threatfox'], confidence_score: 0.8, match_type: 'malware_family',
        created_at: datetime('2026-10-15T08:30:00.123456789Z'), updated_at: datetime('2026-10-16T08:30:00Z')}}]->(m)
CREATE (i)-[:EXPLOITS {{sources: ['alienvault_otx'], confidence_score: 0.5,
        imported_at: datetime('2026-10-15T08:40:00Z'), updated_at: datetime('2026-10-15T08:20:00Z')}}]->(c)
CREATE (i)-[:USES_TECHNIQUE {{sources: ['alienvault_otx']}}]->(t)
CREATE (i)-[:TARGETS {{sources: ['threatfox']}}]->(sec)
CREATE (i)-[:PART_OF_CAMPAIGN {{match_type: 'campaign_grouping'}}]->(camp)
CREATE (al)-[:INVOLVES]->(i)
CREATE (i)-[:SOURCED_FROM {{source: 'threatfox', tlp: 'white',
        source_reported_first_at: datetime('2023-01-01T00:00:00.987654321Z'),
        source_reported_last_at: datetime()}}]->(src)
CREATE (m)-[:ATTRIBUTED_TO {{sources: ['threatfox'], confidence_score: 0.6}}]->(a)
CREATE (a)-[:EMPLOYS_TECHNIQUE {{sources: ['mitre_attck'], confidence_score: 0.95}}]->(t)
CREATE (t)-[:IN_TACTIC {{match_type: 'kill_chain_phase'}}]->(tac)
CREATE (a)-[:RUNS {{match_type: 'campaign_grouping'}}]->(camp)
WITH i
UNWIND range(1, 12) AS k
CREATE (x:Technique:{LABEL} {{mitre_id: 'T10' + right('0' + toString(k), 2), uuid: 'u-t' + toString(k),
        edgeguard_managed: true, name: 'technique ' + toString(k)}})
CREATE (i)-[:USES_TECHNIQUE {{sources: ['alienvault_otx']}}]->(x)
"""


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(FIXTURE)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


@pytest.fixture
def rest(client, monkeypatch):
    from fastapi.testclient import TestClient

    query_api, _graphql_api = _api_modules()
    monkeypatch.setattr(query_api, "neo4j_client", client)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    return TestClient(query_api.app)


# ---------------------------------------------------------------------------
# STIX: nodes written with datetime()
# ---------------------------------------------------------------------------

_FRACTION = re.compile(r"\.(\d+)")


def test_stix_exports_of_synced_nodes_parse_strictly(client, rest):
    import stix2

    from stix_exporter import StixExporter

    exporter = StixExporter(client)
    bundles = {
        "indicator": exporter.export_indicator("203.0.113.5"),
        "actor": exporter.export_threat_actor("APT28"),
        "technique": exporter.export_technique("T1059"),
        "cve": exporter.export_cve("CVE-2021-44228"),
    }
    for name, bundle in bundles.items():
        stix2.parse(bundle)  # strict: allow_custom defaults to False
        sdo_types = {o["type"] for o in bundle["objects"]}
        assert {"indicator", "malware", "intrusion-set", "attack-pattern", "vulnerability"} & sdo_types, name
        for obj in bundle["objects"]:
            for key in ("created", "modified", "valid_from"):
                fraction = _FRACTION.search(obj.get(key, ""))
                assert fraction is None or len(fraction.group(1)) <= 6, (name, obj["type"], key, obj[key])
    (indicator,) = [o for o in bundles["indicator"]["objects"] if o["type"] == "indicator"]
    assert indicator["created"] == "2026-10-15T08:00:00.123456Z"
    assert indicator["valid_from"] == "2023-01-01T00:00:00.987654Z"  # min(source_reported_first_at)
    (vulnerability,) = [o for o in bundles["cve"]["objects"] if o["type"] == "vulnerability"]
    assert vulnerability["created"] == "2026-10-14T07:30:00.000Z"
    for path in ("indicator/203.0.113.5", "actor/APT28", "technique/T1059", "cve/CVE-2021-44228"):
        resp = rest.get(f"/stix/export/{path}")
        assert resp.status_code == 200, (path, resp.text)


def _stix_time(value: str):
    from datetime import datetime

    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_stix_exports_are_reproducible_versions_of_the_graph(client):
    """Each export path exported twice gives byte-identical JSON (STIX 2.1 sections 3.2 and 3.6: ``created``
    and ``modified`` identify a version, so they come from the graph, never from the clock), and every
    object holds ``modified >= created`` and ``valid_until > valid_from``. The times are the ones the
    fixture wrote: an edge's ``created_at`` (else ``imported_at``) and the later ``updated_at``, a campaign's
    and a sector's ``created_at``, an indicator's retirement by the aging rule."""
    import json
    from datetime import datetime, timedelta, timezone

    from stix_exporter import StixExporter

    exporter = StixExporter(client)
    paths = {
        "indicator": (exporter.export_indicator, "203.0.113.5"),
        "actor": (exporter.export_threat_actor, "APT28"),
        "technique": (exporter.export_technique, "T1059"),
        "cve": (exporter.export_cve, "CVE-2021-44228"),
    }
    bundles = {}
    for name, (export, key) in paths.items():
        first, second = export(key), export(key)
        assert json.dumps(first) == json.dumps(second), name
        assert len([o for o in first["objects"] if o["type"] == "relationship"]) >= 1, name
        for obj in first["objects"]:
            if "created" in obj and "modified" in obj:  # a marking-definition has no modified
                assert _stix_time(obj["modified"]) >= _stix_time(obj["created"]), (name, obj["id"])
            if "valid_until" in obj:
                assert _stix_time(obj["valid_until"]) > _stix_time(obj["valid_from"]), (name, obj["id"])
        bundles[name] = {o["id"]: o for o in first["objects"]}
    objects = bundles["indicator"]
    by_type = {}
    for obj in objects.values():
        by_type.setdefault(obj["type"], []).append(obj)
    (indicator,) = by_type["indicator"]
    retirement = datetime(2026, 10, 15, 8, 0, 0, 123456, tzinfo=timezone.utc) + timedelta(days=730)
    assert _stix_time(indicator["valid_until"]) == retirement  # first_imported_at + 730 days
    assert indicator["confidence"] == 80
    sros = {objects[s["target_ref"]]["type"]: s for s in by_type["relationship"]}
    assert (sros["malware"]["created"], sros["malware"]["modified"]) == (
        "2026-10-15T08:30:00.123456Z",
        "2026-10-16T08:30:00.000Z",
    )
    # No created_at on the EXPLOITS edge: imported_at; its updated_at is earlier, so modified = created.
    assert sros["vulnerability"]["created"] == sros["vulnerability"]["modified"] == "2026-10-15T08:40:00.000Z"
    (campaign,) = by_type["campaign"]
    assert campaign["created"] == "2026-10-15T09:00:00.000Z"
    (sector,) = [o for o in by_type["identity"] if o.get("identity_class") == "class"]
    assert (sector["created"], sector["modified"]) == ("2026-10-15T07:00:00.000Z", "2026-10-15T10:00:00.000Z")


# ---------------------------------------------------------------------------
# Graph Explorer
# ---------------------------------------------------------------------------


def _edges(data):
    return {(e["data"]["source"], e["data"]["target"], e["data"]["type"]) for e in data["edges"]}


def test_explorer_default_view_shows_indicator_to_malware(rest):
    data = rest.get("/graph/explore").json()
    assert _edges(data) == {
        ("indicator:203.0.113.5", "malware:emotet", "INDICATES"),
        ("indicator:203.0.113.5", "sector:energy", "BELONGS_TO"),
    }
    assert {n["data"]["id"] for n in data["nodes"]} == {"indicator:203.0.113.5", "malware:emotet", "sector:energy"}
    assert rest.get("/graph/explore?view=attacks&zone=energy").json()["stats"] == {"nodes": 3, "edges": 2}
    assert rest.get("/graph/explore?view=attacks&zone=finance").json()["stats"] == {"nodes": 0, "edges": 0}


def test_explorer_vulnerabilities_view_pairs_a_description_with_its_own_source(raw_driver, rest):
    """2026-10-16: the CVE's twins are grouped by ``cve_id``; the view takes the description and its
    ``description_source`` from one node. Here the CVE node holds a description written before the ranking
    (no source) and its Vulnerability twin a source without a description: ``head(collect(...))`` of each
    property would pair the CVE's text with the twin's source."""
    with raw_driver.session() as session:
        session.run(
            f"CREATE (:Vulnerability:{LABEL} {{cve_id: 'CVE-2021-44228', uuid: 'u-v', edgeguard_managed: true, "
            "description_source: 'nvd', zone: ['healthcare']})"
        )
    data = rest.get("/graph/explore?view=vulnerabilities").json()
    (node,) = [n["data"] for n in data["nodes"] if n["data"]["id"] == "vuln:CVE-2021-44228"]
    assert (node["description"], node["description_source"]) == ("Log4Shell", None)


def test_explorer_vulnerabilities_view_shows_the_twin_the_ranking_keeps(raw_driver, rest):
    """2026-10-16: of two twins with different texts, the view shows the one the source ranking keeps
    (NVD's over OTX's), whichever twin the rows return first. At an equal rank the twin that names a
    source wins: a text written before the ranking (no ``description_source``) counts as the top
    source's, and the write rule lets NVD's record replace it, so the view shows NVD's text, not the
    sourceless one (whose empty source sorted first before)."""
    cases = (
        ({"CVE": ("NVD text", "nvd"), "Vulnerability": ("OTX text", "alienvault_otx")}, ("NVD text", "nvd")),
        ({"CVE": ("Text written before the ranking", None), "Vulnerability": ("NVD text", "nvd")}, ("NVD text", "nvd")),
    )
    for texts, expected in cases:
        for first, second in (("Vulnerability", "CVE"), ("CVE", "Vulnerability")):
            with raw_driver.session() as session:
                session.run("MATCH (n {cve_id: 'CVE-2024-3400'}) DETACH DELETE n")
                for label in (first, second):
                    text, source = texts[label]
                    session.run(
                        f"CREATE (n:{label}:{LABEL} {{cve_id: 'CVE-2024-3400', uuid: 'u-' + $l, edgeguard_managed: true, "
                        "description: $t, cvss_score: 10.0, zone: ['energy']}) SET n.description_source = $s",
                        l=label,
                        t=text,
                        s=source,
                    )
            data = rest.get("/graph/explore?view=vulnerabilities").json()
            (node,) = [n["data"] for n in data["nodes"] if n["data"]["id"] == "vuln:CVE-2024-3400"]
            assert (node["description"], node["description_source"]) == expected, (texts, first)


def test_explorer_actors_view_follows_the_written_directions(rest):
    data = rest.get("/graph/explore?view=actors").json()
    assert _edges(data) == {
        ("actor:apt28", "technique:T1059", "EMPLOYS_TECHNIQUE"),
        ("technique:T1059", "tactic:Execution", "IN_TACTIC"),
    }


# ---------------------------------------------------------------------------
# /search/indicator
# ---------------------------------------------------------------------------


def test_search_returns_related_nodes_by_kind_typed_and_bounded(rest):
    body = rest.post("/search/indicator", json={"value": "203.0.113.5"}).json()
    assert body["found"] is True
    pairs = [(r["relationship_type"], r["direction"]) for r in body["relationships"]]
    keys = [
        n.get("mitre_id") or n.get("cve_id") or n.get("name") or n.get("alert_id") or n.get("source_id")
        for n in body["related"]
    ]
    techniques = [f"T10{k:02d}" for k in range(1, 11)]  # T1001..T1010: 10 of the 13 (bound per kind)
    assert keys == ["emotet", "CVE-2021-44228", *techniques, "apt28 campaign", "energy", "alert-1", "threatfox"]
    assert pairs == [
        ("INDICATES", "outgoing"),
        ("EXPLOITS", "outgoing"),
        *[("USES_TECHNIQUE", "outgoing")] * 10,
        ("PART_OF_CAMPAIGN", "outgoing"),
        ("TARGETS", "outgoing"),
        ("INVOLVES", "incoming"),
        ("SOURCED_FROM", "outgoing"),
    ]
    assert "Malware" in body["relationships"][0]["labels"]
    assert body == rest.post("/search/indicator", json={"value": "203.0.113.5"}).json(), "stable across calls"


# 2026-11-28: the reports that list the indicator, in the shape the report writers give them: a ``ThreatReport``
# carries sector labels (``:Energy``) and its record's ``published`` as DATE_TIME; ``REPORTS_INDICATOR`` runs from
# the report to the indicator. One white report with a sector label, one amber report (its text withheld by the
# projection although this node still holds a title) and one white report without ``published``.
REPORTS_FIXTURE = f"""
MATCH (i:Indicator:{LABEL} {{value: '203.0.113.5'}})
CREATE (old:ThreatReport:Energy:{LABEL} {{record_ref: 'alienvault_otx:aaaaaaaaaaaaaaaaaaaaaaaa',
        record_id: 'aaaaaaaaaaaaaaaaaaaaaaaa', uuid: '11111111-1111-4111-8111-111111111111', edgeguard_managed: true,
        source: ['alienvault_otx'], tlp: 'white', zone: ['energy'], title: 'older white pulse',
        summary: 'older summary', record_digest: 'digest-a', link_versions: ['REPORTS_INDICATOR:a'],
        published: datetime('2026-11-01T00:00:00Z'), first_imported_at: datetime(), last_updated: datetime()}})
CREATE (new:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:bbbbbbbbbbbbbbbbbbbbbbbb',
        record_id: 'bbbbbbbbbbbbbbbbbbbbbbbb', uuid: '22222222-2222-4222-8222-222222222222', edgeguard_managed: true,
        source: ['alienvault_otx'], tlp: 'amber', title: 'newer amber pulse', record_digest: 'digest-b',
        indicator_count: 1, indicators_listed: 1,
        published: datetime('2026-11-20T00:00:00Z'), first_imported_at: datetime(), last_updated: datetime()}})
CREATE (undated:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:cccccccccccccccccccccccc',
        record_id: 'cccccccccccccccccccccccc', uuid: '33333333-3333-4333-8333-333333333333', edgeguard_managed: true,
        source: ['alienvault_otx'], tlp: 'white', title: 'undated white pulse', record_digest: 'digest-c',
        first_imported_at: datetime(), last_updated: datetime()}})
CREATE (old)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(i)
CREATE (new)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(i)
CREATE (undated)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(i)
"""


def test_search_lists_reports_after_the_cve_newest_first_and_projected(raw_driver, rest, monkeypatch):
    """PR4-12 on a real Neo4j: the reports form the ``ThreatReport`` kind (not ``Energy`` or another label of
    the node), ranked after the CVE and before the techniques, newest ``published`` first and a report without
    one last; each leaves through ``report_nodes.api_projection`` (the amber one without its title)."""
    import report_nodes

    monkeypatch.delenv("EDGEGUARD_MISP_PUBLIC_URL", raising=False)
    with raw_driver.session() as session:
        session.run(REPORTS_FIXTURE).consume()
    body = rest.post("/search/indicator", json={"value": "203.0.113.5"}).json()
    keys = [
        n.get("record_id") or n.get("mitre_id") or n.get("cve_id") or n.get("name") or n.get("alert_id")
        for n in body["related"]
    ]
    techniques = [f"T10{k:02d}" for k in range(1, 11)]
    assert keys[:5] == ["emotet", "CVE-2021-44228", "b" * 24, "a" * 24, "c" * 24]
    assert keys[5:15] == techniques
    reports = body["related"][2:5]
    assert [r["relationship_type"] for r in body["relationships"][2:5]] == ["REPORTS_INDICATOR"] * 3
    assert [r["direction"] for r in body["relationships"][2:5]] == ["incoming"] * 3
    assert sorted(body["relationships"][3]["labels"]) == sorted(["ThreatReport", "Energy", LABEL])
    newer, older, undated = reports
    assert (newer["text_withheld"], older["text_withheld"], undated["text_withheld"]) == (True, False, False)
    assert "title" not in newer and newer["tlp"] == "amber" and newer["indicator_count"] == 1
    assert older["title"] == "older white pulse" and older["zone"] == ["energy"]
    for report in reports:
        assert report["node_label"] == "ThreatReport"
        assert not {"record_digest", "link_versions", "edgeguard_managed"} & set(report)
        allowed = (
            report_nodes.API_FIELDS["ThreatReport"]
            if not report["text_withheld"]
            else (report_nodes.API_FIELDS_RESTRICTED["ThreatReport"])
        )
        assert set(report) - {"node_label", "text_withheld"} <= set(allowed)


# One value under two types: a ``hash`` node from before 2026-10 (SSL Blacklist fingerprints were
# file hashes) and the ``x509-fingerprint-sha1`` node the collector writes now. Only the certificate
# node indicates the family of the listing (the SSL Blacklist row of
# tests/test_ip_family_and_certificate_fingerprint_types.py: "Dridex C&C").
_FINGERPRINT = "0123456789abcdef0123456789abcdef01234567"
TWIN_FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'hash', value: '{_FINGERPRINT}', uuid: 'u-twin-hash',
        edgeguard_managed: true, zone: ['finance']}})
CREATE (x:Indicator:{LABEL} {{indicator_type: 'x509-fingerprint-sha1', value: '{_FINGERPRINT}', uuid: 'u-twin-x509',
        edgeguard_managed: true, zone: ['finance']}})
CREATE (d:Malware:{LABEL} {{name: 'dridex', uuid: 'u-dridex', edgeguard_managed: true}})
CREATE (x)-[:INDICATES {{sources: ['ssl_blacklist'], confidence_score: 0.9}}]->(d)
"""


def test_search_returns_the_related_nodes_of_the_indicator_it_returns(raw_driver, rest):
    """The related lookup matched every node that stores the value: a search answered with the
    ``hash`` node listed the certificate node's malware as an ``outgoing`` INDICATES of it."""
    with raw_driver.session() as session:
        session.run(TWIN_FIXTURE)

    def search(**body):
        resp = rest.post("/search/indicator", json={"value": _FINGERPRINT.upper(), **body})
        assert resp.status_code == 200, resp.text
        return resp.json()

    typed = search(indicator_type="x509-fingerprint-sha1")
    assert typed["indicator"]["indicator_type"] == "x509-fingerprint-sha1"
    assert [n["name"] for n in typed["related"]] == ["dridex"]
    assert typed["relationships"] == [
        {"relationship_type": "INDICATES", "direction": "outgoing", "labels": sorted(["Malware", LABEL])}
    ]
    for body in ({"indicator_type": "hash"}, {"indicator_type": "sha1"}, {}):  # {}: inferred as hash
        legacy = search(**body)
        assert legacy["indicator"]["indicator_type"] == "hash", body
        assert legacy["related"] == [] and legacy["relationships"] == [], body


# ---------------------------------------------------------------------------
# Wazuh CDB: newest first under the cap
# ---------------------------------------------------------------------------

# 2026-10-16: an indicator is ordered by its latest report (``last_reported_at``), or when EdgeGuard
# created it (``first_imported_at``) when no report dated it; ``last_updated`` (the last database write,
# which a full sync moves) is not read.
CDB_FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'newest.example', edgeguard_managed: true,
        zone: ['finance'], last_reported_at: datetime('2026-10-15T09:00:00Z'),
        last_updated: datetime('2026-10-01T00:00:00Z')}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'b-tie.example', edgeguard_managed: true,
        zone: ['finance'], last_reported_at: datetime('2026-10-14T09:00:00Z')}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'a-tie.example', edgeguard_managed: true,
        zone: ['finance'], first_imported_at: datetime('2026-10-14T09:00:00Z')}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'aaa-undated.example', edgeguard_managed: true,
        zone: ['finance'], last_updated: datetime('2026-10-16T00:00:00Z')}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'retired.example', edgeguard_managed: true,
        zone: ['finance'], active: false, last_reported_at: datetime('2026-10-15T10:00:00Z')}})
"""


def test_wazuh_list_keeps_the_newest_entries_and_reports_the_cut(raw_driver, rest, monkeypatch):
    query_api, _graphql_api = _api_modules()
    with raw_driver.session() as session:
        session.run(CDB_FIXTURE)
    resp = rest.get("/export/wazuh/cdb?list=indicators&zone=finance")
    assert [line.split(":", 1)[0] for line in resp.text.splitlines()] == [
        "newest.example",
        "a-tie.example",
        "b-tie.example",
        "aaa-undated.example",  # no report time: last, not first (Cypher sorts null first descending)
    ]
    assert resp.headers["X-EdgeGuard-Truncated"] == "false"
    monkeypatch.setattr(query_api, "_CDB_EXPORT_MAX_ENTRIES", 3)
    resp = rest.get("/export/wazuh/cdb?list=indicators&zone=finance")
    assert [line.split(":", 1)[0] for line in resp.text.splitlines()] == [
        "newest.example",
        "a-tie.example",
        "b-tie.example",
    ]
    assert resp.headers["X-EdgeGuard-Truncated"] == "true"


# ---------------------------------------------------------------------------
# Digest-type filters on the stored ``hash`` indicators
# ---------------------------------------------------------------------------

# The Mirai sample of MalwareBazaar's recent export (tests/test_malwarebazaar_collector.py).
_MD5 = "2cbdeeb34862d4f0a40aabcc3236b891"
_SHA1 = "d382bede96d914347228a5392812851da046858f"
_SHA256 = "38cbdf411e85b4136c8d4b725f7b46530919d45799a8065965d408db5ebcc15d"
HASH_FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'hash', value: '{_MD5}', edgeguard_managed: true, active: true,
        zone: ['healthcare']}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'hash', value: '{_SHA1}', edgeguard_managed: true, active: true,
        zone: ['healthcare']}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'hash', value: '{_SHA256}', edgeguard_managed: true, active: true,
        zone: ['healthcare']}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'hash', value: '{"z" * 64}', edgeguard_managed: true, active: true,
        zone: ['healthcare']}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'x509-fingerprint-sha1', value: '{"ab" * 20}', edgeguard_managed: true,
        active: true, zone: ['healthcare']}})
"""


def test_digest_type_filters_select_hash_indicators_by_length(client, raw_driver, rest, monkeypatch):
    _query_api, graphql_api = _api_modules()
    with raw_driver.session() as session:
        session.run(HASH_FIXTURE)

    def listed(indicator_type):
        body = rest.get(f"/indicators?indicator_type={indicator_type}&zone=healthcare").json()
        assert body["total"] == len(body["indicators"])
        return sorted(n["value"] for n in body["indicators"])

    assert listed("md5") == [_MD5]
    assert listed("sha1") == [_SHA1]  # not the 40-hex certificate fingerprint
    assert listed("sha256") == [_SHA256]  # not the 64-character non-hex value
    assert listed("sha512") == []
    assert listed("hash") == sorted([_MD5, _SHA1, _SHA256, "z" * 64])
    cdb = rest.get("/export/wazuh/cdb?list=indicators&zone=healthcare&indicator_type=sha256")
    assert [line.split(":", 1)[0] for line in cdb.text.splitlines()] == [_SHA256]

    monkeypatch.setattr(graphql_api, "_client", client)
    result = graphql_api.schema.execute_sync(
        '{ indicators(filter: {indicatorType: "sha1", zone: "healthcare"}) { value indicatorType } }'
    )
    assert result.errors is None, result.errors
    assert result.data == {"indicators": [{"value": _SHA1, "indicatorType": "hash"}]}


# ---------------------------------------------------------------------------
# GraphQL: vulnerabilities on :CVE, tlp
# ---------------------------------------------------------------------------

CVE_FIXTURE = f"""
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1001', edgeguard_managed: true, zone: ['healthcare'], cvss_score: 5.0,
        severity: 'MEDIUM', cvss_version: '3.1', status: ['active']}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1002', edgeguard_managed: true, zone: ['energy'], cvss_score: 9.8,
        severity: 'CRITICAL', cvss_version: '3.1', status: ['active']}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-22314', edgeguard_enriched: true, zone: ['healthcare'],
        severity: 'UNKNOWN', status: ['rejected']}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1003', zone: ['healthcare'], cvss_score: 9.9, severity: 'CRITICAL'}})
CREATE (:Vulnerability:{LABEL} {{cve_id: 'CVE-2026-1004', edgeguard_managed: true, zone: ['healthcare'],
        cvss_score: 9.5, severity: 'CRITICAL'}})
"""

_README_QUERY = """
query {
  vulnerabilities(filter: { zone: "healthcare", minCvss: 9.0 }) {
    cveId description status severity cvssScore cvssVersion published tlp
  }
}
"""


def test_graphql_vulnerabilities_read_the_cve_nodes(client, raw_driver, monkeypatch):
    _query_api, graphql_api = _api_modules()
    with raw_driver.session() as session:
        session.run(CVE_FIXTURE)
    monkeypatch.setattr(graphql_api, "_client", client)
    result = graphql_api.schema.execute_sync(_README_QUERY)
    assert result.errors is None, result.errors
    # Not the energy CVE, not the 5.0 one, not the partner CVE without EdgeGuard flags, not the
    # :Vulnerability node.
    assert result.data == {
        "vulnerabilities": [
            {
                "cveId": "CVE-2021-44228",
                "description": "Log4Shell",
                "status": ["active"],
                "severity": "CRITICAL",
                "cvssScore": 10.0,
                "cvssVersion": "3.1",
                "published": "2021-12-10T10:15:09.143",
                "tlp": "white",
            }
        ]
    }
    result = graphql_api.schema.execute_sync('{ vulnerabilities(filter: {zone: "healthcare"}) { cveId cvssScore } }')
    assert result.errors is None, result.errors
    assert result.data["vulnerabilities"] == [
        {"cveId": "CVE-2021-44228", "cvssScore": 10.0},
        {"cveId": "CVE-2026-1001", "cvssScore": 5.0},
        {"cveId": "CVE-2026-22314", "cvssScore": None},  # an enriched partner CVE without CVSS
    ]
    result = graphql_api.schema.execute_sync('{ indicators(filter: {zone: "energy"}) { value tlp } }')
    assert result.data == {"indicators": [{"value": "203.0.113.5", "tlp": "green"}]}


# ---------------------------------------------------------------------------
# /zone/{zone} and the actor summary (2026-10-16)
# ---------------------------------------------------------------------------

# The state after a run: the sync rewrote every node (``last_updated`` on 2026-10-16) and the campaign
# builder rebuilt the campaign after it; one indicator was reported in that run (2026-10-15).
ZONE_FIXTURE = f"""
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'reported.example', uuid: 'z-1', edgeguard_managed: true,
        zone: ['finance'], last_reported_at: datetime('2026-10-15T00:00:00Z'),
        first_imported_at: datetime('2026-10-01T00:00:00Z'), last_updated: datetime('2026-10-16T00:00:00Z')}})
CREATE (:Indicator:{LABEL} {{indicator_type: 'domain', value: 'unreported.example', uuid: 'z-2', edgeguard_managed: true,
        zone: ['finance'], first_imported_at: datetime('2026-10-12T00:00:00Z'),
        last_updated: datetime('2026-10-16T00:00:00Z')}})
CREATE (:Campaign:{LABEL} {{name: 'fin-actor campaign', uuid: 'z-3', edgeguard_managed: true, zone: ['finance'],
        created_at: datetime('2026-09-01T00:00:00Z'), last_updated: datetime('2026-10-16T02:00:00Z')}})
CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-0001', uuid: 'z-4', edgeguard_managed: true, zone: ['finance'],
        first_imported_at: datetime('2026-09-02T00:00:00Z'), last_updated: datetime('2026-10-16T01:00:00Z')}})
CREATE (:Malware:{LABEL} {{name: 'undated', uuid: 'z-5', edgeguard_managed: true, zone: ['finance']}})
CREATE (:ThreatActor:{LABEL} {{name: 'fin-actor', uuid: 'z-6', edgeguard_managed: true, zone: ['finance'],
        first_imported_at: datetime('2026-10-14T00:00:00Z'), last_updated: datetime('2026-10-16T01:30:00Z')}})
"""


def test_the_zone_list_ranks_every_label_by_one_clock(raw_driver, rest):
    """2026-10-16: an indicator by its latest report, every other node by when it entered the graph
    (``first_imported_at``; a campaign's ``created_at``); nodes without a time last. The indicator
    reported in the latest run comes first, above the nodes the sync and the campaign builder merely
    rewrote: ordered by ``last_updated`` they were ``z-3``, ``z-6``, ``z-4`` before it."""
    with raw_driver.session() as session:
        session.run(ZONE_FIXTURE)
    threats = rest.get("/zone/finance?limit=10").json()["threats"]
    assert [t["uuid"] for t in threats] == ["z-1", "z-6", "z-2", "z-4", "z-3", "z-5"]


def test_the_actor_summary_lists_the_malware_a_campaign_rests_on(raw_driver, rest):
    """2026-10-16: a MITRE group with only "uses" links has a campaign; the summary lists that malware in
    ``malware_used`` (sorted), and ``malware`` stays the attributed malware."""
    with raw_driver.session() as session:
        session.run(
            f"CREATE (a:ThreatActor:{LABEL} {{name: 'fin7', uuid: 'u-fin7', edgeguard_managed: true}}) "
            f"CREATE (g:Malware:{LABEL} {{name: 'griffon', uuid: 'u-griffon', edgeguard_managed: true}}) "
            f"CREATE (c:Malware:{LABEL} {{name: 'carbanak', uuid: 'u-carbanak', edgeguard_managed: true}}) "
            f"CREATE (camp:Campaign:{LABEL} {{name: 'fin7 Campaign', uuid: 'u-fin7-c', edgeguard_managed: true}}) "
            "CREATE (a)-[:USES_MALWARE {match_type: 'mitre_explicit', confidence_score: 0.95}]->(g) "
            "CREATE (a)-[:USES_MALWARE {match_type: 'mitre_explicit', confidence_score: 0.95}]->(c) "
            "CREATE (a)-[:RUNS {match_type: 'campaign_grouping'}]->(camp)"
        )
    data = rest.get("/actors/fin7/summary").json()
    assert (data["malware"], data["malware_total"]) == ([], 0)
    assert (data["malware_used"], data["malware_used_total"]) == (["carbanak", "griffon"], 2)
    assert data["campaigns"] == ["fin7 Campaign"]
    apt28 = rest.get("/actors/APT28/summary").json()
    assert (apt28["malware"], apt28["malware_used"], apt28["malware_used_total"]) == (["emotet"], [], 0)


# ---------------------------------------------------------------------------
# 2026-11-28: the report routes on a real Neo4j (build spec PR9-2, PR9-11, T9-20, T9-25)
# ---------------------------------------------------------------------------
# Report nodes written by the real node writer (``Neo4jClient.merge_reports_batch``) from records read from the test
# MISP (``tests/fixtures/report_records_live_2026_11_27``, white and green only; the amber copies are rebuilt from
# them), so ``published`` is stored as the writer stores it (DATETIME). The links are created here in the shape the
# link writer gives them (it is tested on its own); one partner node (no ownership marker) is linked too.
REPORT_RECORDS = TESTS / "fixtures" / "report_records_live_2026_11_27"


def _report_record(name):
    import json

    import report_records as rr

    fixture = json.loads((REPORT_RECORDS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    row = fixture["event_report_index_row"]["EventReport"]
    return rr.record_from_content(row["content"]), row


def _rebuilt_record(record, **fields):
    import report_records as rr

    given = {k: v for k, v in record.items() if k not in ("schema", "source", "record_ref", "digest")}
    given.update(fields)
    return rr.build_record(record["source"], given, max_indicators=rr.INDICATORS_HARD_MAX)


def _report_row(record, row, tlp=None):
    import report_nodes as rn

    return rn.node_row(
        record,
        misp_event_id=row["event_id"],
        misp_report_timestamp=int(row["timestamp"]),
        tlp=tlp or record["tlp"],
        report_tag_tlp=record["tlp"],
        description_edited=False,
    )


def _write_report_graph(client, raw_driver):
    """Seven report nodes and their links; returns {short name: record}.

    A white OTX pulse (``a``, IOCONTROL, energy, 2024-12-11) with links of all six types, an amber copy of it (``c``,
    same ``published``) linked to the same malware and actor, a green pulse (``b``, 2015) linked to the actor, an
    undated white copy (``d``, no links), two white advisories (``v`` 2026-10-08 energy, ``w`` 2025-05-29
    healthcare) and an amber advisory copy (``x``, ``w``'s date), all three advising on CVE-2021-44228."""
    import report_records as rr
    from node_identity import compute_node_uuid

    a, a_row = _report_record("alienvault_otx_otx_actor_malware_energy")
    b, b_row = _report_record("alienvault_otx_otx_tlp_green")
    c = _rebuilt_record(a, record_id="0" * 24)
    d = _rebuilt_record(a, record_id="f" * 24)
    v, v_row = _report_record("cisa_ics_ics_multi_cve_remediations")
    w, w_row = _report_record("cisa_ics_ics_medical_kind")
    x = _rebuilt_record(w, record_id="ICSA-99-999-99")
    with raw_driver.session() as session:
        for source_id in rr.REPORT_SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
                source_id=source_id,
                uuid=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    try:
        assert client.merge_reports_batch(
            "ThreatReport",
            [_report_row(a, a_row), _report_row(b, b_row), _report_row(c, a_row, "amber"), _report_row(d, a_row)],
        ).written
        assert client.merge_reports_batch(
            "VulnerabilityAdvisory",
            [_report_row(v, v_row), _report_row(w, w_row), _report_row(x, w_row, "amber")],
        ).written
    finally:
        with raw_driver.session() as session:
            session.run(
                f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}"
            ).consume()
    links = f"""
    MATCH (a:ThreatReport {{record_ref: $a}}), (b:ThreatReport {{record_ref: $b}}), (c:ThreatReport {{record_ref: $c}}),
          (d:ThreatReport {{record_ref: $d}}), (v:VulnerabilityAdvisory {{record_ref: $v}}),
          (w:VulnerabilityAdvisory {{record_ref: $w}}), (x:VulnerabilityAdvisory {{record_ref: $x}}),
          (m:Malware:{LABEL} {{name: 'emotet'}}), (ac:ThreatActor:{LABEL} {{name: 'apt28'}}),
          (cve:CVE:{LABEL} {{cve_id: 'CVE-2021-44228'}}), (t:Technique:{LABEL} {{mitre_id: 'T1059'}}),
          (sec:Sector:{LABEL} {{name: 'energy'}}), (i:Indicator:{LABEL} {{value: '203.0.113.5'}})
    REMOVE d.published
    CREATE (partner:Malware:{LABEL} {{name: 'partner-family', uuid: 'u-partner'}})
    CREATE (a)-[:REPORTS_MALWARE {{edgeguard_managed: true, match_type: 'source_report', cited_names: ['IOCONTROL']}}]->(m)
    CREATE (a)-[:REPORTS_MALWARE {{edgeguard_managed: true, match_type: 'source_report'}}]->(partner)
    CREATE (a)-[:REPORTS_ACTOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(ac)
    CREATE (a)-[:REPORTS_CVE {{edgeguard_managed: true, match_type: 'source_report'}}]->(cve)
    CREATE (a)-[:REPORTS_TECHNIQUE {{edgeguard_managed: true, match_type: 'source_report', cited_ids: ['T1059']}}]->(t)
    CREATE (a)-[:STATES_TARGETED_SECTOR {{edgeguard_managed: true, match_type: 'source_report',
            cited_industries: ['Energy']}}]->(sec)
    CREATE (a)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(i)
    CREATE (c)-[:REPORTS_MALWARE {{edgeguard_managed: true, match_type: 'source_report'}}]->(m)
    CREATE (c)-[:REPORTS_ACTOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(ac)
    CREATE (b)-[:REPORTS_ACTOR {{edgeguard_managed: true, match_type: 'source_report'}}]->(ac)
    CREATE (v)-[:ADVISES_ON_CVE {{edgeguard_managed: true, match_type: 'source_report', summary: 'pair summary v',
            summary_truncated: false, remediation_categories: ['vendor_fix'], affected_product_names: ['openPDC'],
            affected_product_count: 1, affected_products_truncated: false}}]->(cve)
    CREATE (v)-[:STATES_DEPLOYMENT_SECTOR {{edgeguard_managed: true, match_type: 'source_report',
            cited_sectors: ['Energy']}}]->(sec)
    CREATE (w)-[:ADVISES_ON_CVE {{edgeguard_managed: true, match_type: 'source_report', summary: 'pair summary w',
            remediation_categories: ['none_available'], affected_product_count: 2}}]->(cve)
    CREATE (x)-[:ADVISES_ON_CVE {{edgeguard_managed: true, match_type: 'source_report', affected_product_count: 1}}]->(cve)
    WITH a
    MATCH (tx:Technique:{LABEL}) WHERE tx.mitre_id STARTS WITH 'T10' AND tx.mitre_id <> 'T1059'
    CREATE (a)-[:REPORTS_TECHNIQUE {{edgeguard_managed: true, match_type: 'source_report'}}]->(tx)
    """
    refs = {k: r["record_ref"] for k, r in {"a": a, "b": b, "c": c, "d": d, "v": v, "w": w, "x": x}.items()}
    with raw_driver.session() as session:
        session.run(links, **refs).consume()
    return {"a": a, "b": b, "c": c, "d": d, "v": v, "w": w, "x": x}


def _refs(body, records):
    by_ref = {r["record_ref"]: k for k, r in records.items()}
    return [by_ref[item["record_ref"]] for item in body["reports"]]


def test_the_report_list_orders_by_published_with_nulls_last_and_counts_the_links(client, raw_driver, rest):
    """``GET /reports`` on stored nodes: newest ``published`` first, the undated report last, ties by ``record_ref``
    (the amber copy ``alienvault_otx:000...`` before ``a``); the totals count EdgeGuard targets only (the partner
    malware is not counted or named); an open report names its first 10 links per kind in natural-key order, the
    restricted ones show their totals and null name lists (B61) and no text."""
    recs = _write_report_graph(client, raw_driver)
    body = rest.get("/reports").json()
    assert _refs(body, recs) == ["v", "x", "w", "c", "a", "b", "d"]
    assert (body["total"], body["limit"], body["offset"]) == (7, 20, 0)
    items = dict(zip(_refs(body, recs), body["reports"], strict=True))
    a = items["a"]
    assert a["title"] == recs["a"]["title"] and a["text_withheld"] is False and a["node_label"] == "ThreatReport"
    assert a["published"].startswith("2024-12-11T19:19:59.738")
    assert (a["malware"], a["actors"], a["cves"], a["sectors"]) == (
        ["emotet"],
        ["apt28"],
        ["CVE-2021-44228"],
        ["energy"],
    )
    assert a["techniques"] == [f"T10{k:02d}" for k in range(1, 11)]
    totals = {k: a[k] for k in a if k.endswith("_total")}
    assert totals == {
        "indicators_total": 1,
        "cves_total": 1,
        "malware_total": 1,
        "actors_total": 1,
        "techniques_total": 13,
        "sectors_total": 1,
    }
    c = items["c"]
    assert c["text_withheld"] is True and "title" not in c and "summary" not in c and "report_tags" not in c
    assert [c[k] for k in ("malware", "actors", "cves", "techniques", "sectors")] == [None] * 5
    assert (c["malware_total"], c["actors_total"], c["techniques_total"]) == (1, 1, 0)
    v = items["v"]
    assert (v["cves"], v["cves_total"], v["sectors_total"]) == (["CVE-2021-44228"], 1, 1)
    assert "malware" not in v and "indicators_total" not in v and v["node_label"] == "VulnerabilityAdvisory"
    x = items["x"]
    assert x["cves"] is None and x["cves_total"] == 1 and "vendors" not in x
    assert {k: items["d"][k] for k in totals} == dict.fromkeys(totals, 0) and "published" not in items["d"]
    for item in body["reports"]:
        assert not {"record_digest", "link_versions", "links_updated_at", "edgeguard_managed"} & set(item)
    page = rest.get("/reports?limit=2&offset=1").json()
    assert _refs(page, recs) == ["x", "w"] and page["total"] == 7


def test_the_report_list_filters_on_stored_values(client, raw_driver, rest):
    """since / until against the stored DATETIME (``>=`` and ``<``; a value without a zone is UTC, an offset is
    honoured), the source, zone, country (with and without Worldwide), vendor, link filters (open reports only)
    and linked."""
    recs = _write_report_graph(client, raw_driver)

    def refs(query):
        resp = rest.get(f"/reports?{query}")
        assert resp.status_code == 200, (query, resp.text)
        return _refs(resp.json(), recs)

    assert refs("since=2024-12-11T19:19:59.738Z") == ["v", "x", "w", "c", "a"]
    assert refs("until=2024-12-11T19:19:59.738Z") == ["b"]
    assert refs("since=2025-05-29T06:00:00") == ["v", "x", "w"]
    assert refs("since=2025-05-29T08:00:01%2B02:00") == ["v"]
    assert refs("since=2015-01-01&until=2025-01-01") == ["c", "a", "b"]
    assert refs("source=otx") == ["c", "a", "b", "d"]
    assert refs("source=cisa_ics") == ["v", "x", "w"]
    assert refs("zone=energy") == ["a", "d"]
    assert refs("deployment_zone=energy") == ["v"]
    assert refs("country=us") == ["a", "d"]
    assert refs("country=US&include_worldwide=true") == ["v", "w", "a", "d"]
    assert refs("vendor=GRID%20protection%20alliance") == ["v"]
    assert refs("malware=EMOTET") == ["a"]
    assert refs("actor=APT28") == ["a", "b"]
    # an alias in any case, trimmed (the actor's name is not "fancy bear")
    with raw_driver.session() as session:
        session.run(
            f"MATCH (ac:ThreatActor:{LABEL} {{name: 'apt28'}}) SET ac.aliases = ['APT28', 'Fancy Bear ']"
        ).consume()
    assert refs("actor=%20fancy%20BEAR%20") == ["a", "b"]
    assert refs("actor=cozy%20bear") == []
    assert refs("cve=cve-2021-44228") == ["v", "w", "a"]
    assert refs("linked=true") == ["v", "x", "w", "c", "a", "b"]
    assert refs("linked=false") == ["d"]
    assert rest.get("/reports?actor=APT28").json()["total"] == 2


def test_one_report_lists_its_links_per_type(client, raw_driver, rest):
    """``GET /reports/{identifier}`` by record_ref, uuid and ``report--<UUID>``: one entry per link type of the label,
    EdgeGuard targets only, items in natural-key order with the edge facts (``cited_ids``, ``match_type``, the
    ADVISES_ON_CVE pair facts); a restricted report shows its totals and no items; an unknown one is a 404."""
    import report_records as rr

    recs = _write_report_graph(client, raw_driver)
    a = rest.get(f"/reports/{recs['a']['record_ref']}").json()
    assert a["report"]["record_id"] == recs["a"]["record_id"] and a["report"]["text_withheld"] is False
    entries = {e["relationship_type"]: e for e in a["links"]}
    assert list(entries) == [
        "REPORTS_INDICATOR",
        "REPORTS_CVE",
        "REPORTS_MALWARE",
        "REPORTS_ACTOR",
        "REPORTS_TECHNIQUE",
        "STATES_TARGETED_SECTOR",
    ]
    assert entries["REPORTS_INDICATOR"]["items"] == [
        {"indicator_type": "ipv4", "value": "203.0.113.5", "active": True, "match_type": "source_report"}
    ]
    assert entries["REPORTS_MALWARE"] == {
        "relationship_type": "REPORTS_MALWARE",
        "target_label": "Malware",
        "total": 1,
        "items": [{"name": "emotet"}],
    }
    techniques = entries["REPORTS_TECHNIQUE"]
    assert techniques["total"] == 13 and [i["mitre_id"] for i in techniques["items"]] == sorted(
        [f"T10{k:02d}" for k in range(1, 13)] + ["T1059"]
    )
    assert techniques["items"][-1] == {
        "mitre_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "cited_ids": ["T1059"],
    }
    assert entries["REPORTS_CVE"]["items"] == [{"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "severity": "CRITICAL"}]
    assert entries["STATES_TARGETED_SECTOR"]["items"] == [{"name": "energy", "cited_industries": ["Energy"]}]

    v_uuid = rr.record_uuid(recs["v"])
    for identifier in (v_uuid, v_uuid.upper(), f"report--{v_uuid.upper()}"):
        v = rest.get(f"/reports/{identifier}").json()
        assert v["report"]["record_ref"] == recs["v"]["record_ref"], identifier
    advises, deployment = v["links"]
    assert advises["items"] == [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "severity": "CRITICAL",
            "summary": "pair summary v",
            "summary_truncated": False,
            "remediation_categories": ["vendor_fix"],
            "affected_product_names": ["openPDC"],
            "affected_product_count": 1,
            "affected_products_truncated": False,
        }
    ]
    assert deployment == {
        "relationship_type": "STATES_DEPLOYMENT_SECTOR",
        "target_label": "Sector",
        "total": 1,
        "items": [{"name": "energy", "cited_sectors": ["Energy"]}],
    }
    c = rest.get(f"/reports/{recs['c']['record_ref']}").json()
    assert c["report"]["text_withheld"] is True and "title" not in c["report"]
    assert {e["relationship_type"]: (e["total"], e["items"]) for e in c["links"]}["REPORTS_ACTOR"] == (1, None)
    assert all(e["items"] is None for e in c["links"])
    missing = rest.get("/reports/alienvault_otx:ffffffffffffffffffffffff0")
    assert missing.status_code == 404 and missing.json() == {"detail": "Report not found"}


def test_the_advisories_of_a_cve_newest_first_open_only(client, raw_driver, rest):
    """``GET /vulnerabilities/{cve_id}/advisories``: the open advisories, newest ``published`` first (a third, older
    advisory ``y`` whose record_ref sorts first tells newest-first from record_ref order), each with its pair facts;
    the amber ``x`` is neither listed nor counted (B61: a count per CVE would tell what it advises on)."""
    recs = _write_report_graph(client, raw_driver)
    _w, w_row = _report_record("cisa_ics_ics_medical_kind")
    y = _rebuilt_record(recs["w"], record_id="ICSA-10-001-01", published="2010-01-05T00:00:00Z")
    assert y["record_ref"] < recs["v"]["record_ref"] < recs["w"]["record_ref"], "record_ref order differs"
    try:
        assert client.merge_reports_batch("VulnerabilityAdvisory", [_report_row(y, w_row)]).written
    finally:
        with raw_driver.session() as session:
            session.run(
                f"MATCH (n:VulnerabilityAdvisory) WHERE NOT n:{LABEL} SET n:{LABEL} "
                f"WITH n MATCH (cve:CVE:{LABEL} {{cve_id: 'CVE-2021-44228'}}) WHERE n.record_ref = $y "
                "CREATE (n)-[:ADVISES_ON_CVE {edgeguard_managed: true, match_type: 'source_report', "
                "summary: 'pair summary y'}]->(cve)",
                y=y["record_ref"],
            ).consume()
    body = rest.get("/vulnerabilities/cve%202021%2044228/advisories").json()
    assert body["cve_id"] == "CVE-2021-44228" and set(body) == {"cve_id", "advisories", "total"}
    assert [i["advisory"]["record_ref"] for i in body["advisories"]] == [
        recs["v"]["record_ref"],
        recs["w"]["record_ref"],
        y["record_ref"],
    ]
    assert body["total"] == 3
    assert body["advisories"][0]["remediation_categories"] == ["vendor_fix"]
    assert body["advisories"][1]["summary"] == "pair summary w" and body["advisories"][1]["affected_product_count"] == 2
    assert body["advisories"][2]["summary"] == "pair summary y"
    assert body["advisories"][0]["advisory"]["title"] == recs["v"]["title"]
    assert recs["x"]["record_ref"] not in json.dumps(body)
    none = rest.get("/vulnerabilities/CVE-2020-0001/advisories").json()
    assert (none["advisories"], none["total"]) == ([], 0)


def _partner_edges(raw_driver, recs):
    """Edges of the report link types without the ownership marker (another writer's), on the stage-2 report graph:
    a second edge beside EdgeGuard's (malware, actor, technique, the advisory ``v``'s CVE, the latter with its own
    text) and one alone (``v`` to an EdgeGuard CVE no EdgeGuard edge joins it to: the link writer then writes none)."""
    with raw_driver.session() as session:
        session.run(
            f"""
            MATCH (a:ThreatReport {{record_ref: $a}}), (v:VulnerabilityAdvisory {{record_ref: $v}}),
                  (m:Malware:{LABEL} {{name: 'emotet'}}), (ac:ThreatActor:{LABEL} {{name: 'apt28'}}),
                  (t:Technique:{LABEL} {{mitre_id: 'T1059'}}), (cve:CVE:{LABEL} {{cve_id: 'CVE-2021-44228'}})
            CREATE (other:CVE:{LABEL} {{cve_id: 'CVE-2020-0001', uuid: 'u-c-other', edgeguard_managed: true,
                    cvss_score: 5.0, severity: 'MEDIUM'}})
            CREATE (a)-[:REPORTS_MALWARE {{sources: ['partner']}}]->(m)
            CREATE (a)-[:REPORTS_ACTOR {{sources: ['partner']}}]->(ac)
            CREATE (a)-[:REPORTS_TECHNIQUE {{cited_ids: ['PARTNER-CITED']}}]->(t)
            CREATE (v)-[:ADVISES_ON_CVE {{summary: 'PARTNER TEXT', remediation_categories: ['partner_fix'],
                    affected_product_names: ['PARTNER-PRODUCT'], affected_product_count: 99}}]->(cve)
            CREATE (v)-[:ADVISES_ON_CVE {{summary: 'PARTNER ONLY', affected_product_count: 98}}]->(other)
            """,
            a=recs["a"]["record_ref"],
            v=recs["v"]["record_ref"],
        ).consume()


def test_a_partner_edge_is_neither_a_second_link_nor_the_advisory_s_statement(client, raw_driver, rest, monkeypatch):
    """REST and GraphQL read report links as STIX Query A does: one entry per target (a partner's second edge does not
    repeat it or raise a total), edge facts only from EdgeGuard's own edge (a partner edge's text never shows as the
    advisory's statement), and a target only a partner's edge joins listed once without facts; the totals equal the
    STIX ``x_edgeguard_object_ref_counts``, and the STIX report's ``x_edgeguard_cited_ids`` are the ``cited_ids`` of
    EdgeGuard's technique edge that REST shows (the partner edge's ids are not the report's)."""
    _query_api, graphql_api = _api_modules()
    recs = _write_report_graph(client, raw_driver)
    _partner_edges(raw_driver, recs)
    a_ref, v_ref = recs["a"]["record_ref"], recs["v"]["record_ref"]

    listing = {item["record_ref"]: item for item in rest.get("/reports").json()["reports"]}
    a, v = listing[a_ref], listing[v_ref]
    assert (a["malware_total"], a["actors_total"], a["techniques_total"]) == (1, 1, 13)
    assert (a["malware"], a["actors"]) == (["emotet"], ["apt28"])
    assert (v["cves"], v["cves_total"]) == (["CVE-2020-0001", "CVE-2021-44228"], 2)

    detail = {e["relationship_type"]: e for e in rest.get(f"/reports/{a_ref}").json()["links"]}
    assert detail["REPORTS_MALWARE"]["total"] == 1 and detail["REPORTS_MALWARE"]["items"] == [{"name": "emotet"}]
    assert detail["REPORTS_ACTOR"]["total"] == 1 and len(detail["REPORTS_ACTOR"]["items"]) == 1
    techniques = detail["REPORTS_TECHNIQUE"]
    assert techniques["total"] == 13 and len(techniques["items"]) == 13
    assert [i["cited_ids"] for i in techniques["items"] if i["mitre_id"] == "T1059"] == [["T1059"]]
    advises = {e["relationship_type"]: e for e in rest.get(f"/reports/{v_ref}").json()["links"]}["ADVISES_ON_CVE"]
    assert advises["total"] == 2 and [i["cve_id"] for i in advises["items"]] == ["CVE-2020-0001", "CVE-2021-44228"]
    alone, ours = advises["items"]
    assert all(alone[prop] is None for prop in ("summary", "remediation_categories", "affected_product_count"))
    assert (alone["cvss_score"], alone["severity"]) == (5.0, "MEDIUM")
    assert ours["summary"] == "pair summary v" and ours["affected_product_count"] == 1

    log4shell = rest.get("/vulnerabilities/CVE-2021-44228/advisories").json()
    assert [i["advisory"]["record_ref"] for i in log4shell["advisories"]] == [v_ref, recs["w"]["record_ref"]]
    assert log4shell["total"] == 2 and log4shell["advisories"][0]["summary"] == "pair summary v"
    other = rest.get("/vulnerabilities/CVE-2020-0001/advisories").json()
    assert [i["advisory"]["record_ref"] for i in other["advisories"]] == [v_ref] and other["total"] == 1
    assert other["advisories"][0]["summary"] is None and other["advisories"][0]["affected_product_count"] is None

    actor = rest.get("/actors/APT28/summary").json()
    assert [r["record_ref"] for r in actor["reports"]] == [a_ref, recs["b"]["record_ref"]]
    assert actor["reports_total"] == 2

    monkeypatch.setattr(graphql_api, "_client", client)
    monkeypatch.setattr(graphql_api, "MISP_PUBLIC_URL", "")
    result = graphql_api.schema.execute_sync(
        "{ vulnerabilityAdvisories { recordRef cvesTotal cves { cveId summary affectedProductCount } } "
        "threatReports { recordRef malwareTotal actorsTotal malware actors } }"
    )
    assert result.errors is None, result.errors
    gv = next(x for x in result.data["vulnerabilityAdvisories"] if x["recordRef"] == v_ref)
    assert gv["cvesTotal"] == 2 and gv["cves"] == [
        {"cveId": "CVE-2020-0001", "summary": None, "affectedProductCount": None},
        {"cveId": "CVE-2021-44228", "summary": "pair summary v", "affectedProductCount": 1},
    ]
    ga = next(x for x in result.data["threatReports"] if x["recordRef"] == a_ref)
    assert (ga["malwareTotal"], ga["actorsTotal"], ga["malware"], ga["actors"]) == (1, 1, ["emotet"], ["apt28"])

    stix, bundles = {}, {}
    for ref in (a_ref, v_ref):
        resp = rest.get(f"/stix/export/report/{ref}")
        assert resp.status_code == 200
        bundles[ref] = resp.json()
        stix[ref] = _report_sdo(bundles[ref])["x_edgeguard_object_ref_counts"]
    assert stix[v_ref]["ADVISES_ON_CVE"] == advises["total"]
    assert stix[a_ref]["REPORTS_MALWARE"] == detail["REPORTS_MALWARE"]["total"]
    assert stix[a_ref]["REPORTS_ACTOR"] == detail["REPORTS_ACTOR"]["total"]
    assert stix[a_ref]["REPORTS_TECHNIQUE"] == techniques["total"]
    rest_cited = sorted({c for i in techniques["items"] for c in i["cited_ids"] or []})
    assert _report_sdo(bundles[a_ref])["x_edgeguard_cited_ids"] == rest_cited == ["T1059"]

    for body in (listing, detail, advises, log4shell, other, actor, result.data, bundles):
        text = json.dumps(body)
        assert "PARTNER" not in text and "partner_fix" not in text


def test_a_filter_over_stated_values_never_matches_a_restricted_report(client, raw_driver, rest):
    """B61: a restricted node that still holds stated values (a missed REMOVE: the amber pulse ``c`` with a zone and
    country codes, the amber advisory ``x`` with a vendor, deployment zone and country codes) is never matched by the
    zone, deployment_zone, country or vendor filter, so a listing does not tell what it states."""
    recs = _write_report_graph(client, raw_driver)
    with raw_driver.session() as session:
        session.run(
            "MATCH (c:ThreatReport {record_ref: $c}), (x:VulnerabilityAdvisory {record_ref: $x}) "
            "SET c.zone = ['finance'], c.targeted_country_codes = ['BG'], "
            "x.vendors = ['SecretVendor'], x.deployment_zones = ['finance'], x.deployment_country_codes = ['BG'], "
            "x.deployment_countries = ['Worldwide']",
            c=recs["c"]["record_ref"],
            x=recs["x"]["record_ref"],
        ).consume()
    for query in ("zone=finance", "deployment_zone=finance", "country=BG", "vendor=secretvendor"):
        body = rest.get(f"/reports?{query}").json()
        assert (body["reports"], body["total"]) == ([], 0), query
    worldwide = rest.get("/reports?country=US&include_worldwide=true").json()
    assert recs["x"]["record_ref"] not in [r["record_ref"] for r in worldwide["reports"]]
    assert recs["v"]["record_ref"] in [r["record_ref"] for r in worldwide["reports"]]


def test_one_report_is_read_through_the_label_indexes(client, raw_driver):
    """The identifier head of ``GET /reports/{identifier}`` and STIX Query A plans index seeks on each label's
    ``record_ref`` and ``uuid`` (with the production constraint and indexes), never a scan of every report node; the
    indexes this test creates are dropped again."""
    import report_queries as rq
    import stix_exporter

    _write_report_graph(client, raw_driver)
    schema = [
        "CREATE CONSTRAINT it_pr9_tr_key IF NOT EXISTS FOR (n:ThreatReport) REQUIRE n.record_ref IS UNIQUE",
        "CREATE CONSTRAINT it_pr9_va_key IF NOT EXISTS FOR (n:VulnerabilityAdvisory) REQUIRE n.record_ref IS UNIQUE",
        "CREATE INDEX it_pr9_tr_uuid IF NOT EXISTS FOR (n:ThreatReport) ON (n.uuid)",
        "CREATE INDEX it_pr9_va_uuid IF NOT EXISTS FOR (n:VulnerabilityAdvisory) ON (n.uuid)",
    ]
    before = _index_names(raw_driver)

    def operators(plan):
        found = [plan["operatorType"]]
        for child in plan.get("children", []):
            found += operators(child)
        return found

    try:
        with raw_driver.session() as session:
            for statement in schema:
                session.run(statement).consume()
            session.run("CALL db.awaitIndexes(120)").consume()
            for statement in (rq.DETAIL_STATEMENT, stix_exporter._REPORT_REFS_STATEMENT):
                for params in ({"record_ref": "cisa_ics:ICSA-26-281-02", "uuid": None},
                               {"record_ref": None, "uuid": "0aab7b01-d3a1-5408-aa0f-7ed1365da8d5"}):  # fmt: skip
                    summary = session.run(
                        "EXPLAIN " + statement, **params, open=["white"], items_max=50, listed_match_type="x"
                    ).consume()
                    ops = [op.split("@")[0] for op in operators(summary.plan)]
                    assert any("IndexSeek" in op for op in ops), ops
                    assert not any(op in ("AllNodesScan", "NodeByLabelScan", "UnionNodeByLabelsScan") for op in ops), (
                        ops
                    )
    finally:
        with raw_driver.session() as session:
            for name in sorted(_index_names(raw_driver) - before):
                session.run(f"DROP CONSTRAINT `{name}` IF EXISTS").consume()
                session.run(f"DROP INDEX `{name}` IF EXISTS").consume()
    assert _index_names(raw_driver) == before


def test_graphql_reports_on_stored_nodes(client, raw_driver, monkeypatch):
    """PR9-3 (T9-9) on a real Neo4j: the GraphQL lists order like ``GET /reports`` (newest ``published`` first, the
    undated pulse last, ties by ``record_ref``) whatever the limit (500 runs as 100), compare the date filters with
    the stored DATETIME, count EdgeGuard targets only, show a restricted report's totals and no text or link lists
    (B61) and an open advisory's CVE links with the pair facts; one report by its STIX id, none of the other label."""
    import report_records as rr

    _query_api, graphql_api = _api_modules()
    recs = _write_report_graph(client, raw_driver)
    monkeypatch.setattr(graphql_api, "_client", client)
    monkeypatch.setattr(graphql_api, "MISP_PUBLIC_URL", "")
    by_ref = {r["record_ref"]: k for k, r in recs.items()}

    def run(query):
        result = graphql_api.schema.execute_sync(query)
        assert result.errors is None, (query, result.errors)
        return result.data

    def refs(query):
        (items,) = run(query).values()
        return [by_ref[item["recordRef"]] for item in items]

    reports = run(
        "{ threatReports(filter: {limit: 500}) { recordRef title textWithheld published malware actors cves "
        "techniques malwareTotal actorsTotal techniquesTotal } }"
    )["threatReports"]
    assert [by_ref[r["recordRef"]] for r in reports] == ["c", "a", "b", "d"]
    c, a, _b, d = reports
    assert a["title"] == recs["a"]["title"] and a["textWithheld"] is False
    assert a["published"].startswith("2024-12-11T19:19:59.738")
    assert (a["malware"], a["actors"], a["cves"]) == (["emotet"], ["apt28"], ["CVE-2021-44228"])
    assert a["techniques"] == sorted([f"T10{k:02d}" for k in range(1, 13)] + ["T1059"]) and a["techniquesTotal"] == 13
    assert a["malwareTotal"] == 1  # the partner malware is neither counted nor named
    assert c["textWithheld"] is True and c["title"] is None and (c["malware"], c["actors"]) == (None, None)
    assert (c["malwareTotal"], c["actorsTotal"]) == (1, 1)
    assert d["published"] is None

    advisories = run(
        "{ vulnerabilityAdvisories { recordRef textWithheld title cvesTotal cves { cveId summary summaryTruncated "
        "remediationCategories affectedProductNames affectedProductCount affectedProductsTruncated } } }"
    )["vulnerabilityAdvisories"]
    assert [by_ref[x["recordRef"]] for x in advisories] == ["v", "x", "w"]
    v, x, w = advisories
    assert v["title"] == recs["v"]["title"] and v["cvesTotal"] == 1
    assert v["cves"] == [
        {
            "cveId": "CVE-2021-44228",
            "summary": "pair summary v",
            "summaryTruncated": False,
            "remediationCategories": ["vendor_fix"],
            "affectedProductNames": ["openPDC"],
            "affectedProductCount": 1,
            "affectedProductsTruncated": False,
        }
    ]
    assert x["textWithheld"] is True and x["cves"] is None and x["cvesTotal"] == 1 and x["title"] is None
    assert w["cves"][0]["summary"] == "pair summary w" and w["cves"][0]["affectedProductCount"] == 2

    assert refs('{ threatReports(filter: {publishedSince: "2024-12-11T19:19:59.738Z"}) { recordRef } }') == ["c", "a"]
    assert refs('{ threatReports(filter: {publishedUntil: "2024-12-11T19:19:59.738Z"}) { recordRef } }') == ["b"]
    assert refs('{ threatReports(filter: {actor: "APT28"}) { recordRef } }') == ["a", "b"]
    assert refs('{ threatReports(filter: {malware: "EMOTET", zone: "energy"}) { recordRef } }') == ["a"]
    assert refs("{ threatReports(filter: {linked: false}) { recordRef } }") == ["d"]
    assert refs("{ threatReports(filter: {limit: 2, offset: 1}) { recordRef } }") == ["a", "b"]
    assert refs('{ vulnerabilityAdvisories(filter: {countryCode: "us", includeWorldwide: true}) { recordRef } }') == [
        "v",
        "w",
    ]
    assert refs('{ vulnerabilityAdvisories(filter: {cveId: "cve-2021-44228"}) { recordRef } }') == ["v", "w"]
    assert refs('{ vulnerabilityAdvisories(filter: {deploymentZone: "energy"}) { recordRef } }') == ["v"]

    v_uuid = rr.record_uuid(recs["v"])
    found = run(f'{{ vulnerabilityAdvisory(recordRef: "report--{v_uuid.upper()}") {{ recordRef cves {{ cveId }} }} }}')
    assert found == {
        "vulnerabilityAdvisory": {"recordRef": recs["v"]["record_ref"], "cves": [{"cveId": "CVE-2021-44228"}]}
    }
    assert run(f'{{ threatReport(recordRef: "{recs["v"]["record_ref"]}") {{ recordRef }} }}') == {"threatReport": None}


def test_the_actor_summary_lists_its_newest_open_reports(client, raw_driver, rest):
    """PR9-11 (B66): the newest open ThreatReports that name the actor; the amber copy is neither listed nor counted
    (B61: a count per actor would tell whom it names)."""
    recs = _write_report_graph(client, raw_driver)
    data = rest.get("/actors/APT28/summary").json()
    assert [r["record_ref"] for r in data["reports"]] == [recs["a"]["record_ref"], recs["b"]["record_ref"]]
    assert data["reports"][0] == {
        "record_ref": recs["a"]["record_ref"],
        "title": recs["a"]["title"],
        "published": data["reports"][0]["published"],
        "url": recs["a"]["url"],
    }
    assert data["reports"][0]["published"].startswith("2024-12-11T19:19:59.738")
    assert data["reports_total"] == 2
    assert data["campaigns"] == ["apt28 campaign"]


def test_the_actor_summary_keeps_five_reports(client, raw_driver, rest):
    with raw_driver.session() as session:
        session.run(
            f"MATCH (ac:ThreatActor:{LABEL} {{name: 'apt28'}}) UNWIND range(1, 7) AS k "
            f"CREATE (r:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:' + toString(k), uuid: 'u-r' + toString(k), "
            "edgeguard_managed: true, tlp: 'white', title: 'pulse ' + toString(k), "
            "published: datetime('2026-11-0' + toString(k) + 'T00:00:00Z')}) "
            "CREATE (r)-[:REPORTS_ACTOR {edgeguard_managed: true}]->(ac)"
        ).consume()
    data = rest.get("/actors/apt28/summary").json()
    assert [r["title"] for r in data["reports"]] == [f"pulse {k}" for k in (7, 6, 5, 4, 3)]
    assert data["reports_total"] == 7


def test_the_indicator_search_lists_at_most_ten_reports(raw_driver, rest):
    """PR4-12 (T9-20): the ThreatReport kind of ``/search/indicator``, newest first, at most 10 of 12."""
    with raw_driver.session() as session:
        session.run(
            f"MATCH (i:Indicator:{LABEL} {{value: '203.0.113.5'}}) UNWIND range(10, 21) AS k "
            f"CREATE (r:ThreatReport:{LABEL} {{record_ref: 'alienvault_otx:' + toString(k), uuid: 'u-s' + toString(k), "
            "edgeguard_managed: true, tlp: 'white', title: 'pulse ' + toString(k), "
            "published: datetime('2026-10-' + toString(k) + 'T00:00:00Z')}) "
            "CREATE (r)-[:REPORTS_INDICATOR {edgeguard_managed: true, match_type: 'source_report'}]->(i)"
        ).consume()
    body = rest.post("/search/indicator", json={"value": "203.0.113.5"}).json()
    reports = [
        n for n, rel in zip(body["related"], body["relationships"], strict=True) if "ThreatReport" in rel["labels"]
    ]
    assert [r["title"] for r in reports] == [f"pulse {k}" for k in range(21, 11, -1)]


def _index_names(raw_driver):
    with raw_driver.session() as session:
        return {r["name"] for r in session.run("SHOW INDEXES YIELD name RETURN name")}


def _t9_7_texts():
    from test_text_search import LUCENE_TABLE

    extras = ["IOCONTROL\u200b", "\\u0041", "\\u00", "\\", '"', '""', "a" * 200, "-".join(["a"] * 100),
              "\\" * 199 + '"', " ".join(["w"] * 16), "TO", "AND", "-", "~", "a^3"]  # fmt: skip
    return [text for text, _query in LUCENE_TABLE] + extras


# T9-7: every text runs on both real indexes without a Lucene parse error; these are refused with 422 first.
_T9_7_TEXTS = _t9_7_texts()
_T9_7_REFUSED = ["", " ", "\u200b", "\u200b\u200c\u200d\u2060\ufeff", "a" * 201, " ".join(["w"] * 17)]


def _t9_7_runs_without_a_parse_error(rest):
    """Every T9-7 text answers 200 on both indexes, every refused one 422. The read limit (60 requests a minute per
    client) is reset first: the table alone holds more than 50 requests."""
    query_api, _graphql_api = _api_modules()
    query_api.limiter.reset()
    for text in _T9_7_TEXTS:
        resp = rest.get("/search", params={"q": text})
        assert resp.status_code == 200, (text, resp.text)
    for text in _T9_7_REFUSED:
        assert rest.get("/search", params={"q": text}).status_code == 422, text
    query_api.limiter.reset()


# 2026-11-29: report and entity text holding ids and words the index analyzer splits into several tokens, beside
# decoys that hold the same tokens apart or in part. {key: (label, title or name, summary or description)}.
_SPLIT_TERM_REPORTS = {
    "cve_id": ("ThreatReport", "Advisory on CVE-2021-41617 in OpenSSH", "privilege escalation"),
    "cve_parts": ("ThreatReport", "CVE 2021 roundup", "41617 bytes leaked from the cve list"),
    "cve_other": ("ThreatReport", "CVE-2021-44228 Log4Shell", "remote code execution, 2021"),
    "icsa_id": ("VulnerabilityAdvisory", "ICSA-26-295-11 industrial switch", "firmware update"),
    "icsa_other": ("VulnerabilityAdvisory", "ICSA-26-295-12 other advisory", "fixed in 26.1"),
    "slash": ("ThreatReport", "Ships with a/b testing", "experiment"),
    "slash_apart": ("ThreatReport", "b before a", "plain letters"),
    "hyph": ("ThreatReport", "A zero-day exploit", "in the wild"),
    "hyph_apart": ("ThreatReport", "Day zero", "the first day"),
    "dot": ("ThreatReport", "The foo.bar domain", "seen in a pulse"),
    "dot_apart": ("ThreatReport", "foo and bar", "two words"),
}
_SPLIT_TERM_ENTITIES = {
    "storm": ("ThreatActor", "storm-0558", "cloud intrusions"),
    "storm_apart": ("ThreatActor", "storm group", "tracked since 0558"),
    "aptc36": ("ThreatActor", "apt-c-36", "espionage group"),
    "aptc_apart": ("Malware", "apt 36 loader", "c variant"),
}


def test_full_text_search_finds_each_term_whole(client, raw_driver, rest):
    """2026-11-29: on the real indexes (their definitions, so the analyzer every deployment uses) a CVE id, an advisory
    id, an actor id and a hyphenated, slashed or dotted word find, through ``GET /search``, only the records that hold
    the term: not those holding some of its tokens (``CVE-2021-44228``, ``2021``), nor all of them apart. Terms are
    still all required, and a term without a token (``*``) is left out beside others. The indexes this test creates
    are dropped again."""
    import text_search

    with raw_driver.session() as session:
        for key, (label, title, summary) in _SPLIT_TERM_REPORTS.items():
            prefix = "alienvault_otx:it-" if label == "ThreatReport" else "cisa_ics:IT-"
            session.run(
                f"CREATE (:{label}:{LABEL} {{record_ref: $ref, uuid: $uuid, title: $title, summary: $summary, "
                "tlp: 'white', edgeguard_managed: true})",
                ref=prefix + key,
                uuid="u-ft-" + key,
                title=title,
                summary=summary,
            ).consume()
        for key, (label, name, description) in _SPLIT_TERM_ENTITIES.items():
            session.run(
                f"CREATE (:{label}:{LABEL} {{name: $name, uuid: $uuid, description: $description, "
                "edgeguard_managed: true})",
                name=name,
                uuid="u-fe-" + key,
                description=description,
            ).consume()
    before = _index_names(raw_driver)

    def reports(q):
        resp = rest.get("/search", params={"q": q, "kind": "reports", "limit": 50})
        assert resp.status_code == 200, (q, resp.text)
        return sorted(h["record_ref"].split(":", 1)[1].lower().removeprefix("it-") for h in resp.json()["reports"])

    def entities(q):
        resp = rest.get("/search", params={"q": q, "kind": "entities", "limit": 50})
        assert resp.status_code == 200, (q, resp.text)
        return sorted(h["name"] for h in resp.json()["entities"])

    try:
        with raw_driver.session() as session:
            for definition in text_search.FULLTEXT_INDEX_DEFINITIONS.values():
                session.run(definition).consume()
            session.run("CALL db.awaitIndexes(120)").consume()
        assert reports("CVE-2021-41617") == ["cve_id"]
        assert reports("cve-2021-41617") == ["cve_id"]  # the analyzer lower-cases both sides
        assert reports("ICSA-26-295-11") == ["icsa_id"]
        assert reports("a/b") == ["slash"]
        assert reports("zero-day") == ["hyph"]
        assert reports("foo.bar") == ["dot"]
        assert reports("CVE-2021-41617 OpenSSH") == ["cve_id"]
        assert reports("CVE-2021-41617 Log4Shell") == []  # every term required
        assert reports("zero-day *") == ["hyph"]  # a term without a token is left out beside others
        assert reports("*") == []
        assert entities("Storm-0558") == ["storm-0558"]
        assert entities("APT-C-36") == ["apt-c-36"]
        _t9_7_runs_without_a_parse_error(rest)
    finally:
        with raw_driver.session() as session:
            for name in sorted(_index_names(raw_driver) - before):
                session.run(f"DROP INDEX `{name}` IF EXISTS").consume()
    assert _index_names(raw_driver) == before


def test_full_text_search_on_the_real_indexes(client, raw_driver, rest):
    """``GET /search`` on the two full-text indexes created from their definitions (``text_search``): every term is
    required; the open reports that hold the words are found, the amber copy of the same record holds no text and is
    not; an entity without a TLP counts at the deployment default; every input of the T9-7 table runs without a Lucene
    parse error; a missing index is named in ``unavailable`` and 503 follows when every searched index is missing.
    The indexes this test creates are dropped again."""
    import text_search

    recs = _write_report_graph(client, raw_driver)
    before = _index_names(raw_driver)
    try:
        with raw_driver.session() as session:
            for definition in text_search.FULLTEXT_INDEX_DEFINITIONS.values():
                session.run(definition).consume()
            session.run("CALL db.awaitIndexes(120)").consume()
        body = rest.get("/search?q=IOCONTROL%20cyberweapon").json()
        assert body["terms"] == ["IOCONTROL", "cyberweapon"] and body["unavailable"] == []
        assert sorted(h["record_ref"] for h in body["reports"]) == sorted(
            [recs["a"]["record_ref"], recs["d"]["record_ref"]]
        )
        assert all(h["text_withheld"] is False and h["score"] > 0 for h in body["reports"])
        assert rest.get("/search?q=IOCONTROL%20shellshock").json()["reports"] == []  # AND: both words required
        green = rest.get("/search?q=ChinaZ&kind=reports").json()
        assert [h["record_ref"] for h in green["reports"]] == [recs["b"]["record_ref"]] and green["entities"] == []
        entities = rest.get("/search?q=emotet&kind=entities").json()
        assert entities["reports"] == [] and entities["entities"][0]["name"] == "emotet"
        assert entities["entities"][0]["node_label"] == "Malware" and entities["entities"][0]["tlp"] == "white"
        _t9_7_runs_without_a_parse_error(rest)
        assert len(rest.get("/search", params={"q": "IOCONTROL​"}).json()["reports"]) == 2
        with raw_driver.session() as session:
            session.run(f"DROP INDEX {text_search.REPORT_TEXT_INDEX} IF EXISTS").consume()
        partial = rest.get("/search?q=emotet").json()
        assert partial["unavailable"] == ["report_text"] and partial["entities"][0]["name"] == "emotet"
        gone = rest.get("/search?q=emotet&kind=reports")
        assert gone.status_code == 503 and "unavailable" in gone.json()["detail"].lower()
    finally:
        with raw_driver.session() as session:
            for name in sorted(_index_names(raw_driver) - before):
                session.run(f"DROP INDEX `{name}` IF EXISTS").consume()
    assert _index_names(raw_driver) == before


# ---------------------------------------------------------------------------
# STIX report SDOs on stored nodes (2026-11-28; build spec PR9-4, T9-12, T9-20)
# ---------------------------------------------------------------------------


def _strict_stix(body):
    import copy

    import stix2

    stix2.parse(copy.deepcopy(body), allow_custom=False)


def _report_sdo(body):
    (report,) = [o for o in body["objects"] if o["type"] == "report"]
    return report


def test_stix_report_exports_on_stored_nodes(client, raw_driver, rest):
    """T9-20 (STIX part): ``/stix/export/report/`` on the stored report graph. Twice byte-identical and strictly
    parseable; the report SDO is the same at depth 1 / limit 1; ``object_refs`` name EdgeGuard targets only (the
    partner malware is neither referenced nor counted) and every included SDO; the amber copy has no text and is
    marked AMBER; the undated pulse without links answers the empty bundle with the unlinked header; the advisory
    carries its pair facts without the summary; a CVE bundle holds the three advisories on it, each as its own export,
    and no ThreatReport."""
    import stix2

    import stix_exporter

    recs = _write_report_graph(client, raw_driver)
    a_ref = recs["a"]["record_ref"]
    first = rest.get(f"/stix/export/report/{a_ref}")
    second = rest.get(f"/stix/export/report/{a_ref}")
    assert first.status_code == 200 and first.content == second.content
    assert "X-EdgeGuard-Report-Unlinked" not in first.headers
    body = first.json()
    _strict_stix(body)
    report = _report_sdo(body)
    assert report["name"] == recs["a"]["title"] and report["report_types"] == ["threat-report"]
    partner = stix_exporter._stix_ref_for("Malware", {"name": "partner-family"})
    assert partner not in report["object_refs"]
    assert report["x_edgeguard_object_ref_counts"] == {
        "REPORTS_MALWARE": 1,
        "REPORTS_ACTOR": 1,
        "REPORTS_INDICATOR": 1,
        "REPORTS_CVE": 1,
        "REPORTS_TECHNIQUE": 13,
        "STATES_TARGETED_SECTOR": 1,
    }
    assert len(report["object_refs"]) == 18 and report["object_refs"] == sorted(report["object_refs"])
    assert report["x_edgeguard_cited_ids"] == ["T1059"]
    included = {
        o["id"]
        for o in body["objects"]
        if o["type"] not in ("report", "marking-definition", "extension-definition")
        and o["id"] != stix_exporter.EDGEGUARD_IDENTITY_ID
    }
    assert included == set(report["object_refs"]), "limit 100 includes every referenced object here"
    small = rest.get(f"/stix/export/report/{a_ref}?depth=1&limit=1").json()
    _strict_stix(small)
    assert _report_sdo(small) == report, "object_refs come from the graph only"
    assert {o["type"] for o in small["objects"]} == {
        "report",
        "malware",
        "intrusion-set",
        "identity",
        "extension-definition",
        "marking-definition",
    }

    amber = rest.get(f"/stix/export/report/{recs['c']['record_ref']}").json()
    _strict_stix(amber)
    amber_report = _report_sdo(amber)
    assert amber_report["object_marking_refs"] == [stix2.TLP_AMBER.id]
    assert "description" not in amber_report and "labels" not in amber_report
    assert amber_report["name"] == f"AlienVault OTX pulse {recs['c']['record_id']}"
    assert recs["a"]["title"] not in str(amber)

    unlinked = rest.get(f"/stix/export/report/{recs['d']['record_ref']}")
    assert unlinked.status_code == 200 and unlinked.headers["X-EdgeGuard-Report-Unlinked"] == "true"
    assert not [o for o in unlinked.json()["objects"] if o["type"] == "report"]

    v = rest.get(f"/stix/export/report/{recs['v']['record_ref']}").json()
    _strict_stix(v)
    v_report = _report_sdo(v)
    assert v_report["x_edgeguard_advises_on_cve"] == [
        {
            "cve_id": "CVE-2021-44228",
            "summary_truncated": False,
            "remediation_categories": ["vendor_fix"],
            "affected_product_names": ["openPDC"],
            "affected_product_count": 1,
            "affected_products_truncated": False,
        }
    ]

    cve = rest.get("/stix/export/cve/CVE-2021-44228").json()
    _strict_stix(cve)
    advisories = {o["id"]: o for o in cve["objects"] if o["type"] == "report"}
    assert len(advisories) == 3
    for key in ("v", "w", "x"):
        own = _report_sdo(rest.get(f"/stix/export/report/{recs[key]['record_ref']}").json())
        assert advisories[own["id"]] == own, key
    assert all(o["report_types"] == ["vulnerability"] for o in advisories.values())
    shallow = rest.get("/stix/export/cve/CVE-2021-44228?depth=1").json()
    assert not [o for o in shallow["objects"] if o["type"] == "report"]
    capped = rest.get("/stix/export/cve/CVE-2021-44228?limit=1").json()
    first = min(recs[k]["record_ref"] for k in ("v", "w", "x"))
    (only,) = [o for o in capped["objects"] if o["type"] == "report"]
    assert only["id"] == stix_exporter._report_stix_id(first), "the first advisory by record_ref"

    # A partner's ADVISES_ON_CVE edge links an EdgeGuard CVE (the writer then writes none of its own): the CVE is
    # referenced, but the partner edge's facts are not the advisory's statement and do not leave.
    with raw_driver.session() as session:
        session.run(
            f"MATCH (v:VulnerabilityAdvisory {{record_ref: $v}}) "
            f"CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2020-0001', uuid: 'u-c2', edgeguard_managed: true}}) "
            "CREATE (v)-[:ADVISES_ON_CVE {remediation_categories: ['partner_fix'], affected_product_count: 9}]->(c)",
            v=recs["v"]["record_ref"],
        ).consume()
    v_again = _report_sdo(rest.get(f"/stix/export/report/{recs['v']['record_ref']}").json())
    assert {"cve_id": "CVE-2020-0001"} in v_again["x_edgeguard_advises_on_cve"]
    assert v_again["x_edgeguard_object_ref_counts"]["ADVISES_ON_CVE"] == 2


def test_object_refs_keep_the_records_own_list_ahead_of_the_join_members(client, raw_driver):
    """T9-12 on Neo4j: a pulse with 2,000 listed (``source_report``) and 1,000 join (``otx_pulse_attribute``) indicator
    links whose join members sort first by key: the 2,000 listed ones are referenced, the flag is set and the count is
    3,000; Query B includes the first ``limit`` listed ones by ``(indicator_type, value)``; a partner indicator is
    neither referenced nor counted."""
    import report_records as rr
    from stix_exporter import StixExporter, _stix_ref_for

    ref = "alienvault_otx:" + "c" * 24
    with raw_driver.session() as session:
        session.run(
            f"""
            CREATE (r:ThreatReport:{LABEL} {{record_ref: $ref, record_id: $rid, uuid: $uuid, tlp: 'white',
                    edgeguard_managed: true, title: 'capped pulse', source: ['alienvault_otx'],
                    published: datetime('2026-11-01T00:00:00Z'), first_imported_at: datetime('2026-11-02T00:00:00Z'),
                    last_updated: datetime('2026-11-03T00:00:00Z'), links_updated_at: datetime('2026-11-04T00:00:00Z'),
                    indicator_count: 3001, indicators_listed: 2000}})
            WITH r
            UNWIND range(0, 2999) AS k
            CREATE (i:Indicator:{LABEL} {{indicator_type: 'domain',
                    value: CASE WHEN k < 2000 THEN 'z' ELSE 'a' END + right('0000' + toString(k), 5) + '.example',
                    uuid: 'u-cap-' + toString(k), edgeguard_managed: true}})
            CREATE (r)-[:REPORTS_INDICATOR {{edgeguard_managed: true,
                    match_type: CASE WHEN k < 2000 THEN 'source_report' ELSE 'otx_pulse_attribute' END}}]->(i)
            WITH r LIMIT 1
            CREATE (p:Indicator:{LABEL} {{indicator_type: 'domain', value: '0-partner.example', uuid: 'u-cap-partner'}})
            CREATE (r)-[:REPORTS_INDICATOR {{match_type: 'source_report'}}]->(p)
            """,
            ref=ref,
            rid="c" * 24,
            uuid=rr.report_uuid(ref, "ThreatReport"),
        ).consume()
    exporter = StixExporter(client)
    bundle = exporter.export_report(ref, limit=500)
    _strict_stix(bundle)
    report = _report_sdo(bundle)
    listed = {
        _stix_ref_for("Indicator", {"indicator_type": "domain", "value": f"z{k:05d}.example"}) for k in range(2000)
    }
    joined = {
        _stix_ref_for("Indicator", {"indicator_type": "domain", "value": f"a{k:05d}.example"})
        for k in range(2000, 3000)
    }
    assert set(report["object_refs"]) == listed and not joined & set(report["object_refs"])
    assert _stix_ref_for("Indicator", {"indicator_type": "domain", "value": "0-partner.example"}) not in listed
    assert report["x_edgeguard_object_refs_truncated"] is True
    assert report["x_edgeguard_object_ref_counts"]["REPORTS_INDICATOR"] == 3000
    included = {o["id"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert included == {
        _stix_ref_for("Indicator", {"indicator_type": "domain", "value": f"z{k:05d}.example"}) for k in range(500)
    }


def test_the_records_own_list_is_read_from_edgeguard_s_edges_only(client, raw_driver, rest):
    """A partner's ``REPORTS_INDICATOR`` edge with ``match_type: 'source_report'`` does not put its target in the
    record's own list. ``b00008`` (EdgeGuard's join edge, ``otx_pulse_attribute``, beside the partner's) and
    ``b00009`` (the partner's edge alone) rank with the join members, so ``limit=3`` includes the three listed
    indicators ``z00000``-``z00002`` (both partner-joined ones sort before them by value). Both stay referenced and
    counted, and REST shows the match types of EdgeGuard's edges: ``otx_pulse_attribute`` and none."""
    import report_records as rr
    from stix_exporter import StixExporter, _stix_ref_for

    ref = "alienvault_otx:" + "d" * 24
    with raw_driver.session() as session:
        session.run(
            f"""
            CREATE (r:ThreatReport:{LABEL} {{record_ref: $ref, record_id: $rid, uuid: $uuid, tlp: 'white',
                    edgeguard_managed: true, title: 'pulse with partner edges', source: ['alienvault_otx'],
                    published: datetime('2026-11-01T00:00:00Z'), first_imported_at: datetime('2026-11-02T00:00:00Z'),
                    last_updated: datetime('2026-11-03T00:00:00Z'), links_updated_at: datetime('2026-11-04T00:00:00Z'),
                    indicator_count: 5, indicators_listed: 3}})
            WITH r
            UNWIND [['z00000', 'source_report'], ['z00001', 'source_report'], ['z00002', 'source_report'],
                    ['a00003', 'otx_pulse_attribute'], ['a00004', 'otx_pulse_attribute'],
                    ['b00008', 'otx_pulse_attribute'], ['b00009', null]] AS pair
            CREATE (i:Indicator:{LABEL} {{indicator_type: 'domain', value: pair[0] + '.example',
                    uuid: 'u-own-' + pair[0], edgeguard_managed: true}})
            FOREACH (_ IN CASE WHEN pair[1] IS NULL THEN [] ELSE [1] END |
                CREATE (r)-[:REPORTS_INDICATOR {{edgeguard_managed: true, match_type: pair[1]}}]->(i))
            FOREACH (_ IN CASE WHEN pair[0] STARTS WITH 'b' THEN [1] ELSE [] END |
                CREATE (r)-[:REPORTS_INDICATOR {{match_type: 'source_report', sources: ['partner']}}]->(i))
            """,
            ref=ref,
            rid="d" * 24,
            uuid=rr.report_uuid(ref, "ThreatReport"),
        ).consume()

    def sid(name):
        return _stix_ref_for("Indicator", {"indicator_type": "domain", "value": f"{name}.example"})

    names = ["z00000", "z00001", "z00002", "a00003", "a00004", "b00008", "b00009"]
    bundle = StixExporter(client).export_report(ref, depth=2, limit=3)
    _strict_stix(bundle)
    report = _report_sdo(bundle)
    assert set(report["object_refs"]) == {sid(n) for n in names}
    assert report["x_edgeguard_object_ref_counts"]["REPORTS_INDICATOR"] == 7
    included = {o["id"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert included == {sid("z00000"), sid("z00001"), sid("z00002")}

    detail = {e["relationship_type"]: e for e in rest.get(f"/reports/{ref}").json()["links"]}["REPORTS_INDICATOR"]
    match_types = {i["value"]: i["match_type"] for i in detail["items"]}
    assert match_types == {
        "z00000.example": "source_report",
        "z00001.example": "source_report",
        "z00002.example": "source_report",
        "a00003.example": "otx_pulse_attribute",
        "a00004.example": "otx_pulse_attribute",
        "b00008.example": "otx_pulse_attribute",
        "b00009.example": None,
    }


# ---------------------------------------------------------------------------
# An alert and what is stored of its answer
# ---------------------------------------------------------------------------


@pytest.fixture
def alerts(client, raw_driver):
    """``process_alert`` on the graph; the nodes it writes get the suite's label afterwards, so that they are cleaned."""
    from alert_processor import AlertProcessor

    client.close()  # the processor opens the client's connection itself
    processor = AlertProcessor(neo4j_client=client)

    def process(alert_id, value):
        answer = processor.process_alert(
            {
                "alert_id": alert_id,
                "source": "wazuh",
                "zone": "finance",
                "timestamp": "2026-10-16T00:00:00+00:00",
                "tags": ["finance", "healthcare"],
                "threat": {"indicator": value, "type": "ip", "severity": 7},
            }
        )
        with raw_driver.session() as session:
            stored = session.run(
                "MATCH (a:Alert {alert_id: $alert_id})-[:INVOLVES]->(i:Indicator) "
                "RETURN a {.enriched, .enrichment_data, .source, .severity, zone: a.zone} AS alert, "
                "i {.value, .indicator_type, .zone} AS indicator",
                alert_id=alert_id,
            ).single(strict=True)
        return answer, stored["alert"], stored["indicator"]

    yield process
    with raw_driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


def test_an_alert_is_stored_with_its_indicator_zones_and_answer(alerts):
    answer, alert, indicator = alerts("it-alert-1", "192.0.2[.]50")
    assert answer.enriched is True and answer.query_metadata["indicator_found"] is True
    assert indicator == {"value": "192.0.2.50", "indicator_type": "ipv4", "zone": ["finance", "healthcare"]}
    assert (alert["source"], alert["severity"], alert["zone"]) == ("wazuh", 7, ["finance"])
    assert alert["enriched"] is True
    assert json.loads(alert["enrichment_data"]) == {"metadata": answer.query_metadata, "enrichment": answer.enrichment}


def test_an_alert_whose_lookup_failed_is_stored_as_not_enriched(alerts, monkeypatch):
    """A lookup the database did not answer is not stored as "nothing known": the Alert node says ``enriched`` false
    and holds the reason, without the server's address. The same alert processed again is stored as enriched."""
    import neo4j

    original = neo4j.Session.run

    def run(session, query, parameters=None, **kwargs):
        if "as actors" in str(getattr(query, "text", query)):
            raise neo4j.exceptions.ServiceUnavailable("Couldn't connect to graph.example.com:7687")
        return original(session, query, parameters, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(neo4j.Session, "run", run)
        answer, alert, _indicator = alerts("it-alert-2", "203.0.113.5")
    assert answer.enriched is False
    assert alert["enriched"] is False
    assert json.loads(alert["enrichment_data"])["metadata"]["error"] == "Graph database unavailable"
    assert "graph.example.com" not in alert["enrichment_data"]

    answer, alert, _indicator = alerts("it-alert-2", "203.0.113.5")
    assert answer.enriched is True and alert["enriched"] is True
    assert "error" not in json.loads(alert["enrichment_data"])["metadata"]


def test_an_alert_that_comes_again_does_not_keep_its_former_answer(alerts, client, monkeypatch):
    """The database is gone from the lookup on, so the failure cannot be stored either: the Alert node says
    ``enriched`` false and holds no answer, not the one of the first delivery."""
    _answer, alert, _indicator = alerts("it-alert-3", "203.0.113.5")
    assert alert["enriched"] is True and alert["enrichment_data"]
    monkeypatch.setattr(client, "update_alert_enrichment_status", lambda **_kw: False)
    _answer, alert, _indicator = alerts("it-alert-3", "203.0.113.5")
    assert alert["enriched"] is False and alert["enrichment_data"] is None
