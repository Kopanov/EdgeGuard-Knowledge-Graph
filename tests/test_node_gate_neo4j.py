"""A node only restricted records report stays out of every answer, on a real Neo4j (2026-12-24, S5).

The node compile gives such a node a restricted ``tlp`` (``node_view``), and every surface serves a node by
``link_tlp.node_served``: the REST routes, GraphQL, the STIX exports, the Wazuh lists and the alert enrichment.

The graph holds, for every label, an open node and a held one (``tlp`` amber, its texts and keys name ``MARKS``), and
every link kind in all four directions between them, each link open: only the node gate can keep a held node out. Two
reports, an open pulse and an open advisory, name both; a third names held nodes only.

1. No answer of a surface names a held node, and a request for a held node answers as one for an unknown value.
2. Each gate matters: with one gate taken out of one statement as it is sent, the answer changes. A reader without a
   gate, or a gate on the wrong variable, fails 1 or 2; ``IDLE_GATES`` names the gates another one stands behind.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only
nodes labelled ``EdgeGuardIT``, refuses any other node.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)
from test_api_restricted_links_gate_neo4j import _api_modules  # noqa: E402

import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import node_view  # noqa: E402
import report_links  # noqa: E402
import text_search  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

MARKS = ("heldback", "CVE-2099-6666", "T6666", "TA6666", "S6666", "198.51.100.66", "f" * 64)  # no answer may name one
CAMPAIGN_MARK = "withheld campaign"  # STIX exports a restricted campaign with its marking; no other answer names one

# label -> (its key property, the open node's value, the held node's)
NODES: Dict[str, Tuple[str, str, str]] = {
    "Indicator": ("value", "open.example", "heldback.example"),
    "Malware": ("name", "openware", "heldback malware"),
    "ThreatActor": ("name", "open actor", "heldback actor"),
    "Technique": ("mitre_id", "T1001", "T6666"),
    "Tactic": ("mitre_id", "TA0001", "TA6666"),
    "Tool": ("mitre_id", "S0001", "S6666"),
    "CVE": ("cve_id", "CVE-2024-0001", "CVE-2099-6666"),
    "Vulnerability": ("cve_id", "CVE-2024-0001", "CVE-2099-6666"),
    "Campaign": ("name", "open campaign", CAMPAIGN_MARK),
}
OTHER_KINDS = (
    ("RUNS", "ThreatActor", "Campaign"),
    ("PART_OF_CAMPAIGN", "Indicator", "Campaign"),
    ("PART_OF_CAMPAIGN", "Malware", "Campaign"),
    ("REFERS_TO", "Vulnerability", "CVE"),
)
# a pattern of a gate's text -> why no answer needs that gate
IDLE_GATES: Dict[str, str] = {
    r"^c .*\(c:Campaign\) WHERE \(\(c\.\S+ = true OR \S+ = true\) AND$|^n \[MATCH \(n:Campaign\)": "the campaign's own level is asked beside it (``campaign_evidence.open_tlp``)",
    r"^c \[MATCH \(c:CVE \{cve_id: \$cve_id\}\)": "the advisories of a CVE the STIX export has already found",
    r"^t \[MATCH \(c:CVE \{cve_id: \$cve_id\}\).*r:ThreatReport": "an advisory has no link of a pulse's kinds",
    r"^t \[MATCH \(r\) WHERE .* END AS (techniques|cve_links), COUNT \{ MATCH \(r\)-\[:REPORTS_INDICATOR\]": "GraphQL shows no count of a report's indicators",
    r"^n \[MATCH \(n:Indicator\)-\[r\]-\(related\)": "the indicator the gated lookup has just found",
    r"^n \[UNWIND \$rows": "the item edges of a held node are restricted themselves",
    r"^t \[MATCH \(r:\w+\) WHERE r.record_ref = .*(RETURN|_nodes,) COLLECT": "an object not among the report's refs is dropped",
}
PULSE, HELD_PULSE = "alienvault_otx:" + "a" * 24, "alienvault_otx:" + "b" * 24
ADVISORY = "cisa_ics:ICSA-24-001-01"
UNKNOWN = {"heldback.example": "nobody.example", "CVE-2099-6666": "CVE-2099-7777", "T6666": "T7777"}


def _kinds() -> List[Tuple[str, str, str]]:
    kinds = {tuple(k) for k in link_tlp.COMPILED_KINDS} | set(OTHER_KINDS)
    return sorted(k for k in kinds if k[1] in NODES and (k[2] in NODES or k[2] == "Sector"))


def _plant(session) -> None:
    session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
    session.run(f"CREATE (:Sector:{LABEL} {{name: 'energy', uuid: 's-energy', edgeguard_managed: true}})").consume()
    for label, (key, shown, held) in NODES.items():
        for value, tlp in ((shown, "white"), (held, "amber")):
            text = value if label == "Campaign" else f"{'heldback' if tlp == 'amber' else 'open'} {label}"
            props: Dict[str, Any] = {
                "uuid": f"u-{label}-{tlp}",
                "tlp": tlp,
                "zone": ["energy", "finance"],
                "source": ["alienvault_otx"],
                "edgeguard_managed": True,
                "active": True,
                "name": text,
                "description": text,
                "type": label.lower(),
                key: value,
            }
            if label == "Indicator":
                props["indicator_type"] = "domain"
            if label in ("CVE", "Vulnerability"):
                props.update(cvss_score=9.8, severity="CRITICAL")
            session.run(f"CREATE (n:{label}:{LABEL}) SET n = $props", props=props).consume()
    # an open and a held value of the other indicator types a reader asks for
    for kind, shown, held in (("ipv4", "203.0.113.1", "198.51.100.66"), ("hash", "a" * 64, "f" * 64)):
        for value, tlp in ((shown, "white"), (held, "amber")):
            session.run(
                f"CREATE (:Indicator:{LABEL} {{uuid: $value, indicator_type: $kind, value: $value, tlp: $tlp, "
                "zone: ['energy', 'finance'], source: ['alienvault_otx'], edgeguard_managed: true, active: true})",
                value=value,
                kind=kind,
                tlp=tlp,
            ).consume()
    # a restricted-only node that a merge folded into an open one: its name is in the list no surface shows
    session.run(
        f"MATCH (n:{LABEL}) WHERE (n:Malware OR n:ThreatActor) AND n.tlp = 'white' "
        "SET n.merged_from_restricted = ['heldback folded'], n.merged_from = ['folded name']"
    ).consume()
    # a CVE whose CVE node is open and whose Vulnerability node is held
    session.run(
        f"CREATE (:CVE:{LABEL} {{uuid: 'u-mixed', cve_id: 'CVE-2024-0002', name: 'open twin', description: 'open twin', "
        "tlp: 'white', zone: ['energy'], source: ['nvd'], edgeguard_managed: true, active: true, severity: 'HIGH'}) "
        f"CREATE (:Vulnerability:{LABEL} {{uuid: 'u-mixed-held', cve_id: 'CVE-2024-0002', name: 'heldback twin', "
        "description: 'heldback twin', tlp: 'amber', zone: ['energy'], source: ['alienvault_otx'], severity: 'LOW', "
        "edgeguard_managed: true, active: true, cvss_score: 1.1})"
    ).consume()
    for rel, start, end in _kinds():
        session.run(
            f"MATCH (a:{start}:{LABEL}), (b:{end}:{LABEL}) WHERE a <> b "
            f"CREATE (a)-[:{rel} {{edgeguard_managed: true, tlp: 'white', sources: ['alienvault_otx']}}]->(b)"
        ).consume()
    # an open actor only the held malware leads to
    session.run(
        f"MATCH (m:Malware:{LABEL} {{tlp: 'amber'}}) CREATE (:ThreatActor:{LABEL} {{uuid: 'u-behind', "
        "name: 'actor behind', tlp: 'white', edgeguard_managed: true}})<-[:ATTRIBUTED_TO {edgeguard_managed: true, "
        "tlp: 'white'}]-(m)".replace("}})<-", "})<-")
    ).consume()
    for label, ref, which in (
        ("ThreatReport", PULSE, None),
        ("ThreatReport", HELD_PULSE, "amber"),
        ("VulnerabilityAdvisory", ADVISORY, None),
    ):
        session.run(
            f"CREATE (r:{label}:{LABEL} {{record_ref: $ref, record_id: split($ref, ':')[1], uuid: $uuid, tlp: 'white', "
            "edgeguard_managed: true, source: [split($ref, ':')[0]], title: 'an open report', zone: ['energy'], "
            "published: datetime('2026-11-20T00:00:00Z'), first_imported_at: datetime(), last_updated: datetime()})",
            ref=ref,
            uuid=f"u-{ref}",
        ).consume()
        for rel, spec in report_links.LINK_TARGETS.items():
            if spec.label not in NODES or (rel == "ADVISES_ON_CVE") != (label == "VulnerabilityAdvisory"):
                continue
            session.run(
                f"MATCH (r:{label}:{LABEL} {{record_ref: $ref}}), (t:{spec.label}:{LABEL}) "
                "WHERE $which IS NULL OR t.tlp = $which "
                f"CREATE (r)-[:{rel} {{edgeguard_managed: true, tlp: 'white', match_type: 'source_report', "
                "source_refs: [$ref]}]->(t)",
                ref=ref,
                which=which,
            ).consume()


# ---------------------------------------------------------------------------
# The surfaces
# ---------------------------------------------------------------------------


class Surfaces:
    """Every reader by a name; each gives its answer as text."""

    def __init__(self, client, rest, graphql_api):
        self.client, self.rest, self.graphql_api = client, rest, graphql_api

    def get(self, path: str) -> str:
        response = self.rest.get(path)
        counts = {k: v for k, v in response.headers.items() if k.startswith("x-edgeguard")}
        return f"{response.status_code} {sorted(counts.items())} {_text(response)}"

    def post(self, path: str, **body: Any) -> str:
        response = self.rest.post(path, json=body)
        return f"{response.status_code} {_text(response)}"

    def graphql(self, query: str) -> str:
        result = self.graphql_api.schema.execute_sync(query)
        assert result.errors is None, result.errors
        return json.dumps(result.data, sort_keys=True)

    def search(self, text: str) -> str:
        """The hits of the full-text search: the rest of its answer repeats the words asked for."""
        response = self.rest.get("/search", params={"q": text})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["unavailable"] == [], body
        return json.dumps(_scrub([body["entities"], body["reports"]]), sort_keys=True)

    def alert(self, value: str) -> str:
        from alert_processor import AlertProcessor

        answer = AlertProcessor(neo4j_client=self.client).enrich_alert_read_only(
            {"alert_id": "it-gate", "zone": "energy", "threat": {"indicator": value, "type": "domain"}}
        )
        return json.dumps(_scrub([answer.enrichment, answer.query_metadata]), sort_keys=True, default=str)


_VOLATILE = re.compile(r"time|timestamp|created|modified|valid_from|first_observed|last_observed|query_ms|duration")


def _scrub(value: Any) -> Any:
    """*value* without what differs between two equal answers: the times and a bundle's random id; lists sorted."""
    if isinstance(value, dict):
        return {
            k: _scrub(v)
            for k, v in value.items()
            if not _VOLATILE.search(k) and not (k == "id" and str(v).startswith("bundle--"))
        }
    if isinstance(value, list):
        return sorted((_scrub(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    return value


def _text(response) -> str:
    try:
        return json.dumps(_scrub(response.json()), sort_keys=True)
    except ValueError:
        return "\n".join(sorted(response.text.splitlines()))


_NODE_LISTS = {
    "threatActors": "name description",
    "malware": "name description",
    "techniques": "techniqueId name",
    "tactics": "tacticId name",
    "campaigns": "name",
}
_PULSE_FIELDS = "recordRef title malware malwareTotal actors actorsTotal cves cvesTotal techniques techniquesTotal"
_ADVISORY_FIELDS = "recordRef title cvesTotal cves { cveId summary }"
READERS: Dict[str, Callable[[Surfaces], str]] = {
    **{
        f"query: {text}": lambda s, text=text: s.post("/query", query=text, limit=100)
        for text in ("cve", "actor", "ip", "domain indicators", "hash", "show everything")
    },
    "search open indicator": lambda s: s.post("/search/indicator", value="open.example"),
    "zone": lambda s: s.get("/zone/energy?limit=100"),
    "indicators": lambda s: s.get("/indicators?limit=100"),
    "vulnerabilities": lambda s: s.get("/vulnerabilities?limit=100"),
    "reports": lambda s: s.get("/reports?limit=100"),
    "reports linked": lambda s: s.get("/reports?linked=true"),
    "reports unlinked": lambda s: s.get("/reports?linked=false"),
    "report detail": lambda s: s.get(f"/reports/{PULSE}"),
    "advisory detail": lambda s: s.get(f"/reports/{ADVISORY}"),
    "held report detail": lambda s: s.get(f"/reports/{HELD_PULSE}"),
    "advisories of an open CVE": lambda s: s.get("/vulnerabilities/CVE-2024-0001/advisories"),
    "wazuh indicators": lambda s: s.get("/export/wazuh/cdb?list=indicators"),
    "wazuh cves": lambda s: s.get("/export/wazuh/cdb?list=cves"),
    **{
        f"explore {view}": lambda s, view=view: s.get(f"/graph/explore?view={view}&limit=100")
        for view in ("attacks", "actors", "indicators", "vulnerabilities")
    },
    "actor summary": lambda s: s.get("/actors/open%20actor/summary"),
    **{
        f"stix {kind}": lambda s, kind=kind, ident=ident: s.get(f"/stix/export/{kind}/{ident}")
        for kind, ident in (
            ("indicator", "open.example"),
            ("actor", "open actor"),
            ("technique", "T1001"),
            ("cve", "CVE-2024-0001"),
            ("report", PULSE),
        )
    },
    "stix cve of mixed twins": lambda s: s.get("/stix/export/cve/CVE-2024-0002"),
    "stix advisory": lambda s: s.get(f"/stix/export/report/{ADVISORY}"),
    "graphql cve": lambda s: s.graphql('{ cve(cveId: "CVE-2024-0001") { cveId description } }'),
    "graphql vulnerabilities": lambda s: s.graphql("{ vulnerabilities(filter: {limit: 100}) { cveId } }"),
    "graphql indicators": lambda s: s.graphql("{ indicators(filter: {limit: 100}) { value } }"),
    "graphql tools": lambda s: s.graphql("{ tools(limit: 100) { name mitreId } }"),
    **{
        f"graphql {field} managed={managed}": lambda s, field=field, managed=managed: s.graphql(
            f"{{ {field}(filter: {{limit: 100, edgeguardManagedOnly: {managed}}}) {{ {_NODE_LISTS[field]} }} }}"
        )
        for field in _NODE_LISTS
        for managed in ("true", "false")
    },
    "graphql threatReports": lambda s: s.graphql(f"{{ threatReports {{ {_PULSE_FIELDS} }} }}"),
    "graphql vulnerabilityAdvisories": lambda s: s.graphql(f"{{ vulnerabilityAdvisories {{ {_ADVISORY_FIELDS} }} }}"),
    "graphql threatReport": lambda s: s.graphql(f'{{ threatReport(recordRef: "{PULSE}") {{ {_PULSE_FIELDS} }} }}'),
    "graphql vulnerabilityAdvisory": lambda s: s.graphql(
        f'{{ vulnerabilityAdvisory(recordRef: "{ADVISORY}") {{ {_ADVISORY_FIELDS} }} }}'
    ),
    # a word of the open and of the held entity of a label
    **{f"text search {word}": lambda s, word=word: s.search(word) for word in ("malware", "technique", "report")},
    "alert on an open indicator": lambda s: s.alert("open.example"),
}
# A request for a held node, by its key: the answer is the one for a value the graph does not hold.
LOOKUPS: Dict[str, Callable[[Surfaces, str], str]] = {
    "search|heldback.example": lambda s, v: s.post("/search/indicator", value=v),
    "alert|heldback.example": lambda s, v: s.alert(v),
    "stix indicator|heldback.example": lambda s, v: s.get(f"/stix/export/indicator/{v}"),
    "stix cve|CVE-2099-6666": lambda s, v: s.get(f"/stix/export/cve/{v}"),
    "stix technique|T6666": lambda s, v: s.get(f"/stix/export/technique/{v}"),
    "stix actor|heldback actor": lambda s, v: s.get(f"/stix/export/actor/{v}"),
    "actor summary|heldback actor": lambda s, v: s.get(f"/actors/{v}/summary"),
    "advisories|CVE-2099-6666": lambda s, v: s.get(f"/vulnerabilities/{v}/advisories"),
    "graphql cve|CVE-2099-6666": lambda s, v: s.graphql(f'{{ cve(cveId: "{v}") {{ cveId }} }}'),
    "reports of a CVE|CVE-2099-6666": lambda s, v: s.get(f"/reports?cve={v}"),
    "reports of an actor|heldback actor": lambda s, v: s.get(f"/reports?actor={v}"),
    "reports of a malware|heldback malware": lambda s, v: s.get(f"/reports?malware={v}"),
    "text search|heldback malware": lambda s, v: s.search(v),
    "text search|heldback actor": lambda s, v: s.search(v),
}


@pytest.fixture(scope="module")
def raw_driver():
    """The test database with the two full-text indexes: without them ``/search`` answers 503 to everything."""
    for driver in open_test_database():
        with driver.session() as session:
            names = "SHOW INDEXES YIELD name RETURN collect(name)"
            before = set(session.run(names).single(strict=True).value())
            for definition in text_search.FULLTEXT_INDEX_DEFINITIONS.values():
                session.run(definition).consume()
            session.run("CALL db.awaitIndexes(120)").consume()
        yield driver
        with driver.session() as session:
            for name in set(text_search.FULLTEXT_INDEX_DEFINITIONS) - before:
                session.run(f"DROP INDEX {name} IF EXISTS").consume()


@pytest.fixture
def surfaces(raw_driver, monkeypatch):
    from fastapi.testclient import TestClient

    with raw_driver.session() as session:
        _plant(session)
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    query_api, graphql_api = _api_modules()
    monkeypatch.setattr(query_api, "neo4j_client", client)
    monkeypatch.setattr(query_api, "_API_KEY", None)
    monkeypatch.setattr(graphql_api, "_client", client)
    limiter = getattr(query_api.app.state, "limiter", None)
    if limiter is not None:
        monkeypatch.setattr(limiter, "enabled", False)
    yield Surfaces(client, TestClient(query_api.app), graphql_api)
    client.close()


# ---------------------------------------------------------------------------
# 1. No answer names a held node
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reader", sorted(READERS))
def test_no_answer_names_a_held_node(surfaces, reader):
    answer = READERS[reader](surfaces)
    assert not answer.startswith(("4", "5")), answer[:400]
    marks = MARKS if reader.startswith("stix") else (*MARKS, CAMPAIGN_MARK)
    assert not [answer[max(0, answer.index(m) - 200) :][:400] for m in marks if m in answer]


@pytest.mark.parametrize("lookup", sorted(LOOKUPS))
def test_a_held_node_answers_as_an_unknown_value(surfaces, lookup):
    held = lookup.split("|")[1]
    unknown = UNKNOWN.get(held, "nobody at all")
    ask = LOOKUPS[lookup]
    assert ask(surfaces, held).replace(held, "@") == ask(surfaces, unknown).replace(unknown, "@")


def test_no_answer_names_a_node_of_another_system_without_a_judged_record(surfaces, raw_driver):
    """The held nodes as another system's, with an open level: ``edgeguard_enriched`` false alone keeps them from every
    reader (2026-12-27), and true serves them."""

    def named() -> Dict[str, bool]:
        answers = {reader: READERS[reader](surfaces) for reader in sorted(READERS)}
        assert not [a[:400] for a in answers.values() if a.startswith(("4", "5"))]
        found = {reader: any(m in answer for m in MARKS) for reader, answer in answers.items()}
        for lookup in sorted(LOOKUPS):
            held = lookup.split("|")[1]
            unknown = UNKNOWN.get(held, "nobody at all")
            ask = LOOKUPS[lookup]
            found[lookup] = ask(surfaces, held).replace(held, "@") != ask(surfaces, unknown).replace(unknown, "@")
        return found

    with raw_driver.session() as session:
        session.run(
            f"MATCH (n:{LABEL}) WHERE n.tlp = 'amber' AND any(l IN labels(n) WHERE l IN $labels) "
            "SET n.tlp = 'white', n.edgeguard_enriched = false, n.edgeguard_managed = null",
            labels=list(node_view.NODE_LABELS),
        ).consume()
    assert [reader for reader, names_one in named().items() if names_one] == []
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE n.edgeguard_enriched = false SET n.edgeguard_enriched = true").consume()
    assert sum(named().values()) > 40


# ---------------------------------------------------------------------------
# 2. Each gate matters
# ---------------------------------------------------------------------------


# ``link_tlp.node_open`` as it is sent, for any variable.
def _module(path: str) -> Any:
    spec = importlib.util.spec_from_file_location(Path(path).stem + "_under_test", TESTS.parent / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def test_the_demo_and_the_actor_export_read_open_nodes_and_links_only(surfaces, raw_driver):
    """The two scripts that read the graph themselves and whose result leaves the instance: the demo's selection and
    the export the public actor reference is built from. First every link is open, also without a ``tlp`` (white or
    clear, as the link compiler writes it), then none."""
    demo = _module("demo/alert_enrichment_demo.py").SELECTION_QUERY
    export = _module("scripts/build_canonical_threat_actors.py")._EXPORT_CYPHER

    def rows(statement: str, **params: Any) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [r.data() for r in session.run(statement, **params)]

    selected, actors = rows(demo, zone=None, limit=100), rows(export, mitre_source="mitre_attck")
    assert selected and actors and any(a["malware"] for a in actors)
    assert not [m for m in MARKS if m in json.dumps([selected, actors])]
    with raw_driver.session() as session:
        session.run(
            f"MATCH (:{LABEL})-[r]->(:{LABEL}) WHERE r.tlp IN ['white', 'clear', 'green'] REMOVE r.tlp"
        ).consume()
    assert (rows(demo, zone=None, limit=100), rows(export, mitre_source="mitre_attck")) == (selected, actors)
    with raw_driver.session() as session:
        session.run(f"MATCH (:{LABEL})-[r]->(:{LABEL}) SET r.tlp = 'amber'").consume()
    assert rows(demo, zone=None, limit=100) == []
    assert not any(a["malware"] for a in rows(export, mitre_source="mitre_attck"))
    # 2026-12-27: of a node another system created, only while EdgeGuard has an open record of it.
    with raw_driver.session() as session:
        session.run(f"MATCH (:{LABEL})-[r]->(:{LABEL}) SET r.tlp = null").consume()
        for mark, expected in ((True, (selected, actors)), (False, ([], [])), (None, ([], []))):
            session.run(
                f"MATCH (n:{LABEL}) SET n.edgeguard_managed = null, n.edgeguard_enriched = $mark", mark=mark
            ).consume()
            assert (rows(demo, zone=None, limit=100), rows(export, mitre_source="mitre_attck")) == expected


_GATE = re.compile(re.escape(link_tlp.node_open("VAR")).replace("VAR", r"(?P<v>\w+)", 1).replace("VAR", "(?P=v)"))


class _Sent:
    """``Session.run`` as the surfaces call it: the statements in order and, with *drop* ``(statement, n)``, that one
    sent with its gate number *n* replaced by ``true``."""

    def __init__(self, monkeypatch):
        import neo4j

        self.statements: List[str] = []
        self.drop: Optional[Tuple[str, int]] = None
        original = neo4j.Session.run

        def run(session, query, parameters=None, **kwargs):
            text = str(getattr(query, "text", query))
            if text not in self.statements:
                self.statements.append(text)
            if self.drop is not None and self.drop[0] == text:
                gate = list(_GATE.finditer(text))[self.drop[1]]
                query = text[: gate.start()] + "true" + text[gate.end() :]
            return original(session, query, parameters, **kwargs)

        monkeypatch.setattr(neo4j.Session, "run", run)

    def matters(self, ask: Callable[[], str]) -> Dict[Tuple[str, int], bool]:
        """Per gate of the statements *ask* sends, ``(statement, n)``: whether its loss changes the answer."""
        self.statements.clear()
        answer = ask()
        assert ask() == answer, "the answer is stable"
        found = {}
        for statement in list(self.statements):
            for n, _gate in enumerate(_GATE.finditer(statement)):
                self.drop = (statement, n)
                found[(statement, n)] = ask() != answer
                self.drop = None
        return found


def test_the_pattern_finds_the_gate():
    gated = f"MATCH (n) WHERE {link_tlp.node_served('n')} AND {link_tlp.node_open('m')} RETURN n"
    assert [g["v"] for g in _GATE.finditer(gated)] == ["n", "m"]


def _described(statement: str, n: int) -> str:
    """Gate number *n* of *statement* for a message: its variable, its pattern's label and the text before it."""
    gate = list(_GATE.finditer(statement))[n]
    text = " ".join(statement.split())
    before = " ".join(statement[: gate.start()].split())
    return f"{gate['v']} [{text[:70]}] ...{before[-170:]}"


def _on_a_sector(statement: str, n: int) -> bool:
    """Whether the gate is on a node its pattern names a sector: a word of the vocabulary, which has no level."""
    gate = list(_GATE.finditer(statement))[n]
    bound = re.findall(rf"\({gate['v']}(:\w+)?[ )]", statement[: gate.start()])
    return bool(bound) and [b for b in bound if b][-1:] == [":Sector"]


_REPORT_READERS = ("reports", "graphql threatReport", "graphql vulnerabilityAdvisor")


def test_every_gate_changes_an_answer(surfaces, monkeypatch):
    """Over every reader and every lookup: a gate no answer needs is listed in ``IDLE_GATES`` with its reason."""
    sent = _Sent(monkeypatch)
    needed: Dict[Any, bool] = {}
    asks = {r: lambda r=r: READERS[r](surfaces) for r in sorted(READERS)}
    asks |= {k: lambda k=k: LOOKUPS[k](surfaces, k.split("|")[1]) for k in sorted(LOOKUPS)}
    for name, ask in asks.items():
        for (statement, n), matters in sent.matters(ask).items():
            if _on_a_sector(statement, n):
                continue
            # REST and GraphQL read reports with one statement per filter or lookup, built of the same columns: a gate
            # of a column is one gate over all of them
            one = ("a report list", "COLLECT {" in statement) if name.startswith(_REPORT_READERS) else statement
            gate = (one, n if one is statement else 0, _described(statement, n))
            needed[gate] = needed.get(gate, False) or matters
    idle = sorted(gate[2] for gate, matters in needed.items() if not matters)
    unexplained = [text for text in idle if not any(re.search(why, text) for why in IDLE_GATES)]
    assert unexplained == [], "\n".join(unexplained)
    assert [why for why in IDLE_GATES if not any(re.search(why, text) for text in idle)] == [], "a reason of no gate"
    assert len(needed) > 100
