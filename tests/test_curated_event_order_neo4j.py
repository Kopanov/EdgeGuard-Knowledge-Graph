"""A full MISP -> Neo4j sync into an empty graph attaches every claim of a curated package (2026-11-28).

The verification trial of 2026-11-28 rebuilt Neo4j from an existing MISP: ``run()`` took the package events (8 and 19
attributes) before the ATT&CK event and the NVD events, whose nodes the claims MATCH, and 0 of 580 claims attached.
Here one full run reads, through the MISP stand-in of the report sync tests (``tests/report_sync_doubles.ReportMisp``,
listing rows in the shape of the hosted MISP's ``/events/index`` of 2026-11-01), the events that create the ends:

- the ATT&CK event: real ATT&CK objects (``attack_source_text_objects_2026_11_07.json``,
  ``attack_same_name_objects_2026_11_01.json``) through the MITRE collector and ``MISPWriter``, and a real ATT&CK
  attribute of the test MISP (``misp_cve_attack_attributes_2026_11_28.json``);
- an NVD event (real NVD records through the NVD collector and ``MISPWriter``, and real NVD attributes) with more
  attributes than the package, the KEV, CISA ICS and OTX events (real attributes; the OTX actor and malware of
  ``otx_entity_attributes_2026_10_09.json``);
- a package event of 8 attributes, built by ``scripts/import_curated_package.py`` (its tags and comments), whose
  claims name nodes of all of them.

The real sync writes every item and claim through the real ``Neo4jClient``. A technique claim is a fact on its subject's
curated edge only and is not counted; the link compiler makes its link at the same run's settle. The links of the other
claims are the sync's own, and it counts them: every one attaches (attached == sent). Neo4j holds one link per claim
naming the package's source.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, refuses a
database that holds a node this suite did not write, and gives every node the run creates the label ``EdgeGuardIT``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import logging
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j, pymisp) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportMisp  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from collectors import mitre_collector as mc  # noqa: E402
from collectors.cisa_collector import CISACollector  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from collectors.nvd_collector import NVDCollector  # noqa: E402
from source_registry import curated_source_ids  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

FIXTURES = TESTS / "fixtures"


def _load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


INDEX_ROW = _load("misp_events_index_2026_11_01.json")[0]
LIVE = _load("misp_cve_attack_attributes_2026_11_28.json")["attributes"]
SOURCE_TEXT = _load("cve_source_text_2026_11_07.json")
LARGEST = _load("nvd_cve_2023_44487_2026_11_07.json")
OTX_ENTITIES = _load("otx_entity_attributes_2026_10_09.json")["attributes"]
PACKAGE_SOURCE = curated_source_ids()[0]
PACKAGE_EVENT = "178"

# The package: 4 actors and 4 malware (8 attributes), every predicate, ends in every event of the run.
PACKAGE = {
    "name": "2026-11-28_EdgeGuard_curated_package",
    "source": PACKAGE_SOURCE,
    "tlp": "green",
    "entities": [
        {
            "kind": "threat_actor",
            "name": "sandworm team",
            "claims": [
                {"p": "uses_technique", "o": "T1195", "id": "c1"},
                {"p": "uses_technique", "o": "T1136.001", "id": "c2"},
                {"p": "uses_malware", "o": "industroyer2", "id": "c3"},
                {"p": "uses_tool", "o": "S0039", "id": "c4"},
                {"p": "exploits", "o": "CVE-2024-3400", "id": "c5"},
            ],
        },
        {
            "kind": "threat_actor",
            "name": "apt38",
            "claims": [
                {"p": "uses_technique", "o": "T1485", "id": "c6"},
                {"p": "uses_malware", "o": "killdisk", "id": "c7"},
                {"p": "exploits", "o": "CVE-2026-46300", "id": "c8"},
            ],
        },
        {
            "kind": "threat_actor",
            "name": "temp.veles",
            "claims": [
                {"p": "uses_malware", "o": "triton", "id": "c9"},
                {"p": "uses_tool", "o": "S0002", "id": "c10"},
                {"p": "exploits", "o": "CVE-1999-0524", "id": "c11"},
            ],
        },
        {
            "kind": "threat_actor",
            "name": "jeetbot",
            "claims": [
                {"p": "uses_technique", "o": "T1553.003", "id": "c12"},
                {"p": "uses_tool", "o": "S0363", "id": "c13"},
                {"p": "exploits", "o": "CVE-2026-105133", "id": "c14"},
            ],
        },
        {
            "kind": "malware",
            "name": "industroyer2",
            "claims": [
                {"p": "implements_technique", "o": "T0809", "id": "c15"},
                {"p": "exploits", "o": "CVE-2026-6785", "id": "c16"},
            ],
        },
        {
            "kind": "malware",
            "name": "killdisk",
            "claims": [
                {"p": "implements_technique", "o": "T1485", "id": "c17"},
                {"p": "exploits", "o": "CVE-2014-6271", "id": "c18"},
            ],
        },
        {
            "kind": "malware",
            "name": "triton",
            "claims": [
                {"p": "implements_technique", "o": "T0880", "id": "c19"},
                {"p": "exploits", "o": "CVE-2023-44487", "id": "c20"},
            ],
        },
        {
            "kind": "malware",
            "name": "kataru",
            "claims": [
                {"p": "implements_technique", "o": "T1136", "id": "c21"},
                {"p": "exploits", "o": "CVE-2026-64370", "id": "c22"},
            ],
        },
    ],
}
CLAIMS = sum(len(e["claims"]) for e in PACKAGE["entities"])
# The claims the sync writes as facts only, by the link type of their predicate: (subject, type, technique, claim ref).
TECHNIQUE_PREDICATES = {"uses_technique": "EMPLOYS_TECHNIQUE", "implements_technique": "IMPLEMENTS_TECHNIQUE"}
TECHNIQUE_CLAIMS = sorted(
    (e["name"], TECHNIQUE_PREDICATES[c["p"]], c["o"], f"{PACKAGE_SOURCE}:{c['id']}")
    for e in PACKAGE["entities"]
    for c in e["claims"]
    if c["p"] in TECHNIQUE_PREDICATES
)


@pytest.fixture(scope="module")
def importer():
    spec = importlib.util.spec_from_file_location(
        "import_curated_package_order", REPO / "scripts" / "import_curated_package.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def graph(raw_driver, monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=sorted(neo4j_client.SOURCES)
        ).consume()
    yield raw_driver
    _label_everything(raw_driver)
    rm.INDEX_FETCH_STATE["truncated"] = False


def _label_everything(driver) -> None:
    """The database held only this suite's nodes when the module started (``open_test_database``): every node the
    run created gets the suite's label, so the cleanup removes it."""
    with driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


# --------------------------------------------------------------------------- the events


def _attribute(attribute: Dict[str, Any], event_id: str, key: str) -> Dict[str, Any]:
    """*attribute* as the event view lists it: its id, uuid, event id and timestamp."""
    out = copy.deepcopy(attribute)
    out.pop("Event", None)
    digest = uuid.uuid5(uuid.NAMESPACE_URL, f"{event_id}:{key}")
    out.update(id=str(digest.int % 10**9), uuid=str(digest), event_id=event_id, timestamp=out.get("timestamp") or "1")
    return out


def _live(source: str) -> List[Dict[str, Any]]:
    return [row["attribute"] for row in LIVE if row["source"] == source]


def _attack_attributes() -> List[Dict[str, Any]]:
    writer = MISPWriter.__new__(MISPWriter)
    collector = mc.MITRECollector(misp_writer=MagicMock())
    source_text, same_name = (
        _load("attack_source_text_objects_2026_11_07.json"),
        _load("attack_same_name_objects_2026_11_01.json"),
    )
    parsed = mc.MITRECollector._merge_domain_bundles(
        collector._parse_bundle(
            source_text["enterprise"] + same_name["enterprise"],
            domain=mc.ATTACK_DOMAIN_ENTERPRISE,
            kill_chain_name="mitre-attack",
        ),
        collector._parse_bundle(
            source_text["ics"] + same_name["ics"], domain=mc.ATTACK_DOMAIN_ICS, kill_chain_name=mc.ICS_KILL_CHAIN_NAME
        ),
    )
    builders = {
        "techniques": "create_technique_attribute",
        "tactics": "create_tactic_attribute",
        "actors": "create_actor_attribute",
        "malware": "create_malware_attribute",
        "tools": "create_tool_attribute",
    }
    attributes = []
    for key, builder in builders.items():
        for item in parsed[key]:
            attribute = getattr(writer, builder)(copy.deepcopy(item))
            if attribute is not None:
                attributes.append(_attribute(attribute, "135", f"{key}:{item['name']}"))
    values = {a["value"] for a in attributes}
    attributes += [_attribute(a, "135", a["value"]) for a in _live("mitre_attck") if a["value"] not in values]
    return attributes


def _cve_attributes(collector_records: List[Tuple[Any, Dict[str, Any]]], live: List[Dict[str, Any]], event_id: str):
    writer = MISPWriter.__new__(MISPWriter)
    attributes = [_attribute(a, event_id, a["value"]) for a in live]
    have = {a["value"] for a in attributes}
    for build, record in collector_records:
        attribute = writer.create_vulnerability_attribute(dict(build(record)))
        if attribute["value"] not in have:
            have.add(attribute["value"])
            attributes.append(_attribute(attribute, event_id, attribute["value"]))
    return attributes


def _otx_attributes() -> List[Dict[str, Any]]:
    attributes = [_attribute(a, "136", a["value"]) for a in _live("alienvault_otx")]
    for row in OTX_ENTITIES:
        attribute = {k: v for k, v in row.items() if k != "tags"}
        attribute["Tag"] = [{"name": name} for name in row["tags"]]
        attribute["to_ids"] = False
        attribute["object_relation"] = None
        attributes.append(_attribute(attribute, "136", row["value"]))
    return attributes


def _events(importer) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """The event views by id and the listing rows (in event id order, as MISP lists them)."""
    nvd = NVDCollector.__new__(NVDCollector)
    nvd.tag = nvd.source_name = "nvd"
    kev = CISACollector.__new__(CISACollector)
    kev.tag = "cisa_kev"
    errors, _warnings, _summary = importer.validate(copy.deepcopy(PACKAGE))
    assert errors == []
    package = importer.build_event(copy.deepcopy(PACKAGE))["Event"]
    views = {
        "134": (
            "EdgeGuard-cisa_kev-2026-11-08",
            _cve_attributes([(kev._kev_item, r) for r in SOURCE_TEXT["kev"]], _live("cisa_kev"), "134"),
            ["EdgeGuard"],
        ),
        "135": ("EdgeGuard-mitre_attck-2026-11-08", _attack_attributes(), ["EdgeGuard"]),
        "136": ("EdgeGuard-alienvault_otx-2026-11-08", _otx_attributes(), ["EdgeGuard"]),
        "141": (
            "EdgeGuard-nvd-2026-11-08-part4",
            _cve_attributes(
                [(nvd._vulnerability_item, r) for r in SOURCE_TEXT["nvd"] + LARGEST["nvd"]], _live("nvd"), "141"
            ),
            ["EdgeGuard"],
        ),
        "152": ("EdgeGuard-cisa_ics-2026-11-08", _cve_attributes([], _live("cisa_ics"), "152"), ["EdgeGuard"]),
        PACKAGE_EVENT: (
            package["info"],
            [_attribute(a, PACKAGE_EVENT, a["value"]) for a in package["Attribute"]],
            [t["name"] for t in package["Tag"]],
        ),
    }
    events, rows = {}, []
    for event_id, (info, attributes, tags) in sorted(views.items(), key=lambda kv: int(kv[0])):
        events[event_id] = {
            "id": event_id,
            "info": info,
            "Orgc": copy.deepcopy(INDEX_ROW["Orgc"]),
            "Tag": [{"name": name} for name in tags],
            "Attribute": attributes,
            "EventReport": [],
        }
        row = copy.deepcopy(INDEX_ROW)
        template = row["EventTag"][0]
        row.update(id=event_id, info=info, attribute_count=str(len(attributes)))
        row["EventTag"] = [
            dict(copy.deepcopy(template), event_id=event_id, Tag=dict(template["Tag"], name=name)) for name in tags
        ]
        rows.append(row)
    return events, rows


def _sync(events, rows, monkeypatch) -> rm.MISPToNeo4jSync:
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    sync.misp_url = MISP_URL
    sync.session = ReportMisp(events)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(rows))
    return sync


def _claim_links(driver) -> Dict[str, int]:
    with driver.session() as session:
        rows = session.run(
            "MATCH ()-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE|USES_MALWARE|USES_TOOL|EXPLOITS]->() "
            "WHERE $source IN coalesce(r.sources, []) "
            "RETURN type(r) AS type, count(r) AS links, collect(DISTINCT r.tlp) AS tlps",
            source=PACKAGE_SOURCE,
        ).data()
    return {row["type"]: (row["links"], row["tlps"]) for row in rows}


def _technique_claim_facts(driver) -> List[Dict[str, Any]]:
    """The technique facts on the curated edges of the package's source, each with its subject's name (``n``)."""
    with driver.session() as session:
        rows = session.run(
            "MATCH (n)-[e:SOURCED_FROM]->(:Source {source_id: $source}) UNWIND e.link_facts AS fact "
            "RETURN n.name AS n, fact",
            source=PACKAGE_SOURCE,
        ).data()
    facts = [{"n": row["n"], **json.loads(row["fact"])} for row in rows]
    return [f for f in facts if f["t"] in TECHNIQUE_PREDICATES.values()]


def _technique_claim_links(driver) -> List[Tuple[str, str, str, str]]:
    """The technique links that name the package's source: (subject, type, technique, claim ref), one per ref."""
    with driver.session() as session:
        return sorted(
            (row["n"], row["type"], row["k"], row["ref"])
            for row in session.run(
                "MATCH (n)-[r:EMPLOYS_TECHNIQUE|IMPLEMENTS_TECHNIQUE]->(t:Technique) "
                "WHERE $source IN coalesce(r.sources, []) UNWIND r.source_refs AS ref WITH n, r, t, ref "
                "WHERE ref STARTS WITH $source + ':' "
                "RETURN n.name AS n, type(r) AS type, t.mitre_id AS k, ref",
                source=PACKAGE_SOURCE,
            )
        )


def test_a_full_sync_into_an_empty_graph_attaches_every_claim(graph, importer, monkeypatch, caplog):
    events, rows = _events(importer)
    assert len(events[PACKAGE_EVENT]["Attribute"]) == 8
    sizes = {row["id"]: int(row["attribute_count"]) for row in rows}
    assert sizes["135"] > 8 and sizes["141"] > 8, "smallest first, the package would run before ATT&CK and NVD"
    sync = _sync(events, rows, monkeypatch)

    with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
        try:
            assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
        finally:
            _label_everything(graph)

    processed = [
        r.getMessage().split()[2].rstrip(":") for r in caplog.records if r.getMessage().startswith("Processing event ")
    ]
    assert processed[-1] == PACKAGE_EVENT and sorted(processed) == sorted(events), processed
    sent = sync.stats["curated_claims_attached"] + sync.stats["curated_claims_unattached"]
    assert (len(TECHNIQUE_CLAIMS), CLAIMS) == (8, 22)
    assert (sync.stats["curated_claims_attached"], sent) == (CLAIMS, CLAIMS), [
        r.getMessage() for r in caplog.records if r.getMessage().startswith("[CURATED]")
    ]
    assert (sync.stats["curated_claims_not_held_back"], sync.stats["curated_claims_not_held_back_unattached"]) == (0, 0)
    assert sync.stats["events_processed"] == len(events) and sync.stats["events_failed"] == 0
    # The technique claims: one fact each on the subject's curated edge, and one link each that names the claim.
    facts = _technique_claim_facts(graph)
    assert sorted((f["n"], f["t"], f["k"], *f["r"]) for f in facts) == TECHNIQUE_CLAIMS
    assert {(f["q"], f["f"], f["l"], f["e"]) for f in facts} == {("C", PACKAGE_SOURCE, "green", PACKAGE_EVENT)}
    assert _technique_claim_links(graph) == TECHNIQUE_CLAIMS
    links = _claim_links(graph)
    assert {t: n for t, (n, _tlps) in links.items()} == {
        "EMPLOYS_TECHNIQUE": 4,
        "IMPLEMENTS_TECHNIQUE": 4,
        "USES_MALWARE": 3,
        "USES_TOOL": 3,
        "EXPLOITS": 8,
    }
    assert {tuple(tlps) for _n, tlps in links.values()} == {("green",)}, "the package's TLP on every link"


def _all_links(driver) -> List[Tuple[Any, ...]]:
    """Every relationship of the graph with the values a reader sees, without its times."""
    with driver.session() as session:
        return sorted(
            (row["type"], row["a"], row["b"], json.dumps(row["p"], sort_keys=True, default=str))
            for row in session.run(
                "MATCH (a)-[r]->(b) RETURN type(r) AS type, coalesce(a.uuid, '') AS a, coalesce(b.uuid, '') AS b, "
                "r {.tlp, .sources, .source_refs, .misp_event_ids, .restricted_refs, .restricted_event_ids, "
                ".match_type, .confidence_score, .claim_tlps, .link_facts, .record_tlps} AS p"
            )
        )


def test_a_package_deleted_in_misp_leaves_the_graph_with_the_next_full_sync(graph, importer, monkeypatch):
    """2026-12-24: no step by hand. The graph is then the one a sync without the package gives."""
    events, rows = _events(importer)
    without = {e: v for e, v in events.items() if e != PACKAGE_EVENT}
    rows_without = [row for row in rows if row["id"] != PACKAGE_EVENT]
    try:
        assert _sync(without, rows_without, monkeypatch).run(incremental=False) is True
        never_held = _all_links(graph)
        assert _sync(events, rows, monkeypatch).run(incremental=False) is True
        assert _claim_links(graph) and _all_links(graph) != never_held
        sync = _sync(without, rows_without, monkeypatch)
        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
    finally:
        _label_everything(graph)
    assert sync.stats["facts_retracted"] == CLAIMS
    assert _claim_links(graph) == {} and _technique_claim_facts(graph) == []
    assert _all_links(graph) == never_held
