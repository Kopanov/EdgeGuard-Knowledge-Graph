"""CISA ICS advisories end to end on a real Neo4j (2026-11-28; build spec T6-12, PR6b-6, checks 17i, 17k, 17l, 17q-17t).

One CISA ICS day event of the test MISP (``GET /events/view/201/excludeGalaxy:1``, recorded on 2026-11-27: three CVE
attributes and five Event Reports, every one TLP:WHITE, public domain) goes through the whole sync
(``MISPToNeo4jSync.run()``, full): the event listing, the event view and the attribute pages read from a MISP double
answering the recorded shapes (``tests/report_sync_doubles.ReportMisp``), the CVE items parsed and written by the
real item writers (``sync_to_neo4j``: ``merge_cves_batch``, the CVE's ``SOURCED_FROM`` to CISA ICS with the
advisories it cites, its sector links), then the report phase (the five ``VulnerabilityAdvisory`` nodes) and the link
pass (``ADVISES_ON_CVE``, ``STATES_DEPLOYMENT_SECTOR``). Then:

* MISP is unchanged: the double holds what it held, and the sync only read (GET, and the two ``restSearch`` reads);
* each advisory links the CVEs and the sector its record names, with the pair values its plan gives, and its counters
  follow (no CVE unresolved: the CVEs are items of the same event);
* no CVE holds the advisory's product name in ``affected_products`` (O9: NVD's CPE strings only);
* every check of the advisory links (17i, 17k with the cross-check against the CVE items' ``stated_refs``, 17l, 17q,
  17r, 17s, 17t) passes on the graph, through the statements and through the acceptance script's ``run_checks``;
* a second full run leaves the same nodes and links;
* an amber advisory with a marker in every stated text leaves it in no log line, run stat, Prometheus sample, graph
  property or check result (§3.2, C10), also when a white advisory is restricted later by an event tag.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes
labelled ``EdgeGuardIT`` (the nodes the sync creates get the label right after each run), refuses a database holding
any other node.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from neo4j import READ_ACCESS  # noqa: E402
from report_sync_doubles import MISP_URL, ReportMisp, index_row, view_event  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = [
    pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)"),
    pytest.mark.report_fetch,
]

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
EVENT = "201"
CTX = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
# What event 201 holds (recorded 2026-11-27): the advisories and the CVEs their records name, the advisories each CVE
# attribute names (NVD_META.advisory_ids) and the zones their sector notes map to.
ADVISORY_CVES = {
    "cisa_ics:ICSA-26-316-01": ["CVE-2026-109618", "CVE-2026-109619"],
    "cisa_ics:ICSA-26-316-02": ["CVE-2026-111497"],
    "cisa_ics:ICSA-26-316-03": ["CVE-2026-111497"],
    "cisa_ics:ICSA-26-316-04": ["CVE-2026-111497"],
    "cisa_ics:ICSA-26-316-05": ["CVE-2026-109618", "CVE-2026-109619"],
}
ADVISORY_ZONES = {"cisa_ics:ICSA-26-316-01": ["energy"], "cisa_ics:ICSA-26-316-02": ["energy"]}
PRODUCT_NAME = "Siemens RUGGEDCOM APE1808"  # the affected product the three CVE attributes name


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _cypher(raw_driver, query: str, **params: Any) -> List[Dict[str, Any]]:
    with raw_driver.session() as session:
        return [dict(r) for r in session.run(query, **params)]


def _read(raw_driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    with raw_driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _one(raw_driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _read(raw_driver, statement, params)
    assert len(rows) == 1, rows
    return rows[0]


def _clean(raw_driver) -> None:
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for source_id in ("cisa_ics", "alienvault_otx", "nvd"):
        _cypher(
            raw_driver,
            f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
            source_id=source_id,
            uuid=compute_node_uuid("Source", {"source_id": source_id}),
        )


def _label_everything(raw_driver) -> None:
    """The nodes the sync created (CVEs, CVSS sub-nodes, sectors, report nodes) get the test label."""
    _cypher(raw_driver, f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}")


def _new_client() -> neo4j_client.Neo4jClient:
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    return c


def _run(raw_driver, monkeypatch, misp: ReportMisp, event: int = 201) -> rm.MISPToNeo4jSync:
    """One full sync of *event*: every writer real, only the service checks, the event listing and MISP stood in. Of
    ``connect`` the ``Sector`` nodes are real (``_clean`` creates the ``Source`` nodes)."""
    sync = rm.MISPToNeo4jSync(neo4j_client=_new_client())
    sync.misp_url = MISP_URL
    sync.session = misp
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", sync.neo4j.ensure_sectors)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: [index_row(event)])
    try:
        assert sync.run(incremental=False) is True, sync._last_sync_failure_reason
    finally:
        _label_everything(raw_driver)
        sync.neo4j.close()
    return sync


@pytest.fixture
def synced(raw_driver, monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX", "EDGEGUARD_MISP_EVENT_SEARCH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    _clean(raw_driver)
    misp = ReportMisp({EVENT: view_event(201)})
    before = copy.deepcopy(misp.events)
    sync = _run(raw_driver, monkeypatch, misp)
    return {"misp": misp, "before": before, "sync": sync}


def _links(raw_driver) -> Dict[str, Dict[str, Any]]:
    """Every advisory link as ``"<record_ref> <type> <target>"`` -> its properties."""
    rows = _read(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory)-[e]->(t) WHERE type(e) IN $types "
        "RETURN a.record_ref AS ref, type(e) AS type, coalesce(t.cve_id, t.name) AS target, properties(e) AS props",
        {"types": list(rl.VULNERABILITY_ADVISORY_LINK_TYPES)},
    )
    return {f"{r['ref']} {r['type']} {r['target']}": r["props"] for r in rows}


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_advisory_e2e", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ADVISORY_CHECKS = (
    "report_links_follow_counters",
    "report_links_state_their_evidence",
    "report_stated_sectors_follow_zones",
    "advisories_carry_no_sector_label",
    "advisory_cve_links_complete",
    "advisory_cves_resolved",
    "cve_side_advisory_refs_linked",
    "ics_deployment_sectors_canonical",
    "ics_deployment_sectors_other_values",
    "cve_affected_products_are_cpe",
)


def test_t6_12_event_201_through_the_whole_sync(synced, raw_driver, monkeypatch):
    misp, sync = synced["misp"], synced["sync"]
    # MISP unchanged: the double holds what it held, and the sync only read
    assert misp.events == synced["before"]
    assert {c[0] for c in misp.calls} <= {"GET", "POST"}
    assert set(misp.paths("POST")) <= {"/events/restSearch", "/attributes/restSearch"}
    assert f"/events/view/{EVENT}/excludeGalaxy:1" in misp.paths("GET")
    assert sync.stats["report_errors"] == 0

    # the CVE items: three CVEs, each with its CISA ICS SOURCED_FROM citing the advisories its attribute names
    items = {
        r["cve_id"]: r
        for r in _read(
            raw_driver,
            "MATCH (c:CVE)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) "
            "RETURN c.cve_id AS cve_id, sf.source_refs AS refs, sf.stated_refs AS stated, "
            "c.affected_products AS affected_products, keys(c) AS keys",
        )
    }
    assert sorted(items) == ["CVE-2026-109618", "CVE-2026-109619", "CVE-2026-111497"]
    for cve, item in items.items():
        assert sorted(item["refs"]) == sorted(ref for ref, cves in ADVISORY_CVES.items() if cve in cves), cve
        # O9: the attribute's product name is not the CVE's affected_products (no NVD record here: no property)
        assert item["affected_products"] is None and "affected_products" not in item["keys"], cve
    assert items["CVE-2026-111497"]["stated"] == ["energy|cisa_ics:ICSA-26-316-02"]
    assert items["CVE-2026-109618"]["stated"] == ["energy|cisa_ics:ICSA-26-316-01"]

    # the advisories and their links: as their plans name them, every CVE and sector resolved
    records = [rr.record_from_content(row["content"]) for row in view_event(201)["EventReport"]]
    rows = {record["record_ref"]: record for record in records if record is not None}
    assert sorted(rows) == sorted(ADVISORY_CVES)
    links = _links(raw_driver)
    expected = {f"{ref} {rl.ADVISES_ON_CVE} {cve}" for ref, cves in ADVISORY_CVES.items() for cve in cves}
    expected |= {f"{ref} {rl.STATES_DEPLOYMENT_SECTOR} {z}" for ref, zones in ADVISORY_ZONES.items() for z in zones}
    assert set(links) == expected
    for ref, record in rows.items():
        plan = rl.plan_advisory_links(record, CTX, misp_event_ids=[EVENT])
        for row in plan.types[rl.ADVISES_ON_CVE].rows:
            props = links[f"{ref} {rl.ADVISES_ON_CVE} {row['cve_id']}"]
            assert {k: props.get(k) for k in rl.ADVISORY_PAIR_PROPS} == {k: row[k] for k in rl.ADVISORY_PAIR_PROPS}
            assert (props["match_type"], props["confidence_score"], props["tlp"]) == ("source_report", 1.0, "white")
            assert props["source_refs"] == [ref] and props["misp_event_ids"] == [EVENT]
            assert props["link_version"] == plan.types[rl.ADVISES_ON_CVE].link_version
        for row in plan.types[rl.STATES_DEPLOYMENT_SECTOR].rows:
            props = links[f"{ref} {rl.STATES_DEPLOYMENT_SECTOR} {row['sector']}"]
            assert props["cited_sectors"] == row["cited_sectors"] == ["Energy"]
    nodes = {
        r["ref"]: r["n"]
        for r in _read(raw_driver, "MATCH (a:VulnerabilityAdvisory) RETURN a.record_ref AS ref, properties(a) AS n")
    }
    assert sorted(nodes) == sorted(ADVISORY_CVES)
    for ref, node in nodes.items():
        assert node["links_pending"] is False and node["misp_event_ids"] == [EVENT], ref
        assert (node["cve_count"], node["cves_linked"], node["unresolved_cves"]) == (
            len(ADVISORY_CVES[ref]),
            len(ADVISORY_CVES[ref]),
            0,
        ), ref
        assert node["sectors_linked"] == len(ADVISORY_ZONES.get(ref, [])) and node["unresolved_total"] == 0, ref
        assert node.get("deployment_zones") in (ADVISORY_ZONES.get(ref), None) and "zone" not in node, ref
    assert sync.stats["report_members_unresolved"]["cisa_ics"] == {"cves": 0, "sectors": 0}

    # the checks of the advisory links pass, statement by statement
    counters = rgc.links_follow_counters_verdict(
        {
            lb: _one(raw_driver, rgc.LINKS_FOLLOW_COUNTERS_QUERIES[lb], rgc.links_follow_counters_params())
            for lb in rgc.REPORT_NODE_LABELS
        }
    )
    assert counters[0] is True and counters[1][rgc.VULNERABILITY_ADVISORY]["links"] == {"cves": 7, "sectors": 2}
    ok, detail, revised = rgc.deployment_sectors_verdict(
        _one(raw_driver, rgc.DEPLOYMENT_SECTORS_QUERY, rgc.deployment_sectors_params()),
        _one(raw_driver, rgc.ICS_STATED_REFS_QUERY, rgc.deployment_sectors_params()),
    )
    assert (ok, revised) == (True, None), detail
    assert detail["item_statements"]["judged_advisories"] == 5 and detail["item_statements"]["zones_differ"] == 0
    assert detail["advisories"]["links"] == 2 and detail["item_statements"]["advisories_no_item_cites"] == 0
    assert rgc.advisory_sector_labels_verdict(
        _one(raw_driver, rgc.ADVISORY_SECTOR_LABELS_QUERY, rgc.advisory_sector_labels_params())
    ) == (True, {"nodes": 5, "partner_nodes": 0, "with_zone": 0, "with_sector_label": 0, "examples": []})
    ok, detail, _ = rgc.advisory_cve_links_verdict(
        _one(raw_driver, rgc.ADVISORY_CVE_LINKS_QUERY), require_cisa_ics=True
    )
    assert ok is True and (detail["cve_count"], detail["cves_linked"], detail["unresolved_cves"]) == (7, 7, 0)
    ok, detail, revised = rgc.cve_side_refs_verdict(
        _one(raw_driver, rgc.CVE_SIDE_ADVISORY_REFS_QUERY, rgc.cve_side_refs_params()),
        _one(raw_driver, rgc.ADVISORY_LINKS_NOT_CITED_QUERY),
        state_given=False,
    )
    assert (ok, revised) == (True, None) and detail["cve_side"]["pairs"] == detail["cve_side"]["linked"] == 7
    assert detail["advisory_side"]["links_not_cited"] == 0
    ok, detail, other = rgc.ics_sectors_canonical_verdict(
        _one(raw_driver, rgc.ICS_SECTORS_CANONICAL_QUERY, rgc.ics_sectors_canonical_params())
    )
    assert (ok, other) == (True, True) and detail["judged_nodes"] == 5
    # 17t: the CVEs hold no affected_products at all (no NVD record), so the check has nothing to judge
    ok, detail = rgc.cve_affected_products_verdict(_one(raw_driver, rgc.CVE_AFFECTED_PRODUCTS_QUERY))
    assert ok is None and detail["judged_cves"] == 0

    # and through the acceptance script (as --require-cisa-ics runs them)
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _read(raw_driver, statement, params))
    checks = {c["check"]: c for c in vfb.run_checks(False, True, False, False).checks}
    for name in ADVISORY_CHECKS:
        expected_ok = None if name in ("advisory_cves_resolved", "cve_affected_products_are_cpe") else True
        assert checks[name]["ok"] is expected_ok, (name, checks[name]["detail"])
    # 12b, the provenance contract of the two advisory types: every link of each type is judged, carries every
    # contract property and is flagged by neither provenance count
    scan = {row["type"]: row for row in _read(raw_driver, vfb._REL_PROVENANCE_SCAN)}
    for rel_type in rl.LINK_TYPES[rgc.VULNERABILITY_ADVISORY]:
        assert scan[rel_type]["managed"] > 0 and rel_type in vfb.REL_PROVENANCE_CONTRACT, rel_type
        for prop in ("confidence_score", "tlp", "link_version"):
            assert prop in vfb.REL_PROVENANCE_CONTRACT[rel_type], (rel_type, prop)
    provenance = checks["relationship_provenance_complete"]["detail"]
    flagged = {row["type"] for row in provenance["missing_by_type"] + provenance["empty_misp_event_ids_by_type"]}
    assert not flagged & set(rl.LINK_TYPES[rgc.VULNERABILITY_ADVISORY]), provenance


def test_t6_12_a_second_full_run_leaves_the_same_graph(synced, raw_driver, monkeypatch):
    def shape() -> Dict[str, Any]:
        return _one(
            raw_driver,
            "RETURN COUNT { (n) } AS nodes, COUNT { ()-[r]->() } AS rels, "
            "COUNT { (:VulnerabilityAdvisory)-[:ADVISES_ON_CVE]->(:CVE) } AS advises, "
            "COUNT { (:VulnerabilityAdvisory)-[:STATES_DEPLOYMENT_SECTOR]->(:Sector) } AS deployment",
        )

    first, links = shape(), _links(raw_driver)
    misp = synced["misp"]
    _run(raw_driver, monkeypatch, misp)
    assert shape() == first and first["advises"] == 7 and first["deployment"] == 2
    again = _links(raw_driver)
    assert set(again) == set(links)
    for key, props in links.items():
        changed = {k for k in set(props) | set(again[key]) if props.get(k) != again[key].get(k)}
        assert changed <= {"updated_at", "links_write_id"}, (key, changed)
    assert misp.events == synced["before"]


def test_the_first_sync_of_an_empty_graph_links_an_otx_report_to_its_stated_sectors(synced, raw_driver, monkeypatch):
    """2026-12-24: the report phase runs before the first compile, and a report link only matches its ``Sector``: the
    nodes are there from the connect on. Event 302 (recorded): one of its two pulses states industries."""
    _clean(raw_driver)
    sync = _run(raw_driver, monkeypatch, ReportMisp({"302": view_event(302)}), event=302)
    assert sync.stats["report_errors"] == 0
    rows = _read(
        raw_driver,
        "MATCH (r:ThreatReport)-[e:STATES_TARGETED_SECTOR]->(t:Sector) RETURN r.record_ref AS ref, t.name AS sector",
    )
    pulse = "alienvault_otx:6b0570fe5ce90c0db1b3cf42"
    assert sorted((r["ref"], r["sector"]) for r in rows) == [(pulse, "energy"), (pulse, "finance")]
    assert sync.stats["report_members_unresolved"]["alienvault_otx"].get("sectors", 0) == 0
    sectors = _read(raw_driver, "MATCH (t:Sector) RETURN t.name AS name, t.uuid AS uuid, t.edgeguard_managed AS own")
    names = ("energy", "finance", "healthcare")
    assert sorted((r["name"], r["uuid"], r["own"]) for r in sectors) == [
        (z, compute_node_uuid("Sector", {"name": z}), True) for z in names
    ]


# --------------------------------------------------------------------------- §3.2 / C10: an amber advisory end to end

MARK = "ZQX"  # in every text an advisory states: no log line, stat, metric, graph property or check result holds it


def _marked(record: Dict[str, Any], tlp: str) -> Dict[str, Any]:
    """Constructed from ICSA-26-316-01 (event 201): a marker in the title, description, vendors, node products, an
    unknown deployment sector, an unmapped country, the headquarters, an entry's summary, products and remediation
    categories (one outside CSAF's list, one of another form) and a CVE the graph does not hold."""
    from report_sync_doubles import rebuilt

    vulns = copy.deepcopy(record["vulnerabilities"])
    vulns[0]["summary"] = f"{MARK}SUMMARY a stated summary. " + (vulns[0].get("summary") or "")
    vulns[0]["affected_products"] = [f"{MARK}PRODUCT widget", *(vulns[0].get("affected_products") or [])]
    vulns[0]["remediations"] = [
        *(vulns[0].get("remediations") or []),
        {"category": "zqxcategory", "details": f"{MARK}DETAILS"},
        {"category": f"{MARK} Bad Cat", "details": f"{MARK}DETAILS2"},
    ]
    vulns.append(
        {
            "cve_id": "CVE-2026-999999",
            "summary": f"{MARK}UNRESOLVED summary",
            "affected_products": [f"{MARK}UNRESPRODUCT"],
            "remediations": [{"category": "vendor_fix", "details": f"{MARK}FIX"}],
        }
    )
    return rebuilt(
        record,
        tlp=tlp,
        title=f"{MARK}TITLE advisory",
        description=f"{MARK}DESC the description text.",
        vendors=[f"{MARK}VENDOR"],
        products=[f"{MARK}NODEPRODUCT"],
        deployment_sectors=["Energy", f"{MARK}SECTOR Systems"],
        deployment_countries=[f"{MARK}COUNTRY Land", "Worldwide"],
        vendor_headquarters=f"{MARK}HQ",
        cve_ids=[*record["cve_ids"], "CVE-2026-999999"],
        vulnerabilities=vulns,
    )


def _marked_event(tlp: str, *, event_tag: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
    event = view_event(201)
    row = event["EventReport"][0]
    changed = _marked(rr.record_from_content(row["content"]), tlp)
    row["content"] = rr.render_content(changed)
    row["name"] = f"{MARK}ROWNAME"
    row["Tag"] = [t for t in row.get("Tag") or [] if not str(t.get("name", "")).startswith("tlp:")]
    row["Tag"].append({"name": f"tlp:{tlp}"})
    if event_tag:
        event.setdefault("Tag", []).append({"name": event_tag})
    return event, changed["record_ref"]


def _graph_text(raw_driver) -> str:
    nodes = _read(raw_driver, "MATCH (n) RETURN labels(n) AS l, properties(n) AS p")
    rels = _read(raw_driver, "MATCH ()-[r]->() RETURN type(r) AS t, properties(r) AS p")
    return json.dumps({"nodes": nodes, "rels": rels}, default=str)


def _log_text(caplog) -> str:
    parts = []
    for r in caplog.records:
        parts.append(r.getMessage())
        if r.exc_text:
            parts.append(r.exc_text)
        if r.exc_info and r.exc_info[1] is not None:
            parts.append(repr(r.exc_info[1]))
    return "\n".join(parts)


def _hits(text: str) -> List[str]:
    return [text[max(0, m.start() - 80) : m.start() + 40] for m in re.finditer(MARK, text)][:10]


@pytest.fixture
def quiet(raw_driver, monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    for name in ("EDGEGUARD_REPORT_RELINK_MAX", "EDGEGUARD_REPORT_RELINK_VIEW_MAX", "EDGEGUARD_MISP_EVENT_SEARCH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    _clean(raw_driver)
    level = logging.getLogger("neo4j").level
    logging.getLogger("neo4j").setLevel(logging.WARNING)  # the driver's own DEBUG prints parameters (RUNBOOK)
    yield
    logging.getLogger("neo4j").setLevel(level)


def test_an_amber_advisorys_stated_text_reaches_no_log_line_stat_metric_graph_property_or_check(
    quiet, raw_driver, monkeypatch, caplog
):
    """Review fix 2026-11-28 (§3.2, C10): an amber advisory with a marker in every stated text goes through the whole
    sync at DEBUG; no log line, run stat, Prometheus sample, graph property or acceptance check result holds the
    marker. Its links exist, amber; its unknown sector and unmapped country are neither logged nor counted; its
    category outside CSAF's list is counted (the count only). The test below writes the same record white first,
    then restricts it by an event tag."""
    from prometheus_client import REGISTRY, generate_latest

    event, ref = _marked_event("amber")
    with caplog.at_level(logging.DEBUG):
        sync = _run(raw_driver, monkeypatch, ReportMisp({EVENT: event}))
    assert sync.stats["report_errors"] == 0
    edges = _read(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory {record_ref: $ref})-[e]->() WHERE type(e) IN $types RETURN e.tlp AS tlp",
        {"ref": ref, "types": list(rl.VULNERABILITY_ADVISORY_LINK_TYPES)},
    )
    assert edges and {e["tlp"] for e in edges} == {"amber"}
    assert sync.stats["ics_sector_values_unknown"] == 0 and sync.stats["report_countries_unmapped"] == 0
    assert sync.stats["ics_remediation_categories_unknown"] == 1
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _read(raw_driver, statement, params))
    checks = json.dumps(list(vfb.run_checks(False, True, False, False).checks), default=str)
    for where, text in (
        ("logs", _log_text(caplog)),
        ("stats", json.dumps(sync.stats, default=str)),
        ("metrics", generate_latest(REGISTRY).decode()),
        ("graph", _graph_text(raw_driver)),
        ("checks", checks),
    ):
        assert not _hits(text), (where, _hits(text))


def test_a_white_advisory_restricted_by_an_event_tag_leaves_no_text_in_the_graph_or_the_logs(
    quiet, raw_driver, monkeypatch, caplog
):
    """The same marked record, white first (its text is in the graph), then the event tagged ``tlp:amber``: the node
    and its links become amber and no marker is left in the graph; the second run logs none."""
    event, ref = _marked_event("white")
    _run(raw_driver, monkeypatch, ReportMisp({EVENT: event}))
    assert MARK in _graph_text(raw_driver), "white: the advisory's text is in the graph"
    tagged, _ref = _marked_event("white", event_tag="tlp:amber")
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        _run(raw_driver, monkeypatch, ReportMisp({EVENT: tagged}))
    node = _one(raw_driver, "MATCH (a:VulnerabilityAdvisory {record_ref: $ref}) RETURN a.tlp AS tlp", {"ref": ref})
    assert node == {"tlp": "amber"}
    edges = _read(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory {record_ref: $ref})-[e]->() WHERE type(e) IN $types RETURN e.tlp AS tlp",
        {"ref": ref, "types": list(rl.VULNERABILITY_ADVISORY_LINK_TYPES)},
    )
    assert edges and {e["tlp"] for e in edges} == {"amber"}
    assert not _hits(_graph_text(raw_driver)) and not _hits(_log_text(caplog))
