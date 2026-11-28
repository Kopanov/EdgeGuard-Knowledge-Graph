"""The advisory link checks on a real Neo4j (2026-11-28; acceptance checks 17i and 17k for VulnerabilityAdvisory, 17l,
17q, 17r, 17s, 17t, and the one-off clean-up of ``docs/RUNBOOK.md`` that 17t points at).

``tests/test_advisory_checks.py`` judges the verdicts on rows; only a database shows what the statements count. This
module writes the graph one sync of event 201 of the test MISP leaves: the three CVE attributes parsed by the sync
(``MISPToNeo4jSync.parse_attribute``) and written by ``merge_cve`` (each CVE's ``SOURCED_FROM`` to CISA ICS citing the
advisories its attribute names, with the zones they state in ``stated_refs``), the five advisories' nodes
(``merge_reports_batch``) and their links (``write_report_links``). Every statement of the checks passes on it, and
the acceptance script's checks pass; then one defect at a time is planted and the statement counts it and its check
fails (or warns). A sentinel test puts marker strings in every advisory text a check could reach and checks that no
statement returns one. The clean-up test runs the RUNBOOK's own Cypher, read from the document; T6-8 (an advisory
without a CVE) passes 17q on Neo4j; the advisory sample queries of the docs run on the synced graph. The review cases
(2026-11-28): an amber advisory left out of 17k by both TLP gates, a zone without its Sector node, 17q on null
counters and pending links, 17r on a node without ``links_pending``, 17t on a CVE EdgeGuard enriched, and 17p /
``scripts/verify_report_links.py`` comparing the advisories' links with their records in MISP.

Real data: ``tests/fixtures/report_records_live_2026_11_27/misp_event_view_201_cisa_ics_excludeGalaxy.json``
(TLP:WHITE, public domain). Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with
``EDGEGUARD_IT_NEO4J_URI``, writes only nodes labelled ``EdgeGuardIT``, refuses a database holding any other node.
"""

from __future__ import annotations

import importlib.util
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
from report_sync_doubles import view_event  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import report_graph_checks as rgc  # noqa: E402
import report_links as rl  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import RevokedAttackIds  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SCRIPT = TESTS.parent / "scripts" / "verify_fresh_baseline.py"
RUNBOOK = TESTS.parent / "docs" / "RUNBOOK.md"
VA = rgc.VULNERABILITY_ADVISORY
CTX = rl.build_link_context(reference=None, revoked=RevokedAttackIds())
EVENT = view_event(201)
A01, A02, A03, A04, A05 = (f"cisa_ics:ICSA-26-316-0{n}" for n in range(1, 6))
SENTINEL = "EGSENTINEL5c1d"


def _rows(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    with driver.session(default_access_mode=READ_ACCESS) as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(statement, params or {})])


def _row(driver, statement: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _rows(driver, statement, params)
    assert len(rows) == 1, rows
    return rows[0]


def _run(driver, cypher: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(cypher, **params)]


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    _run(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for source_id in rr.REPORT_SOURCES:
        _run(
            raw_driver,
            f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
            source_id=source_id,
            uuid=compute_node_uuid("Source", {"source_id": source_id}),
        )
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()


def _label_everything(raw_driver) -> None:
    _run(raw_driver, f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}")


def _records() -> Dict[str, Dict[str, Any]]:
    out = {}
    for row in EVENT["EventReport"]:
        record = rr.record_from_content(row["content"])
        assert record is not None and record["tlp"] == "white"
        out[record["record_ref"]] = record
    return out


def _write_cves(client, raw_driver) -> None:
    """Event 201's CVE attributes as the sync writes them (parse, then ``merge_cve``)."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    event = {k: EVENT[k] for k in ("id", "info", "date", "Tag")}
    try:
        for attribute in EVENT["Attribute"]:
            item, _relationships = sync.parse_attribute(dict(attribute), event)
            assert item is not None and item["tag"] == "cisa_ics"
            assert client.merge_cve(item, source_id=item["tag"]) is True
    finally:
        _label_everything(raw_driver)


def _write_advisories(client, raw_driver, records: Dict[str, Dict[str, Any]]) -> None:
    rows = [
        rn.node_row(
            record,
            misp_event_id="201",
            misp_report_timestamp=1794535223,
            tlp="white",
            report_tag_tlp="white",
            description_edited=False,
        )
        for record in records.values()
    ]
    try:
        assert client.merge_reports_batch(VA, rows).written == set(records)
    finally:
        _label_everything(raw_driver)
    plans = [rl.plan_advisory_links(record, CTX, misp_event_ids=["201"]) for record in records.values()]
    assert client.write_report_links(plans).written == set(records)


@pytest.fixture
def linked(client, raw_driver):
    """Event 201 synced: three CVEs with their CISA ICS items, five advisories and their links, the sectors."""
    for sector in ("energy", "finance", "healthcare", "global"):
        _run(raw_driver, f"CREATE (:Sector:{LABEL} {{name: $name}})", name=sector)
    _write_cves(client, raw_driver)
    records = _records()
    _write_advisories(client, raw_driver, records)
    return {"client": client, "records": records}


def _counters(driver) -> Tuple[Optional[bool], Dict[str, Any]]:
    return rgc.links_follow_counters_verdict(
        {
            lb: _row(driver, rgc.LINKS_FOLLOW_COUNTERS_QUERIES[lb], rgc.links_follow_counters_params())
            for lb in rgc.REPORT_NODE_LABELS
        }
    )


def _deployment(driver):
    return rgc.deployment_sectors_verdict(
        _row(driver, rgc.DEPLOYMENT_SECTORS_QUERY, rgc.deployment_sectors_params()),
        _row(driver, rgc.ICS_STATED_REFS_QUERY, rgc.deployment_sectors_params()),
    )


def _labels(driver):
    return rgc.advisory_sector_labels_verdict(
        _row(driver, rgc.ADVISORY_SECTOR_LABELS_QUERY, rgc.advisory_sector_labels_params())
    )


def _cve_links(driver, require: bool = True):
    return rgc.advisory_cve_links_verdict(_row(driver, rgc.ADVISORY_CVE_LINKS_QUERY), require_cisa_ics=require)


def _cve_side(driver, excluded=()):
    return rgc.cve_side_refs_verdict(
        _row(driver, rgc.CVE_SIDE_ADVISORY_REFS_QUERY, rgc.cve_side_refs_params(excluded)),
        _row(driver, rgc.ADVISORY_LINKS_NOT_CITED_QUERY),
        state_given=bool(excluded),
    )


def _sectors(driver):
    return rgc.ics_sectors_canonical_verdict(
        _row(driver, rgc.ICS_SECTORS_CANONICAL_QUERY, rgc.ics_sectors_canonical_params())
    )


def _cpe(driver):
    return rgc.cve_affected_products_verdict(_row(driver, rgc.CVE_AFFECTED_PRODUCTS_QUERY))


def _script():
    spec = importlib.util.spec_from_file_location("verify_fresh_baseline_advisory_checks", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _checks(raw_driver, monkeypatch, *, require_cisa_ics: bool = True) -> Dict[str, Dict[str, Any]]:
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    return {c["check"]: c for c in vfb.run_checks(False, require_cisa_ics, False, False).checks}


def _advisory(raw_driver, ref: str, cypher: str, **params: Any) -> None:
    _run(raw_driver, f"MATCH (a:VulnerabilityAdvisory {{record_ref: $ref}}) {cypher}", ref=ref, **params)


def _item_edge(raw_driver, cve: str, cypher: str, **params: Any) -> None:
    _run(
        raw_driver,
        f"MATCH (c:CVE {{cve_id: $cve}})-[sf:SOURCED_FROM]->(:Source {{source_id: 'cisa_ics'}}) {cypher}",
        cve=cve,
        **params,
    )


# ---------------------------------------------------------------------------------------------------- the synced graph


def test_the_synced_advisories_pass_every_advisory_check(linked, raw_driver, monkeypatch):
    ok, detail = _counters(raw_driver)
    assert ok is True and detail[VA]["links"] == {"cves": 7, "sectors": 2}, detail
    ok, detail, revised = _deployment(raw_driver)
    assert (ok, revised) == (True, None), detail
    assert detail["advisories"]["judged_nodes"] == 5 and detail["advisories"]["links"] == 2
    assert detail["item_statements"]["judged_advisories"] == 5 and detail["item_statements"]["citing_edges"] == 7
    assert _labels(raw_driver)[0] is True
    ok, detail, unresolved = _cve_links(raw_driver)
    assert (ok, unresolved) == (True, None) and detail["cve_count"] == detail["cves_linked"] == 7
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (True, None) and detail["cve_side"]["linked"] == 7
    assert detail["advisory_side"] == {"links": 7, "links_not_cited": 0, "examples": []}
    assert _sectors(raw_driver)[0::2] == (True, True)
    # 17t: the ICS records wrote no affected_products (O9), so nothing is judged until an NVD list is there
    assert _cpe(raw_driver)[0] is None
    _run(
        raw_driver,
        "MATCH (c:CVE {cve_id: 'CVE-2026-109618'}) SET c.affected_products = ['cpe:2.3:o:siemens:ape1808:*:*:*:*:*:*:*:*']",
    )
    ok, detail = _cpe(raw_driver)
    assert ok is True and detail["judged_cves"] == 1
    checks = _checks(raw_driver, monkeypatch)
    for name in (
        "report_links_follow_counters",
        "report_links_state_their_evidence",
        "report_stated_sectors_follow_zones",
        "advisories_carry_no_sector_label",
        "advisory_cve_links_complete",
        "cve_side_advisory_refs_linked",
        "ics_deployment_sectors_canonical",
        "ics_deployment_sectors_other_values",
        "cve_affected_products_are_cpe",
    ):
        assert checks[name]["ok"] is True, (name, checks[name]["detail"])
    for name in (
        "report_stated_sectors_of_revised_reports",
        "advisory_cves_resolved",
        "cve_side_advisory_refs_of_revised_advisories",
    ):
        assert checks[name]["ok"] is None and checks[name]["mandatory"] is False, name


# ---------------------------------------------------------------------------------------------------- planted defects


@pytest.mark.parametrize(
    "ref, cypher, column",
    [
        (A01, "SET a.cves_linked = 9", "counter_mismatch"),
        (A01, "SET a.cve_count = a.cve_count + 1", "counter_mismatch"),
        (A01, "SET a.unresolved_total = 3", "counter_mismatch"),
        (A01, "REMOVE a.unresolved_cves", "null_counters"),
        (A01, "SET a.links_pending = true", "links_pending"),
        (A01, "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() WITH e LIMIT 1 DELETE e", "counter_mismatch"),
        (A02, "WITH a MATCH (a)-[e:STATES_DEPLOYMENT_SECTOR]->() DELETE e", "counter_mismatch"),
    ],
)
def test_each_advisory_counter_defect_fails_17i(linked, raw_driver, ref, cypher, column):
    _advisory(raw_driver, ref, cypher)
    ok, detail = _counters(raw_driver)
    assert ok is False and detail[VA][column] == 1, detail


@pytest.mark.parametrize(
    "ref, cypher, column",
    [
        (A01, "WITH a MATCH (a)-[e:STATES_DEPLOYMENT_SECTOR]->() DELETE e", "zones_without_link"),
        (
            A03,
            "MATCH (s:Sector {name: 'finance'}) CREATE (a)-[:STATES_DEPLOYMENT_SECTOR {edgeguard_managed: true}]->(s)",
            "links_without_zone",
        ),
        (A01, "SET a.deployment_zones = ['energy', 'global']", "global_zones"),
    ],
)
def test_each_deployment_sector_defect_fails_17k(linked, raw_driver, ref, cypher, column):
    _advisory(raw_driver, ref, cypher)
    ok, detail, _revised = _deployment(raw_driver)
    assert ok is False and detail["advisories"][column] == 1, detail


def test_a_partners_deployment_edge_is_not_judged(linked, raw_driver):
    _advisory(raw_driver, A03, "MATCH (s:Sector {name: 'finance'}) CREATE (a)-[:STATES_DEPLOYMENT_SECTOR]->(s)")
    assert _deployment(raw_driver)[0] is True


@pytest.mark.parametrize(
    "ref, cve, cypher",
    [
        # the item records the advisory as stating a zone the advisory does not deploy in
        (A01, "CVE-2026-109618", "SET sf.stated_refs = ['finance|cisa_ics:ICSA-26-316-01']"),
        (A05, "CVE-2026-109618", "SET sf.stated_refs = sf.stated_refs + ['healthcare|cisa_ics:ICSA-26-316-05']"),
        # the item no longer records the zone the advisory deploys in
        (A02, "CVE-2026-111497", "REMOVE sf.stated_refs"),
    ],
)
def test_an_item_statement_that_differs_fails_17k_unless_the_advisory_is_revised(linked, raw_driver, ref, cve, cypher):
    _item_edge(raw_driver, cve, cypher)
    _advisory(raw_driver, ref, "SET a.revision = 1")
    ok, detail, revised = _deployment(raw_driver)
    assert (ok, revised) == (False, None) and detail["item_statements"]["zones_differ"] == 1, detail
    (example,) = detail["item_statements"]["examples"]
    assert example["record_ref"] == ref and example["revised"] is False
    _advisory(raw_driver, ref, "SET a.revision = 2")
    ok, detail, revised = _deployment(raw_driver)
    assert (ok, revised) == (True, False) and detail["item_statements"]["zones_differ_revised"] == 1, detail


def test_an_advisory_no_item_cites_is_counted_not_judged(linked, raw_driver):
    _item_edge(raw_driver, "CVE-2026-111497", "SET sf.source_refs = ['cisa_ics:ICSA-26-316-02']")
    ok, detail, _ = _deployment(raw_driver)
    assert ok is True and detail["item_statements"]["advisories_no_item_cites"] == 2, detail


@pytest.mark.parametrize(
    "cypher, column", [("SET a.zone = ['energy']", "with_zone"), ("SET a:Energy", "with_sector_label")]
)
def test_a_zone_or_a_sector_label_on_an_advisory_fails_17l(linked, raw_driver, monkeypatch, cypher, column):
    _advisory(raw_driver, A01, cypher)
    ok, detail = _labels(raw_driver)
    assert ok is False and detail[column] == 1 and detail["examples"] == [A01], detail
    assert _checks(raw_driver, monkeypatch)["advisories_carry_no_sector_label"]["ok"] is False


def test_a_partners_advisory_is_counted_not_judged_by_17l(linked, raw_driver):
    _run(raw_driver, f"CREATE (:VulnerabilityAdvisory:Energy:{LABEL} {{record_ref: 'x:1', zone: ['energy']}})")
    ok, detail = _labels(raw_driver)
    assert ok is True and (detail["nodes"], detail["partner_nodes"], detail["with_zone"]) == (5, 1, 0), detail


@pytest.mark.parametrize(
    "cypher, column",
    [("SET a.cve_count = 3", "cve_count_mismatch"), ("REMOVE a.cves_linked", "null_counters")],
)
def test_a_cve_neither_linked_nor_counted_fails_17q(linked, raw_driver, cypher, column):
    _advisory(raw_driver, A01, cypher)
    for require in (True, False):
        ok, detail, _ = _cve_links(raw_driver, require)
        assert ok is False and detail[column] == 1, detail


def test_an_unresolved_cve_fails_17q_with_require_cisa_ics_and_warns_without(linked, raw_driver, monkeypatch):
    """CVE-2026-109619 leaves the graph (its item never reached it); the link pass relinks ICSA-26-316-01 and -05."""
    _run(raw_driver, "MATCH (c:CVE {cve_id: 'CVE-2026-109619'}) DETACH DELETE c")
    records = linked["records"]
    plans = [rl.plan_advisory_links(records[ref], CTX, misp_event_ids=["201"]) for ref in (A01, A05)]
    assert linked["client"].write_report_links(plans).written == {A01, A05}
    ok, detail, unresolved = _cve_links(raw_driver, True)
    assert (ok, unresolved) == (False, None) and detail["unresolved_cves"] == 2 and detail["cve_count_mismatch"] == 0
    ok, detail, unresolved = _cve_links(raw_driver, False)
    assert (ok, unresolved) == (True, False) and detail["advisories_with_unresolved"] == 2
    assert _counters(raw_driver)[0] is True, "the counters still follow the links"
    checks = _checks(raw_driver, monkeypatch, require_cisa_ics=False)
    assert checks["advisory_cve_links_complete"]["ok"] is True and checks["advisory_cves_resolved"]["ok"] is False
    assert _checks(raw_driver, monkeypatch, require_cisa_ics=True)["advisory_cve_links_complete"]["ok"] is False


def test_an_advisory_a_cve_item_cites_without_a_node_fails_17r_unless_it_is_on_a_list(linked, raw_driver, monkeypatch):
    _advisory(raw_driver, A03, "DETACH DELETE a")
    ok, detail, _ = _cve_side(raw_driver)
    assert ok is False and detail["cve_side"]["node_missing"] == 1, detail
    assert {"record_ref": A03, "cve_id": "CVE-2026-111497", "outcome": "node_missing"} in detail["cve_side"]["examples"]
    assert _checks(raw_driver, monkeypatch)["cve_side_advisory_refs_linked"]["ok"] is False
    ok, detail, _ = _cve_side(raw_driver, excluded=[A03])
    assert (
        ok is True and detail["cve_side"]["node_missing_excluded"] == 1 and detail["cve_side"]["excluded_refs"] == [A03]
    )


def test_a_link_missing_fails_17r_for_an_unrevised_advisory_and_warns_for_a_revised_one(linked, raw_driver):
    _advisory(raw_driver, A04, "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() DELETE e")
    _advisory(raw_driver, A04, "SET a.revision = 1")
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (False, None) and detail["cve_side"]["link_missing"] == 1, detail
    _advisory(raw_driver, A04, "SET a.revision = 2")
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (True, False) and detail["cve_side"]["link_missing_revised"] == 1, detail
    _advisory(raw_driver, A04, "SET a.links_pending = true")
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (True, None) and detail["cve_side"]["link_missing_pending"] == 1, detail


def test_a_link_no_cve_item_cites_is_the_lag_counted_not_judged(linked, raw_driver):
    """One direction only (B26): ICSA-26-316-03 links CVE-2026-109618, whose item does not cite it."""
    _advisory(
        raw_driver,
        A03,
        "MATCH (c:CVE {cve_id: 'CVE-2026-109618'}) CREATE (a)-[:ADVISES_ON_CVE {edgeguard_managed: true}]->(c)",
    )
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (True, None) and detail["advisory_side"]["links_not_cited"] == 1
    assert detail["advisory_side"]["examples"] == [{"record_ref": A03, "cve_id": "CVE-2026-109618"}]
    assert "note_lag" in detail


@pytest.mark.parametrize(
    "values, verdict, other, column",
    [
        (["Energy Sector Systems"], False, True, "outside_with_mapped_word"),
        (["Healthcare"], False, True, "outside_with_mapped_word"),
        (["Space Systems"], True, False, "outside_other"),
        ([7], False, True, "not_strings"),
    ],
)
def test_a_deployment_sector_outside_cisas_names_fails_or_warns_17s(linked, raw_driver, values, verdict, other, column):
    _advisory(raw_driver, A03, "SET a.deployment_sectors = $values", values=values)
    ok, detail, other_ok = _sectors(raw_driver)
    assert (ok, other_ok) == (verdict, other) and detail[column] == 1, detail
    assert detail["examples"][0]["record_ref"] == A03


@pytest.mark.parametrize(
    "products",
    [["Siemens RUGGEDCOM APE1808"], ["cpe:2.3:o:siemens:ape1808:*:*:*:*:*:*:*:*", "Siemens RUGGEDCOM APE1808"]],
)
def test_a_product_name_in_a_cves_affected_products_fails_17t(linked, raw_driver, monkeypatch, products):
    _run(raw_driver, "MATCH (c:CVE {cve_id: 'CVE-2026-109618'}) SET c.affected_products = $p", p=products)
    ok, detail = _cpe(raw_driver)
    assert ok is False and detail["cves_with_non_cpe"] == 1 and detail["examples"] == ["CVE-2026-109618"], detail
    assert rgc.AFFECTED_PRODUCTS_CLEANUP_DOC in detail["hint"]
    check = _checks(raw_driver, monkeypatch)["cve_affected_products_are_cpe"]
    assert check["ok"] is False and "RUNBOOK" in check["detail"]["hint"]


def test_a_cve_edgeguard_never_wrote_is_counted_not_judged_by_17t(linked, raw_driver):
    _run(raw_driver, f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1', affected_products: ['Partner product']}})")
    ok, detail = _cpe(raw_driver)
    assert ok is None and (detail["untouched_cves"], detail["untouched_cves_with_non_cpe"]) == (1, 1), detail


def test_a_partners_cve_edgeguard_enriched_is_judged_by_17t(linked, raw_driver, monkeypatch):
    """Review fix 2026-11-28: a partner's CVE an EdgeGuard item wrote onto (``edgeguard_enriched``, no
    ``edgeguard_managed``) took a CISA ICS record's product names before O9 like a CVE EdgeGuard created: 17t judges
    it and points at the clean-up."""
    _run(
        raw_driver,
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1', edgeguard_enriched: true, "
        "affected_products: ['Siemens RUGGEDCOM APE1808']})",
    )
    ok, detail = _cpe(raw_driver)
    assert ok is False and detail["cves_with_non_cpe"] == 1 and detail["examples"] == ["CVE-2026-1"], detail
    assert detail["untouched_cves"] == 0 and rgc.AFFECTED_PRODUCTS_CLEANUP_DOC in detail["hint"]
    assert _checks(raw_driver, monkeypatch)["cve_affected_products_are_cpe"]["ok"] is False


def test_t6_8_an_advisory_without_a_cve_passes_17q_and_is_not_cross_checked(client, raw_driver):
    """T6-8 on Neo4j (derived: ``cisa_ics_ics_sector_multiple.json``, ICSA-24-319-09, with its vulnerabilities and
    cve_ids emptied through ``build_record``): ``cve_count`` 0, no ADVISES_ON_CVE, ``cves_linked + unresolved_cves =
    cve_count`` holds (17q passes), 17i passes, and 17k's cross-check does not judge it (no CVE to cite it)."""
    from test_advisory_links import _changed, _node, _record

    record, row = _record("ICSA-24-319-09")
    bare = _changed(record, vulnerabilities=[], cve_ids=[])
    try:
        assert client.merge_reports_batch(VA, [_node(bare, row)]).written == {bare["record_ref"]}
    finally:
        _label_everything(raw_driver)
    plan = rl.plan_advisory_links(bare, CTX, misp_event_ids=[row["event_id"]])
    assert client.write_report_links([plan]).written == {bare["record_ref"]}
    ok, detail, _ = _cve_links(raw_driver, True)
    assert ok is True and (detail["judged_nodes"], detail["cve_count"], detail["cves_linked"]) == (1, 0, 0), detail
    assert _counters(raw_driver)[0] is True
    ok, detail, _ = _deployment(raw_driver)
    assert ok is True and detail["item_statements"]["judged_advisories"] == 0
    assert detail["item_statements"]["advisories_with_cves"] == 0, "an advisory without a CVE is no lag either"
    assert _row(raw_driver, "MATCH (a:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->() RETURN count(e) AS n") == {"n": 0}


# ---------------------------------------------------------------------------------------------------- RUNBOOK clean-up


def _runbook_cypher() -> Tuple[str, str]:
    """The count and the clean-up statements of the RUNBOOK section 17t points at, as the document gives them."""
    text = RUNBOOK.read_text(encoding="utf-8")
    heading = rgc.AFFECTED_PRODUCTS_CLEANUP_DOC.split("section '", 1)[1].rstrip("'")
    start = text.index(f"## {heading}\n")
    section = text[start : text.index("\n## ", start + 1)]
    blocks = [re.sub(r"\n\s+", "\n", b).strip() for b in re.findall(r"```cypher\n(.*?)```", section, re.S)]
    assert len(blocks) == 2, blocks
    return blocks[0], blocks[1]


def test_the_runbook_cleanup_leaves_the_cpe_strings_and_passes_17t(client, raw_driver):
    count, cleanup = _runbook_cypher()
    _run(
        raw_driver,
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-2', edgeguard_managed: true, "
        "affected_products: ['Siemens RUGGEDCOM APE1808']}) "
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-3', edgeguard_managed: true, "
        "affected_products: ['cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*', 'Vendor Product 1.0']}) "
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-4', edgeguard_managed: true, "
        "affected_products: ['cpe:2.3:a:vendor:other:2.0:*:*:*:*:*:*:*'], cwe: ['CWE-79']}) "
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-5', affected_products: ['Partner product']}}) "
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-6', edgeguard_managed: true}}) "
        # a partner's CVE an EdgeGuard item enriched: a CISA ICS record filled its names before O9 (cleaned too)
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-7', edgeguard_enriched: true, "
        "affected_products: ['Vendor X Controller', 'cpe:2.3:h:vendor:x:-:*:*:*:*:*:*:*']})",
    )
    before = {r["id"]: r["p"] for r in _run(raw_driver, "MATCH (c:CVE) RETURN c.cve_id AS id, properties(c) AS p")}
    assert _cpe(raw_driver)[0] is False
    assert _run(raw_driver, count) == [{"cves": 3}]
    assert _run(raw_driver, cleanup) == [{"cleaned": 3}]
    after = {r["id"]: r["p"] for r in _run(raw_driver, "MATCH (c:CVE) RETURN c.cve_id AS id, properties(c) AS p")}
    assert "affected_products" not in after["CVE-2026-2"]
    assert after["CVE-2026-3"]["affected_products"] == ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]
    assert after["CVE-2026-7"]["affected_products"] == ["cpe:2.3:h:vendor:x:-:*:*:*:*:*:*:*"]
    for cve in ("CVE-2026-4", "CVE-2026-5", "CVE-2026-6"):
        assert after[cve] == before[cve], cve
    ok, detail = _cpe(raw_driver)
    assert ok is True and detail["judged_cves"] == 3 and detail["untouched_cves_with_non_cpe"] == 1
    assert _run(raw_driver, count) == [{"cves": 0}] and _run(raw_driver, cleanup) == [{"cleaned": 0}]


# ---------------------------------------------------------------------------------------------------- no text returned


def test_no_advisory_check_returns_an_advisorys_text(linked, raw_driver):
    """Marker strings in every advisory text a check statement could reach (a non-canonical deployment sector, the
    links' summary, product names and cited sectors, a CVE's affected_products): no statement returns one."""
    _advisory(raw_driver, A03, "SET a.deployment_sectors = [$s + ' energy'], a.title = $s, a.summary = $s", s=SENTINEL)
    _run(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->() SET e.summary = $s, e.affected_product_names = [$s]",
        s=SENTINEL,
    )
    _run(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory)-[e:STATES_DEPLOYMENT_SECTOR]->() SET e.cited_sectors = [$s]",
        s=SENTINEL,
    )
    _run(raw_driver, "MATCH (c:CVE {cve_id: 'CVE-2026-109618'}) SET c.affected_products = [$s]", s=SENTINEL)
    statements = [
        (rgc.LINKS_FOLLOW_COUNTERS_QUERIES[VA], rgc.links_follow_counters_params()),
        (rgc.DEPLOYMENT_SECTORS_QUERY, rgc.deployment_sectors_params()),
        (rgc.ICS_STATED_REFS_QUERY, rgc.deployment_sectors_params()),
        (rgc.ADVISORY_SECTOR_LABELS_QUERY, rgc.advisory_sector_labels_params()),
        (rgc.ADVISORY_CVE_LINKS_QUERY, {}),
        (rgc.CVE_SIDE_ADVISORY_REFS_QUERY, rgc.cve_side_refs_params()),
        (rgc.ADVISORY_LINKS_NOT_CITED_QUERY, {}),
        (rgc.ICS_SECTORS_CANONICAL_QUERY, rgc.ics_sectors_canonical_params()),
        (rgc.CVE_AFFECTED_PRODUCTS_QUERY, {}),
    ]
    for statement, params in statements:
        assert SENTINEL not in repr(_rows(raw_driver, statement, params)), statement[:80]
    ok, detail, _ = _sectors(raw_driver)
    assert ok is False and SENTINEL not in repr(detail), "the value is judged and never shown"
    ok, detail = _cpe(raw_driver)
    assert ok is False and SENTINEL not in repr(detail)


# ---------------------------------------------------------------------------------------------------- the docs' samples


def _doc_cypher(path: Path, heading: str) -> Dict[str, str]:
    """The cypher samples of the section *heading*, by title: the ``### `` heading above a sample, or the ``// `` comment
    on its first line (picked by title, so adding or reordering a sample breaks nothing)."""
    text = path.read_text(encoding="utf-8")
    start = text.index(heading)
    end = text.find("\n## ", start + len(heading))
    section = text[start : end if end > 0 else len(text)]
    out: Dict[str, str] = {}
    title = ""
    for part in re.split(r"(```cypher\n.*?```)", section, flags=re.S):
        if part.startswith("```cypher"):
            query = part[len("```cypher\n") : -3]
            first = query.splitlines()[0]
            out[first[3:].strip() if first.startswith("// ") else title] = query
        else:
            headings = re.findall(r"^### (.+)$", part, re.M)
            title = headings[-1].strip() if headings else ""
    return out


ENERGY_SAMPLE = "Energy advisories whose CVEs have no vendor fix"


def _energy_samples() -> List[str]:
    graph = _doc_cypher(TESTS.parent / "docs" / "KNOWLEDGE_GRAPH.md", "### Report links")
    samples = _doc_cypher(TESTS.parent / "docs" / "NEO4J_SAMPLE_QUERIES.md", "## CISA ICS advisories")
    (in_graph,) = [q for title, q in graph.items() if title.startswith(ENERGY_SAMPLE)]
    return [samples[ENERGY_SAMPLE], in_graph]


def test_the_advisory_samples_of_the_docs_run_on_the_synced_graph(linked, raw_driver):
    """The advisory queries of NEO4J_SAMPLE_QUERIES.md and KNOWLEDGE_GRAPH.md parse and answer on the graph event 201
    leaves (every advisory of it names a vendor fix, so one link is given another category first)."""
    _run(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory {record_ref: $ref})-[e:ADVISES_ON_CVE]->(:CVE {cve_id: 'CVE-2026-111497'}) "
        "SET e.remediation_categories = ['mitigation']",
        ref=A02,
    )
    samples = _doc_cypher(TESTS.parent / "docs" / "NEO4J_SAMPLE_QUERIES.md", "## CISA ICS advisories")
    params = {"cve": "CVE-2026-111497"}
    for query in samples.values():
        _rows(raw_driver, query, params)  # every sample of the section parses and runs
    for energy in (_rows(raw_driver, q, params) for q in _energy_samples()):
        assert [(r["a.record_id"], r["c.cve_id"]) for r in energy] == [("ICSA-26-316-02", "CVE-2026-111497")]
    countries = _rows(raw_driver, samples["Advisories deployed in a country (or worldwide)"], params)
    assert len(countries) == 5, "every advisory of event 201 is deployed worldwide"
    products = _rows(raw_driver, samples["The products an advisory names for a CVE, against NVD's CPE strings"], params)
    assert sorted(r["a.record_id"] for r in products) == ["ICSA-26-316-02", "ICSA-26-316-03", "ICSA-26-316-04"]
    assert all(r["nvd_cpe_strings"] is None for r in products), "no NVD record, no CPE strings (O9)"


def test_the_energy_sample_leaves_out_restricted_advisories_and_cves_without_an_entry(linked, raw_driver):
    """Review fix 2026-11-28: a restricted advisory's links withhold the categories and a CVE listed without an entry
    states none; neither may read as "no vendor fix". ICSA-26-316-01 (energy; both its CVEs name a vendor fix) made
    amber in place (its links re-stamped as the node write does: no categories), and a provenance-only link (every
    pair value null) added to ICSA-26-316-02: the samples still list ICSA-26-316-02's one real case only."""
    _run(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory {record_ref: $ref})-[e:ADVISES_ON_CVE]->(:CVE {cve_id: 'CVE-2026-111497'}) "
        "SET e.remediation_categories = ['mitigation']",
        ref=A02,
    )
    _advisory(raw_driver, A01, "SET a.tlp = 'amber' WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() "
              "SET e.tlp = 'amber', e.remediation_categories = null, e.summary = null")  # fmt: skip
    _advisory(
        raw_driver,
        A02,
        "MATCH (c:CVE {cve_id: 'CVE-2026-109618'}) CREATE (a)-[:ADVISES_ON_CVE {edgeguard_managed: true, "
        "match_type: 'source_report'}]->(c)",
    )
    for query in _energy_samples():
        rows = _rows(raw_driver, query)
        assert [(r["a.record_id"], r["c.cve_id"]) for r in rows] == [("ICSA-26-316-02", "CVE-2026-111497")], query


# ---------------------------------------------------------------------------------------------------- review findings


def _write_with_amber(client, raw_driver, amber_ref: str) -> Dict[str, Dict[str, Any]]:
    """Event 201 as ``linked`` writes it, with *amber_ref*'s node and links written at TLP amber (node row and plan),
    as the sync writes a restricted advisory."""
    for sector in ("energy", "finance", "healthcare", "global"):
        _run(raw_driver, f"CREATE (:Sector:{LABEL} {{name: $name}})", name=sector)
    _write_cves(client, raw_driver)
    records = _records()
    rows = []
    for ref, record in records.items():
        level = "amber" if ref == amber_ref else "white"
        rows.append(
            rn.node_row(
                record,
                misp_event_id="201",
                misp_report_timestamp=1794535223,
                tlp=level,
                report_tag_tlp=level,
                description_edited=False,
            )
        )
    try:
        assert client.merge_reports_batch(VA, rows).written == set(records)
    finally:
        _label_everything(raw_driver)
    plans = [
        rl.plan_advisory_links(record, CTX, tlp=("amber" if ref == amber_ref else None), misp_event_ids=["201"])
        for ref, record in records.items()
    ]
    assert client.write_report_links(plans).written == set(records)
    return records


def test_a_restricted_advisory_is_left_out_of_17k_and_passes_every_advisory_check(client, raw_driver, monkeypatch):
    """§3.2 on the gating path (review fix 2026-11-28): an amber advisory keeps its STATES_DEPLOYMENT_SECTOR link
    (T6-7) and its CVE items still record the zone it states (``stated_refs``), but its node holds no
    ``deployment_zones``: 17k judges neither its node nor the items' statement of it (both TLP gates), and 17i, 17q and
    17r pass. Revision 1, so a judged difference would fail, never warn."""
    _write_with_amber(client, raw_driver, A01)
    _advisory(raw_driver, A01, "SET a.revision = 1")
    state = _row(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory {record_ref: $ref}) RETURN a.tlp AS tlp, a.deployment_zones AS zones, "
        "[(a)-[e:STATES_DEPLOYMENT_SECTOR]->(s:Sector) WHERE e.edgeguard_managed = true | s.name] AS linked, "
        "COUNT { (:CVE)-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) "
        "WHERE any(x IN sf.stated_refs WHERE x ENDS WITH '|' + $ref) } AS item_edges_stating",
        {"ref": A01},
    )
    assert state == {"tlp": "amber", "zones": None, "linked": ["energy"], "item_edges_stating": 2}, state
    ok, detail, revised = _deployment(raw_driver)
    assert (ok, revised) == (True, None), detail
    assert detail["advisories"]["nodes"] == 5 and detail["advisories"]["judged_nodes"] == 4, detail
    assert detail["item_statements"]["judged_advisories"] == 4, detail
    assert detail["item_statements"]["advisories_with_cves"] == 4, "the restricted advisory is no CVE-side lag either"
    assert _counters(raw_driver)[0] is True
    assert _cve_links(raw_driver, True)[0] is True
    assert _cve_side(raw_driver)[0] is True
    checks = _checks(raw_driver, monkeypatch)
    for name in (
        "report_links_follow_counters",
        "report_links_state_their_evidence",
        "report_stated_sectors_follow_zones",
        "advisories_carry_no_sector_label",
        "advisory_cve_links_complete",
        "cve_side_advisory_refs_linked",
        "ics_deployment_sectors_canonical",
    ):
        assert checks[name]["ok"] is True, (name, checks[name]["detail"])
    assert checks["report_stated_sectors_of_revised_reports"]["ok"] is None


def test_a_zone_without_a_sector_node_is_counted_not_judged(linked, raw_driver):
    """M23 (review fix 2026-11-28): the STATES_DEPLOYMENT_SECTOR link is MATCH-only, so an advisory zone whose Sector
    node does not exist is counted (``zones_without_sector_node``), never a missing link."""
    _run(raw_driver, "MATCH (s:Sector {name: 'energy'}) DETACH DELETE s")
    ok, detail, _ = _deployment(raw_driver)
    assert ok is True, detail
    advisories = detail["advisories"]
    assert (advisories["zones_without_sector_node"], advisories["zones_without_link"]) == (2, 0), advisories


@pytest.mark.parametrize("require", [True, False])
def test_17q_fails_when_every_written_advisory_has_a_null_counter(linked, raw_driver, require):
    """Review fix 2026-11-28: a null counter is a defect even when it leaves no advisory to judge; 17q fails, it is
    not "not exercised"."""
    _run(raw_driver, "MATCH (a:VulnerabilityAdvisory) REMOVE a.cves_linked")
    ok, detail, unresolved = _cve_links(raw_driver, require)
    assert (ok, unresolved) == (False, None), detail
    assert (detail["judged_nodes"], detail["null_counters"]) == (0, 5) and "note" not in detail


@pytest.mark.parametrize("require", [True, False])
def test_17q_leaves_out_an_advisory_whose_links_are_pending(linked, raw_driver, require):
    """M10: an advisory whose links are pending is not judged by 17q's equation (17i fails it) and is listed."""
    _advisory(raw_driver, A01, "SET a.links_pending = true, a.cve_count = a.cve_count + 1")
    ok, detail, _ = _cve_links(raw_driver, require)
    assert ok is True and detail["cve_count_mismatch"] == 0, detail
    assert (detail["pending_nodes"], detail["judged_nodes"], detail["pending_refs"]) == (1, 4, [A01])
    assert _counters(raw_driver)[0] is False, "17i fails the pending advisory"


def test_17r_reads_an_advisory_without_links_pending_as_pending(linked, raw_driver):
    """M11: an advisory node without ``links_pending`` (never linked) counts its missing link as pending, not as a
    missing link of written links (17i fails it)."""
    _advisory(
        raw_driver, A04, "SET a.revision = 1 REMOVE a.links_pending WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() DELETE e"
    )
    ok, detail, revised = _cve_side(raw_driver)
    assert (ok, revised) == (True, None), detail
    assert (detail["cve_side"]["link_missing_pending"], detail["cve_side"]["link_missing"]) == (1, 0), detail


def _misp_advisories(records: Dict[str, Dict[str, Any]]):
    import misp_report_reader as mrr

    out = mrr.MispReports(unbound={"alienvault_otx": [], "cisa_ics": []}, events={"cisa_ics": ["201"]})
    for ref, record in records.items():
        out.records[ref] = mrr.MispRecord(
            ref, rr.SOURCE_CISA_ICS, rr.record_uuid(record), "201", ("201",), 1794535223, "white", record["digest"],
            record,
        )  # fmt: skip
    return out


def test_17p_and_verify_report_links_compare_the_advisories_links_with_their_records(linked, raw_driver, monkeypatch):
    """Review fix 2026-11-28: with ``--misp``, 17p samples the advisories and plans their links again from the records
    MISP holds (``ADVISES_ON_CVE``, ``STATES_DEPLOYMENT_SECTOR``), and ``scripts/verify_report_links.py`` compares
    each member by member; a link lost or added fails both, a revised advisory included (17r only warns on it)."""
    import importlib.util as ilu

    misp = _misp_advisories(linked["records"])
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    spec = ilu.spec_from_file_location(
        "verify_report_links_advisories", TESTS.parent / "scripts" / "verify_report_links.py"
    )
    assert spec is not None and spec.loader is not None
    vrl = ilu.module_from_spec(spec)
    spec.loader.exec_module(vrl)

    def run():
        checks = {c["check"]: c for c in vfb.run_checks(False, True, False, False, misp=misp).checks}
        result = vrl.verify(misp, post=lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
        return checks, result

    checks, result = run()
    assert checks["report_records_match_misp"]["ok"] is True, checks["report_records_match_misp"]["detail"]
    sample = checks["report_links_match_misp_sample"]
    assert sample["ok"] is True, sample["detail"]
    plan = sample["detail"]["plan"]
    assert plan["compared"] == 5 and plan["sampled"] == {"capped": 0, "restricted": 0, "others": 5}
    assert (
        plan["by_type"]["ADVISES_ON_CVE"]["linked"] == 7 and plan["by_type"]["STATES_DEPLOYMENT_SECTOR"]["linked"] == 2
    )
    assert result["records"] == 5 and result["differing_written"] == [] and result["not_planned"] == 0
    # A04 revised: its missing link is a warning in 17r, but its record still lists the CVE: 17p fails
    _advisory(raw_driver, A04, "SET a.revision = 2 WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() DELETE e")
    assert _cve_side(raw_driver)[0:3:2] == (True, False)
    checks, result = run()
    assert checks["report_links_match_misp_sample"]["ok"] is False
    # every differing type's example carries the cited_names counter; an advisory's link types cite no stated names
    assert checks["report_links_match_misp_sample"]["detail"]["plan"]["examples"] == [
        {"record_ref": A04, "ADVISES_ON_CVE": {"missing": 1, "extra": 0, "cited_names": 0}}
    ]
    # review fix 2026-11-28: the hint gives an advisory's causes, none of the ThreatReport's (the enrichment merges)
    hint = checks["report_links_match_misp_sample"]["detail"]["hint"]
    assert "which no enrichment merge folds" in hint and "verify_report_links.py --record" in hint, hint
    assert "after a DAG run's enrichment task" not in hint and "cited_names" not in hint, hint
    assert result["differing_written"] == [A04]
    # an extra deployment link
    _advisory(
        raw_driver,
        A03,
        "MATCH (s:Sector {name: 'finance'}) CREATE (a)-[:STATES_DEPLOYMENT_SECTOR {edgeguard_managed: true, "
        "match_type: 'source_report'}]->(s)",
    )
    checks, result = run()
    assert result["differing_written"] == [A03, A04]
    hint = checks["report_links_match_misp_sample"]["detail"]["hint"]
    assert "which no enrichment merge folds" in hint and "after a DAG run's enrichment task" not in hint, hint


def test_17p_and_verify_report_links_count_a_partners_advisory_edge_apart_from_missing(linked, raw_driver, monkeypatch):
    """2026-11-28: a partner's ``ADVISES_ON_CVE`` and ``STATES_DEPLOYMENT_SECTOR`` edges (no ``edgeguard_managed``)
    join an advisory to a CVE and a sector EdgeGuard linked; the advisory's links are then rebuilt. The link writer
    leaves both pairs to the partner (the rebuild's token delete removes EdgeGuard's links of them) and the node counts
    both members unresolved. 17p and ``verify_report_links.py`` count each target as ``partner_edge``, not missing,
    and pass; their unresolved counts equal the node's. Before, both failed on two missing links."""
    import importlib.util as ilu

    (pick,) = _rows(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory)-[:STATES_DEPLOYMENT_SECTOR]->(s:Sector) "
        "MATCH (a)-[:ADVISES_ON_CVE]->(c:CVE) "
        "WITH a, s, c ORDER BY a.record_ref, c.cve_id LIMIT 1 RETURN a.record_ref AS ref, s.name AS sector, c.cve_id AS cve",
    )
    ref = pick["ref"]
    for rel_type, target in (
        ("ADVISES_ON_CVE", "(t:CVE {cve_id: $cve})"),
        ("STATES_DEPLOYMENT_SECTOR", "(t:Sector {name: $sector})"),
    ):
        _run(
            raw_driver,
            f"MATCH (a:VulnerabilityAdvisory {{record_ref: $ref}}), {target} "
            f"CREATE (a)-[:{rel_type} {{sources: ['partner'], tlp: 'white'}}]->(t)",
            ref=ref,
            cve=pick["cve"],
            sector=pick["sector"],
        )
    record = linked["records"][ref]
    assert linked["client"].write_report_links(
        [rl.plan_advisory_links(record, CTX, misp_event_ids=["201"])]
    ).written == {ref}
    counts = _row(
        raw_driver,
        "MATCH (a:VulnerabilityAdvisory {record_ref: $ref}) RETURN a.unresolved_cves AS cves, "
        "a.unresolved_sectors AS sectors, "
        "COUNT { (a)-[e:ADVISES_ON_CVE|STATES_DEPLOYMENT_SECTOR]->() WHERE e.edgeguard_managed IS NULL } AS partner",
        {"ref": ref},
    )
    assert counts == {"cves": 1, "sectors": 1, "partner": 2}, counts
    misp = _misp_advisories(linked["records"])
    vfb = _script()
    monkeypatch.setattr(vfb, "_post", lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    checks = {c["check"]: c for c in vfb.run_checks(False, True, False, False, misp=misp).checks}
    sample = checks["report_links_match_misp_sample"]
    plan = sample["detail"]["plan"]
    assert sample["ok"] is True and plan["records_with_differences"] == 0, sample["detail"]
    for rel_type, kind in (("ADVISES_ON_CVE", "cves"), ("STATES_DEPLOYMENT_SECTOR", "sectors")):
        totals = plan["by_type"][rel_type]
        assert (totals["partner_edge"], totals["missing"], totals["unresolved"]) == (1, 0, counts[kind]), totals
    spec = ilu.spec_from_file_location(
        "verify_report_links_partner", TESTS.parent / "scripts" / "verify_report_links.py"
    )
    assert spec is not None and spec.loader is not None
    vrl = ilu.module_from_spec(spec)
    spec.loader.exec_module(vrl)
    result = vrl.verify(misp, post=lambda statement, params=None, timeout=180: _rows(raw_driver, statement, params))
    assert result["differing_written"] == [], result["differing_written"]
    (item,) = [r for r in result["results"] if r["record_ref"] == ref]
    assert (
        item["types"]["ADVISES_ON_CVE"]["partner_edge"]
        == item["types"]["STATES_DEPLOYMENT_SECTOR"]["partner_edge"]
        == 1
    )


# ---------------------------------------------------------------------------------------------------- the earlier checks
# 17c, 17e, 17f, 17j, 17u and 10a3 were built before the advisory links (for the report nodes and the ThreatReport links);
# they judge the advisory links too now that the link writer writes them (completeness review 2026-11-28).

LONG_SUMMARY = "x" * (rgc.STRING_CAP + 1)
LONG_PRODUCT = "p" * (rgc.PRODUCT_ITEM_CAP + 1)


def test_the_earlier_report_checks_pass_on_the_advisory_links(linked, raw_driver, monkeypatch):
    """The graph event 201 leaves: the edge part of 17e is exercised by the three ADVISES_ON_CVE summaries the plan cut
    (ICSA-26-316-02, -03 and -04 state notes over 500 characters) and passes; 17u passes on the advisory nodes the link
    writer stamped (its counters and state are schema keys); 17c, 17d and 17j pass; no report link points at the global
    marker (10a3); there is no restricted advisory (17f informational)."""
    cut = _row(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory)-[e:ADVISES_ON_CVE]->() WHERE e.summary_truncated = true RETURN count(e) AS n",
    )
    assert cut == {"n": 3}, cut
    checks = _checks(raw_driver, monkeypatch)
    text = checks["report_text_within_cap"]
    assert text["ok"] is True and text["detail"]["edges_exercised"] is True, text["detail"]
    # the edges incident to the advisories: 7 ADVISES_ON_CVE, 2 STATES_DEPLOYMENT_SECTOR, 5 SOURCED_FROM
    assert text["detail"]["edges"][VA]["cut_summaries"] == 3 and text["detail"]["edges"][VA]["edges"] == 14
    schema = checks["report_closed_schema"]
    assert schema["ok"] is True and schema["detail"][VA]["nodes"] == 5, schema["detail"]
    for name in ("report_nodes_complete", "report_uuids_follow_record_ref", "report_links_state_their_evidence"):
        assert checks[name]["ok"] is True, (name, checks[name]["detail"])
    evidence = checks["report_links_state_their_evidence"]["detail"]
    assert (evidence[rl.ADVISES_ON_CVE]["managed"], evidence[rl.STATES_DEPLOYMENT_SECTOR]["managed"]) == (7, 2)
    assert checks["no_global_sector_edges"]["detail"]["stated_links_to_global"] == 0
    assert checks["no_global_sector_edges"]["ok"] is True
    assert checks["restricted_reports_carry_no_text"]["ok"] is None


@pytest.mark.parametrize(
    "cypher, check, where",
    [
        # 17e: a link summary over the 600-character string cap, a product name over the 300-character product cap
        (
            "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() SET e.summary = $long_summary",
            "report_text_within_cap",
            lambda d: d["edges"][VA]["over_cap"] == 2,
        ),
        (
            "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() WITH e LIMIT 1 SET e.affected_product_names = [$long_product]",
            "report_text_within_cap",
            lambda d: d["edges"][VA]["over_cap"] == 1 and d["edges"][VA]["examples"][0]["type"] == "ADVISES_ON_CVE",
        ),
        # 17j: a TLP other than the node's, another evidence label, a ref of another record
        (
            "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() WITH e LIMIT 1 SET e.tlp = 'green'",
            "report_links_state_their_evidence",
            lambda d: d[rl.ADVISES_ON_CVE]["wrong_tlp"] == 1,
        ),
        (
            "WITH a MATCH (a)-[e:STATES_DEPLOYMENT_SECTOR]->() SET e.match_type = 'advisory_sector'",
            "report_links_state_their_evidence",
            lambda d: d[rl.STATES_DEPLOYMENT_SECTOR]["wrong_match_type"] == 1,
        ),
        (
            "WITH a MATCH (a)-[e:ADVISES_ON_CVE]->() WITH e LIMIT 1 SET e.source_refs = ['cisa_ics:ICSA-26-316-09']",
            "report_links_state_their_evidence",
            lambda d: d[rl.ADVISES_ON_CVE]["wrong_source_refs"] == 1,
        ),
        # 10a3: a deployment statement to the "no sector" marker
        (
            "MATCH (g:Sector {name: 'global'}) CREATE (a)-[:STATES_DEPLOYMENT_SECTOR {edgeguard_managed: true}]->(g)",
            "no_global_sector_edges",
            lambda d: d["stated_links_to_global"] == 1,
        ),
        # 17u: a key outside the advisory's schema on its node
        ("SET a.zone_note = 'x'", "report_closed_schema", lambda d: d[VA]["open_schema"] == 1),
    ],
)
def test_a_defect_on_an_advisory_link_fails_the_earlier_check(linked, raw_driver, monkeypatch, cypher, check, where):
    _advisory(raw_driver, A01, cypher, long_summary=LONG_SUMMARY, long_product=LONG_PRODUCT)
    result = _checks(raw_driver, monkeypatch)[check]
    assert result["ok"] is False and where(result["detail"]), (check, result["detail"])


def test_a_restricted_advisorys_links_pass_17f(client, raw_driver, monkeypatch):
    """§3.2 / 17f on the gating path: an amber advisory written by the node write and the link writer keeps its links
    (two ADVISES_ON_CVE with ``affected_product_count``, one STATES_DEPLOYMENT_SECTOR) without stated text, and its
    node keeps the restricted keys and the link writer's counters and state: 17f judges it and passes."""
    _write_with_amber(client, raw_driver, A01)
    edges = _rows(
        raw_driver,
        "MATCH (:VulnerabilityAdvisory {record_ref: $ref})-[e]->() RETURN type(e) AS type, keys(e) AS keys, "
        "e.affected_product_count AS count ORDER BY type, count",
        {"ref": A01},
    )
    assert [(e["type"], e["count"]) for e in edges] == [
        (rl.ADVISES_ON_CVE, 11),
        (rl.ADVISES_ON_CVE, 12),
        ("SOURCED_FROM", None),
        (rl.STATES_DEPLOYMENT_SECTOR, None),
    ], edges
    for e in edges:
        assert not set(e["keys"]) & set(rgc.EDGE_TEXT_KEYS), e
    restricted = _checks(raw_driver, monkeypatch)["restricted_reports_carry_no_text"]
    assert restricted["ok"] is True, restricted["detail"]
    assert restricted["detail"][VA]["restricted_nodes"] == 1 and restricted["detail"][VA]["edges_with_text"] == 0


@pytest.mark.parametrize(
    "rel_type, key, value",
    [(rl.ADVISES_ON_CVE, key, True if key.endswith("_truncated") else (["x"] if key.endswith("s") else "x"))
     for key in sorted(rl.RESTRICTED_EDGE_TEXT[rl.ADVISES_ON_CVE])]
    + [(rl.STATES_DEPLOYMENT_SECTOR, "cited_sectors", ["Energy"])],
)  # fmt: skip
def test_stated_text_on_a_restricted_advisorys_link_fails_17f(client, raw_driver, monkeypatch, rel_type, key, value):
    """Each stated text a restricted advisory's links never hold (``report_links.RESTRICTED_EDGE_TEXT``) fails 17f when
    one of its links holds it."""
    _write_with_amber(client, raw_driver, A01)
    _advisory(raw_driver, A01, f"WITH a MATCH (a)-[e:{rel_type}]->() WITH e LIMIT 1 SET e.{key} = $value", value=value)
    restricted = _checks(raw_driver, monkeypatch)["restricted_reports_carry_no_text"]
    assert restricted["ok"] is False and restricted["detail"][VA]["edges_with_text"] == 1, restricted["detail"]
    assert restricted["detail"][VA]["examples"][0]["edge_types"] == [rel_type]
