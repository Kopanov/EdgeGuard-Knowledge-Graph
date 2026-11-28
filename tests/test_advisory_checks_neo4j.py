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
without a CVE) passes 17q on Neo4j; the advisory sample queries of the docs run on the synced graph.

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


def test_a_partners_cve_is_counted_not_judged_by_17t(linked, raw_driver):
    _run(raw_driver, f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-1', affected_products: ['Partner product']}})")
    ok, detail = _cpe(raw_driver)
    assert ok is None and (detail["partner_cves"], detail["partner_cves_with_non_cpe"]) == (1, 1), detail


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
        f"CREATE (:CVE:{LABEL} {{cve_id: 'CVE-2026-6', edgeguard_managed: true}})",
    )
    before = {r["id"]: r["p"] for r in _run(raw_driver, "MATCH (c:CVE) RETURN c.cve_id AS id, properties(c) AS p")}
    assert _cpe(raw_driver)[0] is False
    assert _run(raw_driver, count) == [{"cves": 2}]
    assert _run(raw_driver, cleanup) == [{"cleaned": 2}]
    after = {r["id"]: r["p"] for r in _run(raw_driver, "MATCH (c:CVE) RETURN c.cve_id AS id, properties(c) AS p")}
    assert "affected_products" not in after["CVE-2026-2"]
    assert after["CVE-2026-3"]["affected_products"] == ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]
    for cve in ("CVE-2026-4", "CVE-2026-5", "CVE-2026-6"):
        assert after[cve] == before[cve], cve
    ok, detail = _cpe(raw_driver)
    assert ok is True and detail["judged_cves"] == 2 and detail["partner_cves_with_non_cpe"] == 1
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


def _doc_cypher(path: Path, heading: str) -> List[str]:
    text = path.read_text(encoding="utf-8")
    start = text.index(heading)
    end = text.find("\n## ", start + len(heading))
    return re.findall(r"```cypher\n(.*?)```", text[start : end if end > 0 else len(text)], re.S)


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
    graph = TESTS.parent / "docs" / "KNOWLEDGE_GRAPH.md"
    samples += [q for q in _doc_cypher(graph, "### Report links") if "VulnerabilityAdvisory" in q]
    assert len(samples) == 4
    answers = [_rows(raw_driver, q, {"cve": "CVE-2026-111497"}) for q in samples]
    energy = answers[0]
    assert energy == answers[3] and [(r["a.record_id"], r["c.cve_id"]) for r in energy] == [
        ("ICSA-26-316-02", "CVE-2026-111497")
    ]
    assert len(answers[1]) == 5, "every advisory of event 201 is deployed worldwide"
    assert sorted(r["a.record_id"] for r in answers[2]) == ["ICSA-26-316-02", "ICSA-26-316-03", "ICSA-26-316-04"]
    assert all(r["nvd_cpe_strings"] is None for r in answers[2]), "no NVD record, no CPE strings (O9)"
