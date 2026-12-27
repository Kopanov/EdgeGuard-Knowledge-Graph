"""NVD's record before any other on a CVE's shared data, on a real Neo4j with APOC (2026-10).

Two rules of ``merge_cve`` decide what a CVE holds when NVD and CISA ICS both describe it, whatever the
order in which the sync reads their records:

- a CVSS sub-node NVD has asserted (``'nvd'`` in ``sources`` of the CVE's ``HAS_CVSS_*`` edge to it) holds
  NVD's payload: another feed's payload only fills a property it lacks, and the CVE's score follows. A
  sub-node only CISA ICS asserted follows CISA ICS's latest record, without the 0.0 impact and
  exploitability sub-scores the collector used to send for a CSAF score block (CSAF has none);
- NVD's record sets the list properties (``cwe``, ``ref_tags``, ``cpe_type``, ``result_impacts``,
  ``reference_urls``, ``affected_products``); any other record only fills a list the node does not have, except
  ``affected_products``, which holds NVD's CPE strings only (2026-11-28, O9): no other record writes it, through
  ``merge_cve`` or through the batched ``merge_cves_batch``, in either order.

An NVD record without a CVSS version CISA ICS also gives takes NVD out of that sub-node's ``sources``, and
CISA ICS's next record sets its values and the CVE's score again. An edge written before ``sources`` existed
counts as asserted by the sub-node's ``tag`` and keeps that feed in ``sources`` when CISA ICS writes it, so
the sub-node stays NVD's on every later write (2026-10-17).

The ``EXISTS`` guard and the ``CASE`` per property cannot be shown with a mocked session, so this module
runs the real writers: the CISA ICS collector's item of a CSAF advisory (``SAMPLE_ADVISORY`` of
``tests/test_cisa_ics_collector.py``) or a real hosted MISP attribute (``tests/test_cvss_real_payloads.json``)
→ MISPWriter's attribute → the sync's item → ``merge_cve``. The statements: ``tests/test_cve_nvd_precedence.py``.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes
only nodes labelled ``EdgeGuardIT`` (every node a writer MERGEs exists beforehand with the label), refuses
any other node.
"""

from __future__ import annotations

import copy
import json
import math
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import node_view  # noqa: E402
from collectors.cisa_ics_collector import CISAICSCollector  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SOURCES = ("nvd", "cisa_ics", "cisa_kev")
NVD_EVENT = {"id": 120, "info": "EdgeGuard-nvd-2026-10-13", "date": "2026-10-13", "Tag": []}
ICS_EVENT = {"id": 140, "info": "EdgeGuard-cisa_ics-2026-10-16", "date": "2026-10-16", "Tag": []}
CVE = "CVE-2026-32645"  # the first CVE of SAMPLE_ADVISORY (ICSA-26-281-01, CISA: CVSS 3.1 6.0, AV:L)
LISTS = ("cwe", "ref_tags", "cpe_type", "result_impacts", "reference_urls", "affected_products")
CVSS_LABELS = ("CVSSv40", "CVSSv31", "CVSSv30", "CVSSv2")

# NVD's CVSS 3.1 for the CVE, other than CISA's (NVD and the CNA can rate one CVE differently).
NVD_V31 = {
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attack_vector": "NETWORK",
    "attack_complexity": "LOW",
    "privileges_required": "NONE",
    "user_interaction": "NONE",
    "scope": "UNCHANGED",
    "confidentiality_impact": "HIGH",
    "integrity_impact": "HIGH",
    "availability_impact": "HIGH",
    "base_score": 9.8,
    "base_severity": "CRITICAL",
    "impact_score": 5.9,
    "exploitability_score": 3.9,
}


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=list(SOURCES))
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _nodes(driver, cve_id: str) -> None:
    """The CVE node and its CVSS sub-nodes the writers MERGE into, created with the test label (a MERGE
    would create them without), as EdgeGuard creates them (``edgeguard_managed``)."""
    with driver.session() as session:
        session.run(f"CREATE (:CVE:{LABEL} {{cve_id: $cve, uuid: 'u-' + $cve, edgeguard_managed: true}})", cve=cve_id)
        for label in CVSS_LABELS:
            session.run(f"CREATE (:{label}:{LABEL} {{cve_id: $cve, edgeguard_managed: true}})", cve=cve_id)


def _ics_item(
    score: Optional[Dict[str, Any]] = None, product: Optional[str] = None, cve_id: str = CVE
) -> Dict[str, Any]:
    """The CISA ICS collector's item for ``CVE`` from ``SAMPLE_ADVISORY``; ``score`` revises the advisory's
    ``cvss_v3`` block, ``product`` its product name; ``cve_id`` another CVE in place of ``CVE`` (constructed: the
    advisory naming that CVE)."""
    from test_cisa_ics_collector import SAMPLE_ADVISORY

    data = copy.deepcopy(SAMPLE_ADVISORY)
    if score:
        data["vulnerabilities"][0]["scores"][0]["cvss_v3"].update(score)
    if product:
        data["product_tree"]["branches"][0]["branches"][0]["name"] = product
    if cve_id != CVE:
        assert data["vulnerabilities"][0]["cve"] == CVE
        data["vulnerabilities"][0]["cve"] = cve_id
    items, _ = CISAICSCollector(misp_writer=MagicMock()).parse_advisory(data, "2026/icsa-26-281-01.json")
    (item,) = [i for i in items if i["cve_id"] == cve_id]
    return item


def _nvd_item() -> Dict[str, Any]:
    """NVD's record of ``CVE`` as the NVD collector shapes it."""
    return {
        "cve_id": CVE,
        "description": "Red Lion N-Tron 700 Series devices keep their default factory credentials.",
        "zone": ["global"],
        "tag": "nvd",
        "published": "2026-10-08T15:15:41.000000+00:00",
        "last_modified": "2026-10-14T18:47:12.000000+00:00",
        "cwe": ["CWE-1392"],
        "ref_tags": ["Vendor Advisory"],
        "cpe_type": ["o"],
        "result_impacts": ["HIGH", "HIGH", "HIGH"],
        "reference_urls": ["https://www.redlion.net/support/security-advisories"],
        "affected_products": ["cpe:2.3:o:redlion:n-tron_708m12_firmware:*:*:*:*:*:*:*:*"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "cvss_v31_data": dict(NVD_V31),
    }


def _sync(client, item: Dict[str, Any], event: Dict[str, Any], literal: Optional[str] = None) -> Dict[str, Any]:
    """One item through MISP and the sync, as production writes it: MISPWriter's attribute, the sync's
    item, ``merge_cve``. ``literal`` replaces every ``"__LITERAL__"`` value in the attribute's comment
    verbatim (a JSON number MISPWriter would not write, such as ``1e309``)."""
    attribute = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(item)
    if literal is not None:
        assert '"__LITERAL__"' in attribute["comment"]
        attribute["comment"] = attribute["comment"].replace('"__LITERAL__"', literal)
    attribute["uuid"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"edgeguard-it:{item['cve_id']}:{item['tag']}"))
    parsed = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attribute, event)
    assert parsed is not None
    assert client.merge_cve(parsed, source_id=parsed["tag"]) is True
    return parsed


def _merge_real(client, record: Dict[str, Any]) -> None:
    assert client.merge_cve(record, source_id=record["tag"]) is True


def _cve(driver, cve_id: str) -> Dict[str, Any]:
    with driver.session() as session:
        (row,) = list(session.run("MATCH (c:CVE {cve_id: $cve}) RETURN properties(c) AS p", cve=cve_id))
    return row["p"]


def _cvss31(driver, cve_id: str) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """The CVSSv31 sub-node's properties, and ``sources`` / ``misp_event_ids`` of the CVE's edge to it."""
    with driver.session() as session:
        (row,) = list(
            session.run(
                "MATCH (:CVE {cve_id: $cve})-[r:HAS_CVSS_v31]->(n:CVSSv31) "
                "RETURN properties(n) AS p, r.sources AS sources, r.misp_event_ids AS events",
                cve=cve_id,
            )
        )
    return row["p"], sorted(row["sources"]), sorted(row["events"])


@pytest.mark.parametrize("order", ["nvd_then_ics", "ics_then_nvd"])
def test_nvd_payload_holds_the_shared_cvss_sub_node_in_either_order(client, raw_driver, order):
    _nodes(raw_driver, CVE)
    steps = [(_nvd_item(), NVD_EVENT), (_ics_item(), ICS_EVENT)]
    for item, event in steps if order == "nvd_then_ics" else reversed(steps):
        _sync(client, item, event)
    props, sources, events = _cvss31(raw_driver, CVE)
    assert {k: props.get(k) for k in NVD_V31} == NVD_V31, "the sub-node holds NVD's payload"
    assert (sources, events) == (["cisa_ics", "nvd"], ["120", "140"]), "the edge still names both feeds"
    node = _cve(raw_driver, CVE)
    assert (node["cvss_score"], node["severity"], node["cvss_version"], node["attack_vector"]) == (
        9.8,
        "CRITICAL",
        "3.1",
        "NETWORK",
    ), "the CVE's score follows the sub-node"


def _legacy_nvd_sub_node(driver, cve_id: str) -> None:
    """NVD's CVSSv31 sub-node of ``cve_id`` as a graph written before relationship provenance holds it: NVD's
    payload and ``tag`` on the sub-node, both ``HAS_CVSS_v31`` edges without ``sources`` or ``misp_event_ids``."""
    with driver.session() as session:
        session.run(
            f"MATCH (c:CVE:{LABEL} {{cve_id: $cve}}), (n:CVSSv31:{LABEL} {{cve_id: $cve}}) "
            "SET n += $payload, n.tag = 'nvd' "
            "CREATE (c)-[:HAS_CVSS_v31 {edgeguard_managed: true}]->(n), "
            "(n)-[:HAS_CVSS_v31 {edgeguard_managed: true}]->(c)",
            cve=cve_id,
            payload=NVD_V31,
        ).consume()


def _cvss31_edges(driver, cve_id: str) -> List[Tuple[List[str], List[str]]]:
    """``sources`` and ``misp_event_ids`` of both ``HAS_CVSS_v31`` edges (CVE to sub-node and back), sorted."""
    with driver.session() as session:
        rows = session.run(
            "MATCH (:CVE {cve_id: $cve})-[r:HAS_CVSS_v31]-(:CVSSv31) RETURN r.sources AS s, r.misp_event_ids AS e",
            cve=cve_id,
        )
        return [(sorted(row["s"] or []), sorted(row["e"] or [])) for row in rows]


def test_an_edge_without_sources_stays_nvds_through_cisa_ics_writes(client, raw_driver):
    """A sub-node NVD asserted on a graph written before ``sources`` existed (the guard reads the sub-node's
    ``tag``). CISA ICS's first write keeps NVD's payload and leaves NVD in ``sources`` of both edges beside
    CISA ICS; its second write still keeps NVD's payload. Until 2026-10-17 the first write set ``sources`` to
    ``['cisa_ics']`` alone, the tag was no longer read, and the second write replaced NVD's payload."""
    _nodes(raw_driver, CVE)
    _legacy_nvd_sub_node(raw_driver, CVE)
    assert _cvss31_edges(raw_driver, CVE) == [([], [])] * 2, "the edges predate sources"

    _sync(client, _ics_item(), ICS_EVENT)
    props, sources, events = _cvss31(raw_driver, CVE)
    assert {k: props.get(k) for k in NVD_V31} == NVD_V31, "the first CISA ICS write keeps NVD's payload"
    assert (sources, events) == (["cisa_ics", "nvd"], ["140"]), "NVD stays in sources beside CISA ICS"
    assert _cvss31_edges(raw_driver, CVE) == [(["cisa_ics", "nvd"], ["140"])] * 2, "both edges"

    revised = {
        "baseScore": 7.2,
        "baseSeverity": "HIGH",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    }
    _sync(client, _ics_item(score=revised), ICS_EVENT)
    props, sources, events = _cvss31(raw_driver, CVE)
    assert {k: props.get(k) for k in NVD_V31} == NVD_V31, "the second CISA ICS write still keeps NVD's payload"
    assert (sources, events) == (["cisa_ics", "nvd"], ["140"])
    node = _cve(raw_driver, CVE)
    assert (node["cvss_score"], node["severity"], node["cvss_version"], node["attack_vector"]) == (
        9.8,
        "CRITICAL",
        "3.1",
        "NETWORK",
    ), "the CVE's score follows NVD's sub-node"


def test_a_sub_node_only_cisa_ics_asserted_follows_its_latest_record(client, raw_driver):
    _nodes(raw_driver, CVE)
    _sync(client, _ics_item(), ICS_EVENT)
    props, _, _ = _cvss31(raw_driver, CVE)
    assert (props["base_score"], props["attack_vector"]) == (6.0, "LOCAL")
    assert "impact_score" not in props and "exploitability_score" not in props, "CSAF gives no sub-score"

    revised = {
        "baseScore": 7.2,
        "baseSeverity": "HIGH",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    }
    _sync(client, _ics_item(score=revised), ICS_EVENT)
    props, sources, _ = _cvss31(raw_driver, CVE)
    assert (props["base_score"], props["base_severity"], props["vector_string"], props["attack_vector"]) == (
        7.2,
        "HIGH",
        revised["vectorString"],
        "NETWORK",
    )
    assert "impact_score" not in props and sources == ["cisa_ics"]
    node = _cve(raw_driver, CVE)
    assert (node["cvss_score"], node["severity"], node["attack_vector"]) == (7.2, "HIGH", "NETWORK")
    # The trade-off of the list rule: ``result_impacts`` (C/I/A of the same CVSS block) only fills, so after
    # the revision it keeps the first record's impacts while the sub-node shows the revised A:H.
    assert props["availability_impact"] == "HIGH" and node["result_impacts"] == ["HIGH", "HIGH", "NONE"]


def test_a_cvss_version_nvd_withdrew_goes_back_to_cisa_ics(client, raw_driver):
    """NVD's record drops the CVSS 3.1 CISA ICS also gives (an NVD re-analysis edits the MISP copy in place):
    NVD leaves ``sources`` and its event leaves ``misp_event_ids`` of the sub-node's edges, and CISA ICS's
    next record sets its values and the CVE's score, as a rebuild from the same records gives. Until 2026-10
    NVD stayed in ``sources``, so CISA ICS only filled the sub-node and NVD's withdrawn 3.1 scored the CVE."""
    _nodes(raw_driver, CVE)
    _sync(client, _nvd_item(), NVD_EVENT)
    _sync(client, _ics_item(), ICS_EVENT)
    withdrawn = _nvd_item()
    del withdrawn["cvss_v31_data"]
    withdrawn["cvss_v40_data"] = {
        "vector_string": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "base_score": 9.3,
        "base_severity": "CRITICAL",
    }
    _sync(client, withdrawn, NVD_EVENT)
    props, sources, events = _cvss31(raw_driver, CVE)
    assert (sources, events) == (["cisa_ics"], ["140"]), "NVD no longer asserts the sub-node"
    with raw_driver.session() as session:
        both = session.run(
            "MATCH (:CVE {cve_id: $cve})-[r:HAS_CVSS_v31]-(:CVSSv31) RETURN collect([r.sources, r.misp_event_ids]) AS e",
            cve=CVE,
        ).single()["e"]
    assert both == [[["cisa_ics"], ["140"]]] * 2, "both edges (CVE to sub-node and back)"
    assert props["base_score"] == 9.8, "the values stay until CISA ICS's next record"

    _sync(client, _ics_item(), ICS_EVENT)
    props, sources, events = _cvss31(raw_driver, CVE)
    assert (props["base_score"], props["base_severity"], props["attack_vector"], props["vector_string"]) == (
        6.0,
        "MEDIUM",
        "LOCAL",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N",
    )
    assert (sources, events) == (["cisa_ics"], ["140"])
    # Known limit: CSAF gives no impact or exploitability sub-score, so NVD's stay on a graph that is kept
    # (a rebuild has none); the CVE's score does not read them.
    assert (props["impact_score"], props["exploitability_score"]) == (5.9, 3.9)
    node = _cve(raw_driver, CVE)
    assert (node["cvss_score"], node["severity"], node["cvss_version"], node["attack_vector"]) == (
        6.0,
        "MEDIUM",
        "3.1",
        "LOCAL",
    ), "the CVE's score follows CISA ICS's 3.1, which outranks NVD's 4.0"


def _expected_lists(nvd: Dict[str, Any], ics: Dict[str, Any]) -> Dict[str, Any]:
    """NVD's list where it gives one, else CISA ICS's, except ``affected_products``: NVD's or none (O9)."""
    expected = {prop: (nvd.get(prop) or ics.get(prop) or None) for prop in LISTS}
    expected["affected_products"] = nvd.get("affected_products") or None
    return expected


@pytest.mark.parametrize("cve_id", ["CVE-2025-7223", "CVE-2025-14272"])
@pytest.mark.parametrize("order", ["nvd_then_ics", "ics_then_nvd"])
def test_nvd_record_sets_the_lists_and_cisa_ics_fills_the_rest(client, raw_driver, cve_id, order):
    """Real hosted MISP attributes of NVD and CISA ICS. CVE-2025-7223: NVD gives every list, the node shows
    NVD's (not the advisory's URL and product names). CVE-2025-14272: NVD gives no product and no CVSS 3.x
    impacts, so the advisory's impacts fill them, and the node ends without ``affected_products``: the advisory's
    product name never reaches it (O9, 2026-11-28; the name is on the advisory's ADVISES_ON_CVE link)."""
    from test_cve_description_source import synced_key

    nvd, ics = synced_key(f"{cve_id}__source:NVD"), synced_key(f"{cve_id}__source:CISA-ICS")
    assert nvd["nvd_record"] is True and ics["tag"] == "cisa_ics" and ics["affected_products"]
    _nodes(raw_driver, cve_id)
    for record in (nvd, ics) if order == "nvd_then_ics" else (ics, nvd):
        _merge_real(client, record)
    expected = _expected_lists(nvd, ics)
    if cve_id == "CVE-2025-7223":
        assert all(nvd[prop] for prop in LISTS) and expected == {prop: nvd[prop] for prop in LISTS}
    else:
        assert expected["affected_products"] is None and not nvd["affected_products"]
        assert expected["result_impacts"] == ics["result_impacts"] and not nvd["result_impacts"]
        assert expected["reference_urls"] == nvd["reference_urls"] != ics["reference_urls"]
    node = _cve(raw_driver, cve_id)
    assert {prop: node.get(prop) for prop in LISTS} == expected
    if cve_id == "CVE-2025-14272":
        assert "affected_products" not in node, "the CVE ends without the property"


@pytest.mark.parametrize("cve_id", ["CVE-2025-7223", "CVE-2025-14272"])
@pytest.mark.parametrize("order", ["nvd_then_ics", "ics_then_nvd"])
def test_t6_11_merge_cves_batch_writes_the_lists_as_merge_cve_does(client, raw_driver, cve_id, order):
    """T6-11 (O9, batch-path parity): the same two real records through ``merge_cves_batch`` (one batch per record,
    as the sync writes records of one CVE in order) give the node ``merge_cve`` gives: NVD's lists, CISA ICS's filling
    the rest, never the advisory's product names in ``affected_products``."""
    from test_cve_description_source import synced_key

    nvd, ics = synced_key(f"{cve_id}__source:NVD"), synced_key(f"{cve_id}__source:CISA-ICS")
    records = [(nvd, "nvd"), (ics, "cisa_ics")] if order == "nvd_then_ics" else [(ics, "cisa_ics"), (nvd, "nvd")]
    _nodes(raw_driver, cve_id)
    for record, source_id in records:
        assert client.merge_cves_batch([(copy.deepcopy(record), source_id)]) == [True]
    batched = _cve(raw_driver, cve_id)
    assert {prop: batched.get(prop) for prop in LISTS} == _expected_lists(nvd, ics)

    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) WHERE NOT n:Source DETACH DELETE n").consume()
    _nodes(raw_driver, cve_id)
    for record, source_id in records:
        assert client.merge_cve(copy.deepcopy(record), source_id=source_id) is True
    single = _cve(raw_driver, cve_id)
    assert {prop: single.get(prop) for prop in LISTS} == {prop: batched.get(prop) for prop in LISTS}
    assert ("affected_products" in single) == ("affected_products" in batched) == (cve_id == "CVE-2025-7223")


def test_a_revised_cisa_ics_record_does_not_change_the_lists_it_filled(client, raw_driver):
    """The trade-off of the rule: CISA ICS only fills, so a revised advisory leaves the lists of a CVE only
    CISA ICS names as the first record set them (today MISPWriter keeps the first CISA ICS record of a CVE
    anyway: a revised advisory reaches neither MISP nor the graph). The observable is ``reference_urls`` (the revised
    record names another advisory page); neither record writes ``affected_products`` (O9, 2026-11-28)."""
    _nodes(raw_driver, CVE)
    first = _ics_item()
    _sync(client, first, ICS_EVENT)
    revised = _ics_item(product="700 Series Gen2")
    revised["reference_urls"] = ["https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-01-update-a"]
    _sync(client, revised, ICS_EVENT)
    node = _cve(raw_driver, CVE)
    assert node["reference_urls"] == first["reference_urls"] != revised["reference_urls"]
    assert first["affected_products"] == ["Red Lion Controls 700 Series"] and "affected_products" not in node


def _non_finite(props: Dict[str, Any]) -> List[str]:
    return sorted(k for k, v in props.items() if isinstance(v, float) and not math.isfinite(v))


@pytest.mark.parametrize("literal", ["Infinity", "-Infinity", "NaN", "1e309"])
def test_a_non_finite_cvss_number_in_nvd_meta_is_not_written(client, raw_driver, literal):
    """``json.loads`` reads these literals of ``NVD_META`` as floats that are not finite (2026-10-17). NVD's
    record with such a base score of CVSS 3.1 and such an impact sub-score of CVSS 3.0: the CVE syncs, the 3.1
    payload counts as absent (no sub-node edge), the 3.0 sub-node is written without the sub-score, the CVE is
    scored from CVSS 3.0, and no property of any node or relationship holds a number that is not finite."""
    _nodes(raw_driver, CVE)
    item = _nvd_item()
    item["cvss_v31_data"] = {**NVD_V31, "base_score": "__LITERAL__"}
    item["cvss_v30_data"] = {
        **NVD_V31,
        "vector_string": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "impact_score": "__LITERAL__",
    }
    parsed = _sync(client, item, NVD_EVENT, literal=literal)
    assert parsed["cvss_v31_data"] is None and "impact_score" not in parsed["cvss_v30_data"]

    with raw_driver.session() as session:
        v31_edges = session.run(
            "MATCH (:CVE {cve_id: $cve})-[r:HAS_CVSS_v31]-() RETURN count(r) AS c", cve=CVE
        ).single()["c"]
        (v30,) = [
            row["p"]
            for row in session.run(
                "MATCH (:CVE {cve_id: $cve})-[:HAS_CVSS_v30]->(n) RETURN properties(n) AS p", cve=CVE
            )
        ]
        nodes = [row["p"] for row in session.run(f"MATCH (n:{LABEL}) RETURN properties(n) AS p")]
        rels = [row["p"] for row in session.run(f"MATCH (:{LABEL})-[r]-(:{LABEL}) RETURN properties(r) AS p")]
    assert v31_edges == 0, "the CVSS 3.1 payload without a finite base score is absent"
    assert "impact_score" not in v30 and (v30["base_score"], v30["exploitability_score"]) == (9.8, 3.9)
    assert [k for p in nodes + rels for k in _non_finite(p)] == [], "a number that is not finite was written"
    node = _cve(raw_driver, CVE)
    assert (node["cvss_score"], node["severity"], node["cvss_version"]) == (9.8, "CRITICAL", "3.0")


# ---------------------------------------------------------------------------------------------- 2026-11-28
# The CVE source facts (``cve_source_facts``): NVD's own facts on any node, a null removing them (B51); the CWE names
# that follow ``cwe`` in any order (B50); the CVSS scorer beside the payload (B56). Each through MISPWriter, the sync's
# item and both write paths (``merge_cve`` and ``merge_cves_batch``). The owner rule and the scorer run on real
# records: NVD's record and KEV's entry of CVE-2024-3400 (``tests/fixtures/cve_source_text_2026_11_07.json``) through
# their collectors, beside a CISA ICS record of it (constructed: no fixture CVE has NVD, KEV and ICS records). The CWE
# cases use ``CVE`` with values no source gave ("constructed"): NVD's references, CNA pair and scorer for it.
KEV_EVENT = {"id": 150, "info": "EdgeGuard-cisa_kev-2026-10-16", "date": "2026-10-16", "Tag": []}
EXPLOIT = "https://github.com/example/n-tron-default-credentials"  # constructed
ADVISORY = "https://www.redlion.net/support/security-advisories"
NVD_ONLY = (
    "nvd_vuln_status",
    "exploit_urls",
    "patch_urls",
    "advisory_urls",
    "cna_vendors",
    "cna_products",
    "exploit_urls_truncated",
    "patch_urls_truncated",
    "advisory_urls_truncated",
    "reference_urls_truncated",
)


@pytest.fixture(params=["single", "batch"])
def write(request, client):
    def run(item: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
        attribute = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(copy.deepcopy(item))
        attribute["uuid"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"edgeguard-it:{item['cve_id']}:{item['tag']}"))
        parsed = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attribute, event)
        assert parsed is not None
        if request.param == "single":
            assert client.merge_cve(parsed, source_id=parsed["tag"]) is True
        else:
            assert client.merge_cves_batch([(parsed, parsed["tag"])]) == [True]
        return parsed

    run.path = request.param  # type: ignore[attr-defined]
    return run


def _nvd_facts_item(**changes: Any) -> Dict[str, Any]:
    import cwe_names

    item = dict(
        _nvd_item(),
        nvd_vuln_status="Analyzed",
        references=[{"url": EXPLOIT, "tags": ["Exploit"]}, {"url": ADVISORY, "tags": ["Vendor Advisory"]}],
        affected=[{"vendor": "Red Lion", "product": "N-Tron 708M12"}],
        cvss_scorers={"cvss_v31_data": {"scored_by": "nvd@nist.gov", "score_type": "Primary"}},
    )
    item.update(changes)
    item.pop("cwe_names", None)
    item.pop("cwe_names_version", None)
    item.update(cwe_names.item_fields(item.get("cwe") or []))
    return item


REAL_CVE = "CVE-2024-3400"
_SOURCE_TEXT = json.loads((TESTS / "fixtures" / "cve_source_text_2026_11_07.json").read_text(encoding="utf-8"))


def _real_nvd_item(**changes: Any) -> Dict[str, Any]:
    """NVD's real record of ``REAL_CVE`` as the NVD collector shapes it; ``changes`` revise it (constructed)."""
    from collectors.nvd_collector import NVDCollector

    collector = NVDCollector.__new__(NVDCollector)
    collector.tag = collector.source_name = "nvd"
    (record,) = [r for r in _SOURCE_TEXT["nvd"] if r["cve"]["id"] == REAL_CVE]
    item = collector._vulnerability_item(copy.deepcopy(record))
    item.update(changes)
    return item


def _real_kev_item() -> Dict[str, Any]:
    """KEV's real entry of ``REAL_CVE`` as the KEV collector shapes it."""
    from collectors.cisa_collector import CISACollector

    collector = CISACollector.__new__(CISACollector)
    collector.tag = "cisa_kev"
    (entry,) = [e for e in _SOURCE_TEXT["kev"] if e["cveID"] == REAL_CVE]
    return collector._kev_item(copy.deepcopy(entry))


def test_an_nvd_revision_without_the_exploit_tag_removes_exploit_urls(client, raw_driver, write):
    """B51 on NVD's and KEV's real records of CVE-2024-3400 beside a CISA ICS record of it: NVD's revision without the
    ``Exploit`` tag (constructed: the tag taken off each reference) removes ``exploit_urls`` and its flag, while the
    same URLs, also tagged Vendor or Third Party Advisory, stay in ``advisory_urls``; KEV's facts stay."""
    _nodes(raw_driver, REAL_CVE)
    nvd = _real_nvd_item()
    exploit = [r["url"] for r in nvd["references"] if "Exploit" in r["tags"]]
    assert exploit == [
        "https://unit42.paloaltonetworks.com/cve-2024-3400/",
        "https://www.volexity.com/blog/2024/04/12/zero-day-exploitation-of-unauthenticated-remote-code-execution-vulnerability-in-globalprotect-cve-2024-3400/",
    ]
    parsed = write(nvd, NVD_EVENT)
    write(_ics_item(cve_id=REAL_CVE), ICS_EVENT)
    write(_real_kev_item(), KEV_EVENT)
    assert node_view.compile_nodes(client, client.read_link_levels()).ok  # the settle: the node's public fields
    node = _cve(raw_driver, REAL_CVE)
    assert sorted(node["source"]) == ["cisa_ics", "cisa_kev", "nvd"]
    assert (node["exploit_urls"], node["exploit_urls_truncated"]) == (exploit, False)
    advisories = node["advisory_urls"]
    assert advisories == parsed["advisory_urls"] and set(exploit) <= set(advisories)
    assert node["nvd_vuln_status"] == "Analyzed"
    assert (node["cna_vendors"], node["cna_products"]) == (
        ["Palo Alto Networks"],
        ["PAN-OS", "Cloud NGFW", "Prisma Access"],
    )
    assert node["reference_urls"] == parsed["reference_urls"] and node["reference_urls"][: len(exploit)] == exploit
    kev = {k: node[k] for k in ("cisa_vendor_project", "cisa_product", "cisa_notes", "cisa_forensic_triage")}
    assert kev["cisa_vendor_project"] == "Palo Alto Networks" and kev["cisa_notes"]

    revision = _real_nvd_item(
        references=[dict(r, tags=[t for t in r["tags"] if t != "Exploit"]) for r in nvd["references"]]
    )  # constructed
    write(revision, NVD_EVENT)
    node = _cve(raw_driver, REAL_CVE)
    assert "exploit_urls" not in node and "exploit_urls_truncated" not in node, "a withdrawn Exploit tag leaves"
    assert node["advisory_urls"] == advisories, "the URLs stay advisories"
    assert {k: node[k] for k in kev} == kev, "KEV's facts stay"


def test_an_ics_record_never_sets_an_nvd_or_kev_fact(client, raw_driver, write):
    _nodes(raw_driver, CVE)
    write(_ics_item(), ICS_EVENT)
    node = _cve(raw_driver, CVE)
    assert not set(NVD_ONLY) & set(node)
    assert not {"cisa_notes", "cisa_vendor_project", "cisa_product", "cisa_short_description"} & set(node)
    assert node["cwe"] == ["CWE-798"] and node["cwe_names"] == ["CWE-798: Use of Hard-coded Credentials"]


def _with_cwe(item: Dict[str, Any], cwe: List[str]) -> Dict[str, Any]:
    return dict(item, cwe=cwe)


@pytest.mark.parametrize("order", ["nvd_then_ics", "ics_then_nvd"])
@pytest.mark.parametrize(
    ("nvd_cwe", "ics_cwe", "expected"),
    [
        (["CWE-79"], ["CWE-20"], ["CWE-79"]),  # NVD's ids win, so do their names
        (["NVD-CWE-noinfo"], ["CWE-79"], None),  # the B50(a) drift case: no name for NVD's placeholder
    ],
)
def test_cwe_names_follow_cwe_in_either_order(client, raw_driver, write, order, nvd_cwe, ics_cwe, expected):
    import cwe_names

    _nodes(raw_driver, CVE)
    steps = [(_nvd_facts_item(cwe=nvd_cwe), NVD_EVENT), (_with_cwe(_ics_item(), ics_cwe), ICS_EVENT)]
    for item, event in steps if order == "nvd_then_ics" else reversed(steps):
        write(item, event)
    node = _cve(raw_driver, CVE)
    assert node["cwe"] == nvd_cwe
    assert node.get("cwe_names") == (cwe_names.cwe_names(expected) if expected else None)


def test_an_ics_only_cve_gets_the_pinned_names_and_nvd_emptying_cwe_removes_both(client, raw_driver, write):
    import cwe_names

    _nodes(raw_driver, CVE)
    write(_with_cwe(_ics_item(), ["CWE-20"]), ICS_EVENT)
    assert _cve(raw_driver, CVE)["cwe_names"] == cwe_names.cwe_names(["CWE-20"])
    other = "CVE-2026-32646"  # constructed: a CVE only NVD names
    _nodes(raw_driver, other)
    write(dict(_nvd_facts_item(cwe=["CWE-79"]), cve_id=other, cvss_v31_data=None, cvss_scorers={}), NVD_EVENT)
    assert _cve(raw_driver, other)["cwe_names"] == cwe_names.cwe_names(["CWE-79"])
    write(dict(_nvd_facts_item(cwe=[]), cve_id=other, cvss_v31_data=None, cvss_scorers={}), NVD_EVENT)
    node = _cve(raw_driver, other)
    assert "cwe" not in node and "cwe_names" not in node, "the revision that empties cwe removes the names too"


def test_a_partner_write_with_cwe_names_its_list(client, raw_driver):
    import cwe_names

    _nodes(raw_driver, CVE)
    _sync(client, _nvd_facts_item(cwe=["CWE-79"]), NVD_EVENT)
    assert client.merge_resilmesh_cve({"cve_id": CVE, "cwe": ["CWE-20", "CWE-1392"]})
    node = _cve(raw_driver, CVE)
    assert node["cwe"] == ["CWE-20", "CWE-1392"] and node["cwe_names"] == cwe_names.cwe_names(["CWE-20", "CWE-1392"])
    assert client.merge_resilmesh_cve({"cve_id": CVE, "description": "no cwe in this call"})
    assert _cve(raw_driver, CVE)["cwe_names"] == cwe_names.cwe_names(["CWE-20", "CWE-1392"])


def test_the_scorer_follows_whose_payload_the_sub_node_holds(client, raw_driver, write):
    """B56 on NVD's real record of CVE-2024-3400, whose CVSS 3.1 is the CNA's (psirt@paloaltonetworks.com, Secondary,
    10.0): NVD's write sets the scorer; CISA ICS's write (constructed record, 6.0) keeps NVD's on a sub-node NVD
    asserted; after NVD leaves the shared sub-node (constructed revision without the payload) the sub-node keeps NVD's
    payload and scorer (the window until CISA ICS's next record), and that record sets CISA ICS's payload and clears
    the scorer. ``cvss_scored_by`` always names the sub-node's."""
    scorer = "psirt@paloaltonetworks.com"
    _nodes(raw_driver, REAL_CVE)
    write(_real_nvd_item(), NVD_EVENT)
    props, _, _ = _cvss31(raw_driver, REAL_CVE)
    assert (props["scored_by"], props["score_type"], props["base_score"]) == (scorer, "Secondary", 10.0)
    assert _cve(raw_driver, REAL_CVE)["cvss_scored_by"] == scorer

    write(_ics_item(cve_id=REAL_CVE), ICS_EVENT)
    props, sources, _ = _cvss31(raw_driver, REAL_CVE)
    assert props["scored_by"] == scorer and sources == ["cisa_ics", "nvd"] and props["base_score"] == 10.0

    withdrawn = _real_nvd_item(cvss_scorers={})  # constructed
    del withdrawn["cvss_v31_data"]
    write(withdrawn, NVD_EVENT)
    props, sources, _ = _cvss31(raw_driver, REAL_CVE)
    assert sources == ["cisa_ics"] and props["base_score"] == 10.0 and props["scored_by"] == scorer, "window"
    assert _cve(raw_driver, REAL_CVE)["cvss_scored_by"] == scorer

    write(_ics_item(cve_id=REAL_CVE), ICS_EVENT)
    props, _, _ = _cvss31(raw_driver, REAL_CVE)
    assert props["base_score"] == 6.0 and "scored_by" not in props and "score_type" not in props
    node = _cve(raw_driver, REAL_CVE)
    assert node["cvss_score"] == 6.0 and "cvss_scored_by" not in node


def test_a_payload_naming_the_scorer_is_dropped_by_the_sync(client, raw_driver, caplog):
    """The reserved names (``CVSS_PAYLOAD_RESERVED_NAMES``): ``_meta_cvss_payload`` drops ``scored_by`` from a payload
    (logged with the MISP attribute), and ``_prepare_cve_write`` refuses a record that still carries it."""
    import logging

    item = _nvd_facts_item()
    item["cvss_v31_data"] = dict(NVD_V31, scored_by="forged@example.org")  # constructed
    _nodes(raw_driver, CVE)
    with caplog.at_level(logging.WARNING):
        parsed = _sync(client, item, NVD_EVENT)
    assert "scored_by" not in parsed["cvss_v31_data"]
    (line,) = [r.getMessage() for r in caplog.records if "[META]" in r.getMessage()]
    assert "of attribute " in line and CVE not in line and "forged" not in line
    props, _, _ = _cvss31(raw_driver, CVE)
    assert props["scored_by"] == "nvd@nist.gov"
    assert neo4j_client._prepare_cve_write(dict(parsed, cvss_v31_data=dict(NVD_V31, scored_by="x")), "nvd") is None
