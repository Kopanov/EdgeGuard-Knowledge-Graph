"""Sector evidence on a real Neo4j with APOC, from the MISP attribute to the link (2026-10-16).

A link to a Sector names only the feeds whose records give its sector, and its label and confidence follow the table of
``sector_evidence``: a sector CISA's ICS advisory states is ``advisory_sector`` at 0.9 on AFFECTS, one an OTX pulse's own
industries state ``otx_industries`` at 0.6 on TARGETS, every other one ``zone_classification`` at 0.5. This module runs
the real writers (MISPWriter attribute, sync item, the node's merge) and compiles the kind (2026-12-23, ``link_kinds``
K17, K18, K19 and K22), as the sync's settle and the build do, and reads the links afterwards. The kinds themselves are
compared with a Python model in ``tests/test_link_kinds_sectors_neo4j.py``.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes
only nodes labelled ``EdgeGuardIT`` (every node a writer MERGEs exists beforehand with the label), refuses
any other node.
"""

from __future__ import annotations

import copy
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)
from test_cisa_ics_collector import SAMPLE_ADVISORY  # noqa: E402  (the real CSAF 2.0 shape)
from test_link_kinds_neo4j import compile_  # noqa: E402
from test_otx_industries_sector_label import (  # noqa: E402
    PULSE_REF,
    SECOND_REF,
    WRITER,
    _attribute,
    _kind,
    _pulse,
    _second_pulse,
)
from test_otx_industries_sector_label import otx_items as _otx_items  # noqa: E402

import collectors.cisa_ics_collector as ics  # noqa: E402
import enrichment_jobs  # noqa: E402
import link_kinds  # noqa: E402
import neo4j_client  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SOURCES = ("cisa_ics", "nvd", "cisa_kev", "alienvault_otx", "mitre_attck", "misp", "threatfox")
SECTORS = ("energy", "finance", "healthcare")
CISA_EVENT = {"id": 161, "info": "EdgeGuard-cisa_ics-2026-10-16", "date": "2026-10-16", "Tag": []}
NVD_EVENT = {"id": 120, "info": "EdgeGuard-nvd-2026-10-16", "date": "2026-10-16", "Tag": []}


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def client(raw_driver):
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n")
        session.run(f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=list(SOURCES))
        session.run(
            f"UNWIND $sectors AS s CREATE (:Sector:{LABEL} {{name: s, uuid: 'u-' + s, edgeguard_managed: true}})",
            sectors=list(SECTORS),
        )
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    with raw_driver.session() as session:
        foreign = session.run(f"MATCH (n) WHERE NOT n:{LABEL} RETURN count(n) AS c").single()["c"]
    assert foreign == 0, "the test wrote a node without the test label"


def _rows(driver, query: str, **params) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(query, **params)]


def _cve_node(driver, cve_id: str) -> None:
    """The CVE node the writers MERGE into, created with the test label (a MERGE would create one without)."""
    with driver.session() as session:
        session.run(f"CREATE (:CVE:{LABEL} {{cve_id: $cve, uuid: 'u-' + $cve}})", cve=cve_id)


def _advisory_item(cve_id: str, zone: List[str], advisory_id: str) -> Dict[str, Any]:
    """The collector's (advisory, CVE) item for ``cve_id`` (from the real CSAF sample), without its CVSS
    payload: a CVSS sub-node would be a node the test did not label."""
    collector = ics.CISAICSCollector(misp_writer=MagicMock())
    items, _ = collector.parse_advisory(copy.deepcopy(SAMPLE_ADVISORY), "2026/icsa-26-281-01.json")
    item = dict(items[0], cve_id=cve_id, zone=zone, advisory_id=advisory_id, advisory_ids=[advisory_id])
    for key in ("cvss_v31_data", "cvss_v30_data"):
        item[key] = None
    return item


def _cisa_item(cve_id: str, zone: List[str], advisory_id: str = "ICSA-26-281-01") -> Dict[str, Any]:
    """The collector's item for a CVE one advisory names."""
    return ics.merge_items_per_cve([_advisory_item(cve_id, zone, advisory_id)])[0]


def _nvd_item(cve_id: str, zone: List[str]) -> Dict[str, Any]:
    return {
        "cve_id": cve_id,
        "description": "Default credentials in an energy management controller.",
        "zone": zone,
        "tag": "nvd",
        "published": "2026-10-08T00:00:00+00:00",
        "cwe": ["CWE-798"],
    }


def _sync(client, item: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
    """One collector item through MISP and the sync, as production writes it: MISPWriter's attribute, the
    sync's item and the CVE node with its SOURCED_FROM edge."""
    attribute = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(item)
    attribute["uuid"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"edgeguard-it:{item['cve_id']}:{item['tag']}"))
    syncer = MISPToNeo4jSync(neo4j_client=client)
    parsed = syncer.parse_attribute(attribute, event)
    assert parsed is not None
    assert client.merge_cve(parsed, source_id=parsed["tag"])
    return parsed


def _compile_affects(client) -> None:
    compile_(client, link_kinds.K22)


def _links(driver, cve_id: str, rel: str = "AFFECTS") -> Dict[str, Dict[str, Any]]:
    rows = _rows(
        driver,
        f"MATCH (:CVE {{cve_id: $cve}})-[r:{rel}]->(s:Sector) "
        "RETURN s.name AS sector, r.match_type AS label, r.confidence_score AS confidence, "
        "apoc.coll.sort(r.sources) AS sources, apoc.coll.sort(coalesce(r.source_refs, [])) AS refs, "
        "apoc.coll.sort(coalesce(r.misp_event_ids, [])) AS events",
        cve=cve_id,
    )
    return {r.pop("sector"): r for r in rows}


def _stated_refs(driver, cve_id: str) -> Optional[List[str]]:
    (row,) = _rows(
        driver,
        "MATCH (:CVE {cve_id: $cve})-[sf:SOURCED_FROM]->(:Source {source_id: 'cisa_ics'}) "
        "RETURN sf.stated_refs AS refs",
        cve=cve_id,
    )
    return row["refs"]


def _sourced_from(driver, cve_id: str) -> Dict[str, Dict[str, Optional[List[str]]]]:
    rows = _rows(
        driver,
        "MATCH (:CVE {cve_id: $cve})-[sf:SOURCED_FROM]->(s:Source) "
        "RETURN s.source_id AS source, sf.zones AS zones, sf.stated_zones AS stated",
        cve=cve_id,
    )
    return {r["source"]: {"zones": r["zones"], "stated": r["stated"]} for r in rows}


# ================================================================ the writers and the compiler
# A merge takes the nodes EdgeGuard created only (2026-12-24): the actors of a fixture, and their links, are ours.
MARK_AS_OURS = (
    f"MATCH (a:ThreatActor:{LABEL}) SET a.edgeguard_managed = true "
    "WITH a MATCH (a)-[r]->() SET r.edgeguard_managed = true"
)


class TestCisaStatementsAndInferences:
    def test_a_sector_only_cisa_states_is_advisory_sector(self, client, raw_driver):
        _cve_node(raw_driver, "CVE-2026-32645")
        _sync(client, _cisa_item("CVE-2026-32645", ["energy"]), CISA_EVENT)
        assert _sourced_from(raw_driver, "CVE-2026-32645") == {"cisa_ics": {"zones": ["energy"], "stated": ["energy"]}}
        _compile_affects(client)
        assert _links(raw_driver, "CVE-2026-32645") == {
            "energy": {
                "label": "advisory_sector",
                "confidence": 0.9,
                "sources": ["cisa_ics"],
                "refs": ["cisa_ics:ICSA-26-281-01"],
                "events": ["161"],
            }
        }

    @pytest.mark.parametrize("cisa_first", [True, False])
    def test_a_sector_cisa_states_and_nvd_infers_is_one_stated_link(self, client, raw_driver, cisa_first):
        _cve_node(raw_driver, "CVE-2026-0002")
        writes = [
            (_cisa_item("CVE-2026-0002", ["energy"]), CISA_EVENT),
            (_nvd_item("CVE-2026-0002", ["energy"]), NVD_EVENT),
        ]
        for item, event in writes if cisa_first else reversed(writes):
            _sync(client, item, event)
        _compile_affects(client)
        assert _links(raw_driver, "CVE-2026-0002") == {
            "energy": {
                "label": "advisory_sector",
                "confidence": 0.9,
                "sources": ["cisa_ics", "nvd"],
                "refs": ["cisa_ics:ICSA-26-281-01"],
                "events": ["120", "161"],
            }
        }

    def test_an_nvd_guess_where_cisa_named_no_sector_names_nvd_only(self, client, raw_driver):
        """CVE-2025-7639 on the graph of 2026-10-16: NVD guessed energy, CISA's advisory named no tracked
        sector (global), and the energy link named both feeds."""
        _cve_node(raw_driver, "CVE-2025-7639")
        _sync(client, _cisa_item("CVE-2025-7639", ["global"]), CISA_EVENT)
        _sync(client, _nvd_item("CVE-2025-7639", ["energy"]), NVD_EVENT)
        assert _sourced_from(raw_driver, "CVE-2025-7639") == {
            "cisa_ics": {"zones": ["global"], "stated": None},
            "nvd": {"zones": ["energy"], "stated": None},
        }
        _compile_affects(client)
        assert _links(raw_driver, "CVE-2025-7639") == {
            "energy": {
                "label": "zone_classification",
                "confidence": 0.5,
                "sources": ["nvd"],
                "refs": [],
                "events": ["120"],
            }
        }

    def test_each_sector_cites_only_the_advisories_that_name_it(self, client, raw_driver):
        """CVE-2026-32645 as two advisories name it: ICSA-26-281-01 for Energy, ICSMA-26-283-01 for
        Healthcare. The node is named by both; each sector link cites only the
        advisory whose sector note names the sector, so its STIX reference leads to that advisory."""
        _cve_node(raw_driver, "CVE-2026-32645")
        item = ics.merge_items_per_cve(
            [
                _advisory_item("CVE-2026-32645", ["energy"], "ICSA-26-281-01"),
                _advisory_item("CVE-2026-32645", ["healthcare", "global"], "ICSMA-26-283-01"),
            ]
        )[0]
        _sync(client, item, CISA_EVENT)
        assert _stated_refs(raw_driver, "CVE-2026-32645") == [
            "energy|cisa_ics:ICSA-26-281-01",
            "healthcare|cisa_ics:ICSMA-26-283-01",
        ]
        _compile_affects(client)
        built = _links(raw_driver, "CVE-2026-32645")
        assert {s: (v["label"], v["refs"]) for s, v in built.items()} == {
            "energy": ("advisory_sector", ["cisa_ics:ICSA-26-281-01"]),
            "healthcare": ("advisory_sector", ["cisa_ics:ICSMA-26-283-01"]),
        }

    def test_a_second_run_changes_nothing(self, client, raw_driver):
        _cve_node(raw_driver, "CVE-2026-0002")
        _sync(client, _cisa_item("CVE-2026-0002", ["energy", "healthcare"]), CISA_EVENT)
        _sync(client, _nvd_item("CVE-2026-0002", ["energy", "finance"]), NVD_EVENT)
        _compile_affects(client)
        first = _links(raw_driver, "CVE-2026-0002")
        _compile_affects(client)
        assert _links(raw_driver, "CVE-2026-0002") == first
        assert {s: (v["label"], v["sources"]) for s, v in first.items()} == {
            "energy": ("advisory_sector", ["cisa_ics", "nvd"]),
            "healthcare": ("advisory_sector", ["cisa_ics"]),
            "finance": ("zone_classification", ["nvd"]),
        }


# ================================================================ edges without records and stored links
def _graph(driver, cypher: str) -> None:
    with driver.session() as session:
        session.run(cypher)


class TestEdgesWithoutRecordsAndStoredLinks:
    def test_a_sector_no_record_gave_is_not_linked(self, client, raw_driver):
        """The node's own ``zone`` is not read: an edge that lists no zones gives no sector, and neither does a feed of
        the node without an edge (an indicator known only from a partner's alert keeps its ``zone`` and has no link)."""
        _graph(
            raw_driver,
            f"""
            MATCH (nvd:Source {{source_id: 'nvd'}}), (kev:Source {{source_id: 'cisa_kev'}})
            CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2024-0002', uuid: 'u-2', source: ['nvd', 'cisa_kev', 'misp'],
                    zone: ['energy', 'finance', 'healthcare']}})
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, zones: ['finance'], tlp: 'white', misp_event_ids: ['5']}}]->(nvd)
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, tlp: 'white', misp_event_ids: ['6']}}]->(kev)
            """,
        )
        _compile_affects(client)
        links = _links(raw_driver, "CVE-2024-0002")
        assert {s: (v["sources"], v["events"]) for s, v in links.items()} == {"finance": (["nvd"], ["5"])}

    @pytest.mark.parametrize(
        "stated_refs, expected",
        [
            # an edge that records no reference per sector: every link cites all
            (None, {"energy": ["cisa_ics:A", "cisa_ics:B"], "healthcare": ["cisa_ics:A", "cisa_ics:B"]}),
            (["energy|cisa_ics:A", "healthcare|cisa_ics:B"], {"energy": ["cisa_ics:A"], "healthcare": ["cisa_ics:B"]}),
            # a sector without a recorded reference cites all of the edge's references
            (["energy|cisa_ics:A"], {"energy": ["cisa_ics:A"], "healthcare": ["cisa_ics:A", "cisa_ics:B"]}),
        ],
    )
    def test_an_edge_cites_per_sector_what_it_recorded(self, client, raw_driver, stated_refs, expected):
        _graph(
            raw_driver,
            f"""
            MATCH (src:Source {{source_id: 'cisa_ics'}})
            CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2024-0005', uuid: 'u-5', source: ['cisa_ics'],
                    zone: ['energy', 'healthcare']}})
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'cisa_ics', zones: ['energy', 'healthcare'],
                    stated_zones: ['energy', 'healthcare'], tlp: 'white',
                    source_refs: ['cisa_ics:A', 'cisa_ics:B']}}]->(src)
            """,
        )
        if stated_refs is not None:
            with raw_driver.session() as session:
                session.run(
                    "MATCH (:CVE {cve_id: 'CVE-2024-0005'})-[sf:SOURCED_FROM]->() SET sf.stated_refs = $refs",
                    refs=stated_refs,
                )
        _compile_affects(client)
        assert {s: v["refs"] for s, v in _links(raw_driver, "CVE-2024-0005").items()} == expected

    @pytest.mark.parametrize(
        "stored, expected",
        [
            # EdgeGuard's own link is written from its records, whatever it held
            (
                {"match_type": "zone_classification", "confidence_score": 1.0, "edgeguard_managed": True},
                ("zone_classification", 0.5, ["cisa_ics"]),
            ),
            (
                {"match_type": "advisory_sector", "confidence_score": 0.9, "edgeguard_managed": True},
                ("zone_classification", 0.5, ["cisa_ics"]),
            ),
            # a partner's link is left as it is
            (
                {"match_type": "partner_claim", "confidence_score": 0.85},
                ("partner_claim", 0.85, ["partner"]),
            ),
        ],
    )
    def test_a_stored_link_is_rewritten_unless_it_is_a_partner_s(self, client, raw_driver, stored, expected):
        _graph(
            raw_driver,
            f"""
            MATCH (src:Source {{source_id: 'cisa_ics'}}), (s:Sector {{name: 'energy'}})
            CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2024-0004', uuid: 'u-4', source: ['cisa_ics'], zone: ['energy']}})
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, zones: ['energy'], tlp: 'white'}}]->(src)
            CREATE (c)-[:AFFECTS {{sources: ['partner']}}]->(s)
            """,
        )
        with raw_driver.session() as session:
            session.run("MATCH (:CVE {cve_id: 'CVE-2024-0004'})-[r:AFFECTS]->() SET r += $props", props=stored)
        _compile_affects(client)
        link = _links(raw_driver, "CVE-2024-0004")["energy"]
        assert (link["label"], link["confidence"], link["sources"]) == expected


# ================================================================ TARGETS and the alias merge
class TestActorTargetsAndTheAliasMerge:
    # ``stated_refs`` on the OTX edges stands for any source's per-sector references (only CISA ICS records
    # them today): the alias merge folds them the same way whatever the source.
    FIXTURE = f"""
    MATCH (otx:Source {{source_id: 'alienvault_otx'}}), (mitre:Source {{source_id: 'mitre_attck'}})
    CREATE (c:ThreatActor:{LABEL} {{name: 'conti', uuid: 'u-conti', source: ['alienvault_otx', 'mitre_attck'],
            zone: ['energy', 'finance']}})
    CREATE (d:ThreatActor:{LABEL} {{name: 'conti team', uuid: 'u-team', source: ['alienvault_otx'],
            zone: $team_zones}})
    CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'alienvault_otx', zones: ['finance'], source_refs: ['alienvault_otx:p1'], tlp: 'white',
            stated_refs: ['finance|alienvault_otx:p1']}}]->(otx)
    CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'mitre_attck', zones: ['energy'], tlp: 'white',
            source_refs: ['mitre_attck:G0102']}}]->(mitre)
    CREATE (d)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'alienvault_otx', zones: $team_zones, source_refs: ['alienvault_otx:p2'], tlp: 'white',
            stated_refs: [z IN $team_zones | z + '|alienvault_otx:p2']}}]->(otx)
    """

    def _actor_links(self, driver) -> Dict[str, Any]:
        rows = _rows(
            driver,
            "MATCH (:ThreatActor {name: 'conti'})-[r:TARGETS]->(s:Sector) "
            "RETURN s.name AS sector, r.match_type AS label, apoc.coll.sort(r.sources) AS sources",
        )
        return {r["sector"]: (r["label"], r["sources"]) for r in rows}

    def test_each_sector_names_only_its_feed(self, client, raw_driver):
        with raw_driver.session() as session:
            session.run(self.FIXTURE, team_zones=["healthcare"])
        compile_(client, link_kinds.K18)
        assert self._actor_links(raw_driver) == {
            "energy": ("zone_classification", ["mitre_attck"]),
            "finance": ("zone_classification", ["alienvault_otx"]),
        }

    @pytest.mark.parametrize(
        "team_zones, expected",
        [(["healthcare"], ["finance", "healthcare"]), (["finance"], ["finance"])],
    )
    def test_a_folded_edge_keeps_the_union_of_the_zones_as_a_list(self, client, raw_driver, team_zones, expected):
        with raw_driver.session() as session:
            session.run(self.FIXTURE, team_zones=team_zones)
            session.run(MARK_AS_OURS)
            results = {"merged": 0, "restamped_edges": 0, "errors": 0, "apoc_missing": 0}
            assert enrichment_jobs._run_alias_merge_batches(
                session,
                [("conti", "conti team")],
                statements=enrichment_jobs._ACTOR_ALIAS_MERGE_STATEMENTS,
                batch_size=200,
                apply_params={
                    "strategy": enrichment_jobs._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY,
                    "mitre_source": "mitre_attck",
                    "reference_canonicals": ["conti"],
                },
                results=results,
                log_tag="IT",
                canonical_noun="actor(s)",
            )
        assert results["merged"] == 1 and results["errors"] == 0
        (edge,) = _rows(
            raw_driver,
            "MATCH (:ThreatActor {name: 'conti'})-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
            "RETURN sf.zones AS zones, apoc.meta.cypher.type(sf.zones) AS type, "
            "sf.stated_refs AS stated_refs, apoc.meta.cypher.type(sf.stated_refs) AS refs_type",
        )
        assert edge["type"].startswith("LIST"), "APOC's combine of equal values is wrapped back into a list"
        assert edge["zones"] == expected
        # which record gave which sector survives the fold, as a sorted list
        assert edge["refs_type"].startswith("LIST")
        assert edge["stated_refs"] == sorted({"finance|alienvault_otx:p1", f"{team_zones[0]}|alienvault_otx:p2"})
        compile_(client, link_kinds.K18)
        links = self._actor_links(raw_driver)
        for zone in expected:
            assert "alienvault_otx" in links[zone][1]


# ================================================================ OTX industries (2026-10-18)
OTX_EVENT = {"id": 134, "info": "EdgeGuard-alienvault_otx-2026-10-18", "date": "2026-10-18", "Tag": []}
TF_EVENT = {"id": 135, "info": "EdgeGuard-threatfox-2026-10-18", "date": "2026-10-18", "Tag": []}
IOC = "198.51.100.23"


def _otx_nodes(driver) -> None:
    """The nodes the OTX writers MERGE into, created with the test label (a MERGE would create them without)."""
    with driver.session() as session:
        session.run(
            f"CREATE (:Indicator:{LABEL} {{indicator_type: 'ipv4', value: $ioc, uuid: 'u-ioc'}}) "
            f"CREATE (:Malware:{LABEL} {{name: 'examplelocker', uuid: 'u-examplelocker'}}) "
            f"CREATE (:ThreatActor:{LABEL} {{name: 'dragonfly', uuid: 'u-dragonfly'}})",
            ioc=IOC,
        )


def _sync_otx(client, pulse: Dict[str, Any], kinds=("indicator",), *more_pulses: Dict[str, Any]) -> None:
    """The collector's items of ``pulse`` (and ``more_pulses``, the same run) of the given kinds through
    MISPWriter and the sync, as production writes them: the node with its SOURCED_FROM edge."""
    syncer = MISPToNeo4jSync(neo4j_client=client)
    for item in _otx_items(pulse, *more_pulses):
        kind = _kind(item)
        if kind not in kinds:
            continue
        parsed = syncer.parse_attribute(_attribute(item), OTX_EVENT)
        assert parsed is not None
        if kind == "indicator":
            assert client.merge_indicators_batch([parsed], source_id="alienvault_otx") == (1, 0)
        elif kind == "malware":
            assert client.merge_malware(parsed, source_id="alienvault_otx")
        elif kind == "actor":
            assert client.merge_actor(parsed, source_id="alienvault_otx")


def _sync_threatfox(client) -> None:
    """A ThreatFox record of the same IOC whose energy zone is inferred (a feed's malware family)."""
    attribute = WRITER.create_attribute(
        {
            "indicator_type": "ipv4",
            "value": IOC,
            "zone": ["energy"],
            "tag": "threatfox",
            "source": ["threatfox"],
            "confidence_score": 0.5,
            "ioc_id": "1650000",
            "reference": "https://threatfox.abuse.ch/ioc/1650000/",
        }
    )
    attribute["uuid"] = "6a1f0000-0000-4000-8000-000000001650"
    syncer = MISPToNeo4jSync(neo4j_client=client)
    parsed = syncer.parse_attribute(attribute, TF_EVENT)
    assert parsed is not None and parsed["tag"] == "threatfox"
    assert client.merge_indicators_batch([parsed], source_id="threatfox") == (1, 0)


def _targets(driver, node: str) -> Dict[str, Dict[str, Any]]:
    rows = _rows(
        driver,
        f"MATCH {node}-[r:TARGETS]->(s:Sector) "
        "RETURN s.name AS sector, r.match_type AS label, r.confidence_score AS confidence, "
        "apoc.coll.sort(r.sources) AS sources, apoc.coll.sort(coalesce(r.source_refs, [])) AS refs",
    )
    return {r.pop("sector"): r for r in rows}


def _otx_edge(driver, node: str) -> Dict[str, Any]:
    (row,) = _rows(
        driver,
        f"MATCH {node}-[sf:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
        "RETURN sf.zones AS zones, sf.stated_zones AS stated, sf.stated_refs AS stated_refs",
    )
    return row


_IOC_NODE = f"(:Indicator {{value: '{IOC}'}})"
_STATED = {"label": "otx_industries", "confidence": 0.6, "sources": ["alienvault_otx"], "refs": [PULSE_REF]}
_INFERRED = {"label": "zone_classification", "confidence": 0.5, "sources": ["alienvault_otx"], "refs": [PULSE_REF]}


class TestOtxIndustriesStatements:
    def test_an_indicator_link_is_the_pulses_statement_where_its_industries_name_the_sector(self, client, raw_driver):
        """The pulse's industries name Energy, its text names hospitals: TARGETS energy is
        ``otx_industries`` and healthcare ``zone_classification``."""
        _otx_nodes(raw_driver)
        _sync_otx(client, _pulse())
        assert _otx_edge(raw_driver, _IOC_NODE) == {
            "zones": ["energy", "healthcare"],
            "stated": ["energy"],
            "stated_refs": [f"energy|{PULSE_REF}"],
        }
        compile_(client, link_kinds.K17)
        assert _targets(raw_driver, _IOC_NODE) == {"energy": _STATED, "healthcare": _INFERRED}

    @pytest.mark.parametrize("industries", [[], ["Government"]])
    def test_a_pulse_that_states_no_tracked_sector_stays_an_inference(self, client, raw_driver, industries):
        _otx_nodes(raw_driver)
        _sync_otx(client, _pulse(industries=industries))
        compile_(client, link_kinds.K17)
        assert _otx_edge(raw_driver, _IOC_NODE)["stated"] is None
        assert _targets(raw_driver, _IOC_NODE) == {"healthcare": _INFERRED}

    @pytest.mark.parametrize("otx_first", [True, False])
    def test_a_statement_and_an_inference_of_one_link_keep_the_statement(self, client, raw_driver, otx_first):
        _otx_nodes(raw_driver)
        writes = [lambda: _sync_otx(client, _pulse()), lambda: _sync_threatfox(client)]
        for write in writes if otx_first else reversed(writes):
            write()
        compile_(client, link_kinds.K17)
        energy = _targets(raw_driver, _IOC_NODE)["energy"]
        assert (energy["label"], energy["confidence"]) == ("otx_industries", 0.6)
        assert energy["sources"] == ["alienvault_otx", "threatfox"]
        assert PULSE_REF in energy["refs"] and "threatfox:1650000" in energy["refs"]

    def test_a_sync_that_records_the_statement_relabels_the_link(self, client, raw_driver):
        """The OTX edge records no statement and the link is an inference; reading the attribute again records the
        statement, and the next compile takes its label."""
        _otx_nodes(raw_driver)
        _sync_otx(client, _pulse(industries=[]))
        _graph(
            raw_driver,
            "MATCH (:Indicator)-[sf:SOURCED_FROM]->() SET sf.zones = ['energy', 'healthcare'], "
            "sf.tlp = 'white', sf.record_tlps = null",
        )
        compile_(client, link_kinds.K17)
        assert _targets(raw_driver, _IOC_NODE)["energy"]["label"] == "zone_classification"
        _sync_otx(client, _pulse())
        compile_(client, link_kinds.K17)
        assert _targets(raw_driver, _IOC_NODE) == {"energy": _STATED, "healthcare": _INFERRED}

    def test_family_and_adversary_links_follow_the_statement(self, client, raw_driver):
        """Malware and ThreatActor link to a Sector from the OTX record the writers stored with the industries that travelled in ``MITRE_USES_TECHNIQUES.ind``."""
        _otx_nodes(raw_driver)
        _sync_otx(client, _pulse(), kinds=("malware", "actor"))
        compile_(client, link_kinds.K18)
        compile_(client, link_kinds.K19)
        for node in ("(:Malware {name: 'examplelocker'})", "(:ThreatActor {name: 'dragonfly'})"):
            assert _otx_edge(raw_driver, node)["stated_refs"] == [f"energy|{PULSE_REF}"]
            assert _targets(raw_driver, node) == {"energy": _STATED, "healthcare": _INFERRED}, node

    def test_a_folded_pulses_statement_is_linked_whichever_pulse_came_first(self, client, raw_driver):
        """A pulse whose text names a power grid utility lists the IOC and the family first; the stating pulse
        (industries Energy) lists them later in the same run. The statement travels with the folded item, so
        the OTX edges record it with the stating pulse and the indicator and the family link
        energy as ``otx_industries`` citing that pulse; the keyword pulse is cited only by an inferred sector."""
        _otx_nodes(raw_driver)
        _sync_otx(client, _second_pulse(), ("indicator", "malware"), _pulse())
        for node in (_IOC_NODE, "(:Malware {name: 'examplelocker'})"):
            edge = _otx_edge(raw_driver, node)
            assert edge["stated"] == ["energy"] and edge["stated_refs"] == [f"energy|{PULSE_REF}"], node
        compile_(client, link_kinds.K17)
        compile_(client, link_kinds.K19)
        for node in (_IOC_NODE, "(:Malware {name: 'examplelocker'})"):
            assert _targets(raw_driver, node) == {"energy": _STATED}, node
        assert SECOND_REF not in _targets(raw_driver, _IOC_NODE)["energy"]["refs"]

    def test_affects_from_an_otx_record_stays_an_inference(self, client, raw_driver):
        """Even an OTX edge that records the statement on a CVE gives AFFECTS no OTX label: a targeted industry
        is no statement about where the product is deployed."""
        _graph(
            raw_driver,
            f"""
            MATCH (otx:Source {{source_id: 'alienvault_otx'}})
            CREATE (c:CVE:{LABEL} {{cve_id: 'CVE-2026-11111', uuid: 'u-11111', source: ['alienvault_otx'],
                    zone: ['energy']}})
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'alienvault_otx', zones: ['energy'], stated_zones: ['energy'], tlp: 'white',
                    stated_refs: ['energy|{PULSE_REF}'], source_refs: ['{PULSE_REF}']}}]->(otx)
            """,
        )
        _compile_affects(client)
        link = _links(raw_driver, "CVE-2026-11111")["energy"]
        assert (link["label"], link["confidence"], link["refs"]) == ("zone_classification", 0.5, [PULSE_REF])

    def test_the_alias_merge_keeps_the_statement(self, client, raw_driver):
        """An OTX duplicate whose energy link is the pulse's statement folds into the canonical actor, whose
        energy link is an ATT&CK inference: the folded OTX edge keeps the statement, so the compiled link is
        ``otx_industries``."""
        _graph(
            raw_driver,
            f"""
            MATCH (otx:Source {{source_id: 'alienvault_otx'}}), (mitre:Source {{source_id: 'mitre_attck'}}),
                  (s:Sector {{name: 'energy'}})
            CREATE (c:ThreatActor:{LABEL} {{name: 'dragonfly', uuid: 'u-c', source: ['mitre_attck'], zone: ['energy'],
                    aliases: ['Energetic Bear']}})
            CREATE (d:ThreatActor:{LABEL} {{name: 'energetic bear', uuid: 'u-d', source: ['alienvault_otx'],
                    zone: ['energy']}})
            CREATE (c)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'mitre_attck', zones: ['energy'], tlp: 'white',
                    source_refs: ['mitre_attck:G0035']}}]->(mitre)
            CREATE (d)-[:SOURCED_FROM {{edgeguard_managed: true, source: 'alienvault_otx', zones: ['energy'], stated_zones: ['energy'], tlp: 'white',
                    stated_refs: ['energy|{PULSE_REF}'], source_refs: ['{PULSE_REF}']}}]->(otx)
            CREATE (c)-[:TARGETS {{match_type: 'zone_classification', confidence_score: 0.5, sources: ['mitre_attck'],
                    source_refs: ['mitre_attck:G0035'], edgeguard_managed: true}}]->(s)
            CREATE (d)-[:TARGETS {{match_type: 'otx_industries', confidence_score: 0.6, sources: ['alienvault_otx'],
                    source_refs: ['{PULSE_REF}'], edgeguard_managed: true}}]->(s)
            """,
        )
        with raw_driver.session() as session:
            session.run(MARK_AS_OURS)
            results = {"merged": 0, "restamped_edges": 0, "errors": 0, "apoc_missing": 0}
            assert enrichment_jobs._run_alias_merge_batches(
                session,
                [("dragonfly", "energetic bear")],
                statements=enrichment_jobs._ACTOR_ALIAS_MERGE_STATEMENTS,
                batch_size=200,
                apply_params={
                    "strategy": enrichment_jobs._ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY,
                    "mitre_source": "mitre_attck",
                    "reference_canonicals": [],
                },
                results=results,
                log_tag="IT",
                canonical_noun="actor(s)",
            )
        assert results["merged"] == 1 and results["errors"] == 0
        node = "(:ThreatActor {name: 'dragonfly'})"
        assert _otx_edge(raw_driver, node)["stated"] == ["energy"]
        compile_(client, link_kinds.K18)
        link = _targets(raw_driver, node)["energy"]
        assert (link["label"], link["confidence"]) == ("otx_industries", 0.6)
        assert link["sources"] == ["alienvault_otx", "mitre_attck"]
