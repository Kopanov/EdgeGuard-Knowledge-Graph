"""Indicators and CVEs named in the same OTX report (2026-10-18).

An OTX pulse lists indicators and CVEs. Measured on the hosted data on 2026-10-18 (read-only): 312
OTX reports list CVEs (959 CVEs), 290 of them also list indicators (11,673 indicators), and the graph
linked none of them: the sync paired the items of one pulse only as Indicator -> Malware and Malware ->
ThreatActor, and a CVE item of a pulse did not even carry its pulse once read back from MISP (the
vulnerability branch of ``parse_attribute`` did not read ``OTX_META``, and MISPWriter wrote the
pulse's ``cve_references`` items with a plain note and no pulse id).

Now an indicator and a CVE named in the same pulse get ``(Indicator)-[:INDICATES]->(CVE)`` with the
same-report label and provenance as Indicator -> INDICATES -> Malware: ``match_type`` ``otx_pulse``,
confidence 0.6, ``sources ["alienvault_otx"]``, ``source_refs ["alienvault_otx:<pulse id>"]``, the
MISP event. It says "named in the same report", never "exploits": ``EXPLOITS`` stays the indicator's
own CVE claim (``cve_tag``). The CVE node is matched by ``cve_id`` and never created by the link. At
most ``_MAX_REPORT_CVES`` (50) CVEs per report are linked, as malware (50); indicators keep their cap
(2000).

2026-12-19 (S2c, build spec S2-6): the link is the link compiler's (K7 in ``link_kinds``, from the report links
of one OTX report node, in the sync's settle and build step 2d); the sync's builder writes no row for it, the
per-report caps are gone and the relationship writer has no template for it.

Pinned here: the collector and MISPWriter give both kinds of CVE item their pulse and the sync reads it back (the
record of the CVE attribute); the builder, a full and a paged sync write no Indicator -> CVE row; the writer drops
such a row as a type no group writes.
"""

from __future__ import annotations

import copy
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
for _p in (SRC, REPO_ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from collectors import otx_collector  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

PULSE_A = "6a0f3c2e9b1d4e5f60718293"
PULSE_B = "6a1e4d3f8c2b5a6970819304"
EVENT = {"id": "4127", "info": "EdgeGuard-alienvault_otx-2026-10-18", "date": "2026-10-18", "Tag": []}

# A pulse as OTX's /api/v1/pulses/subscribed gives it: IPs, a domain, a hostname, a URL, hashes and
# two CVEs as indicators of type CVE, one more CVE among the pulse's ``cve_references``.
PULSE_WITH_CVES: Dict[str, Any] = {
    "id": PULSE_A,
    "name": "Ivanti Connect Secure exploitation drops a web shell",
    "created": "2026-10-16T09:12:44.512000",
    "modified": "2026-10-17T07:01:02.104000",
    "tlp": "green",
    "author_name": "AlienVault",
    "adversary": "",
    "tags": ["ivanti", "webshell"],
    "references": ["https://example.org/advisory"],
    "targeted_countries": [],
    "industries": [],
    "attack_ids": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
    "malware_families": [{"id": "GLASSTOKEN", "display_name": "GLASSTOKEN", "target": None}],
    "cve_references": ["CVE-2025-0282"],
    "indicators": [
        {"id": 1, "indicator": "203.0.113.17", "type": "IPv4", "created": "2026-10-16T09:12:45", "role": ""},
        {"id": 2, "indicator": "198.51.100.44", "type": "IPv4", "created": "2026-10-16T09:12:45", "role": "C2"},
        {"id": 3, "indicator": "update-check.example.net", "type": "domain", "created": "2026-10-16T09:12:45"},
        {"id": 4, "indicator": "vpn.portal-sync.example.org", "type": "hostname", "created": "2026-10-16T09:12:45"},
        {
            "id": 5,
            "indicator": "https://update-check.example.net/dana-na/auth/lastauthserverused.js",
            "type": "URL",
            "created": "2026-10-16T09:12:45",
        },
        {
            "id": 6,
            "indicator": "4bc3f6c1d0a5a1c2b7e8f90123456789abcdef0123456789abcdef0123456789",
            "type": "FileHash-SHA256",
            "created": "2026-10-16T09:12:45",
        },
        {
            "id": 7,
            "indicator": "0123456789ABCDEF0123456789ABCDEF",
            "type": "FileHash-MD5",
            "created": "2026-10-16T09:12:45",
        },
        {"id": 8, "indicator": "CVE-2024-21887", "type": "CVE", "created": "2026-10-16T09:12:45"},
        {"id": 9, "indicator": "CVE-2023-46805", "type": "CVE", "created": "2026-10-16T09:12:45"},
    ],
}
# A second pulse of the same day: one indicator, one CVE.
PULSE_OTHER: Dict[str, Any] = {
    "id": PULSE_B,
    "name": "Citrix NetScaler session hijacking",
    "created": "2026-10-16T11:00:00.000000",
    "modified": "2026-10-16T11:00:00.000000",
    "tlp": "white",
    "adversary": "",
    "malware_families": [],
    "attack_ids": [],
    "indicators": [
        {"id": 21, "indicator": "192.0.2.99", "type": "IPv4", "created": "2026-10-16T11:00:00"},
        {"id": 22, "indicator": "CVE-2023-4966", "type": "CVE", "created": "2026-10-16T11:00:00"},
    ],
}
A_INDICATORS = {
    "203.0.113.17",
    "198.51.100.44",
    "update-check.example.net",
    "vpn.portal-sync.example.org",
    "https://update-check.example.net/dana-na/auth/lastauthserverused.js",
    "4bc3f6c1d0a5a1c2b7e8f90123456789abcdef0123456789abcdef0123456789",
    # As the sync parses it; the relationship writer canonicalises the value (lower case) as the
    # indicator node's MERGE does (TestRelationshipWriter).
    "0123456789ABCDEF0123456789ABCDEF",
}
A_CVES = {"CVE-2024-21887", "CVE-2023-46805", "CVE-2025-0282"}


# ---------------------------------------------------------------- the chain: collector → MISP → sync
def _collect(*pulses: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The OTX collector's items for *pulses* (``collect(push_to_misp=False)``, as a run builds them)."""
    collector = otx_collector.OTXCollector.__new__(otx_collector.OTXCollector)
    collector.api_key = "a" * 64
    collector.tag = "alienvault_otx"
    collector.session = MagicMock()
    collector.rate_limiter = MagicMock()
    collector._last_http_status = 200
    collector.circuit_breaker = MagicMock()
    collector.misp_writer = None
    collector.source_name = "otx"
    pages = iter([[copy.deepcopy(p) for p in pulses]])
    with (
        patch.object(collector, "check_service_available", return_value=True),
        patch.object(collector, "_fetch_pulses", side_effect=lambda **_kw: next(pages, [])),
        patch.object(otx_collector.time, "sleep"),
        patch.object(otx_collector, "get_source_incremental", return_value={}),
        patch.object(otx_collector, "update_source_incremental"),
    ):
        return collector.collect(limit=10, push_to_misp=False, baseline=False)


def _attributes(items: List[Dict[str, Any]], timestamp: str = "1792000000") -> List[Dict[str, Any]]:
    """The MISP attributes MISPWriter writes for *items* (its routing in ``push_items``)."""
    writer = MISPWriter.__new__(MISPWriter)
    attrs: List[Dict[str, Any]] = []
    for n, item in enumerate(items):
        if "indicator_type" in item and "value" in item:
            attr = writer.create_attribute(item)
        elif item.get("type") == "vulnerability":
            attr = writer.create_vulnerability_attribute(item)
        elif item.get("type") == "malware":
            attr = writer.create_malware_attribute(item)
        elif item.get("type") == "actor":
            attr = writer.create_actor_attribute(item)
        else:
            continue
        assert attr is not None, item
        attr["uuid"] = f"00000000-0000-4000-8000-{n:012d}"
        attr["timestamp"] = timestamp
        attrs.append(attr)
    return attrs


def _syncer() -> MISPToNeo4jSync:
    """A sync whose Neo4j writes are recorded: nodes in ``written``, relationship rows in ``rels``."""
    syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
    syncer.written = []
    syncer.rels = []
    syncer.sync_to_neo4j = lambda items: (syncer.written.extend(items), (len(items), 0, []))[1]
    syncer._create_relationships = lambda rels, source_id: (syncer.rels.extend(rels), len(rels))[1]
    return syncer


def _run_event(syncer: MISPToNeo4jSync, attrs: List[Dict[str, Any]]) -> None:
    syncer.fetch_event_details = lambda event_id: dict(EVENT, Attribute=attrs)
    syncer._process_single_event(EVENT["id"], EVENT["info"])


def _cve_links(rels: List[Dict[str, Any]]) -> Dict[tuple, Dict[str, Any]]:
    """The Indicator -> INDICATES -> CVE rows, by (indicator value, CVE id)."""
    out: Dict[tuple, Dict[str, Any]] = {}
    for r in rels:
        if r["rel_type"] == "INDICATES" and r["to_type"] == "CVE":
            key = (r["from_key"]["value"], r["to_key"]["cve_id"])
            assert key not in out, f"duplicate row {key}"
            out[key] = r
    return out


def _cve_item(cve_id: str, pulse: Any = PULSE_A, **extra) -> Dict[str, Any]:
    item = {"type": "vulnerability", "cve_id": cve_id, "tag": "alienvault_otx", "misp_event_id": "4127"}
    if pulse is not None:
        item["pulse_id"] = pulse
    item.update(extra)
    return item


def _ind(value: str, pulse: Any = PULSE_A, indicator_type: str = "ipv4", **extra) -> Dict[str, Any]:
    item = {"indicator_type": indicator_type, "value": value, "tag": "alienvault_otx", "misp_event_id": "4127"}
    if pulse is not None:
        item["pulse_id"] = pulse
    item.update(extra)
    return item


# ================================================================ 1. the builder
class TestBuilder:
    """2026-12-19 (S2c, build spec S2-6): the sync's builder writes no Indicator -> CVE row; the link compiler's K7
    (``link_kinds``) writes the link from the report links (``REPORTS_INDICATOR`` and ``REPORTS_CVE`` of one OTX
    report node), in the sync's settle and build step 2d."""

    def test_the_builder_writes_no_indicator_cve_row(self):
        items = [_ind(v) for v in sorted(A_INDICATORS)] + [_cve_item(c) for c in sorted(A_CVES)]
        rels = MISPToNeo4jSync(neo4j_client=MagicMock())._build_cross_item_relationships(items)
        assert _cve_links(rels) == {}
        assert not hasattr(MISPToNeo4jSync, "_MAX_REPORT_CVES")


# ================================================================ 2. the CVE attribute carries its pulse
class TestCveAttributeCarriesItsPulse:
    def test_the_collector_gives_both_kinds_of_cve_item_the_pulse(self):
        items = _collect(PULSE_WITH_CVES)
        cves = {
            i.get("cve_id") or i.get("value"): i
            for i in items
            if i.get("type") == "vulnerability" or i.get("indicator_type") == "cve"
        }
        assert set(cves) == A_CVES
        assert {i["pulse_id"] for i in cves.values()} == {PULSE_A}

    def test_misp_writer_writes_the_pulse_on_a_cve_reference(self):
        (item,) = [i for i in _collect(PULSE_WITH_CVES) if i.get("type") == "vulnerability"]
        attr = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(item)
        assert attr["type"] == "vulnerability" and attr["value"] == "CVE-2025-0282"
        prefix, _, payload = attr["comment"].partition(":")
        assert prefix == "OTX_META"
        meta = json.loads(payload)
        assert meta["pulse_id"] == PULSE_A
        assert meta["pulse_name"] == PULSE_WITH_CVES["name"]

    def test_a_cve_without_a_pulse_keeps_its_plain_comment(self):
        attr = MISPWriter.__new__(MISPWriter).create_vulnerability_attribute(
            {"type": "vulnerability", "cve_id": "CVE-2025-0282", "tag": "cisa_kev", "description": "Stack overflow"}
        )
        assert not attr["comment"].startswith("OTX_META:")

    @pytest.mark.parametrize("kind", ["indicator_of_type_cve", "cve_reference"])
    def test_the_sync_reads_the_pulse_of_either_cve_attribute(self, kind):
        items = _collect(PULSE_WITH_CVES)
        if kind == "indicator_of_type_cve":
            item = next(i for i in items if i.get("indicator_type") == "cve" and i["value"] == "CVE-2024-21887")
        else:
            item = next(i for i in items if i.get("type") == "vulnerability")
        (attr,) = _attributes([item])
        assert attr["type"] == "vulnerability" and attr["comment"].startswith("OTX_META:")
        parsed, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attr, EVENT)
        assert parsed["type"] == "vulnerability"
        assert parsed["pulse_id"] == PULSE_A
        # The CVE's record cites the pulse, as an OTX indicator's does.
        assert parsed["source_refs"] == [f"alienvault_otx:{PULSE_A}"]
        # The block is no description of the CVE.
        assert parsed["description"] is None

    def test_a_real_otx_cve_attribute_of_the_hosted_misp_names_its_pulses(self):
        # CVE-2025-21042 as the hosted MISP held it on 2026-10-14 (test_cvss_real_payloads.json): an OTX
        # indicator of type CVE, its OTX_META naming the pulse and five more pulses of the run.
        payloads = json.loads((REPO_ROOT / "tests" / "test_cvss_real_payloads.json").read_text())
        attr = copy.deepcopy(payloads["misp"]["CVE-2025-21042__source:AlienVault-OTX"])
        event = dict(attr.pop("_event"), Tag=[])
        parsed, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attr, event)
        assert parsed["pulse_id"] == "6ac9eef4bcc05a59cd402770"
        assert parsed["report_ids"] == [
            "6ac4b1c8431cd87d87aa1784",
            "6a71a6ac7bd8297ea6d2093f",
            "6a71aa488c89bfcbd2814692",
            "69e1f0ddb1aa33b71576ca92",
            "6935407b67495bca10fca81f",
        ]
        # 2026-12-19 (S2c): the link to an indicator of one of these pulses is the link compiler's (K7, from the
        # report links); the sync writes no row for it.
        links = _cve_links(
            MISPToNeo4jSync(neo4j_client=MagicMock())._build_cross_item_relationships(
                [parsed, _ind("203.0.113.80", pulse="6a71a6ac7bd8297ea6d2093f", misp_event_id="137")]
            )
        )
        assert links == {}

    def test_the_other_pulses_of_the_run_are_read_too(self):
        attr = _attributes([_ind("CVE-2024-21887", indicator_type="cve", report_ids=[PULSE_B], pulse_name="x")])[0]
        parsed, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attr, EVENT)
        assert parsed["pulse_id"] == PULSE_A and parsed["report_ids"] == [PULSE_B]

    @pytest.mark.parametrize(
        "comment",
        [
            "Referenced in OTX pulse: Ivanti Connect Secure exploitation",
            "CVE from alienvault_otx",
            'OTX_META:{"pulse_id": 17, "report_ids": "p"}',
            "OTX_META:null",
            "OTX_META:{not json",
            'NVD_META:{"description": "x"}',
        ],
    )
    def test_a_cve_attribute_without_a_readable_pulse_has_none(self, comment):
        attr = {
            "type": "vulnerability",
            "value": "CVE-2024-21887",
            "comment": comment,
            "uuid": "00000000-0000-4000-8000-000000000999",
            "Tag": [{"name": "source:AlienVault-OTX"}],
        }
        parsed, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(attr, EVENT)
        assert not parsed.get("pulse_id")
        assert not parsed.get("report_ids")


# ================================================================ 3. the sync, end to end
class TestSync:
    """2026-12-19 (S2c): a full, an incremental and a paged sync of the pulses write no Indicator -> CVE row (the
    link compiler writes the link in the settle), and the relationship writer has no template for one."""

    def test_full_sync_writes_no_indicator_cve_row(self):
        syncer = _syncer()
        _run_event(syncer, _attributes(_collect(PULSE_WITH_CVES, PULSE_OTHER)))
        assert {i.get("cve_id") for i in syncer.written if i.get("type") == "vulnerability"} >= A_CVES
        assert _cve_links(syncer.rels) == {}

    def test_the_paged_path_writes_none_either(self, monkeypatch):
        monkeypatch.setattr(MISPToNeo4jSync, "_ATTR_PAGE_SIZE", 3)
        syncer = _syncer()
        _run_event(syncer, _attributes(_collect(PULSE_WITH_CVES, PULSE_OTHER)))
        assert _cve_links(syncer.rels) == {}

    def test_the_relationship_writer_has_no_template_for_the_row(self, caplog):
        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client._connection_healthy = True
        session = client.driver.session.return_value.__enter__.return_value
        row = {
            "rel_type": "INDICATES",
            "from_type": "Indicator",
            "from_key": {"value": "203.0.113.17", "indicator_type": "ipv4"},
            "to_type": "CVE",
            "to_key": {"cve_id": "CVE-2024-21887"},
            "source": "alienvault_otx",
            "source_refs": [f"alienvault_otx:{PULSE_A}"],
            "misp_event_id": "4127",
            "confidence": 0.6,
            "match_type": "otx_pulse",
        }
        with caplog.at_level(logging.ERROR, logger="neo4j_client"):
            result = client.create_misp_relationships_batch([row], source_id="alienvault_otx")
        assert session.run.call_count == 0
        assert result.unknown_type == 1
        assert "[REL-UNKNOWN-TYPE] INDICATES/CVE: 1 rows dropped" in caplog.text
