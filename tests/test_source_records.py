"""What a source is asked, and the item one of its records becomes.

``requests`` answers with a record in the source's own shape; the item is compared whole, so a field that is read
from the wrong column, dropped or invented is seen. A run without records and an outage: ``test_outage_is_a_failure.py``.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
import requests

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from collectors import (  # noqa: E402
    abuseipdb_collector,
    cisa_collector,
    collector_utils,
    global_feed_collector,
    nvd_collector,
    otx_collector,
    vt_collector,
)
from collectors.misp_writer import MISPWriter  # noqa: E402
from cwe_names import item_fields as cwe_name_fields  # noqa: E402
from resilience import CircuitBreaker  # noqa: E402

KEY = "k" * 48


@pytest.fixture
def web(monkeypatch):
    """``requests`` answers ``web["body"]`` to every request and keeps the requests; fresh breakers, no waiting."""
    box: Dict[str, Any] = {"body": "", "requests": []}

    def request(self, method, url, **kwargs):
        box["requests"].append({"method": method, "url": url, **kwargs})
        response = requests.Response()
        response.status_code = 200
        response.encoding = "utf-8"
        response._content = (box["body"] if isinstance(box["body"], str) else json.dumps(box["body"])).encode()
        return response

    monkeypatch.setattr(requests.sessions.Session, "request", request)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(collector_utils.RateLimiter, "wait_if_needed", lambda self: None)
    for module in (cisa_collector, global_feed_collector, otx_collector):
        for name in [n for n in vars(module) if n.endswith("_CIRCUIT_BREAKER")]:
            monkeypatch.setattr(module, name, CircuitBreaker(f"{name}_test", failure_threshold=3))
    monkeypatch.setattr(otx_collector, "get_source_incremental", lambda _s: {})
    monkeypatch.setattr(otx_collector, "update_source_incremental", lambda _s, **_kw: None)
    return box


def _without_the_clock(item: Dict[str, Any]) -> Dict[str, Any]:
    """The item without ``last_updated``, the time of the run."""
    return {key: value for key, value in item.items() if key != "last_updated"}


# --------------------------------------------------------------------------- ThreatFox

# A record of ``get_iocs`` (ThreatFox API v1).
THREATFOX_RECORD = {
    "id": "1650001",
    "ioc": "192.0.2.10:443",
    "threat_type": "botnet_cc",
    "threat_type_desc": "Indicator that identifies a botnet command&control server (C&C)",
    "ioc_type": "ip:port",
    "ioc_type_desc": "ip:port combination that is used for botnet Command&control (C&C)",
    "malware": "win.cobalt_strike",
    "malware_printable": "Cobalt Strike",
    "malware_alias": "Agentemis,BEACON,CobaltStrike,cobeacon",
    "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/win.cobalt_strike",
    "confidence_level": 75,
    "first_seen": "2026-12-20 08:00:00 UTC",
    "last_seen": "2026-12-21 09:30:00 UTC",
    "reference": "https://example.com/report",
    "reporter": "abuse_ch",
    "tags": ["c2", "CobaltStrike"],
}


def _threatfox() -> global_feed_collector.ThreatFoxCollector:
    return global_feed_collector.ThreatFoxCollector(api_key=KEY, misp_writer=MagicMock())


@pytest.mark.parametrize(
    "asked, days", [({"days": 3}, 3), ({}, 7), ({"days": 30}, 7), ({"baseline": True, "baseline_days": 730}, 7)]
)
def test_what_threatfox_is_asked(web, asked, days):
    """The API answers a request without the key, or with a field it does not know, with an error."""
    web["body"] = {"query_status": "ok", "data": [THREATFOX_RECORD]}
    assert len(_threatfox().collect(push_to_misp=False, **asked)) == 1
    (sent,) = web["requests"]
    assert (sent["method"], sent["url"]) == ("POST", "https://threatfox-api.abuse.ch/api/v1/")
    assert sent["json"] == {"query": "get_iocs", "days": days}
    assert sent["headers"] == {"Auth-Key": KEY}


def test_a_threatfox_record(web):
    web["body"] = {"query_status": "ok", "data": [THREATFOX_RECORD]}
    (item,) = _threatfox().collect(push_to_misp=False)
    assert _without_the_clock(item) == {
        "indicator_type": "ipv4",
        "value": "192.0.2.10",
        "zone": ["global"],
        "tag": "threatfox",
        "source": ["threatfox"],
        "first_seen": "2026-12-20 08:00:00 UTC",
        "last_seen": "2026-12-21 09:30:00 UTC",
        "confidence_score": 0.75,
        "confidence_level": 75,
        "malware_family": "Cobalt Strike",
        "families": ["Cobalt Strike"],
        "malware_alias": "Agentemis,BEACON,CobaltStrike,cobeacon",
        "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/win.cobalt_strike",
        "threat_type": "botnet_cc",
        "threat_types": ["botnet_cc"],
        "threat_type_desc": "Indicator that identifies a botnet command&control server (C&C)",
        "ioc_id": "1650001",
        "ioc_ids": ["1650001"],
        "ports": [443],
        "reporter": "abuse_ch",
        "reference": "https://example.com/report",
        "tags": ["c2", "CobaltStrike"],
    }


@pytest.mark.parametrize(
    "ioc_type, ioc, misp_type, value",
    [
        ("ip:port", "192.0.2.10:443", "ip-dst", "192.0.2.10"),
        ("ip", "192.0.2.10", "ip-dst", "192.0.2.10"),
        ("ipv4", "192.0.2.10", "ip-dst", "192.0.2.10"),
        ("ipv6", "2001:db8::10", "ip-dst", "2001:db8::10"),
        ("domain", "c2.example.com", "domain", "c2.example.com"),
        ("url", "http://c2.example.com/gate.php", "url", "http://c2.example.com/gate.php"),
        ("md5_hash", "ab" * 16, "md5", "ab" * 16),
        ("sha1_hash", "ab" * 20, "sha1", "ab" * 20),
        ("sha256_hash", "ab" * 32, "sha256", "ab" * 32),
        ("sha512_hash", "ab" * 64, "sha512", "ab" * 64),
    ],
)
def test_the_misp_type_of_a_threatfox_type(web, ioc_type, ioc, misp_type, value):
    """MISP answers HTTP 200 and drops a value that does not fit its type, so a wrong type loses the indicator."""
    web["body"] = {"query_status": "ok", "data": [{**THREATFOX_RECORD, "ioc_type": ioc_type, "ioc": ioc}]}
    (item,) = _threatfox().collect(push_to_misp=False)
    attribute = MISPWriter(url="https://misp.invalid", api_key=KEY).create_attribute(item)
    assert (attribute["type"], attribute["value"]) == (misp_type, value)


def test_a_threatfox_type_nobody_maps_gives_no_item(web):
    web["body"] = {"query_status": "ok", "data": [{**THREATFOX_RECORD, "ioc_type": "a new type"}]}
    assert _threatfox().collect(push_to_misp=False) == []


# --------------------------------------------------------------------------- URLhaus


def test_a_urlhaus_row(web):
    """The two dates of a row are its own: when it was listed, and when the URL last answered."""
    row = {
        "id": "3650001",
        "dateadded": "2026-12-20 07:01:04",
        "url": "http://192.0.2.20:40001/i",
        "url_status": "offline",
        "last_online": "2026-12-22 05:10:00",
        "threat": "malware_download",
        "tags": "elf,mirai",
        "urlhaus_link": "https://urlhaus.abuse.ch/url/3650001/",
        "reporter": "reporter1",
    }
    text = io.StringIO()
    csv.writer(text, quoting=csv.QUOTE_ALL).writerow(row.values())
    web["body"] = f"# URLhaus\r\n# {','.join(row)}\r\n{text.getvalue()}"
    collector = global_feed_collector.URLhausCollector(api_key=KEY, misp_writer=MagicMock())
    (item,) = collector.collect(push_to_misp=False)
    assert _without_the_clock(item) == {
        "indicator_type": "url",
        "value": "http://192.0.2.20:40001/i",
        "zone": ["global"],
        "tag": "urlhaus",
        "source": ["urlhaus"],
        "first_seen": "2026-12-20 07:01:04",
        "last_seen": "2026-12-22 05:10:00",
        "last_online": "2026-12-22 05:10:00",
        "confidence_score": 0.6,
        "threat_type": "malware_download",
        "tags": "elf,mirai",
        "url_status": "offline",
        "reporter": "reporter1",
        "reference": "https://urlhaus.abuse.ch/url/3650001/",
    }


# --------------------------------------------------------------------------- a push MISP mostly refuses

_NUMBERS = range(1, 11)
_FEEDS = {
    "abuseipdb": (
        lambda writer: abuseipdb_collector.AbuseIPDBCollector(api_key=KEY, misp_writer=writer),
        {"data": [{"ipAddress": f"192.0.2.{n}", "abuseConfidenceScore": 100} for n in _NUMBERS]},
    ),
    "threatfox": (
        lambda writer: global_feed_collector.ThreatFoxCollector(api_key=KEY, misp_writer=writer),
        {"query_status": "ok", "data": [{**THREATFOX_RECORD, "ioc": f"192.0.2.{n}:443"} for n in _NUMBERS]},
    ),
    "urlhaus": (
        lambda writer: global_feed_collector.URLhausCollector(api_key=KEY, misp_writer=writer),
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n"
        + "".join(f'"{n}","2026-12-20 07:01:04","http://192.0.2.{n}/i","online","","","","",""\r\n' for n in _NUMBERS),
    ),
}


@pytest.mark.parametrize("feed", _FEEDS)
def test_a_push_that_loses_most_items_is_a_failed_run(web, feed):
    """A success would say the source's records are in MISP while nine of ten are not (VirusTotal:
    ``test_virustotal_budget_enrichment.py``)."""
    build, web["body"] = _FEEDS[feed]
    writer = MagicMock()
    writer.push_indicators.return_value = (1, 9)
    status = build(writer).collect(push_to_misp=True)
    assert len(writer.push_indicators.call_args.args[0]) == 10
    assert status["success"] is False and status["failed"] == 9
    assert status["error"]


# --------------------------------------------------------------------------- CISA KEV

# An entry of the catalogue, with an invented CVE.
KEV_ENTRY = {
    "cveID": "CVE-2099-10001",
    "vendorProject": "Example Vendor",
    "product": "Example Product",
    "vulnerabilityName": "Example Product Path Traversal Vulnerability",
    "dateAdded": "2026-12-18",
    "shortDescription": "Example Product contains a path traversal vulnerability.",
    "requiredAction": "Apply mitigations per vendor instructions.",
    "dueDate": "2027-01-08",
    "knownRansomwareCampaignUse": "Known",
    "notes": "https://example.com/advisory",
    "cwes": ["CWE-22"],
    "forensicTriage": "Yes",
}


def test_the_kev_catalogue(web):
    """Every entry of the catalogue is an item, the newest first, with what CISA says of it and no score."""
    older = {**KEV_ENTRY, "cveID": "CVE-2099-10002", "dateAdded": "2021-12-10"}
    del older["knownRansomwareCampaignUse"]
    web["body"] = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.18",
        "dateReleased": "2026-12-18T18:00:11.5035Z",
        "count": 2,
        "vulnerabilities": [older, KEV_ENTRY],
    }
    collector = cisa_collector.CISACollector(misp_writer=MagicMock())
    items = collector.collect(push_to_misp=False)
    assert web["requests"][0]["url"].endswith("/known_exploited_vulnerabilities.json")
    assert collector.catalog_version == "2026.12.18 (2026-12-18T18:00:11.5035Z)"
    assert [item["cve_id"] for item in items] == ["CVE-2099-10001", "CVE-2099-10002"]
    assert _without_the_clock(items[0]) == {
        "type": "vulnerability",
        "cve_id": "CVE-2099-10001",
        "description": "Example Product contains a path traversal vulnerability.",
        "zone": ["global"],
        "tag": "cisa_kev",
        "source": ["cisa_kev"],
        "first_seen": "2026-12-18",
        "confidence_score": 0.9,
        "severity": "UNKNOWN",
        "cvss_score": None,
        "vendor": "Example Vendor",
        "product": "Example Product",
        "required_action": "Apply mitigations per vendor instructions.",
        "due_date": "2027-01-08",
        "known_ransomware_use": "Known",
        "cisa_cwes": ["CWE-22"],
        **cwe_name_fields(["CWE-22"]),
        "cisa_notes": "https://example.com/advisory",
        "cisa_forensic_triage": "Yes",
        "cisa_exploit_add": "2026-12-18",
        "cisa_action_due": "2027-01-08",
        "cisa_required_action": "Apply mitigations per vendor instructions.",
        "cisa_vulnerability_name": "Example Product Path Traversal Vulnerability",
    }
    assert items[1]["known_ransomware_use"] == "Unknown", "an entry that does not say is not a ransomware CVE"


# --------------------------------------------------------------------------- NVD


def _nvd_record(**cve: Any) -> Dict[str, Any]:
    """A record of the CVE API 2.0, with an invented CVE."""
    match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*",
        "matchCriteriaId": "00000000-0000-0000-0000-000000000001",
        "versionStartIncluding": "2.0",
    }
    return {
        "cve": {
            "id": "CVE-2099-10001",
            "sourceIdentifier": "cna@example.com",
            "published": "2026-12-18T10:15:09.143",
            "lastModified": "2026-12-20T11:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Example Product has a path traversal vulnerability."}],
            "metrics": {},
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "negate": False,
                            "cpeMatch": [
                                {**match, "versionEndExcluding": "2.4"},
                                {**match, "versionEndIncluding": "2.3"},
                            ],
                        }
                    ]
                }
            ],
            "references": [],
            **cve,
        }
    }


def _nvd_item(record: Dict[str, Any]) -> Dict[str, Any]:
    return nvd_collector.NVDCollector(misp_writer=MagicMock())._vulnerability_item(record)


def test_the_affected_versions_of_an_nvd_record():
    """A range ends before a version or with it; without the second kind an affected product has no last version."""
    cpe = "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*"
    assert _nvd_item(_nvd_record())["version_constraints"] == [
        {"cpe": cpe, "version_start": "2.0", "version_end": "2.4", "vulnerable": True},
        {"cpe": cpe, "version_start": "2.0", "version_end": "2.3", "vulnerable": True},
    ]


@pytest.mark.parametrize("on_kev, confidence", [({"cisaExploitAdd": "2026-12-18"}, 0.9), ({}, 0.6)])
def test_the_confidence_of_an_nvd_record(on_kev, confidence):
    """A CVE that CISA lists as exploited counts for more than one that is only published."""
    assert _nvd_item(_nvd_record(**on_kev))["confidence_score"] == confidence


# --------------------------------------------------------------------------- VirusTotal


@pytest.mark.parametrize(
    "stats, confidence",
    [
        ({"malicious": 40, "suspicious": 0, "undetected": 0, "harmless": 0}, 0.95),
        ({"malicious": 12, "suspicious": 8, "undetected": 20, "harmless": 0}, 0.68),
        ({"malicious": 12, "suspicious": 8, "undetected": 0, "harmless": 20}, 0.68),
        ({"malicious": 0, "suspicious": 0, "undetected": 40, "harmless": 0}, 0.5),
        ({}, 0.5),
    ],
)
def test_the_confidence_of_a_virustotal_file(stats, confidence):
    """The share of all engines that call the file malicious: an engine that finds nothing counts against it."""
    collector = vt_collector.VTCollector(misp_writer=MagicMock())
    file = {"id": "ab" * 32, "type": "file", "attributes": {"sha256": "ab" * 32, "last_analysis_stats": stats}}
    assert collector._process_file(file)["confidence_score"] == confidence


# --------------------------------------------------------------------------- OTX


def _pulse(indicators: List[Dict[str, Any]]) -> Dict[str, Any]:
    """A pulse as ``/pulses/subscribed`` lists it."""
    return {
        "id": "00000000000000000000aaaa",
        "name": "Example campaign",
        "description": "An example.",
        "author_name": "Example Author",
        "modified": "2026-12-21T01:03:15.864000",
        "created": "2026-12-20T01:40:22.647000",
        "tags": [],
        "references": ["https://example.com/report"],
        "public": 1,
        "adversary": "",
        "targeted_countries": [],
        "malware_families": [],
        "attack_ids": [],
        "industries": [],
        "TLP": "white",
        "indicators": indicators,
    }


def test_an_otx_indicator_keeps_its_own_dates_and_state(web):
    """OTX marks an indicator that is no longer active, and dates each one: the pulse's dates are the fallback."""
    record = {"id": 1, "content": "", "title": "", "description": "", "expiration": None, "type": "IPv4"}
    web["body"] = {
        "count": 1,
        "next": None,
        "previous": None,
        "results": [
            _pulse(
                [
                    {**record, "indicator": "192.0.2.30", "created": "2026-12-20T02:00:00", "is_active": 1},
                    {**record, "indicator": "192.0.2.31", "created": "2026-12-20T03:00:00", "is_active": 0},
                    {**record, "indicator": "192.0.2.32"},
                ]
            )
        ],
    }
    collector = otx_collector.OTXCollector(misp_writer=MagicMock())
    collector.api_key = KEY
    items = {i["value"]: i for i in collector.collect(push_to_misp=False) if i.get("indicator_type") == "ipv4"}
    assert {value: (bool(i["is_active"]), i["first_seen"], i["last_seen"]) for value, i in items.items()} == {
        "192.0.2.30": (True, "2026-12-20T02:00:00", "2026-12-21T01:03:15.864000"),
        "192.0.2.31": (False, "2026-12-20T03:00:00", "2026-12-21T01:03:15.864000"),
        "192.0.2.32": (True, "2026-12-20T01:40:22.647000", "2026-12-21T01:03:15.864000"),
    }
