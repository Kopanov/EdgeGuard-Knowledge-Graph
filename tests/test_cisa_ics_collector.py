"""CISA ICS advisories collector (2026-10) — unit tests with mocked HTTP.

No network: every GET goes through a fake ``request_with_rate_limit_retries``
routed by URL suffix. Covers:

- parsing of a realistic CSAF 2.0 sample (item shape + key set)
- sector → zone mapping incl. "nothing mapped → global"
- multi-CVE advisories → multiple items
- malformed files are skipped AND counted, never abort the run
- baseline sanity floor raises a transient-classified error (+ metric)
- flag-off returns without a single fetch
- incremental cursor (changes.csv) advances only after a clean push
- DAG wrapper short-circuits on flag-off
- source-registry propagation (MISP tag, aliases, reliable first-seen)
"""

from __future__ import annotations

import copy
import datetime as _dt
import json
import os
import sys
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest
from stub_cleanup import dag_module_import

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import collectors.cisa_ics_collector as mod  # noqa: E402

# Freeze the collector's clock. SAMPLE_ADVISORY is dated 2026-10-08 and the baseline window is
# 730 days: with a real clock these fixtures start failing in October 2028, and the name-date
# prefilter test flips on 1–20 January (``cutoff - 20d`` falls in the previous year). Every
# ``datetime.now()`` inside the collector module now returns the same instant.
_FROZEN_NOW = _dt.datetime(2026, 10, 10, 12, 0, tzinfo=_dt.timezone.utc)


class _FrozenDatetime(_dt.datetime):
    @classmethod
    def now(cls, tz=None):  # noqa: D401 — datetime API
        return _FROZEN_NOW.astimezone(tz) if tz else _FROZEN_NOW.replace(tzinfo=None)


@pytest.fixture(autouse=True)
def _freeze_collector_clock(monkeypatch):
    monkeypatch.setattr(mod, "datetime", _FrozenDatetime)


from collectors.collector_utils import TransientServerError  # noqa: E402
from resilience import CircuitBreaker  # noqa: E402

BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"

# ---------------------------------------------------------------------------
# Fixture: a trimmed but realistic CSAF 2.0 advisory (shape verified 2026-10-10
# against cisagov/CSAF ``2026/icsa-26-281-01.json``).
# ---------------------------------------------------------------------------

SAMPLE_ADVISORY: Dict[str, Any] = {
    "document": {
        "category": "csaf_security_advisory",
        "csaf_version": "2.0",
        "title": "Red Lion Controls N-Tron 700 Series",
        "distribution": {"tlp": {"label": "WHITE"}},
        "notes": [
            {"category": "legal_disclaimer", "title": "Legal Notice and Terms of Use", "text": "..."},
            {"category": "summary", "title": "Advisory Summary", "text": "Successful exploitation ..."},
            {
                "category": "other",
                "title": "Critical infrastructure sectors",
                "text": "Commercial Facilities, Communications, Critical Manufacturing, Energy, Information Technology",
            },
            {"category": "other", "title": "Countries/areas deployed", "text": "Worldwide"},
        ],
        "references": [
            {"category": "self", "url": BASE + "2026/icsa-26-281-01.json"},
            {"category": "self", "url": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-01"},
        ],
        "tracking": {
            "id": "ICSA-26-281-01",
            "initial_release_date": "2026-10-08T06:00:00.000000Z",
            "current_release_date": "2026-10-09T06:00:00.000000Z",
        },
    },
    "product_tree": {
        "branches": [
            {
                "category": "vendor",
                "name": "Red Lion Controls",
                "branches": [
                    {
                        "category": "product_name",
                        "name": "700 Series",
                        "branches": [
                            {
                                "category": "product_version_range",
                                "name": "<=Firmware_3.11.0",
                                "product": {"name": "Red Lion Controls 700 Series: <=Firmware_3.11.0"},
                            }
                        ],
                    }
                ],
            }
        ]
    },
    "vulnerabilities": [
        {
            "cve": "CVE-2026-32645",
            "cwe": {"id": "CWE-798", "name": "Use of Hard-coded Credentials"},
            "notes": [
                {
                    "category": "summary",
                    "title": "Vulnerability Summary",
                    "text": "Default factory credentials persist.",
                },
                {"category": "details", "title": "SSVC", "text": "SSVCv2/E:N/A:N/2026-10-07T06:00:00.000000Z"},
            ],
            "scores": [
                {
                    "cvss_v3": {
                        "baseScore": 6.0,
                        "baseSeverity": "MEDIUM",
                        "vectorString": "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N",
                        "version": "3.1",
                    },
                    "products": ["CSAFPID-0001"],
                }
            ],
        },
        {
            "cve": "cve-2026-39460",  # lower-case on purpose: must be upper-cased
            "cwe": {"id": "CWE-522", "name": "Insufficiently Protected Credentials"},
            "notes": [{"category": "summary", "title": "Vulnerability Summary", "text": "Plaintext passwords."}],
            "scores": [
                {
                    "cvss_v3": {
                        "baseScore": 8.1,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                        "version": "3.1",
                    }
                }
            ],
        },
        {
            # No CVE id → skipped (counted), never emitted.
            "cwe": {"id": "CWE-306", "name": "Missing Authentication for Critical Function"},
            "notes": [],
        },
    ],
}

ITEM_KEYS = {
    "type",
    "cve_id",
    "description",
    "published",
    "last_modified",
    "cwe",
    "ref_tags",
    "reference_urls",
    "cpe_type",
    "result_impacts",
    "affected_products",
    "attack_vector",
    "cvss_score",
    "severity",
    "cvss_v31_data",
    "cvss_v30_data",
    "first_seen",
    "last_seen",
    "zone",
    "tag",
    "source",
    "confidence_score",
    "ics_sectors",
    "advisory_id",
    "vendor",
}


class _FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "", payload: Any = None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text else (json.dumps(payload) if payload is not None else "")
        self.headers: Dict[str, str] = {}

    def json(self) -> Any:
        if self._payload is not None:
            return self._payload
        return json.loads(self.text)


class _FakeHTTP:
    """Routes GETs by URL suffix; records every URL; raises for unknown paths (404)."""

    def __init__(self, routes: Dict[str, Any]):
        self.routes = routes
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, **_kw: Any) -> _FakeResponse:
        self.calls.append(url)
        assert url.startswith(BASE), url
        name = url[len(BASE) :]
        if name not in self.routes:
            return _FakeResponse(status_code=404, text="not found")
        value = self.routes[name]
        if isinstance(value, _FakeResponse):
            return value
        if isinstance(value, str):
            return _FakeResponse(text=value)
        return _FakeResponse(payload=value)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Flag ON, fresh circuit breaker, no sleeps, no checkpoint I/O, default knobs."""
    import config

    monkeypatch.setattr(config, "ENABLE_CISA_ICS", True)
    monkeypatch.setattr(mod, "CISA_ICS_CIRCUIT_BREAKER", CircuitBreaker("cisa_ics_test", failure_threshold=3))
    monkeypatch.setattr(mod.CISA_ICS_RATE_LIMITER, "wait_if_needed", lambda: None)
    monkeypatch.setattr("collectors.collector_utils.time.sleep", lambda _s: None)
    monkeypatch.setattr(mod, "CISA_ICS_MAX_ADVISORIES_PER_RUN", 1200)
    monkeypatch.setattr(mod, "CISA_ICS_MIN_EXPECTED_ADVISORIES", 50)
    monkeypatch.setattr(mod, "get_source_incremental", lambda _s: {})
    monkeypatch.setattr(mod, "update_source_incremental", MagicMock())
    yield


def settled_reports(source: str, records: Any, **_kw: Any) -> Dict[str, Any]:
    """``MISPWriter.push_reports`` as MISP answers when every record is added (2026-11-07)."""
    refs = [r["record_ref"] for r in records]
    return {"source": source, "reports_added": len(refs), "settled": refs, "failed": [], "skipped": []}


def _collector(http: _FakeHTTP, monkeypatch, push_ok: int = 0, push_failed: int = 0) -> mod.CISAICSCollector:
    monkeypatch.setattr(mod, "request_with_rate_limit_retries", http)
    writer = MagicMock()
    writer.push_items.return_value = (push_ok, push_failed)
    writer.push_reports.side_effect = settled_reports
    c = mod.CISAICSCollector(misp_writer=writer)
    assert c.base_url == BASE
    return c


def _index(*paths: str) -> str:
    return "\n".join(paths) + "\n"


def _changes(*rows: tuple[str, str]) -> str:
    return "".join(f'"{p}","{ts}"\n' for p, ts in rows)


# ---------------------------------------------------------------------------
# Parsing + item shape
# ---------------------------------------------------------------------------


def test_parse_realistic_sample_yields_items_with_expected_shape():
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, skipped = c.parse_advisory(copy.deepcopy(SAMPLE_ADVISORY), "2026/icsa-26-281-01.json")

    assert skipped == 1, "the CVE-less vulnerability must be skipped and counted"
    assert [i["cve_id"] for i in items] == ["CVE-2026-32645", "CVE-2026-39460"]
    first = items[0]
    assert ITEM_KEYS <= set(first), f"missing keys: {ITEM_KEYS - set(first)}"

    assert first["type"] == "vulnerability"
    assert first["tag"] == "cisa_ics" and first["source"] == ["cisa_ics"]
    assert first["confidence_score"] == 0.9
    assert first["description"].startswith("ICSA-26-281-01: Red Lion Controls N-Tron 700 Series")
    assert "Default factory credentials persist." in first["description"]
    # Source-asserted sector: only "Energy" maps → ["energy"]; raw list preserved.
    assert first["zone"] == ["energy"]
    assert first["ics_sectors"] == [
        "Commercial Facilities",
        "Communications",
        "Critical Manufacturing",
        "Energy",
        "Information Technology",
    ]
    assert first["advisory_id"] == "ICSA-26-281-01"
    assert first["vendor"] == "Red Lion Controls"
    assert first["affected_products"] == ["Red Lion Controls 700 Series"]
    assert first["cwe"] == ["CWE-798"]
    assert first["reference_urls"] == ["https://www.cisa.gov/news-events/ics-advisories/icsa-26-281-01"]
    # Timestamps: initial → published/first_seen, current → last_modified/last_seen (ISO, tz-aware).
    assert first["published"] == first["first_seen"]
    assert first["last_modified"] == first["last_seen"]
    assert first["first_seen"].startswith("2026-10-08T06:00:00")
    assert first["last_seen"].startswith("2026-10-09T06:00:00")
    assert "+00:00" in first["first_seen"] or first["first_seen"].endswith("Z")
    # CVSS from the CSAF score block, NVD-shaped payload for the CVSSv31 sub-node.
    assert first["cvss_score"] == 6.0 and first["severity"] == "MEDIUM"
    assert first["attack_vector"] == "LOCAL"
    assert first["cvss_v30_data"] is None
    v31 = first["cvss_v31_data"]
    assert v31["vector_string"] == "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N"
    assert v31["attack_vector"] == "LOCAL" and v31["privileges_required"] == "HIGH"
    assert v31["base_score"] == 6.0 and v31["base_severity"] == "MEDIUM"
    # CSAF's cvss_v3 block has no impact / exploitability sub-score: None, not an invented 0.0 (2026-10).
    assert v31["impact_score"] is None and v31["exploitability_score"] is None
    assert first["result_impacts"] == ["HIGH", "HIGH", "NONE"]
    # Second item: lower-case CVE upper-cased, NETWORK vector.
    assert items[1]["attack_vector"] == "NETWORK" and items[1]["severity"] == "HIGH"
    # Never wall-clock: timestamps must come from the advisory, not now().
    assert "last_updated" not in first


@pytest.mark.parametrize(
    "block, expected",
    [
        ({}, (None, None)),  # CSAF 2.0 as CISA publishes it: no sub-scores
        ({"impactScore": 5.2, "exploitabilityScore": "0.8"}, (5.2, 0.8)),
        ({"impactScore": 0.0, "exploitabilityScore": 3.9}, (0.0, 3.9)),  # a given 0.0 stays
        ({"impactScore": "n/a", "exploitabilityScore": 11.0}, (None, None)),  # unparseable, outside 0-10
    ],
)
def test_cvss_sub_scores_are_none_unless_the_advisory_gives_them(block, expected):
    """2026-10: a missing impact or exploitability sub-score is None (not written to the CVSS sub-node),
    not 0.0. The collector sent 0.0 for every CSAF block, and the graph showed invented 0.0 sub-scores
    (1,114 CVSSv31 and 25 CVSSv30 sub-nodes CISA ICS alone asserted, hosted graph of 2026-10-16)."""
    v3 = {
        "baseScore": 7.3,
        "baseSeverity": "HIGH",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "version": "3.1",
        **block,
    }
    payload = mod.extract_cvss({"scores": [{"cvss_v3": v3}]})["cvss_v31_data"]
    assert (payload["impact_score"], payload["exploitability_score"]) == expected


def test_timestamps_omitted_when_advisory_has_no_dates():
    data = copy.deepcopy(SAMPLE_ADVISORY)
    data["document"]["tracking"] = {"id": "ICSA-26-281-01"}
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(data, "2026/icsa-26-281-01.json")
    for key in ("published", "last_modified", "first_seen", "last_seen"):
        assert key not in items[0], f"{key} must be omitted (honest-NULL), not wall-clock"


def test_no_cvss_block_leaves_the_cve_unscored_and_url_is_derived():
    # 2026-10: no CVSS block → no score, severity UNKNOWN and no attack vector. It used to be 7.0 /
    # HIGH, copied from the KEV collector's ransomware-derived values, and was stored as if it were
    # CVSS, with an invented attack vector NETWORK.
    data = copy.deepcopy(SAMPLE_ADVISORY)
    data["document"]["references"] = []
    data["document"]["tracking"]["id"] = "ICSMA-26-223-02"
    for v in data["vulnerabilities"]:
        v.pop("scores", None)
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(data, "2026/icsma-26-223-02.json")
    assert items[0]["severity"] == "UNKNOWN" and items[0]["cvss_score"] is None
    assert items[0]["attack_vector"] is None
    assert items[0]["cvss_v31_data"] is None and items[0]["cvss_v30_data"] is None
    assert items[0]["reference_urls"] == ["https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-223-02"]


def test_unknown_advisory_id_falls_back_to_raw_github_url():
    data = copy.deepcopy(SAMPLE_ADVISORY)
    data["document"]["references"] = []
    data["document"]["tracking"]["id"] = "WEIRD-ID"
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(data, "2026/weird.json")
    assert items[0]["reference_urls"] == [BASE + "2026/weird.json"]


# ---------------------------------------------------------------------------
# TLP of the advisory (2026-12-03)
# ---------------------------------------------------------------------------


_MISSING = object()


def _with_tlp(label: Any, advisory_id: str = "ICSA-26-281-01") -> Dict[str, Any]:
    """SAMPLE_ADVISORY with *label* as ``distribution.tlp.label`` (constructed; ``_MISSING`` drops the block)."""
    data = copy.deepcopy(SAMPLE_ADVISORY)
    data["document"]["tracking"]["id"] = advisory_id
    if label is _MISSING:
        del data["document"]["distribution"]
    else:
        data["document"]["distribution"] = {"tlp": {"label": label}}
    return data


@pytest.mark.parametrize(
    "label, level",
    [
        ("WHITE", "white"),
        ("CLEAR", "clear"),  # TLP 2.0's name for white: the same rank, kept as the record keeps it
        ("GREEN", "green"),
        ("AMBER", "amber"),
        ("AMBER+STRICT", "amber+strict"),
        ("RED", "red"),
        ("TLP:RED", "red"),
        (_MISSING, "amber"),  # no label: amber, as the report record is gated
        ("PURPLE", "amber"),  # no known level: amber
    ],
)
def test_each_cve_item_carries_the_advisory_tlp_and_the_attribute_is_tagged_at_it(label, level):
    """2026-12-03: the items of a CSAF advisory carried no ``tlp``, so MISPWriter tagged them at the deployment
    default (white) while the advisory's report record was gated at its ``distribution.tlp.label``. An amber or
    red advisory from another CSAF provider put its title and note on a white CVE attribute."""
    from collectors.misp_writer import MISPWriter

    data = _with_tlp(label)
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(data, "2026/icsa-26-281-01.json")
    assert items and all(i["tlp"] == level for i in items)
    # The report record and the items agree on the level.
    record = c.parse_advisory_record(data, "2026/icsa-26-281-01.json")
    assert mod.report_records.gating_tlp(record) == level
    # MISPWriter tags each attribute at that level (one tlp: tag), merged or not.
    writer = MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)
    for item in [*items, *mod.merge_items_per_cve(items)]:
        tlp_tags = [
            t["name"] for t in writer.create_vulnerability_attribute(item)["Tag"] if t["name"].startswith("tlp:")
        ]
        assert tlp_tags == [f"tlp:{level}"]


def test_a_cve_several_advisories_name_takes_the_most_restrictive_level():
    # Constructed: the amber advisory is the older one, so its fields lose to the newer white one, but its id,
    # sectors and URL are in the merged item: the merged item is amber whatever the order.
    amber = _with_tlp("AMBER", "ICSA-26-200-01")
    amber["document"]["tracking"]["current_release_date"] = "2026-07-01T06:00:00.000000Z"
    white = _with_tlp("WHITE", "ICSA-26-281-01")
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items = (
        c.parse_advisory(amber, "2026/icsa-26-200-01.json")[0] + c.parse_advisory(white, "2026/icsa-26-281-01.json")[0]
    )
    for order in (items, list(reversed(items))):
        merged = mod.merge_items_per_cve(copy.deepcopy(order))
        assert [m["advisory_ids"] for m in merged] == [["ICSA-26-200-01", "ICSA-26-281-01"]] * 2
        assert [m["advisory_id"] for m in merged] == ["ICSA-26-281-01"] * 2  # the newest advisory's fields
        assert [m["tlp"] for m in merged] == ["amber", "amber"]
    # Two open advisories stay open.
    green = _with_tlp("GREEN", "ICSA-26-200-01")
    items = (
        c.parse_advisory(green, "2026/icsa-26-200-01.json")[0] + c.parse_advisory(white, "2026/icsa-26-281-01.json")[0]
    )
    assert [m["tlp"] for m in mod.merge_items_per_cve(items)] == ["green", "green"]


def test_a_restricted_advisory_is_pushed_at_its_level_and_its_text_stays_out_of_the_log(monkeypatch, caplog):
    data = _with_tlp("RED")
    data["document"]["title"] = "Restricted Vendor Controller"
    http = _FakeHTTP({"changes.csv": _changes(("2026/a.json", "2026-10-09T06:00:00.000000Z")), "2026/a.json": data})
    c = _collector(http, monkeypatch, push_ok=2)
    with caplog.at_level("DEBUG", logger=mod.logger.name):
        st = c.collect(push_to_misp=True, baseline=False)
    assert st["success"] is True
    pushed = [i for call in c.misp_writer.push_items.call_args_list for i in call.args[0]]
    assert [i["tlp"] for i in pushed] == ["red", "red"]
    assert [
        mod.report_records.gating_tlp(r) for call in c.misp_writer.push_reports.call_args_list for r in call.args[1]
    ] == ["red"]
    assert "CISA ICS: 2 CVE item(s) carry a restricted TLP from their advisories" in caplog.messages
    for text in ("Restricted Vendor Controller", "Default factory credentials persist.", "Plaintext passwords."):
        assert not any(text in m for m in caplog.messages)


# ---------------------------------------------------------------------------
# Sector → zone mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sectors, expected",
    [
        (["Energy"], ["energy"]),
        (["Healthcare and Public Health"], ["healthcare"]),
        (["Financial Services"], ["finance"]),
        (["Energy", "Financial Services", "Healthcare and Public Health"], ["energy", "finance", "healthcare"]),
        (["Critical Manufacturing", "Water and Wastewater Systems"], ["global"]),
        ([], ["global"]),
        (["  energy ", "ENERGY"], ["energy"]),  # case/whitespace tolerant, deduplicated
        (["Energy Services"], ["global"]),  # not an exact table entry → nothing
    ],
)
def test_sector_zone_mapping_table(sectors, expected):
    from config import VALID_ZONES

    zones = mod.map_sectors_to_zones(sectors)
    assert zones == expected
    assert set(zones) <= VALID_ZONES


def test_sector_table_is_exactly_the_three_specified_entries():
    assert mod.ICS_SECTOR_ZONE_MAP == {
        "Energy": "energy",
        "Healthcare and Public Health": "healthcare",
        "Financial Services": "finance",
    }


def test_keyword_sector_detector_is_not_used():
    """Sector is source-asserted: the module must not import/call the keyword detector."""
    import inspect

    src = inspect.getsource(mod)
    assert "detect_zones_from_text" not in src.replace("NOT applied", "").split("Safety contract")[1]


# ---------------------------------------------------------------------------
# Multi-CVE, malformed files, limits (baseline run through collect())
# ---------------------------------------------------------------------------


def test_multi_cve_advisory_produces_multiple_items_and_malformed_files_are_counted(monkeypatch):
    http = _FakeHTTP(
        {
            "index.txt": _index(
                "2026/icsa-26-281-01.json",
                "2026/not-an-object.json",
                "2026/no-vulns.json",
                "2026/bad-json.json",
                "2026/missing.json",  # 404
                "2025/icsa-25-010-01.json",
            ),
            "2026/icsa-26-281-01.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/not-an-object.json": ["this", "is", "a", "list"],
            "2026/no-vulns.json": {"document": {"title": "x"}},
            "2026/bad-json.json": _FakeResponse(text="{not json"),
            "2025/icsa-25-010-01.json": copy.deepcopy(SAMPLE_ADVISORY),
        }
    )
    c = _collector(http, monkeypatch)
    items = c.collect(push_to_misp=False, baseline=True, baseline_days=730)

    # Two good advisories × 2 valid CVEs each, the same two CVEs: one item per CVE (2026-10-16).
    assert len(items) == 2
    assert [i["cve_id"] for i in items] == ["CVE-2026-32645", "CVE-2026-39460"]
    # Nothing aborted: every candidate was attempted exactly once.
    assert sum(1 for u in http.calls if u.endswith(".json")) == 6

    # Same run with push: status dict carries the counters.
    http.calls.clear()
    c = _collector(http, monkeypatch, push_ok=2)
    st = c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    assert st["success"] is True and st["count"] == 2 and st["source"] == "cisa_ics"
    assert st["stats"]["malformed"] == 2
    assert st["stats"]["fetch_failed"] == 2  # bad JSON + 404
    assert st["stats"]["parsed_ok"] == 2
    assert st["stats"]["attempted"] == 6
    assert st["stats"]["skipped_vulns"] == 2
    c.misp_writer.push_items.assert_called_once()
    pushed = c.misp_writer.push_items.call_args[0][0]
    assert all(p["tag"] == "cisa_ics" for p in pushed)


def test_baseline_filters_by_initial_release_date_and_index_year_window(monkeypatch):
    old = copy.deepcopy(SAMPLE_ADVISORY)
    old["document"]["tracking"]["initial_release_date"] = "2019-01-01T00:00:00.000000Z"
    old["document"]["tracking"]["current_release_date"] = "2019-01-01T00:00:00.000000Z"
    http = _FakeHTTP(
        {
            "index.txt": _index(
                "2026/icsa-26-281-01.json", "2026/old-but-listed-in-2026.json", "2010/icsa-10-322-01.json"
            ),
            "2026/icsa-26-281-01.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/old-but-listed-in-2026.json": old,
            "2010/icsa-10-322-01.json": copy.deepcopy(SAMPLE_ADVISORY),
        }
    )
    c = _collector(http, monkeypatch)
    items = c.collect(push_to_misp=False, baseline=True, baseline_days=730)
    assert len(items) == 2
    # 2010 file is outside the year window → never fetched; the stale 2026 file is fetched then dropped.
    assert not any(u.endswith("2010/icsa-10-322-01.json") for u in http.calls)
    assert any(u.endswith("2026/old-but-listed-in-2026.json") for u in http.calls)


def _advisory(adv_id: str, *cves: str) -> Dict[str, Any]:
    """SAMPLE_ADVISORY with its own tracking id and one vulnerability per CVE given."""
    doc = copy.deepcopy(SAMPLE_ADVISORY)
    doc["document"]["tracking"]["id"] = adv_id
    template = SAMPLE_ADVISORY["vulnerabilities"][0]
    doc["vulnerabilities"] = [dict(copy.deepcopy(template), cve=cve) for cve in cves]
    return doc


def test_limit_stops_fetching_at_an_advisory_end_and_keeps_its_items_whole(monkeypatch, caplog):
    """2026-11-08: the item limit counts (advisory, CVE) items and is checked before each advisory is read; the items
    of an advisory read are never cut. Ten advisories naming two CVEs each, limit 3: the run reads two (2 items, then
    4) and returns all four, one advisory's items past the limit at most. Each advisory read has its record, which
    names the same CVEs as its items, and the run logs what the limit left unread (the line COLLECTORS.md quotes)."""
    routes: Dict[str, Any] = {"index.txt": _index(*[f"2026/a{i:02d}.json" for i in range(10)])}
    for i in range(10):
        routes[f"2026/a{i:02d}.json"] = _advisory(
            f"ICSA-26-300-{i:02d}", f"CVE-2026-{1000 + 2 * i}", f"CVE-2026-{1001 + 2 * i}"
        )
    http = _FakeHTTP(routes)
    c = _collector(http, monkeypatch)
    with caplog.at_level("INFO", logger=mod.logger.name):
        items = c.collect(limit=3, push_to_misp=False, baseline=True, baseline_days=730)
    fetched = [u[len(BASE) :] for u in http.calls if u.endswith(".json")]
    assert len(fetched) == 2
    read_cves = sorted(v["cve"] for path in fetched for v in routes[path]["vulnerabilities"])
    assert sorted(i["cve_id"] for i in items) == read_cves and len(items) == 4
    assert sorted(cve for r in c.last_records for cve in r["cve_ids"]) == read_cves
    assert len(c.last_records) == 2
    assert (
        "CISA ICS: the item limit of 3 is reached: 4 (advisory, CVE) items counted, every advisory read kept whole; "
        "8 advisory file(s) not read for their items"
    ) in caplog.messages


def test_limit_never_cuts_the_items_of_an_advisory_the_cursor_passes(monkeypatch):
    """2026-11-08: an item limit of 1 (only an override such as ``EDGEGUARD_MAX_ENTRIES`` sets one for CISA ICS) and
    an advisory naming two CVEs. The run cut its items to the limit after the cursor had taken the advisory's change
    time, so the second CVE was not pushed until the advisory changed again. Every item of an advisory read is
    pushed; the cursor moves to that advisory and the advisory the limit left unread waits after it."""
    changed = "2026-10-09T06:00:00.000000Z"
    http = _FakeHTTP(
        {
            "changes.csv": _changes(("2026/b.json", "2026-10-09T07:00:00.000000Z"), ("2026/a.json", changed)),
            "2026/a.json": _advisory("ICSA-26-282-01", "CVE-2026-1001", "CVE-2026-1002"),
            "2026/b.json": _advisory("ICSA-26-282-02", "CVE-2026-1003"),
        }
    )
    c = _collector(http, monkeypatch, push_ok=2)
    st = c.collect(limit=1, push_to_misp=True, baseline=False)
    assert st["success"] is True
    assert [u[len(BASE) :] for u in http.calls if u.endswith(".json")] == ["2026/a.json"]
    pushed = c.misp_writer.push_items.call_args[0][0]
    assert sorted(i["cve_id"] for i in pushed) == ["CVE-2026-1001", "CVE-2026-1002"]
    # The record of the advisory read reaches MISP and names the CVEs its items carry; b's record waits with b.
    records = [r for call in c.misp_writer.push_reports.call_args_list for r in call[0][1]]
    assert [(r["record_ref"], sorted(r["cve_ids"])) for r in records] == [
        ("cisa_ics:ICSA-26-282-01", ["CVE-2026-1001", "CVE-2026-1002"])
    ]
    mod.update_source_incremental.assert_called_once_with("cisa_ics", cisa_ics_last_change_ts=changed)


def test_limit_does_not_count_the_overlap_re_reads(monkeypatch):
    """2026-11-08: the advisories changed at or before the stored cursor do not count toward the item limit. Counted,
    the advisory at the cursor (two CVEs, limit 1) used up every later run's limit before any advisory changed after
    it was read, and the cursor never moved again. An advisory that shares the cursor's change time does not count
    either, read before or not, so the one the limit left unread at that time is read by the next run."""
    t1, t2 = "2026-10-08T06:00:00.000000Z", "2026-10-09T06:00:00.000000Z"
    http = _FakeHTTP(
        {
            "changes.csv": _changes(("2026/c.json", t2), ("2026/b.json", t1), ("2026/a.json", t1)),
            "2026/a.json": _advisory("ICSA-26-281-11", "CVE-2026-1001", "CVE-2026-1002"),
            "2026/b.json": _advisory("ICSA-26-281-12", "CVE-2026-1003"),
            "2026/c.json": _advisory("ICSA-26-282-13", "CVE-2026-1004"),
        }
    )
    state: Dict[str, Any] = {}
    monkeypatch.setattr(mod, "get_source_incremental", lambda _s: dict(state))
    monkeypatch.setattr(mod, "update_source_incremental", lambda _s, **kw: state.update(kw))
    pushed: list[str] = []
    reported: list[str] = []

    def push_items(items: Any, *_a: Any, **_k: Any) -> tuple[int, int]:
        pushed.extend(i["cve_id"] for i in items)
        return len(items), 0

    def push_reports(source: str, records: Any, **kw: Any) -> Dict[str, Any]:
        reported.extend(r["record_ref"] for r in records)
        return settled_reports(source, records, **kw)

    def run() -> list[str]:
        http.calls.clear()
        c = _collector(http, monkeypatch)
        c.misp_writer.push_items.side_effect = push_items
        c.misp_writer.push_reports.side_effect = push_reports
        assert c.collect(limit=1, push_to_misp=True, baseline=False)["success"] is True
        return [u[len(BASE) :] for u in http.calls if u.endswith(".json")]

    # No cursor: a is read and reaches the limit; b (same change time) and c wait.
    assert run() == ["2026/a.json"]
    assert state["cisa_ics_last_change_ts"] == t1
    assert reported == ["cisa_ics:ICSA-26-281-11"]
    # Cursor t1: a (read again) and b (read for the first time) share the cursor's time and do not count; c is read.
    assert run() == ["2026/a.json", "2026/b.json", "2026/c.json"]
    assert state["cisa_ics_last_change_ts"] == t2
    assert sorted(set(pushed)) == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"]
    # Every advisory's record reached MISP: the ones the limit left unread with the run that read them.
    assert sorted(set(reported)) == ["cisa_ics:ICSA-26-281-11", "cisa_ics:ICSA-26-281-12", "cisa_ics:ICSA-26-282-13"]


def test_limit_counts_the_advisories_changed_after_the_stored_cursor(monkeypatch, caplog):
    """2026-11-08: on a scheduled run with a stored cursor, the advisories changed after it count toward the item
    limit. Cursor t1, limit 1: a (changed at t1, two CVEs) does not count; c (t2) counts and reaches the limit; d (t3)
    is not read, and the cursor moves to c, not past d."""
    t1, t2, t3 = "2026-10-08T06:00:00.000000Z", "2026-10-09T06:00:00.000000Z", "2026-10-09T07:00:00.000000Z"
    http = _FakeHTTP(
        {
            "changes.csv": _changes(("2026/d.json", t3), ("2026/c.json", t2), ("2026/a.json", t1)),
            "2026/a.json": _advisory("ICSA-26-281-11", "CVE-2026-1001", "CVE-2026-1002"),
            "2026/c.json": _advisory("ICSA-26-282-13", "CVE-2026-1004"),
            "2026/d.json": _advisory("ICSA-26-282-14", "CVE-2026-1005"),
        }
    )
    state: Dict[str, Any] = {"cisa_ics_last_change_ts": t1}
    monkeypatch.setattr(mod, "get_source_incremental", lambda _s: dict(state))
    monkeypatch.setattr(mod, "update_source_incremental", lambda _s, **kw: state.update(kw))
    c = _collector(http, monkeypatch, push_ok=3)
    with caplog.at_level("INFO", logger=mod.logger.name):
        assert c.collect(limit=1, push_to_misp=True, baseline=False)["success"] is True
    assert [u[len(BASE) :] for u in http.calls if u.endswith(".json")] == ["2026/a.json", "2026/c.json"]
    pushed = c.misp_writer.push_items.call_args[0][0]
    assert sorted(i["cve_id"] for i in pushed) == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1004"]
    assert state["cisa_ics_last_change_ts"] == t2
    assert (
        "CISA ICS: the item limit of 1 is reached: 1 (advisory, CVE) items counted, every advisory read kept whole; "
        "1 advisory file(s) not read for their items"
    ) in caplog.messages


def test_the_run_after_a_cut_inside_a_shared_change_time_reads_the_rest_of_the_group_uncounted(monkeypatch, caplog):
    """2026-11-28: many advisories share one change time (the 1,030 advisories of the 2026-11-27 collection have 284
    distinct times, up to 45 advisories on one), so the limit can stop a run inside such a group. Constructed: five
    advisories of two CVEs at T, three at T2, limit 3. The first run reads two at T and the cursor takes T. The next
    run reads the three at T that no run read, uncounted, on top of its limit, then counts the advisories at T2 up to
    the limit: ten items never read before against a limit of 3, the counted ones passing it by less than one
    advisory's items. Nothing is lost: the third run reads the advisory the second left at T2."""
    t, t2 = "2026-10-08T06:00:00.000000Z", "2026-10-09T06:00:00.000000Z"
    group = [f"2026/s{n}.json" for n in range(5)]
    later = [f"2026/u{n}.json" for n in range(3)]
    routes: Dict[str, Any] = {"changes.csv": _changes(*((p, t2) for p in later), *((p, t) for p in group))}
    for n, path in enumerate(group + later):
        routes[path] = _advisory(f"ICSA-26-290-{n:02d}", f"CVE-2026-{2000 + 2 * n}", f"CVE-2026-{2001 + 2 * n}")
    http = _FakeHTTP(routes)
    state: Dict[str, Any] = {}
    monkeypatch.setattr(mod, "get_source_incremental", lambda _s: dict(state))
    monkeypatch.setattr(mod, "update_source_incremental", lambda _s, **kw: state.update(kw))
    pushed: list[set[str]] = []

    def push_items(items: Any, *_a: Any, **_k: Any) -> tuple[int, int]:
        pushed.append({i["cve_id"] for i in items})
        return len(items), 0

    def run() -> list[str]:
        http.calls.clear()
        caplog.clear()
        c = _collector(http, monkeypatch)
        c.misp_writer.push_items.side_effect = push_items
        with caplog.at_level("INFO", logger=mod.logger.name):
            assert c.collect(limit=3, push_to_misp=True, baseline=False)["success"] is True
        return [u[len(BASE) :] for u in http.calls if u.endswith(".json")]

    def cves(*paths: str) -> set[str]:
        return {v["cve"] for p in paths for v in routes[p]["vulnerabilities"]}

    def limit_line(counted: int, left: int) -> str:
        return (
            f"CISA ICS: the item limit of 3 is reached: {counted} (advisory, CVE) items counted, every advisory read "
            f"kept whole; {left} advisory file(s) not read for their items"
        )

    # No cursor: every item counts; the limit stops the run inside the group at t.
    assert run() == group[:2]
    assert state["cisa_ics_last_change_ts"] == t
    assert limit_line(4, 6) in caplog.messages
    # Cursor t: the whole group at t is read uncounted, three advisories of it for the first time; two at t2 count.
    assert run() == [*group, *later[:2]]
    assert state["cisa_ics_last_change_ts"] == t2
    assert pushed[1] - pushed[0] == cves(*group[2:], *later[:2]) and len(pushed[1] - pushed[0]) == 10
    assert limit_line(4, 1) in caplog.messages
    # Cursor t2: the advisory left at t2 shares the cursor's time; it is read and every CVE reached the push.
    assert run() == [*group, *later]
    assert set().union(*pushed) == cves(*group, *later)
    assert not any("the item limit of" in m for m in caplog.messages)


def test_max_advisories_per_run_cap_applies(monkeypatch):
    monkeypatch.setattr(mod, "CISA_ICS_MAX_ADVISORIES_PER_RUN", 2)
    routes: Dict[str, Any] = {"index.txt": _index(*[f"2026/a{i:02d}.json" for i in range(5)])}
    for i in range(5):
        routes[f"2026/a{i:02d}.json"] = copy.deepcopy(SAMPLE_ADVISORY)
    http = _FakeHTTP(routes)
    c = _collector(http, monkeypatch)
    c.collect(push_to_misp=False, baseline=True, baseline_days=730)
    assert sum(1 for u in http.calls if u.endswith(".json")) == 2


# ---------------------------------------------------------------------------
# Baseline sanity floor
# ---------------------------------------------------------------------------


def test_baseline_floor_raises_transient_error_and_records_metric(monkeypatch):
    monkeypatch.setattr(mod, "CISA_ICS_MIN_EXPECTED_ADVISORIES", 10)
    routes: Dict[str, Any] = {"index.txt": _index(*[f"2026/a{i:02d}.json" for i in range(12)])}
    for i in range(12):
        routes[f"2026/a{i:02d}.json"] = copy.deepcopy(SAMPLE_ADVISORY) if i < 4 else {"document": {}}  # 8 malformed
    http = _FakeHTTP(routes)
    c = _collector(http, monkeypatch, push_ok=99)

    record = MagicMock()
    with patch.dict(sys.modules, {"metrics_server": MagicMock(record_pipeline_error=record)}):
        with pytest.raises(mod.CISAICSBaselineFloorError) as excinfo:
            c.collect(push_to_misp=True, baseline=True, baseline_days=730)

    assert "4 of 12" in str(excinfo.value)
    record.assert_called_once_with("collect_cisa_ics", "CISAICSBaselineFloorError", "cisa_ics")
    c.misp_writer.push_items.assert_not_called()

    # Classified transient by the shared DAG/CLI classifier → skip + alert, not a hard failure.
    from collector_failure_alerts import is_transient_external_error

    assert isinstance(excinfo.value, TransientServerError)
    assert is_transient_external_error(excinfo.value)


def test_baseline_floor_raises_when_index_window_is_empty(monkeypatch):
    http = _FakeHTTP({"index.txt": _index("2010/icsa-10-322-01.json")})
    c = _collector(http, monkeypatch)
    with pytest.raises(mod.CISAICSBaselineFloorError, match="0 advisories"):
        c.collect(push_to_misp=True, baseline=True, baseline_days=730)


def test_baseline_floor_not_applied_below_attempt_threshold(monkeypatch):
    """A tiny collection_limit smoke run must not trip the floor."""
    monkeypatch.setattr(mod, "CISA_ICS_MIN_EXPECTED_ADVISORIES", 10)
    http = _FakeHTTP(
        {
            "index.txt": _index("2026/a.json", "2026/b.json"),
            "2026/a.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/b.json": {"document": {}},
        }
    )
    c = _collector(http, monkeypatch, push_ok=2)
    st = c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    assert st["success"] is True and st["count"] == 2


def test_incremental_mode_never_applies_the_floor(monkeypatch):
    monkeypatch.setattr(mod, "CISA_ICS_MIN_EXPECTED_ADVISORIES", 1)
    http = _FakeHTTP({"changes.csv": '"2020/a.json","2020-01-01T00:00:00.000000Z"\n'})  # nothing changed lately
    c = _collector(http, monkeypatch)
    st = c.collect(push_to_misp=True, baseline=False)
    assert st["success"] is True and st["count"] == 0 and "skipped" not in st


# ---------------------------------------------------------------------------
# Flag-off + transient upstream behaviour
# ---------------------------------------------------------------------------


def test_flag_off_returns_without_fetching(monkeypatch):
    import config

    monkeypatch.setattr(config, "ENABLE_CISA_ICS", False)
    http = _FakeHTTP({"index.txt": _index("2026/a.json"), "2026/a.json": copy.deepcopy(SAMPLE_ADVISORY)})
    c = _collector(http, monkeypatch, push_ok=5)

    st = c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    assert st["success"] is True and st["count"] == 0 and st["skipped"] is True
    assert st["skip_reason_class"] == "cisa_ics_disabled_by_flag"
    assert "disabled by flag" in st["skip_reason"]
    assert c.collect(push_to_misp=False) == []
    assert http.calls == [], "flag-off must not issue a single HTTP request"
    c.misp_writer.push_items.assert_not_called()


def test_flag_defaults_on_in_config():
    """``EDGEGUARD_ENABLE_CISA_ICS`` unset → True (the collector runs by default)."""
    import importlib

    import config

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("EDGEGUARD_ENABLE_CISA_ICS", None)
        fresh = importlib.reload(config)
        try:
            assert fresh.ENABLE_CISA_ICS is True
            assert fresh.CISA_ICS_MAX_ADVISORIES_PER_RUN == 1200
            assert fresh.CISA_ICS_MIN_EXPECTED_ADVISORIES == 50
            assert fresh.CISA_ICS_BASE_URL.endswith("/OT/white/")
        finally:
            importlib.reload(config)


@pytest.mark.parametrize(
    ("value", "expected"), [("false", False), ("0", False), ("", False), ("true", True), ("1", True)]
)
def test_flag_set_by_the_operator_in_config(value, expected):
    """Set by the operator, the flag is on only for 1/true/yes/on: false (or set but empty) turns it off."""
    import importlib

    import config

    try:
        with patch.dict(os.environ, {"EDGEGUARD_ENABLE_CISA_ICS": value}, clear=False):
            assert importlib.reload(config).ENABLE_CISA_ICS is expected
    finally:
        importlib.reload(config)  # back to the environment the other tests run with


def test_is_enabled_follows_the_default_without_the_config_attribute(monkeypatch):
    import config

    monkeypatch.delattr(config, "ENABLE_CISA_ICS")
    assert mod.CISAICSCollector.is_enabled() is True


def test_index_5xx_propagates_as_transient_even_when_pushing(monkeypatch):
    http = _FakeHTTP({"index.txt": _FakeResponse(status_code=503, text="down")})
    c = _collector(http, monkeypatch)
    with pytest.raises(TransientServerError):
        c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    c.misp_writer.push_items.assert_not_called()


def test_index_404_returns_failed_status_when_pushing(monkeypatch):
    http = _FakeHTTP({})
    c = _collector(http, monkeypatch)
    st = c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    assert st["success"] is False and st["count"] == 0 and "404" in st["error"]
    with pytest.raises(Exception):  # noqa: B017 - push_to_misp=False must re-raise, not return []
        c.collect(push_to_misp=False, baseline=True, baseline_days=730)


def test_consecutive_fetch_failures_abort_before_push(monkeypatch):
    monkeypatch.setattr(mod, "MAX_CONSECUTIVE_FETCH_FAILURES", 3)
    http = _FakeHTTP({"index.txt": _index(*[f"2026/a{i:02d}.json" for i in range(6)])})  # every file 404s
    c = _collector(http, monkeypatch, push_ok=1)
    with pytest.raises(mod.CISAICSTransientError, match="consecutive"):
        c.collect(push_to_misp=True, baseline=True, baseline_days=730)
    assert sum(1 for u in http.calls if u.endswith(".json")) == 3
    c.misp_writer.push_items.assert_not_called()


def test_code_defect_is_reraised_not_masked(monkeypatch):
    http = _FakeHTTP({"index.txt": _index("2026/a.json"), "2026/a.json": copy.deepcopy(SAMPLE_ADVISORY)})
    c = _collector(http, monkeypatch)
    monkeypatch.setattr(c, "parse_advisory", MagicMock(side_effect=TypeError("real bug")))
    with pytest.raises(TypeError, match="real bug"):
        c.collect(push_to_misp=True, baseline=True, baseline_days=730)


# ---------------------------------------------------------------------------
# Incremental mode (changes.csv + cursor)
# ---------------------------------------------------------------------------


def test_incremental_uses_changes_csv_and_advances_cursor_only_after_clean_push(monkeypatch):
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    recent = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    newer = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    stale = "2017-01-12T00:00:00.000000Z"
    http = _FakeHTTP(
        {
            "changes.csv": _changes(
                ("2026/b.json", newer),
                ("2026/a.json", recent),
                ("2017/icsa-17-012-02.json", stale),
            ),
            "2026/a.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/b.json": copy.deepcopy(SAMPLE_ADVISORY),
        }
    )
    # No cursor stored → 30-day lookback selects a + b, not the 2017 row.
    c = _collector(http, monkeypatch, push_ok=2)
    st = c.collect(push_to_misp=True, baseline=False)
    assert st["success"] is True and st["count"] == 2  # two advisories naming the same two CVEs
    fetched = [u[len(BASE) :] for u in http.calls if u.endswith(".json")]
    assert fetched == ["2026/a.json", "2026/b.json"], "oldest-first so a capped run advances safely"
    assert not any("index.txt" in u for u in http.calls)
    mod.update_source_incremental.assert_called_once_with("cisa_ics", cisa_ics_last_change_ts=newer)

    # Dirty push (failed > 0) → cursor NOT advanced.
    mod.update_source_incremental.reset_mock()
    http.calls.clear()
    c = _collector(http, monkeypatch, push_ok=3, push_failed=1)
    c.collect(push_to_misp=True, baseline=False)
    mod.update_source_incremental.assert_not_called()

    # push_to_misp=False → nothing written to MISP → cursor NOT advanced.
    c = _collector(http, monkeypatch)
    c.collect(push_to_misp=False, baseline=False)
    mod.update_source_incremental.assert_not_called()


def test_incremental_cursor_stays_after_a_push_that_stopped_on_a_failing_misp(monkeypatch):
    """2026-11-03: a push that stopped because MISP kept failing (``MISPWriter.last_push_stopped``) counts the items
    it did not send as failed, so the cursor, which moves only after a push without failures, stays. Guard: the
    cursor rule is older than the stop."""
    from datetime import datetime, timedelta, timezone

    newer = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    http = _FakeHTTP({"changes.csv": _changes(("2026/a.json", newer)), "2026/a.json": copy.deepcopy(SAMPLE_ADVISORY)})
    c = _collector(http, monkeypatch, push_ok=1, push_failed=1)
    c.misp_writer.last_push_stopped = True
    c.misp_writer.last_push_unsent_items = [1]
    st = c.collect(push_to_misp=True, baseline=False)
    assert st["success"] is False
    mod.update_source_incremental.assert_not_called()


def test_incremental_empty_run_does_not_advance_cursor_past_a_failed_fetch(monkeypatch):
    """Bugbot on #136: the empty-result path advanced the cursor whenever any advisory was fetched,
    ignoring ``fetch_failed`` — a later file's timestamp moved the cursor past an earlier failed
    advisory, which was then never retried until it changed again."""
    from datetime import timedelta, timezone

    now = mod.datetime.now(timezone.utc)
    older = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    newer = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    no_cves = copy.deepcopy(SAMPLE_ADVISORY)
    no_cves["vulnerabilities"] = []  # parses fine, yields no items → the empty-result path
    http = _FakeHTTP(
        {
            "changes.csv": _changes(("2026/failing.json", older), ("2026/empty.json", newer)),
            # 2026/failing.json is deliberately absent → 404 → fetch_failed
            "2026/empty.json": no_cves,
        }
    )
    c = _collector(http, monkeypatch, push_ok=0)
    st = c.collect(push_to_misp=True, baseline=False)
    assert st["count"] == 0 and st["stats"]["fetch_failed"] == 1
    mod.update_source_incremental.assert_not_called()

    # Control: the same empty run with no fetch failure advances to the newest processed timestamp.
    mod.update_source_incremental.reset_mock()
    http = _FakeHTTP({"changes.csv": _changes(("2026/empty.json", newer)), "2026/empty.json": no_cves})
    c = _collector(http, monkeypatch, push_ok=0)
    st = c.collect(push_to_misp=True, baseline=False)
    assert st["count"] == 0 and st["stats"]["fetch_failed"] == 0
    mod.update_source_incremental.assert_called_once_with("cisa_ics", cisa_ics_last_change_ts=newer)


def test_incremental_cursor_filters_with_overlap(monkeypatch):
    monkeypatch.setattr(
        mod, "get_source_incremental", lambda _s: {"cisa_ics_last_change_ts": "2026-10-08T06:00:00.000000Z"}
    )
    http = _FakeHTTP(
        {
            "changes.csv": _changes(
                ("2026/new.json", "2026-10-09T06:00:00.000000Z"),
                ("2026/edge.json", "2026-10-07T12:00:00.000000Z"),  # inside 24h overlap → re-fetched
                ("2026/old.json", "2026-10-01T06:00:00.000000Z"),
            ),
            "2026/new.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/edge.json": copy.deepcopy(SAMPLE_ADVISORY),
            "2026/old.json": copy.deepcopy(SAMPLE_ADVISORY),
        }
    )
    c = _collector(http, monkeypatch)
    items = c.collect(push_to_misp=False, baseline=False)
    fetched = sorted(u[len(BASE) :] for u in http.calls if u.endswith(".json"))
    assert fetched == ["2026/edge.json", "2026/new.json"]
    assert len(items) == 2  # one item per CVE (2026-10-16)


def test_parse_changes_and_index_are_defensive():
    assert mod.parse_index("2026/a.json\n\ngarbage line\n../etc/passwd.json\n2025/b.json\n2026/a.json\n") == [
        "2026/a.json",
        "2025/b.json",
    ]
    rows = mod.parse_changes('"2026/a.json","2026-10-08T06:00:00.000000Z"\n"junk"\n"2026/b.json","not a date"\n')
    assert rows == [("2026/a.json", "2026-10-08T06:00:00.000000Z")]


# ---------------------------------------------------------------------------
# Health check + registry + DAG wrapper
# ---------------------------------------------------------------------------


def test_health_check_shape(monkeypatch):
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    with patch(
        "collectors.cisa_ics_collector.requests.get", return_value=_FakeResponse(status_code=200, text="x")
    ) as g:
        out = c.health_check()
    assert out["healthy"] is True and out["status_code"] == 200
    assert g.call_args[0][0] == BASE + "index.txt"
    with patch("collectors.cisa_ics_collector.requests.get", return_value=_FakeResponse(status_code=500, text="x")):
        assert c.health_check()["healthy"] is False


def test_source_registry_entry_propagates():
    from collectors.misp_writer import MISPWriter
    from neo4j_client import SOURCES
    from source_registry import get_source
    from source_truthful_timestamps import is_reliable_first_seen_source

    src = get_source("cisa_ics")
    assert src is not None and src.canonical_id == "cisa_ics"
    assert get_source("cisa-ics") is src and get_source("ics_advisories") is src
    # On by default and keyless: the CLI source listing marks it enabled.
    assert src.misp_tag == "source:CISA-ICS" and src.cli_default_enabled is True
    assert MISPWriter.SOURCE_TAGS["cisa_ics"] == "source:CISA-ICS"
    assert SOURCES["cisa_ics"] == {"name": "CISA ICS Advisories", "type": "advisory", "reliability": 0.9}
    assert is_reliable_first_seen_source("cisa_ics")


def test_misp_writer_builds_vulnerability_attribute_with_ics_tags():
    from collectors.misp_writer import MISPWriter

    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(copy.deepcopy(SAMPLE_ADVISORY), "2026/icsa-26-281-01.json")
    w = MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)
    attr = w.create_vulnerability_attribute(items[0])
    assert attr is not None and attr["value"] == "CVE-2026-32645"
    tag_names = [t["name"] for t in attr["Tag"]]
    assert "source:CISA-ICS" in tag_names and "zone:Energy" in tag_names
    assert "CISA-KEV" not in tag_names, "ICS advisories must not be mislabelled as KEV"
    assert attr["comment"].startswith("NVD_META:")
    meta = json.loads(attr["comment"][len("NVD_META:") :])
    assert meta["cwe"] == ["CWE-798"] and meta["cvss_v31_data"]["base_score"] == 6.0
    assert meta["published"].startswith("2026-10-08")
    assert attr["first_seen"].startswith("2026-10-08") and attr["last_seen"].startswith("2026-10-09")


def _import_dag_module():
    for key in list(sys.modules):
        if (
            key == "edgeguard_pipeline"
            # airflow itself, not sibling modules such as ``airflow_client`` that other test modules
            # patch by object identity
            or key == "airflow"
            or key.startswith("airflow.")
            or key == "opentelemetry"
            or key.startswith("opentelemetry.")
        ):
            del sys.modules[key]
    dags = os.path.join(os.path.dirname(__file__), "..", "dags")
    if dags not in sys.path:
        sys.path.insert(0, dags)
    import importlib

    return importlib.import_module("edgeguard_pipeline")


def test_dag_wrapper_flag_off_returns_skipped_without_running_collector(monkeypatch):
    with dag_module_import():
        ep = _import_dag_module()
    import config

    monkeypatch.setattr(config, "ENABLE_CISA_ICS", False)
    with patch.object(ep, "run_collector_with_metrics", MagicMock()) as run:
        st = ep.run_cisa_ics_collection()
    run.assert_not_called()
    assert st["success"] is True and st["count"] == 0 and st["skipped"] is True
    assert st["skip_reason_class"] == "cisa_ics_disabled_by_flag"


def test_dag_wrapper_flag_on_goes_through_run_collector_with_metrics(monkeypatch):
    with dag_module_import():
        ep = _import_dag_module()
    import config

    monkeypatch.setattr(config, "ENABLE_CISA_ICS", True)
    writer_class = MagicMock()
    task = MagicMock(execution_timeout=_dt.timedelta(hours=2))
    with (
        patch.object(ep, "run_collector_with_metrics", MagicMock(return_value={"success": True, "count": 0})) as run,
        patch("collectors.misp_writer.MISPWriter", writer_class),
    ):
        ep.run_cisa_ics_collection(task=task)
    assert run.call_args[0][0] == "cisa_ics"
    assert run.call_args[0][1] is mod.CISAICSCollector
    # 2026-11-07: the writer knows the task's end, so the record pushes stop before Airflow kills the task.
    ends_at = writer_class.call_args.kwargs["task_ends_at"]
    assert isinstance(ends_at, float) and 7000 < ends_at - _dt.datetime.now().timestamp() <= 7200


def test_daily_dag_wires_the_task_next_to_mitre():
    dag_path = os.path.join(os.path.dirname(__file__), "..", "dags", "edgeguard_pipeline.py")
    with open(dag_path) as fh:
        src = fh.read()
    assert 'task_id="collect_cisa_ics"' in src
    assert "python_callable=run_cisa_ics_collection" in src
    daily = src[src.find('"edgeguard_daily"') :]
    fanout = daily[daily.find("misp_health_daily\n    >> [") : daily.find("log_daily_summary\n)")]
    assert "collect_mitre_daily," in fanout and "collect_cisa_ics_daily," in fanout
    assert "CISA ICS Advisories" in daily[: daily.find("log_daily_summary\n)")]


def test_allowlist_knows_the_collector():
    from collector_allowlist import COLLECT_SOURCES_CANONICAL

    assert "cisa_ics" in COLLECT_SOURCES_CANONICAL


# ---------------------------------------------------------------------------
# File-name date pre-filter + timestamp normalisation
# ---------------------------------------------------------------------------


def test_path_published_date_decodes_day_of_year():
    from datetime import datetime, timezone

    assert mod.path_published_date("2026/icsa-26-281-01.json") == datetime(2026, 10, 8, tzinfo=timezone.utc)
    assert mod.path_published_date("2025/icsma-25-010-01.json") == datetime(2025, 1, 10, tzinfo=timezone.utc)
    assert mod.path_published_date("2010/icsa-10-316-01a.json") == datetime(2010, 11, 12, tzinfo=timezone.utc)
    assert mod.path_published_date("2016/icsa-16-231-01-0.json") == datetime(2016, 8, 18, tzinfo=timezone.utc)
    assert mod.path_published_date("2026/a00.json") is None
    assert mod.path_published_date("2026/icsa-26-999-01.json") is not None  # overflow handled by timedelta


def test_timestamps_normalised_to_tz_aware_iso():
    data = copy.deepcopy(SAMPLE_ADVISORY)
    c = mod.CISAICSCollector(misp_writer=MagicMock())
    items, _ = c.parse_advisory(data, "2026/icsa-26-281-01.json")
    assert items[0]["first_seen"] == "2026-10-08T06:00:00+00:00"
    assert items[0]["last_seen"] == "2026-10-09T06:00:00+00:00"
    assert mod._iso_utc("2026-10-08") == "2026-10-08T00:00:00+00:00"  # date-only via coerce_iso fallback
    assert mod._iso_utc(None) is None and mod._iso_utc("") is None


def test_baseline_prefilter_skips_files_whose_name_date_is_far_before_cutoff(monkeypatch):
    from datetime import datetime, timedelta, timezone

    now = mod.datetime.now(timezone.utc)  # the frozen clock the collector sees
    cutoff = now - timedelta(days=730)

    def _name(dt: datetime, n: int = 1) -> str:
        return f"{dt.year}/icsa-{dt.year % 100:02d}-{dt.timetuple().tm_yday:03d}-{n:02d}.json"

    recent = _name(now - timedelta(days=10))
    edge = _name(cutoff - timedelta(days=20))  # inside the 45-day margin → fetched, then date-filtered
    ancient = _name(cutoff - timedelta(days=200), 2)  # same year as cutoff but far before it → never fetched
    unknown = f"{now.year}/odd-name.json"  # unparseable name → fetched, decided by initial_release_date

    def _adv(days_ago: int) -> Dict[str, Any]:
        d = copy.deepcopy(SAMPLE_ADVISORY)
        ts = (now - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        d["document"]["tracking"]["initial_release_date"] = ts
        d["document"]["tracking"]["current_release_date"] = ts
        return d

    http = _FakeHTTP(
        {
            "index.txt": _index(ancient, edge, unknown, recent),
            recent: _adv(10),
            edge: _adv(750),
            ancient: _adv(930),
            unknown: _adv(5),
        }
    )
    c = _collector(http, monkeypatch)
    items = c.collect(push_to_misp=False, baseline=True, baseline_days=730)
    fetched = [u[len(BASE) :] for u in http.calls if u.endswith(".json")]
    assert ancient not in fetched, "file-name date far before the cutoff must not be fetched"
    assert fetched[:2] == [recent, edge], "dated files newest-first, undated files last"
    assert fetched[2] == unknown
    # recent + unknown (edge dropped by the date filter), the same two CVEs: one item per CVE
    assert {i["advisory_id"] for i in items} and len(items) == 2
