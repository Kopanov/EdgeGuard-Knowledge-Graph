"""The graph key of a report record's indicator pairs (2026-11-28; build spec PR5-2, tests T5-1, T5-2, T5-3).

A report record lists a pulse's indicators as the ``(MISP type, value)`` pairs the collector sent to MISP. The link
phase links the report to the Indicators the sync made of the attributes MISP stored for them, so a pair must key to
the node the sync's own path (``MISPToNeo4jSync.parse_attribute``, then ``Neo4jClient.merge_indicators_batch``) gives
the stored attribute. ``graph_member_keys`` holds both keys: ``indicator_graph_key`` (the sync's key of a stored value)
and ``record_pair_key`` (MISP's rules on save, then that key).

Real data:

* the OTX records of ``tests/fixtures/report_records_live_2026_11_27/records`` (TLP:WHITE; descriptions neutral, every
  pair as MISP held it on 2026-11-27): ``otx_defanged_url`` (pulse 6389edf4…, written before the collector refanged a
  value: it lists ``…/SENT_Kill[.]zip``, MISP and the graph hold ``…/SENT_Kill.zip``), ``otx_url_host_case_fold``
  (pulse 5d8dcf19…, written before the collector folded a URL listed twice with its host in two cases: 99 pairs, 94
  attributes) and ``otx_capped_cve_beyond_cap`` (its ``cve_ids``);
* the event view ``misp_event_view_302_alienvault_otx_excludeGalaxy.json`` of the same folder: 34 attributes as MISP
  stored them and the two records of the event, whose pairs name them;
* the pulses of ``tests/fixtures/otx_pulse_values_and_lists_2026_11_08.json`` (read from OTX on 2026-11-08) with the
  pairs MISP held for them (``misp_pairs``);
* two values of the 2026-11-27 pull of the test MISP (``reports_all.jsonl`` of the verification notes, white
  records): the URL ``http://corsproxy.io/?hXXps://api.mainnet-beta.solana.com`` of
  ``alienvault_otx:69ea724596582ed94bc23acf`` and the ``text`` value ``bc1q2ztpcvqdaptej6uu2ywt9mrlatx6envu34rf0v`` of
  ``alienvault_otx:6a3d416ff54ce39010db1033``.

MISP's case and IP rules cannot be shown on recorded pairs (none has a mixed-case hash, domain or e-mail address, an
IPv6 address or a CIDR block): the rows marked synthetic use documentation addresses and invented names, with the
value MISP 2.5 stores for them.
"""

from __future__ import annotations

import ast
import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

import graph_member_keys as gmk  # noqa: E402
import neo4j_client  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from collectors import otx_collector as oc  # noqa: E402
from collectors.misp_writer import sanitize_value  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27"
VALUES = json.loads((TESTS / "fixtures" / "otx_pulse_values_and_lists_2026_11_08.json").read_text("utf-8"))
EVENT_302 = json.loads((LIVE / "misp_event_view_302_alienvault_otx_excludeGalaxy.json").read_text("utf-8"))["answer"][
    "Event"
]
EVENT = {"id": "302", "info": "EdgeGuard-alienvault_otx-2026-11-27", "date": "2026-11-27", "Tag": []}
DEFANGED = "https://bashupload.com/uCiPm/SENT_Kill[.]zip"
REFANGED = "https://bashupload.com/uCiPm/SENT_Kill.zip"
CORSPROXY = "http://corsproxy.io/?hXXps://api.mainnet-beta.solana.com"
BECH32 = "bc1q2ztpcvqdaptej6uu2ywt9mrlatx6envu34rf0v"

Key = Optional[Tuple[str, str]]


def _record(name: str) -> Dict[str, Any]:
    payload = json.loads((LIVE / "records" / f"alienvault_otx_{name}.json").read_text("utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None
    return record


def _synced_keys(attributes: Sequence[Dict[str, Any]], monkeypatch) -> List[Key]:
    """The ``(indicator_type, value)`` the sync MERGEs for each MISP attribute: ``parse_attribute``, the indicator
    bucket of ``_sync_to_neo4j_chunk`` and the row ``merge_indicators_batch`` sends (captured where it would run);
    None for an attribute the sync makes no Indicator of."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    items: List[Dict[str, Any]] = []
    positions: List[int] = []
    for n, attribute in enumerate(attributes):
        attr = {"uuid": f"00000000-0000-4000-8000-{n:012d}", **copy.deepcopy(attribute)}
        item = sync.parse_attribute(attr, EVENT)
        if item is None or rm._item_is_vulnerability_sync_bucket(item):
            continue
        if item.get("type") in ("tactic", "tool", "malware", "actor", "technique") or item.get("mitre_id"):
            continue
        if item.get("indicator_type") and item.get("value"):
            items.append(item)
            positions.append(n)
    rows: List[Dict[str, Any]] = []

    def execute(driver, query, *, label, source_id, batch_len, query_kwargs, **_kw):
        assert label == "Indicator" and "MERGE (n:Indicator {indicator_type: item.indicator_type" in query
        rows.extend(copy.deepcopy(query_kwargs["batch"]))
        return True, batch_len

    keys: List[Key] = [None] * len(attributes)
    if items:
        monkeypatch.setattr(neo4j_client, "_execute_batch_with_retry", execute)
        client = neo4j_client.Neo4jClient(uri="bolt://unused:7687", user="neo4j", password="x")
        client.driver = MagicMock()
        assert client.merge_indicators_batch(items, source_id="alienvault_otx") == (len(items), 0)
        assert len(rows) == len(items)
        for n, row in zip(positions, rows, strict=True):
            keys[n] = (row["indicator_type"], row["value"])
    return keys


def _synced_key(misp_type: str, value: Any, monkeypatch) -> Key:
    return _synced_keys([{"type": misp_type, "value": value}], monkeypatch)[0]


# --------------------------------------------------------------------------- T5-1: real pairs


def test_a_defanged_url_keys_to_the_refanged_indicator():
    """Pulse 6389edf4… was recorded before the collector refanged a value: the record lists the defanged URL, MISP and
    the graph hold the refanged one."""
    record = _record("otx_defanged_url")
    assert ["url", DEFANGED] in record["indicators"]
    assert gmk.record_pair_key("url", DEFANGED) == ("url", REFANGED) == gmk.indicator_graph_key("url", REFANGED)
    assert gmk.indicator_graph_key("url", DEFANGED) == ("url", DEFANGED), "the stored-value key does not refang"


def test_urls_listed_with_their_host_in_two_cases_key_to_one_indicator():
    """Pulse 5d8dcf19… was recorded before the collector folded a URL listed again with an upper-case host: 99 pairs,
    of which MISP held 94 attributes (the 2026-11-08 run). The 99 pairs give 94 keys; the five collisions are pairs of
    URLs that differ in the case of their host only."""
    record = _record("otx_url_host_case_fold")
    pairs = record["indicators"]
    assert len(pairs) == 99 == record["indicator_count"]
    by_key: Dict[Key, List[str]] = {}
    for misp_type, value in pairs:
        by_key.setdefault(gmk.record_pair_key(misp_type, value), []).append(value)
    assert None not in by_key and len(by_key) == 94
    folded = [values for values in by_key.values() if len(values) > 1]
    assert len(folded) == 5
    for values in folded:
        assert len(values) == 2 and values[0] != values[1]
        assert {v.lower() for v in values} == {values[0].lower()}, "host case only"
        (scheme_host_a, path_a), (scheme_host_b, path_b) = (v.split("/", 3)[2:] for v in values)
        assert path_a == path_b and scheme_host_a.lower() == scheme_host_b.lower()
    assert ("url", "http://setseta.com/set.exe") in by_key
    assert sorted(by_key[("url", "http://setseta.com/set.exe")]) == [
        "http://Setseta.com/set.exe",
        "http://setseta.com/set.exe",
    ]


@pytest.mark.parametrize(
    "misp_type, value, key",
    [
        # alienvault_otx:69ea724596582ed94bc23acf: ``hXXps`` inside the query is no scheme MISP refangs.
        ("url", CORSPROXY, ("url", CORSPROXY)),
        # alienvault_otx:6a3d416ff54ce39010db1033: a ``text`` value is an ``unknown`` Indicator, case kept.
        ("text", BECH32, ("unknown", BECH32)),
        # Synthetic: ``ip-dst`` holds both address families; the address decides.
        ("ip-dst", "198.51.100.7", ("ipv4", "198.51.100.7")),
        ("ip-dst", "2001:db8::7", ("ipv6", "2001:db8::7")),
        ("ip-src", "2001:DB8::7", ("ipv6", "2001:db8::7")),
    ],
)
def test_real_and_address_pairs_key_as_the_sync_keys_them(misp_type, value, key, monkeypatch):
    assert gmk.record_pair_key(misp_type, value) == key == gmk.indicator_graph_key(misp_type, value)
    assert _synced_key(misp_type, value, monkeypatch) == key


def test_a_vulnerability_pair_is_no_indicator_but_its_cve_id_keys_the_cve(monkeypatch):
    """``alienvault_otx:68b9d266…`` keeps CVE-2023-42793 in ``cve_ids`` only (its cap cut the pair): a CVE comes from
    ``cve_ids``, keyed as the graph keys ``CVE.cve_id``; a ``vulnerability`` pair never keys an Indicator."""
    record = _record("otx_capped_cve_beyond_cap")
    assert record["cve_ids"] == ["CVE-2023-42793"]
    assert ["vulnerability", "CVE-2023-42793"] not in record["indicators"]
    assert gmk.record_pair_key("vulnerability", "CVE-2023-42793") is None
    assert gmk.indicator_graph_key("vulnerability", "CVE-2023-42793") is None
    assert _synced_key("vulnerability", "CVE-2023-42793", monkeypatch) is None, "the sync makes a CVE of it"
    assert [gmk.record_cve_key(c) for c in record["cve_ids"]] == ["CVE-2023-42793"]
    assert gmk.record_cve_key(" cve-2023-42793 ") == "CVE-2023-42793"
    assert gmk.record_cve_key("  ") is None and gmk.record_cve_key(None) is None


# --------------------------------------------------------------------------- T5-2: sent pair = stored attribute


def test_every_pair_of_event_302_keys_to_the_indicator_of_its_stored_attribute(monkeypatch):
    """The records of OTX day event 302 list pairs whose attributes the event holds (25 of 25, and 6 of 17: the other
    11 are CVEs MISP already held in an earlier event). Each pair keys to the Indicator the sync makes of that
    attribute, as MISP stored it; a ``vulnerability`` pair to none (the attribute becomes a CVE)."""
    stored = {(a["type"], a["value"]): a for a in EVENT_302["Attribute"]}
    pairs = []
    for report in EVENT_302["EventReport"]:
        record = rr.record_from_content(report["content"])
        assert record is not None
        pairs += [tuple(p) for p in record["indicators"] if tuple(p) in stored]
    assert len(pairs) == 31
    synced = _synced_keys([stored[p] for p in pairs], monkeypatch)
    for (misp_type, value), key in zip(pairs, synced, strict=True):
        assert gmk.record_pair_key(misp_type, value) == key == gmk.indicator_graph_key(misp_type, value), value
        assert (key is None) == (misp_type == "vulnerability")


def _map_type():
    """The OTX collector's type mapping (``OTXCollector.map_indicator_type``), as ``_record_pairs`` takes it."""
    collector = oc.OTXCollector.__new__(oc.OTXCollector)
    collector.tag = "alienvault_otx"
    return collector.map_indicator_type


def _pre_318_pairs(pulse: Dict[str, Any]) -> List[List[str]]:
    """The pairs the collector recorded before 2026-11-08 (``otx_collector._record_pairs`` at 13ec0ee): each indicator
    as given, no refang and no fold of a URL listed twice, typed by the writer."""
    map_type = _map_type()
    pairs: List[List[str]] = []
    for ind in pulse.get("indicators") or []:
        if not isinstance(ind, dict) or ind.get("type") in oc._NON_FILE_HASH_TYPES:
            continue
        raw = ind.get("indicator")
        value = sanitize_value(raw, max_length=1024) if isinstance(raw, str) else ""
        if not value:
            continue
        misp_type = oc._misp_attribute_type(map_type(ind.get("type"), raw), value)
        pairs.append([misp_type, value.upper() if misp_type == "vulnerability" else value])
    for cve in pulse.get("cve_references") or []:
        cve_id = oc._resolve_vulnerability_cve_id_for_misp({"cve_id": cve if isinstance(cve, str) else None})
        if cve_id:
            pairs.append(["vulnerability", cve_id])
    return pairs


@pytest.mark.parametrize("pid", sorted(VALUES["pulses"]))
def test_the_pairs_of_a_real_pulse_key_to_the_attributes_misp_held(pid, monkeypatch):
    """For each pulse read from OTX on 2026-11-08: the keys of the pairs the collector records now, and of the pairs it
    recorded before it refanged and folded values, are the keys of the attributes MISP held for the pulse, through the
    sync's own path."""
    pulse = copy.deepcopy(VALUES["pulses"][pid]["pulse"])
    held = [tuple(p) for p in VALUES["pulses"][pid]["misp_pairs"]]
    held_keys = set(_synced_keys([{"type": t, "value": v} for t, v in held], monkeypatch))
    assert held_keys == {gmk.indicator_graph_key(t, v) for t, v in held}
    now = oc._record_pairs(pulse, _map_type())
    before = _pre_318_pairs(pulse)
    assert {gmk.record_pair_key(t, v) for t, v in now} == held_keys
    assert {gmk.record_pair_key(t, v) for t, v in before} == held_keys


def test_the_pre_318_rule_differs_from_the_current_one_on_the_two_recorded_pulses():
    """The guard of the test above: on the two pulses the 2026-11-08 run got wrong, the old rule lists other pairs
    (the defanged URL; the URLs listed again with an upper-case host), so the equal keys come from the key rules."""
    for pid in ("6389edf4071ec7c595fc8204", "5d8dcf197ec3aea4d3e338df"):
        pulse = VALUES["pulses"][pid]["pulse"]
        assert sorted(map(tuple, _pre_318_pairs(pulse))) != sorted(map(tuple, oc._record_pairs(pulse, _map_type()))), (
            pid
        )


# Synthetic: (MISP type, the value sent, the value MISP 2.5 stores for it).
SAVED_BY_MISP = [
    ("email-src", "Ops@Evil.Example", "ops@evil.example"),
    ("email-dst", " Ops[at]Evil.Example ", "ops@evil.example"),
    ("domain", "EVIL.Example", "evil.example"),
    ("hostname", "WWW.Evil[.]Example", "www.evil.example"),
    ("ip-dst", "198.51.100.7/32", "198.51.100.7"),
    ("ip-dst", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("ip-src", "2001:db8:0:0:0:0:0:1/128", "2001:db8::1"),
    ("ip-dst", "2001:0db8:0000::/48", "2001:db8::/48"),
    ("md5", "E55ADC77DA695DF375AB985469B5E5E4", "e55adc77da695df375ab985469b5e5e4"),
    ("filename|md5", "Invoice.PDF|E55ADC77DA695DF375AB985469B5E5E4", "Invoice.PDF|e55adc77da695df375ab985469b5e5e4"),
    ("url", "hxxp://Evil.Example/Path[.]php", "http://Evil.Example/Path.php"),
    ("url", "  https://evil.example/a ", "https://evil.example/a"),
]


@pytest.mark.parametrize("misp_type, sent, stored", SAVED_BY_MISP)
def test_a_pair_keys_to_the_value_misp_stores_for_it(misp_type, sent, stored, monkeypatch):
    """Synthetic: MISP's rules on save (trim, refang, case, IP normalisation) that no recorded pair shows."""
    assert gmk.misp_value_on_save(misp_type, sent) == stored
    key = gmk.indicator_graph_key(misp_type, stored)
    assert key is not None and gmk.record_pair_key(misp_type, sent) == key
    assert _synced_key(misp_type, stored, monkeypatch) == key


@pytest.mark.parametrize(
    "misp_type, sent",
    [("email-src", "Ops@Evil.Example"), ("ip-dst", "198.51.100.7/32"), ("ip-dst", "2001:0DB8::0001")],
)
def test_without_misp_s_rules_the_sent_value_would_key_another_node(misp_type, sent):
    """The guard of the test above: the graph's own key of the sent value differs from the stored value's, so the
    match comes from MISP's rules."""
    assert gmk.indicator_graph_key(misp_type, sent) != gmk.record_pair_key(misp_type, sent)


def test_a_defang_form_misp_keeps_is_not_refanged():
    """``ioc_normalize`` widens an analyst's lookup (``evil(.)example`` is looked up as ``evil.example``); MISP stores
    the value as given, so the member key keeps it (the module never uses ``canonicalize_lookup`` or ``refang``)."""
    from ioc_normalize import canonicalize_lookup

    assert gmk.record_pair_key("domain", "evil(.)example") == ("domain", "evil(.)example")
    assert canonicalize_lookup("domain", "evil(.)example") == ("domain", "evil.example")
    assert gmk.record_pair_key("url", "http://evil{.}example/a") == ("url", "http://evil{.}example/a")
    assert gmk.record_pair_key("text", "Global[.]Mutex") == ("unknown", "Global[.]Mutex")


def test_the_module_never_uses_the_read_side_lookup():
    tree = ast.parse((SRC / "graph_member_keys.py").read_text("utf-8"))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert not ({"canonicalize_lookup", "refang", "normalize_indicator_value"} & (names | imported))


# --------------------------------------------------------------------------- T5-3: every type of the map

# Values per MISP type of ``MISP_TO_GRAPH_TYPE`` (constructed), as MISP may hold them: mixed case, surrounding
# whitespace, a URL with an upper-case host, an address of either family, a decomposed accent.
SAMPLES: Dict[str, List[Any]] = {
    "ip-dst": ["198.51.100.7", " 198.51.100.8 ", "2001:DB8::1", "198.51.100.0/24", "not-an-address"],
    "ip-src": ["203.0.113.5", "2001:db8::5", "2001:DB8::/48"],
    "ipv4": ["203.0.113.9"],
    "ipv6": ["2001:DB8::9"],
    "domain": ["Evil.Example", "évil.example", "évil.example"],
    "hostname": ["WWW.Evil.Example"],
    "url": ["HTTP://Evil.Example/Path?Q=A", CORSPROXY, REFANGED],
    "md5": ["E55ADC77DA695DF375AB985469B5E5E4"],
    "sha1": ["A" * 40],
    "sha256": ["Ab" * 32],
    "sha512": ["Cd" * 64],
    "x509-fingerprint-sha1": ["DE:AD" * 10],
    "email-src": ["Ops@Evil.Example"],
    "email-dst": ["ops@evil.example"],
    "vulnerability": ["cve-2023-42793"],
    "filename": ["Invoice.PDF.exe"],
    "regkey": ["HKLM\\Software\\Evil"],
    "mutex": ["Global\\MuTeX"],
    "yara": ["rule Evil { condition: true }"],
    "sigma": ["title: Evil"],
    "snort": ['alert tcp any any -> any any (msg:"Evil";)'],
    "btc": ["1BoatSLRHtKNngkdXEeobR76b53LETtpyT"],
    "text": [BECH32, "T1059.001 - PowerShell", "T1059.00%WINDIR%\\Command Shell", "TA0001 - Initial Access"],
}
# MISP types outside the map: the sync makes ``unknown`` Indicators of most, and other nodes of two.
OTHER_TYPES: Dict[str, List[Any]] = {
    "link": ["https://Evil.Example/Report"],
    "filename|md5": ["Invoice.PDF|e55adc77da695df375ab985469b5e5e4"],
    "comment": ["Some Comment"],
    "threat-actor": ["APT28"],
    "malware-type": ["Emotet"],
}


def test_the_samples_cover_every_mapped_type():
    assert set(SAMPLES) == set(gmk.MISP_TO_GRAPH_TYPE)


@pytest.mark.parametrize(
    "misp_type, value",
    [(t, v) for t, values in {**SAMPLES, **OTHER_TYPES}.items() for v in values],
)
def test_the_key_is_the_one_parse_attribute_and_the_indicator_batch_give(misp_type, value, monkeypatch):
    assert _synced_key(misp_type, value, monkeypatch) == gmk.indicator_graph_key(misp_type, value)


@pytest.mark.parametrize(
    "misp_type, value",
    [
        ("vulnerability", "CVE-2023-42793"),
        ("threat-actor", "APT28"),
        ("malware-type", "Emotet"),
        ("text", "T1059.001 - PowerShell"),
        ("text", "S0154 - Cobalt Strike"),
        ("text", "T1059.00%WINDIR%\\Command Shell"),
        ("url", "   "),
        ("url", None),
    ],
)
def test_no_indicator_no_key(misp_type, value, monkeypatch):
    assert gmk.indicator_graph_key(misp_type, value) is None
    assert gmk.record_pair_key(misp_type, value) is None
    assert _synced_key(misp_type, value, monkeypatch) is None


def test_a_value_over_the_sync_s_cap_has_no_key(monkeypatch):
    value = "https://evil.example/" + "a" * (rm._MAX_ATTR_VALUE_BYTES - 20)
    assert len(value.encode("utf-8")) > rm._MAX_ATTR_VALUE_BYTES
    assert _synced_key("url", value, monkeypatch) is None
    assert gmk.indicator_graph_key("url", value) is None
    assert gmk.indicator_graph_key("url", value[:-1], max_value_bytes=10_000) is not None
    assert gmk.MAX_ATTR_VALUE_BYTES == rm._MAX_ATTR_VALUE_BYTES


def test_the_sync_s_type_mapping_is_the_shared_dict():
    assert rm.MISPToNeo4jSync.TYPE_MAPPING is gmk.MISP_TO_GRAPH_TYPE


def test_parse_attribute_types_an_indicator_with_indicator_graph_type(monkeypatch):
    """The sync's indicator branch asks ``indicator_graph_type`` (one rule for the node and the report link)."""
    seen: List[Tuple[Any, Any]] = []

    def typed(misp_type, value):
        seen.append((misp_type, value))
        return "probe-type"

    monkeypatch.setattr(rm, "indicator_graph_type", typed)
    item = rm.MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
        {"type": "ip-dst", "value": "2001:db8::7", "uuid": "00000000-0000-4000-8000-000000000001"}, EVENT
    )
    assert item is not None and item["indicator_type"] == "probe-type"
    assert seen == [("ip-dst", "2001:db8::7")]


def test_the_value_cap_is_read_once_per_module_and_warns_once(monkeypatch, caplog):
    monkeypatch.setenv("EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES", "lots")
    monkeypatch.setattr(gmk, "_warned_settings", set())
    with caplog.at_level("WARNING", logger="graph_member_keys"):
        assert gmk.read_max_attr_value_bytes() == 4096
        assert gmk.read_max_attr_value_bytes() == 4096
    assert len([r for r in caplog.records if "is not an integer" in r.getMessage()]) == 1
    monkeypatch.setenv("EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES", "10")
    assert gmk.read_max_attr_value_bytes() == 64
    monkeypatch.setenv("EDGEGUARD_MISP_MAX_ATTR_VALUE_BYTES", "8192")
    assert gmk.read_max_attr_value_bytes() == 8192
