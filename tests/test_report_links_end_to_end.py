"""Report links end to end: the pulse, its record in MISP and its Indicators (2026-11-28; build spec PR5-4, T5-16).

For each pulse read from OTX on 2026-11-08 (``tests/fixtures/otx_pulse_values_and_lists_2026_11_08.json``, TLP:WHITE,
trimmed to the indicators that matter): the record the collector writes (``otx_collector._record_pairs`` ->
``report_records.otx_pulse_record`` -> ``render_content``), read back as the sync reads it (``record_from_content``)
and planned (``report_links.plan_links``), names exactly the Indicators and CVEs the sync makes
(``MISPToNeo4jSync.parse_attribute``, then the row ``Neo4jClient.merge_indicators_batch`` MERGEs) of the attributes
``MISPWriter.create_attribute`` builds for the pulse's items, pushed through the OTX collector into a MISP double that
stores them as sent. The chain is run twice: by hand, and by the collector, whose Event Report the double keeps.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from test_graph_member_keys import VALUES, _map_type, _synced_keys  # noqa: E402
from test_otx_incremental_order import _collect, _Otx  # noqa: E402
from test_otx_pulse_values_and_lists import _attributes_of, _subscribed  # noqa: E402
from test_otx_report_records import (  # noqa: E402
    _env,  # noqa: F401  (autouse: the writer settings of the OTX record tests)
    _Misp,
    _real_writer,
)

import report_links as rl  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from attack_revoked import load_revoked_ids  # noqa: E402
from collectors import otx_collector as oc  # noqa: E402

CTX = rl.build_link_context(reference=None, revoked=load_revoked_ids())
EVENT = {"id": "302", "info": "EdgeGuard-alienvault_otx-2026-11-27", "date": "2026-11-27", "Tag": []}


def _planned(record: Dict[str, Any]) -> Tuple[Set[Tuple[str, str]], Set[str]]:
    plan = rl.plan_links(record, CTX, misp_event_ids=["136"])
    indicators = {(row["indicator_type"], row["value"]) for row in plan.types[rl.REPORTS_INDICATOR].rows}
    assert len(indicators) == len(plan.types[rl.REPORTS_INDICATOR].rows), "one row per key"
    return indicators, {row["cve_id"] for row in plan.types[rl.REPORTS_CVE].rows}


def _synced_cves(attributes: List[Dict[str, Any]]) -> Set[str]:
    """The CVE ids the sync makes of the attributes (its vulnerability bucket)."""
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    out: Set[str] = set()
    for n, attribute in enumerate(attributes):
        item, _relationships = sync.parse_attribute(
            {"uuid": f"00000000-0000-4000-8000-{n:012d}", **copy.deepcopy(attribute)}, EVENT
        )
        if item is not None and rm._item_is_vulnerability_sync_bucket(item):
            out.add(str(item["cve_id"]).strip().upper())
    return out


@pytest.mark.parametrize("pid", sorted(VALUES["pulses"]))
def test_t5_16_the_planned_members_are_the_nodes_the_sync_makes_of_the_pushed_attributes(pid, caplog, monkeypatch):
    pulse = copy.deepcopy(VALUES["pulses"][pid]["pulse"])
    # by hand: the collector's record, as MISP keeps it and the sync reads it
    record = rr.otx_pulse_record(pulse, oc._record_pairs(pulse, _map_type()))
    read_back = rr.record_from_content(rr.render_content(record))
    assert read_back == record
    planned = _planned(read_back)
    # the collector: its items through MISPWriter into the MISP double, its Event Report kept there
    misp = _Misp()
    run = _collect(_Otx([_subscribed(pulse)]), {}, caplog, limit=None, baseline=True, writer=_real_writer(misp))
    assert run.status["success"] is True
    (report,) = misp.reports.values()
    stored = rr.record_from_content(report["content"])
    assert stored is not None and stored["record_ref"] == f"{rr.SOURCE_OTX}:{pid}"
    assert _planned(stored) == planned
    attributes = _attributes_of(misp, pid)
    assert attributes, "the pulse's items reached MISP"
    keys = {key for key in _synced_keys(attributes, monkeypatch) if key is not None}
    indicators, cves = planned
    assert indicators == keys
    assert cves == _synced_cves(attributes)
    assert indicators or cves, "the pulse names members"


def test_t5_16_the_pulses_name_indicators_and_cves():
    """The pulses of the test above hold Indicators and, in 69d41711…, only CVEs (its indicators are CVE ids)."""
    kinds = {
        pid: {p[0] == "vulnerability" for p in oc._record_pairs(entry["pulse"], _map_type())}
        for pid, entry in VALUES["pulses"].items()
    }
    assert kinds["69d41711b3984d53ffc4f8ce"] == {True}
    assert sum(1 for k in kinds.values() if False in k) == 7


def test_t5_16_covers_the_pulses_the_2026_11_08_run_got_wrong():
    """The guard of the test above: two of the pulses list a value in a spelling MISP does not store (a defanged URL,
    a URL listed again with an upper-case host), so equal keys on them show the key rules, not equal input."""
    for pid in ("6389edf4071ec7c595fc8204", "5d8dcf197ec3aea4d3e338df"):
        pulse = VALUES["pulses"][pid]["pulse"]
        raw = {ind.get("indicator") for ind in pulse.get("indicators") or []}
        sent = {value for _type, value in oc._record_pairs(pulse, _map_type())}
        assert raw != sent, pid
