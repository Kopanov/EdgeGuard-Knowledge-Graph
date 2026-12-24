"""Regression pins for the three Cursor Bugbot findings on PR #134 (2026-10).

1. **Dedup drops extra pulse links** (High) — the OTX collector's same-run dedup kept only the
   first pulse per malware / actor / IOC, so report-scoped linking paired the entity with that one
   pulse. Later pulses now fold their id into ``report_ids`` (and their ATT&CK ids into
   ``reported_techniques``); the id list round-trips through MISP as
   ``MITRE_USES_TECHNIQUES.rids`` / ``OTX_META.report_ids`` and the sync groups on
   ``[pulse_id] + report_ids``.
2. **Zone and tag match_type never written** (Medium) — only the ``ATTRIBUTED_TO`` and ``INDICATES``
   row builders copied ``match_type`` into the batch rows; ``TARGETS`` / ``AFFECTS`` /
   ``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` / ``EXPLOITS`` rows now carry it too, and
   ``build_relationships`` Q7a-Q7d label the edges the sync created first (since 2026-10-16 with the
   label they compute from the sector evidence, ``sector_evidence``).
3. **STIX path loses ATTRIBUTED_TO source** (Medium) — fixed in the in-process STIX loader of
   ``run_pipeline.py``, which is retired with its pins (2026-11-02).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from collectors import otx_collector as otx  # noqa: E402
from collectors.misp_writer import _technique_meta  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _dedupe_parsed_items  # noqa: E402

_EVENT = {"id": 4242, "info": "EdgeGuard-alienvault_otx-2026-10-01", "date": "2026-10-01", "Tag": []}


def _attr(attr_type: str, value: str, comment: str = "", tags=()):
    return {
        "type": attr_type,
        "value": value,
        "uuid": "10000000-0000-0000-0000-00000000abcd",
        "comment": comment,
        "Tag": [{"name": t} for t in tags],
    }


def _pulse_item(kind: str, name: str, pid: str, rts=()):
    base = {"type": kind, "name": name, "pulse_id": pid, "reported_techniques": list(rts), "tag": "alienvault_otx"}
    return base


# --------------------------------------------------------------------------- 1. collector dedup
class TestCollectorDedupFoldsLaterPulses:
    def test_second_pulse_naming_the_same_malware_contributes_report_id_and_techniques(self):
        items = [
            _pulse_item("malware", "Emotet", "p1", ["T1566"]),
            _pulse_item("malware", "Emotet", "p2", ["T1059", "T1566"]),
        ]
        out = otx._dedupe_pulse_items(items)
        assert len(out) == 1
        kept = out[0]
        assert kept["pulse_id"] == "p1", "the first pulse stays the primary id"
        assert kept["report_ids"] == ["p2"]
        assert kept["reported_techniques"] == ["T1566", "T1059"], "union, first-seen order, no duplicates"

    def test_actor_and_indicator_duplicates_fold_the_same_way(self):
        ioc = {"indicator_type": "ipv4", "value": "1.2.3.4", "pulse_id": "p1"}
        ioc2 = {"indicator_type": "ipv4", "value": "1.2.3.4", "pulse_id": "p2"}
        out = otx._dedupe_pulse_items(
            [_pulse_item("actor", "APT28", "p1"), ioc, _pulse_item("actor", "APT28", "p3"), ioc2]
        )
        by = {(i.get("type") or "indicator", i.get("name") or i.get("value")): i for i in out}
        assert by[("actor", "APT28")]["report_ids"] == ["p3"]
        assert by[("indicator", "1.2.3.4")]["report_ids"] == ["p2"]
        assert "reported_techniques" not in by[("indicator", "1.2.3.4")], "indicators do not grow a techniques list"

    def test_same_pulse_twice_adds_nothing_and_distinct_items_are_untouched(self):
        out = otx._dedupe_pulse_items(
            [_pulse_item("malware", "A", "p1"), _pulse_item("malware", "A", "p1"), _pulse_item("malware", "B", "p1")]
        )
        assert [i["name"] for i in out] == ["A", "B"]
        assert "report_ids" not in out[0] and "report_ids" not in out[1]

    def test_fold_never_mutates_lists_shared_with_sibling_items(self):
        """Bugbot round 2: ``reported_techniques`` is the pulse's ``pulse_attack_ids`` object, shared
        with ``attack_ids`` in ``pulse_meta`` and with every sibling of that pulse. Folding a later
        pulse must not write its ATT&CK ids onto them."""
        shared = ["T1566"]  # one list object, as the collector builds it per pulse
        pulse_meta = {"pulse_id": "p1", "attack_ids": shared}
        emotet = {"type": "malware", "name": "Emotet", "reported_techniques": shared, **pulse_meta}
        trickbot = {"type": "malware", "name": "TrickBot", "reported_techniques": shared, **pulse_meta}
        ioc = {"indicator_type": "ipv4", "value": "1.2.3.4", **pulse_meta}
        later = {"type": "malware", "name": "Emotet", "pulse_id": "p2", "reported_techniques": ["T1059"]}
        out = otx._dedupe_pulse_items([emotet, trickbot, ioc, later])
        kept = next(i for i in out if i.get("name") == "Emotet")
        assert kept["reported_techniques"] == ["T1566", "T1059"] and kept["report_ids"] == ["p2"]
        assert shared == ["T1566"], "the shared pulse list must be untouched"
        assert trickbot["reported_techniques"] == ["T1566"] and ioc["attack_ids"] == ["T1566"]
        assert kept["reported_techniques"] is not shared, "copy-on-write: the kept item owns a new list"

    def test_items_without_an_identity_are_dropped_as_before(self):
        assert (
            otx._dedupe_pulse_items([{"type": "malware", "name": ""}, {"indicator_type": "ipv4", "value": None}]) == []
        )

    def test_collect_uses_the_helper(self):
        src = Path(otx.__file__).read_text()
        assert "unique = _dedupe_pulse_items(processed)" in src


class TestReportIdsRoundTripThroughMisp:
    def test_technique_meta_carries_rids(self):
        assert _technique_meta({"pulse_id": "p1", "report_ids": ["p2", "p3"]}) == {"pid": "p1", "rids": ["p2", "p3"]}
        assert _technique_meta({"pulse_id": "p1", "report_ids": []}) == {"pid": "p1"}, "no key when empty"
        meta = _technique_meta({"pulse_id": "p1", "report_ids": [f"p{i}" for i in range(50)]})
        assert len(meta["rids"]) == 50, (
            "50 ids fit — the cap is 500 (2026-10 audit: 32 cut every link beyond the 33rd pulse)"
        )
        meta = _technique_meta({"pulse_id": "p1", "report_ids": [f"p{i}" for i in range(700)]})
        assert len(meta["rids"]) == 500, "capped at 500 so the MISP comment (TEXT, 64 KB) stays small"

    @pytest.fixture
    def syncer(self) -> MISPToNeo4jSync:
        return MISPToNeo4jSync(neo4j_client=MagicMock())

    def test_parser_rehydrates_rids_on_malware_and_actor(self, syncer):
        comment = 'MITRE_USES_TECHNIQUES:{"rt":["T1059"],"pid":"p1","rids":["p2"," p3 ",""]}'
        mal, _ = syncer.parse_attribute(_attr("malware-type", "Emotet", comment=comment), _EVENT)
        assert mal["pulse_id"] == "p1" and mal["report_ids"] == ["p2", "p3"]
        act, _ = syncer.parse_attribute(_attr("threat-actor", "APT28", comment=comment), _EVENT)
        assert act["pulse_id"] == "p1" and act["report_ids"] == ["p2", "p3"]

    def test_parser_rehydrates_report_ids_on_indicators(self, syncer):
        comment = 'OTX_META:{"pulse_id":"p1","report_ids":["p2"],"pulse_name":"x"}'
        ioc, _ = syncer.parse_attribute(_attr("ip-src", "1.2.3.4", comment=comment), _EVENT)
        assert ioc["pulse_id"] == "p1" and ioc["report_ids"] == ["p2"]
        ioc2, _ = syncer.parse_attribute(_attr("ip-src", "5.6.7.8", comment='OTX_META:{"pulse_id":"p1"}'), _EVENT)
        assert "report_ids" not in ioc2

    def test_sync_dedupe_merges_report_ids_the_duplicate_already_carried(self):
        items = [
            {"type": "malware", "name": "Emotet", "pulse_id": "p1", "report_ids": ["p2"]},
            {"type": "malware", "name": "Emotet", "pulse_id": "p3", "report_ids": ["p4", "p1"]},
        ]
        out = _dedupe_parsed_items(items)
        assert len(out) == 1 and out[0]["report_ids"] == ["p2", "p3", "p4"], (
            "p1 is the kept pulse id and is not repeated"
        )


# --------------------------------------------------------------------------- 2. evidence labels land
def _capturing_client():
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    client._connection_healthy = True
    captured: list[tuple[str, list]] = []

    def run(query, **kwargs):
        rows = kwargs.get("rows")
        if rows is not None:
            captured.append((query, list(rows)))
        result = MagicMock()
        result.consume.return_value.counters.relationships_created = 0
        return result

    session = MagicMock()
    session.run = run
    session.__enter__ = lambda s: s
    session.__exit__ = lambda *a: False
    client.driver.session.return_value = session
    return client, captured


class TestBatchRowsCarryMatchType:
    _RELS = [
        {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "Op X"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.7,
            "match_type": "misp_attribute_tag",
        },
        # (No other row: the link compiler writes the other links)
    ]

    def test_every_row_of_every_type_carries_the_producers_match_type(self):
        client, captured = _capturing_client()
        client.create_misp_relationships_batch(self._RELS, source_id="misp")
        rows = [r for _, batch in captured for r in batch]
        assert [r["match_type"] for r in rows] == ["misp_attribute_tag"]

    def test_set_clause_reads_the_row_label(self):
        client, captured = _capturing_client()
        client.create_misp_relationships_batch(self._RELS, source_id="misp")
        assert captured
        for query, _ in captured:
            # 2026-11-29: the label item of the open-view rule reads the row's label.
            assert "THEN coalesce(row.match_type, _old_match_type) ELSE _old_match_type END" in query, query[:200]
