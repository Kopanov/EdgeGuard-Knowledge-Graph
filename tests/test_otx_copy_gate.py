"""The sync side of the OTX copy gate (2026-11-28; build spec PR4-11 items 2-5, B15; test T4-30).

An OTX indicator's ``OTX_META`` block carries copies of its pulse's text (``pulse_name``, ``pulse_tags``,
``pulse_references``, ``targeted_countries``) and the IOC's own OTX text (``description``, ``pulse_author``). The writer
empties the four pulse copies for a pulse that is not public; the sync drops all six from the item unless both the
pulse's ``pulse_tlp`` and the most restrictive ``tlp:`` tag of the attribute are white, clear or green, and raises the
item's TLP to a known stricter pulse level. A pulse without a known level (every attribute written before the writer
recorded ``pulse_tlp``) loses the copies and keeps its TLP.

The attributes are built by the real ``MISPWriter.create_attribute`` from an OTX item (constructed values, as the
collector hands them to the writer); a pre-``pulse_tlp`` attribute is the same block with the copies put back and
``pulse_tlp`` empty, as MISP holds such attributes.
"""

from __future__ import annotations

import copy
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

import neo4j_client  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402

EVENT = {"id": "122", "info": "EdgeGuard-alienvault_otx-2026-11-07", "Tag": []}
COPIES = {
    "pulse_name": "Some pulse",
    "pulse_tags": ["t"],
    "pulse_references": ["https://r.example/x"],
    "targeted_countries": ["Germany"],
    "description": "ind desc",
    "pulse_author": "Someone",
}


def _otx_item(level: str, **extra: Any) -> Dict[str, Any]:
    return {
        "indicator_type": "ipv4",
        "value": "198.51.100.9",
        "tag": "alienvault_otx",
        "pulse_id": "6abf0b86fb14812f2dc84fb2",
        "pulse_tlp": level,
        "attack_ids": ["T1190"],
        "otx_industries": ["Energy"],
        **COPIES,
        **extra,
    }


@pytest.fixture(scope="module")
def writer():
    from collectors import misp_writer

    return misp_writer.MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)


def _attribute(writer, level: str, **extra: Any) -> Dict[str, Any]:
    attr = writer.create_attribute(_otx_item(level, **extra))
    attr.setdefault("uuid", "5e0c5b6a-0000-4000-8000-000000000001")
    attr.setdefault("timestamp", "1795000000")
    return attr


def _with_tags(attr: Dict[str, Any], *levels: str) -> Dict[str, Any]:
    attr = copy.deepcopy(attr)
    attr["Tag"] = [t for t in attr.get("Tag", []) if not t["name"].startswith("tlp:")]
    attr["Tag"] += [{"name": f"tlp:{level}"} for level in levels]
    return attr


def _parse(attr: Dict[str, Any], sync=None):
    sync = sync or rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    item, _rels = sync.parse_attribute(copy.deepcopy(attr), EVENT)
    assert item is not None
    return sync, item


def _copies(item: Dict[str, Any]) -> Dict[str, Any]:
    return {key: item[key] for key in rr.OTX_COPY_TEXT_KEYS if key in item}


class TestGate:
    @pytest.mark.parametrize("level", ["white", "green"])
    def test_a_public_pulse_keeps_every_copy(self, writer, level):
        sync, item = _parse(_attribute(writer, level))
        assert _copies(item) == COPIES and item["tlp"] == level
        assert sync.stats["pulse_copies_dropped_at_sync"] == 0 and sync.stats["otx_pulse_tlp_unknown"] == 0

    @pytest.mark.parametrize("level", ["amber", "red"])
    def test_a_restricted_pulse_loses_every_copy(self, writer, level):
        attr = _attribute(writer, level)
        assert json.loads(attr["comment"][len("OTX_META:") :])["description"] == "ind desc", (
            "the writer keeps the IOC's own text; the sync gate drops it"
        )
        sync, item = _parse(attr)
        assert _copies(item) == {}, "popped, never set empty"
        assert item["tlp"] == level and sync.stats["pulse_copies_dropped_at_sync"] == 1
        assert item["attack_ids"] == ["T1190"] and item["otx_industries"] == ["Energy"], "they drive links"

    @pytest.mark.parametrize("level", ["", "weird"])
    def test_a_pulse_without_a_known_level_loses_the_copies_and_keeps_its_tlp(self, writer, level):
        sync, item = _parse(_attribute(writer, level))
        assert _copies(item) == {} and item["tlp"] == "white", "never raised on an unknown level (B15)"
        assert sync.stats["otx_pulse_tlp_unknown"] == 1

    def test_an_attribute_written_before_pulse_tlp_keeps_its_tlp_and_loses_its_copies(self, writer):
        attr = _attribute(writer, "white")
        meta = json.loads(attr["comment"][len("OTX_META:") :])
        meta["pulse_tlp"] = ""
        attr["comment"] = "OTX_META:" + json.dumps(meta)
        sync, item = _parse(attr)
        assert _copies(item) == {} and item["tlp"] == "white"
        assert sync.stats["otx_pulse_tlp_unknown"] == 1 and sync.stats["pulse_copies_dropped_at_sync"] == 1

    def test_a_restricted_tag_on_a_white_pulse_drops_the_copies(self, writer):
        attr = _attribute(writer, "white", tlp="amber")
        assert [t["name"] for t in attr["Tag"] if t["name"].startswith("tlp:")] == ["tlp:amber"]
        _sync, item = _parse(attr)
        assert _copies(item) == {} and item["tlp"] == "amber"

    def test_the_most_restrictive_tag_decides_not_the_first(self, writer):
        _sync, item = _parse(_with_tags(_attribute(writer, "white"), "white", "red"))
        assert _copies(item) == {}, "a later tlp:red tag withholds the copies"

    def test_a_stricter_known_pulse_level_raises_the_tlp(self, writer):
        _sync, item = _parse(_with_tags(_attribute(writer, "amber"), "white"))
        assert item["tlp"] == "amber" and _copies(item) == {}
        _sync, item = _parse(_with_tags(_attribute(writer, "green"), "white"))
        assert item["tlp"] == "green" and _copies(item) == COPIES
        _sync, item = _parse(_with_tags(_attribute(writer, "white"), "red"))
        assert item["tlp"] == "red", "never lowered"

    def test_one_warning_per_event(self, writer, caplog):
        sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
        event = dict(
            EVENT,
            Attribute=[
                _attribute(writer, "amber"),
                _attribute(writer, "red", value="198.51.100.10"),
                _attribute(writer, "", value="198.51.100.11"),
            ],
        )
        sync.fetch_event_details = lambda _event_id: copy.deepcopy(event)
        sync.sync_to_neo4j = lambda items: (len(items), 0, [])
        sync._write_cross_item_relationships = lambda rels: 0
        sync._create_relationships = lambda rels, source: 0
        sync._count_relationship_writes = lambda written: None
        with caplog.at_level(logging.WARNING):
            sync._process_single_event("122", EVENT["info"], 3)
        dropped = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[TLP-COPIES-DROPPED]")]
        unknown = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[OTX-PULSE-TLP-UNKNOWN]")]
        assert len(dropped) == 1 and dropped[0].startswith("[TLP-COPIES-DROPPED] event 122: 3 OTX indicator(s)")
        assert len(unknown) == 1 and unknown[0].startswith("[OTX-PULSE-TLP-UNKNOWN] event 122: 1 OTX indicator(s)")
        assert "Some pulse" not in caplog.text and "ind desc" not in caplog.text
        assert sync._otx_gate_notes == {}, "flushed with the event"


class TestNode:
    def test_a_white_then_an_amber_attribute_keep_the_white_countries(self, writer, monkeypatch):
        """The amber item carries no ``targeted_countries`` at all, so the batch's ``coalesce`` keeps what the white
        pulse wrote (an empty list would wipe it)."""
        _s, white = _parse(_attribute(writer, "white"))
        _s, amber = _parse(_attribute(writer, "amber"))
        captured: List[Dict[str, Any]] = []

        def execute(driver, query, *, label, source_id, batch_len, query_kwargs, **_kw):
            captured.append({"query": query, "batch": copy.deepcopy(query_kwargs["batch"])})
            return True, batch_len

        monkeypatch.setattr(neo4j_client, "_execute_batch_with_retry", execute)
        client = neo4j_client.Neo4jClient(uri="bolt://unused:7687", user="neo4j", password="x")
        client.driver = MagicMock()
        client.merge_indicators_batch([white, amber], source_id="alienvault_otx")

        rows = [row for batch in captured for row in batch["batch"]]
        assert [row.get("targeted_countries") for row in rows] == [["Germany"], None]
        assert "targeted_countries" not in rows[1]
        assert "n.targeted_countries = coalesce(item.targeted_countries, n.targeted_countries)" in captured[0]["query"]
