"""The items of one event are never linked by belonging to one event or one pulse.

2026-10 (fresh-baseline PR): the sync paired the items of one OTX pulse, never the items of one MISP event. 2026-12-23:
it pairs nothing. An attribute gives facts and a record on its own node's edge, and the link compiler writes the links
from those and from the report links; ``MISPToNeo4jSync`` has no builder that sees two items at once.
"""

from __future__ import annotations

import os
import sys
from unittest.mock import MagicMock

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from run_misp_to_neo4j import MISPToNeo4jSync, _dedupe_parsed_items  # noqa: E402

PULSES = {"A": "6ac84a155bb626a3710179b9", "B": "6ac84a155bb626a3710179ba"}
EVENT = {"id": "55", "info": "EdgeGuard-alienvault_otx-2026-10-18", "date": "2026-10-18", "Tag": []}


def _attribute(n: int, attr_type: str, value: str, pulse: str) -> dict:
    block = "OTX_META" if attr_type == "ip-dst" else "MITRE_USES_TECHNIQUES"
    key = "pulse_id" if attr_type == "ip-dst" else "pid"
    return {
        "type": attr_type,
        "value": value,
        "uuid": f"00000000-0000-4000-8000-{n:012d}",
        "comment": f'{block}:{{"{key}": "{PULSES[pulse]}"}}',
        "Tag": [{"name": "source:AlienVault-OTX"}, {"name": "tlp:white"}],
    }


@pytest.mark.parametrize("path, page", [("_process_event_attributes", 5000), ("_process_large_event_paged", 2)])
def test_the_items_of_one_event_give_no_link_row(monkeypatch, path, page):
    """Two pulses, each with an indicator, a malware and an actor, in one event, by both paths: six items, no row."""
    attributes = [
        _attribute(n, attr_type, value + pulse.lower(), pulse)
        for n, (pulse, attr_type, value) in enumerate(
            (p, t, v)
            for p in PULSES
            for t, v in (("ip-dst", ""), ("malware-type", "family"), ("threat-actor", "group"))
        )
    ]
    for n, attribute in enumerate(a for a in attributes if a["type"] == "ip-dst"):
        attribute["value"] = f"203.0.113.{n + 1}"
    syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
    monkeypatch.setattr(syncer, "_ATTR_PAGE_SIZE", page)
    items: list = []
    monkeypatch.setattr(syncer, "sync_to_neo4j", lambda batch: items.extend(batch) or (len(batch), 0, 0))
    rows: list = []
    monkeypatch.setattr(syncer, "_create_relationships", lambda rels, source: rows.extend(rels) or len(rels))
    assert getattr(syncer, path)("55", EVENT, attributes) == (6, 0, 0)
    assert rows == []
    assert sorted(i["pulse_id"] for i in items) == sorted(3 * list(PULSES.values()))
    assert [i["facts"] for i in items] == [[]] * 6, "no item states a link to another"


def test_dedupe_parsed_items_keeps_one_row_per_key():
    dup_indicators = [
        {"indicator_type": "ipv4", "value": "10.0.0.1", "tag": "misp", "pulse_id": "pulse-A"},
        {"indicator_type": "ipv4", "value": "10.0.0.1", "tag": "misp", "pulse_id": "pulse-A"},
    ]
    assert len(_dedupe_parsed_items(dup_indicators)) == 1
