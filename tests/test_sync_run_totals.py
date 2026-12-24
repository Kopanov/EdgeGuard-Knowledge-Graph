"""What a run of the MISP→Neo4j sync logs at its end: the parsed items over both event paths (a small event and a paged
one), and the sector-label count once, by ``apply_sector_labels``, under what it counts; and that an item that was not
written fails the run on both paths.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import neo4j_client as nc  # noqa: E402
import run_misp_to_neo4j  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

# --------------------------------------------------------------------------- the run summary


def _runner(monkeypatch, write) -> MISPToNeo4jSync:
    """A sync over a small event (2 attributes) and a paged one (5 attributes, pages of 3); *write* stands in for
    ``sync_to_neo4j``."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    monkeypatch.delenv("EDGEGUARD_MISP_PAGED_FETCH_ABOVE", raising=False)
    monkeypatch.delenv("EDGEGUARD_MAX_EVENT_ATTRIBUTES", raising=False)
    monkeypatch.setattr(run_misp_to_neo4j.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(run_misp_to_neo4j, "record_collection_success", lambda *_a, **_k: None)
    monkeypatch.setattr(run_misp_to_neo4j, "record_collection_failure", lambda *_a, **_k: None)
    monkeypatch.setattr(MISPToNeo4jSync, "_ATTR_PAGE_SIZE", 3)
    run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False
    index = [
        {"id": "53", "info": "EdgeGuard-cisa_kev-2026-11-01", "attribute_count": "2"},
        {"id": "63", "info": "EdgeGuard-nvd-2026-11-01-part8", "attribute_count": "5"},
    ]
    attributes = {"53": 2, "63": 5}
    sync = MISPToNeo4jSync(neo4j_client=MagicMock())
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: [dict(e) for e in index])
    monkeypatch.setattr(
        sync,
        "fetch_event_details",
        lambda event_id: {
            "id": event_id,
            "info": "x",
            "Attribute": [{"value": f"CVE-2026-{k:05d}"} for k in range(attributes[event_id])],
        },
    )
    monkeypatch.setattr(sync, "parse_attribute", lambda attr, event: {"type": "vulnerability", "cve_id": attr["value"]})
    monkeypatch.setattr(sync, "sync_to_neo4j", write)
    return sync


def test_the_run_reports_its_parsed_items_and_the_sector_labels_once(monkeypatch, caplog):
    sync = _runner(monkeypatch, lambda items: (len(items), 0))
    try:
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            assert sync.run(incremental=False) is True
    finally:
        run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False
    messages = [r.getMessage() for r in caplog.records if r.name == "run_misp_to_neo4j"]
    assert "Sync totals: 7 parsed items across events" in messages
    assert not [m for m in messages if "sector labels" in m.lower()], "the client logs the count, once"
    sync.neo4j.apply_sector_labels.assert_called_once_with()


@pytest.mark.parametrize("failing", [1, 2, 3], ids=["the small event", "the first page", "the last page"])
def test_an_item_that_was_not_written_fails_the_run(monkeypatch, failing):
    calls = []

    def write(items):
        calls.append(len(items))
        return (len(items) - 1, 1) if len(calls) == failing else (len(items), 0)

    sync = _runner(monkeypatch, write)
    try:
        assert sync.run(incremental=False) is False
    finally:
        run_misp_to_neo4j.INDEX_FETCH_STATE["truncated"] = False
    assert calls == [2, 3, 2]


def test_apply_sector_labels_logs_what_it_counts(caplog):
    session = MagicMock()
    session.__enter__ = lambda s: s
    session.__exit__ = lambda *a: False
    session.run.return_value.single.return_value = {"labeled": 3}
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = MagicMock()
    client.driver.session.return_value = session
    with caplog.at_level(logging.INFO, logger="neo4j_client"):
        total = client.apply_sector_labels()
    lines = [r.getMessage() for r in caplog.records if "ector labels" in r.getMessage()]
    assert lines == [
        f"Sector labels applied to {total} nodes with a sector zone (labels they already carried included)"
    ]
