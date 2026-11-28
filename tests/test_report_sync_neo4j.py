"""The report phase of the sync on a real Neo4j (2026-11-28; build spec PR4-4, PR4-5, PR4-7, PR4-8).

``MISPToNeo4jSync.run()`` reads the test MISP's answers of 2026-11-27 (``tests/report_sync_doubles``: the views of
events 201 and 302) and writes, reads and deletes report nodes through the real ``Neo4jClient``: a full sync writes
every record; an incremental sync over the same answers compares the states Neo4j stored (the report timestamp,
digest, TLPs, event ids and rule version, as the driver returns them) and writes none; a row soft-deleted in MISP
deletes its node with its relationships; restored, it is written again.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``, writes only nodes
labelled ``EdgeGuardIT`` (the report nodes get the label after each run), refuses a database holding any other node.
The item writes of the run are stand-ins; only the report nodes reach Neo4j.
"""

from __future__ import annotations

import copy
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
for _p in (TESTS.parent / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j, pymisp) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportMisp, index_row, view_event  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402

pytestmark = [
    pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)"),
    pytest.mark.report_fetch,
]

ROWS = [index_row(201), index_row(302)]
SINCE = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture
def database(raw_driver, monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        for source_id in rr.REPORT_SOURCES:
            session.run(
                f"CREATE (:Source:{LABEL} {{source_id: $source_id, uuid: $uuid}})",
                source_id=source_id,
                uuid=compute_node_uuid("Source", {"source_id": source_id}),
            ).consume()
    yield tmp_path / "audit.jsonl"
    _label_report_nodes(raw_driver)


def _label_report_nodes(raw_driver):
    with raw_driver.session() as session:
        session.run(
            f"MATCH (n) WHERE (n:ThreatReport OR n:VulnerabilityAdvisory) AND NOT n:{LABEL} SET n:{LABEL}"
        ).consume()


def _run(raw_driver, events, monkeypatch, **run_args) -> rm.MISPToNeo4jSync:
    client = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert client.connect()
    sync = rm.MISPToNeo4jSync(neo4j_client=client)
    sync.misp_url = MISP_URL
    sync.session = ReportMisp(events)
    monkeypatch.setattr(sync, "check_services_available", lambda: (True, "ok"))
    monkeypatch.setattr(sync, "connect", lambda: True)
    monkeypatch.setattr(sync, "fetch_edgeguard_events", lambda since=None, sector=None: copy.deepcopy(ROWS))
    monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: (len(items), 0, []))
    monkeypatch.setattr(sync, "_create_relationships", lambda rels, source: 0)
    monkeypatch.setattr(sync, "_write_cross_item_relationships", lambda rels: 0)
    monkeypatch.setattr(sync, "_count_relationship_writes", lambda written: None)
    try:
        assert sync.run(**run_args) is True, sync._last_sync_failure_reason
    finally:
        _label_report_nodes(raw_driver)
    return sync


def _events():
    return {"201": view_event(201), "302": view_event(302)}


def _nodes(raw_driver):
    with raw_driver.session() as session:
        rows = session.run(
            "MATCH (n) WHERE n:ThreatReport OR n:VulnerabilityAdvisory "
            "OPTIONAL MATCH (n)-[r:SOURCED_FROM]->(s:Source) "
            "RETURN n.record_ref AS ref, n.misp_event_ids AS events, n.tlp AS tlp, count(r) AS edges, "
            "collect(s.source_id) AS sources"
        ).data()
    return {row["ref"]: row for row in rows}


def _written(sync, outcome="written"):
    return sum(counts[outcome] for counts in sync.stats["report_records"].values())


def test_full_incremental_delete_and_restore(raw_driver, database, monkeypatch):
    sync = _run(raw_driver, _events(), monkeypatch, incremental=False)
    assert _written(sync) == 7 and sync.stats["report_errors"] == 0
    nodes = _nodes(raw_driver)
    assert len(nodes) == 7
    assert all(n["edges"] == 1 and n["tlp"] == "white" for n in nodes.values())
    assert {n["sources"][0] for n in nodes.values()} == {"alienvault_otx", "cisa_ics"}

    sync = _run(raw_driver, _events(), monkeypatch, incremental=True, since=SINCE)
    assert _written(sync) == 0 and _written(sync, "unchanged") == 7, "the stored states compare equal"

    events = _events()
    deleted_row = events["201"]["EventReport"][0]
    deleted_row["deleted"] = True
    ref = rr.record_from_content(deleted_row["content"])["record_ref"]
    sync = _run(raw_driver, events, monkeypatch, incremental=True, since=SINCE)
    assert ref not in _nodes(raw_driver) and len(_nodes(raw_driver)) == 6
    assert sync.stats["report_nodes_deleted"]["cisa_ics"]["row_deleted"] == 1
    audit = database.read_text(encoding="utf-8")
    assert '"operation": "report_node_delete"' in audit and '"affected": 1' in audit

    sync = _run(raw_driver, _events(), monkeypatch, incremental=True, since=SINCE)
    assert ref in _nodes(raw_driver) and _written(sync) == 1 and _written(sync, "unchanged") == 6


def test_a_record_listed_twice_counts_its_node_once(raw_driver, database, monkeypatch):
    """The baseline postcheck (INV-7) compares written + unchanged with the nodes Neo4j holds. A record whose row
    event 201 lists twice (an older copy first) is one node: a full sync counts it written once and the other row
    ``duplicate``; an incremental sync over the stored states counts it unchanged once. Every row has one outcome."""
    events = _events()
    rows = events["201"]["EventReport"]
    rows.insert(0, dict(copy.deepcopy(rows[0]), timestamp="1"))

    for run_args in ({"incremental": False}, {"incremental": True, "since": SINCE}):
        sync = _run(raw_driver, copy.deepcopy(events), monkeypatch, **run_args)
        nodes = _nodes(raw_driver)
        assert len(nodes) == 7 and sync.stats["report_errors"] == 0
        assert _written(sync) + _written(sync, "unchanged") == len(nodes), run_args
        assert _written(sync, "duplicate") == 1
        assert (
            _written(sync, "listed")
            == 8
            == sum(v for counts in sync.stats["report_records"].values() for k, v in counts.items() if k != "listed")
        )
    assert _written(sync) == 0, "the incremental run found every stored state equal"
