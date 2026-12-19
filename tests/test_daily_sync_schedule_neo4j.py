"""The daily MISP -> Neo4j sync on a real Neo4j, through the DAG's own guard and window (2026-11-28).

``edgeguard_neo4j_sync`` runs daily at 03:00 UTC and ``check_sync_needed`` skips a run only when the last sync started
at or after the latest 02:00 UTC. Each test runs the DAG callables (``should_run_neo4j_sync``, ``run_neo4j_sync``) with
the real ``MISPToNeo4jSync.run()``: the real MISP listing (``/events/index``, the client-side window filter on the
rows' ``timestamp``, as MISP 2.5.45 ignores the query-string one) and the real per-attribute window filter over the
MISP stand-in of the report sync tests (``tests/report_sync_doubles.ReportMisp``, event rows in the shape of the
hosted MISP's ``/events/index`` of 2026-11-01), and the real writes through ``Neo4jClient``:

- a sequence of days: a forced sync late in the evening does not hold back the next 03:00 UTC run (the 24 h guard of the
  72 h schedule skipped it, on the test instance on 11 Nov 2026), and a record written after a forced sync that started
  after 02:00 UTC reaches the graph with the next day's run (no record is lost by a skip);
- a state file stamped in the future (a clock that moved back): the window would start in the future, MISP lists no
  event and ``EDGEGUARD_SYNC_MIN_EVENTS`` fails every attempt; the run reads the fixed window instead and syncs.

The guard's clock and the sync's start stamp are pinned through the DAG's ``_utcnow``, so nothing depends on the hour
the suite runs at. Same guards as ``tests/test_actor_alias_merge_neo4j.py``: runs only with ``EDGEGUARD_IT_NEO4J_URI``,
refuses a database that holds a node this suite did not write, and gives every node a run creates the label
``EdgeGuardIT``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import logging
import os
import sys
import types
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", REPO / "dags", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from stub_cleanup import clear_graphql_api_magicmock_stubs, dag_module_import  # noqa: E402

# tests/test_graphql_api.py replaces neo4j_client (and neo4j, pymisp) with MagicMocks when it is collected first.
if any(isinstance(m, MagicMock) for k, m in list(sys.modules.items()) if k == "neo4j_client" or k.startswith("neo4j")):
    clear_graphql_api_magicmock_stubs()

from report_sync_doubles import MISP_URL, ReportMisp, Response  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import neo4j_client  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

INDEX_ROW = json.loads((TESTS / "fixtures" / "misp_events_index_2026_11_01.json").read_text(encoding="utf-8"))[0]
DAY = datetime(2026, 11, 20, tzinfo=timezone.utc)


def _at(day: int, hour: int, minute: int = 0) -> datetime:
    return DAY + timedelta(days=day, hours=hour, minutes=minute)


class _IndexedMisp(ReportMisp):
    """``ReportMisp`` that also answers the event listing ``GET /events/index``: every event it holds, with the
    newest attribute time as the row's ``timestamp`` (the query-string ``timestamp`` is ignored, as MISP 2.5.45
    does), so the sync's own filter narrows the window. The listings asked for are kept in ``listed``."""

    def __init__(self):
        super().__init__({})
        self.listed: List[Optional[int]] = []

    def add(self, event_id: str, value: str, written: datetime) -> None:
        attribute = {
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, value).int % 10**9),
            "event_id": event_id,
            "type": "ip-dst",
            "category": "Network activity",
            "to_ids": True,
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, value)),
            "timestamp": str(int(written.timestamp())),
            "comment": "",
            "value": value,
            "Tag": [{"name": "source:Feodo-Tracker"}, {"name": "tlp:white"}, {"name": "zone:Global"}],
        }
        self.events[event_id] = {
            "id": event_id,
            "info": f"EdgeGuard-feodo_tracker-{written.date().isoformat()}-{event_id}",
            "date": written.date().isoformat(),
            "timestamp": attribute["timestamp"],
            "Orgc": copy.deepcopy(INDEX_ROW["Orgc"]),
            "Tag": [{"name": "EdgeGuard"}],
            "Attribute": [attribute],
            "EventReport": [],
        }

    def get(self, url: str, params: Any = None, **kw: Any) -> Response:
        if self._path(url) != "/events/index":
            return super().get(url, params=params, **kw)
        self.calls.append(("GET", "/events/index", params))
        if (params or {}).get("page", 1) != 1:
            return Response(200, [])
        self.listed.append((params or {}).get("timestamp"))
        rows = []
        for event_id, event in sorted(self.events.items(), key=lambda kv: int(kv[0])):
            row = copy.deepcopy(INDEX_ROW)
            template = row["EventTag"][0]
            row.update(
                id=event_id,
                info=event["info"],
                date=event["date"],
                timestamp=event["timestamp"],
                attribute_count=str(len(event["Attribute"])),
            )
            row["EventTag"] = [dict(copy.deepcopy(template), event_id=event_id)]
            rows.append(row)
        return Response(200, rows)


def _windowed(misp: "_IndexedMisp") -> List[int]:
    """The windowed listings asked for, in order. Since 2026-12-19 (S1b, build spec S1-4.7) every incremental run
    also lists every event without a window, after its windowed listing, to re-read the curated package events."""
    return [x for x in misp.listed if x is not None]


class _StubVariable:
    @staticmethod
    def get(key, default=None):
        return default

    @staticmethod
    def set(key, value):
        return None


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location("_dag_module_daily_sync_it", REPO / "dags" / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


@pytest.fixture
def world(raw_driver, dag_module, monkeypatch, tmp_path):
    """A clean suite graph with the Source nodes, the MISP stand-in, the DAG wired to them and a pinned clock."""
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_FETCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_RETRY_COOLDOWN_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_DESTRUCTIVE_OPS_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
    for name in ("EDGEGUARD_SYNC_MIN_EVENTS", "EDGEGUARD_SYNC_WINDOW_OVERLAP_HOURS", "EDGEGUARD_SYNC_INTERVAL_DAYS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    rm.INDEX_FETCH_STATE["truncated"] = False
    with raw_driver.session() as session:
        session.run(f"MATCH (n:{LABEL}) DETACH DELETE n").consume()
        session.run(
            f"UNWIND $ids AS sid CREATE (:Source:{LABEL} {{source_id: sid}})", ids=sorted(neo4j_client.SOURCES)
        ).consume()

    misp = _IndexedMisp()
    clock = SimpleNamespace(now=_at(0, 3))
    clients: List[neo4j_client.Neo4jClient] = []

    class _DagSync(rm.MISPToNeo4jSync):
        """What ``run_neo4j_sync`` builds (``MISPToNeo4jSync()``), on the suite's Neo4j and the MISP stand-in."""

        def __init__(self):
            client = neo4j_client.Neo4jClient(
                URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
            )
            assert client.connect()
            clients.append(client)
            super().__init__(neo4j_client=client)
            self.misp_url = MISP_URL
            self.session = misp

        def check_services_available(self):
            return True, "ok"

        def connect(self):
            return True

    shim = types.ModuleType("run_misp_to_neo4j")
    shim.MISPToNeo4jSync = _DagSync  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", shim)
    monkeypatch.setattr(dag_module, "_utcnow", lambda: clock.now)
    monkeypatch.setattr(dag_module, "Variable", _StubVariable)
    monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
    monkeypatch.setattr(dag_module, "_record_successful_sync_metrics", lambda *a, **k: None)
    monkeypatch.setattr(dag_module, "record_dag_run", lambda *a, **k: None)
    monkeypatch.setattr(dag_module, "METRICS_SERVER_AVAILABLE", False)
    yield SimpleNamespace(misp=misp, clock=clock, sync_class=_DagSync, state=tmp_path / "state")
    for client in clients:
        client.close()
    _label_everything(raw_driver)
    rm.INDEX_FETCH_STATE["truncated"] = False


def _label_everything(driver) -> None:
    """The database held only this suite's nodes when the module started (``open_test_database``): every node a run
    created gets the suite's label, so the cleanup removes it."""
    with driver.session() as session:
        session.run(f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}").consume()


def _stamp(world, started: datetime) -> None:
    world.state.mkdir(mode=0o700, exist_ok=True)
    (world.state / "edgeguard_last_neo4j_sync.json").write_text(
        json.dumps({"last_sync": started.isoformat(), "report_nodes": 3})
    )


def _stamped(world) -> datetime:
    return datetime.fromisoformat(json.loads((world.state / "edgeguard_last_neo4j_sync.json").read_text())["last_sync"])


def _in_graph(driver, value: str) -> bool:
    with driver.session() as session:
        row = session.run(
            "MATCH (i:Indicator {value: $v})-[:SOURCED_FROM]->(:Source {source_id: 'feodo_tracker'}) "
            "RETURN count(i) AS n",
            v=value,
        ).single()
    return row["n"] == 1


def _run(dag_module, world, driver, now: datetime, **context) -> bool:
    """One DAG run at ``now``: ``check_sync_needed``, then ``run_neo4j_sync`` when it lets the run through."""
    world.clock.now = now
    if not dag_module.should_run_neo4j_sync(**context):
        return False
    try:
        result = dag_module.run_neo4j_sync(**context)
    finally:
        _label_everything(driver)
    assert isinstance(result, dict) and result.get("synced") is True, result
    return True


def _forced() -> dict:
    return {"dag_run": SimpleNamespace(conf={"force_sync": True})}


def test_daily_runs_after_forced_syncs_lose_no_record(world, dag_module, raw_driver, caplog):
    misp = world.misp
    _stamp(world, _at(-2, 3, 1))  # the regular sync two days before
    misp.add("201", "203.0.113.1", _at(-1, 20))

    # A forced sync at 23:57 UTC the evening before.
    assert _run(dag_module, world, raw_driver, _at(-1, 23, 57), **_forced())
    assert _in_graph(raw_driver, "203.0.113.1") and _stamped(world) == _at(-1, 23, 57)

    # NVD writes at 01:00 UTC, the daily collection at 02:03 UTC. The 03:00 UTC run syncs both: the 24 h guard of the
    # 72 h schedule skipped it (3 h after the forced sync) and they waited a day.
    misp.add("202", "203.0.113.2", _at(0, 1))
    misp.add("203", "203.0.113.3", _at(0, 2, 3))
    assert _run(dag_module, world, raw_driver, _at(0, 3))
    assert _in_graph(raw_driver, "203.0.113.2") and _in_graph(raw_driver, "203.0.113.3")
    assert misp.listed[-1] is None, "every incremental run re-reads the curated package events, unwindowed (S1b)"
    assert _windowed(misp)[-1] == int((_at(-1, 23, 57) - timedelta(hours=1)).timestamp()), "the window of the last sync"

    # A forced sync at 02:10 UTC the next day, while the daily collection still writes (02:20 UTC).
    assert _run(dag_module, world, raw_driver, _at(1, 2, 10), **_forced())
    misp.add("204", "203.0.113.4", _at(1, 2, 20))
    with caplog.at_level(logging.INFO):
        assert not _run(dag_module, world, raw_driver, _at(1, 3)), "the 03:00 UTC run of that day skips"
    assert any(
        "records written after it started are read by the next 03:00 UTC run" in r.getMessage() for r in caplog.records
    )
    assert not _in_graph(raw_driver, "203.0.113.4")

    # The next day's run reads from an hour before the forced sync's start: the record of 02:20 UTC reaches the graph.
    caplog.clear()
    with caplog.at_level(logging.INFO):
        assert _run(dag_module, world, raw_driver, _at(2, 3))
    assert _in_graph(raw_driver, "203.0.113.4")
    since = _at(1, 2, 10) - timedelta(hours=1)
    assert any(
        r.getMessage().startswith(f"Incremental window derived from state file: since {since.isoformat()}")
        for r in caplog.records
    ), [r.getMessage() for r in caplog.records if "window" in r.getMessage()]
    assert _stamped(world) == _at(2, 3)


def test_a_state_file_stamped_in_the_future_syncs_the_fixed_window(world, dag_module, raw_driver, caplog):
    """The wall clock moved back two hours: ``last_sync`` lies after now. Read as it was, the window starts after now,
    MISP lists no event, and EDGEGUARD_SYNC_MIN_EVENTS fails the attempt (and every attempt until the clock catches
    up). The guard syncs and the run reads the fixed window of EDGEGUARD_SYNC_INTERVAL_DAYS plus one day."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    world.clock.now = now
    misp = world.misp
    misp.add("301", "203.0.113.31", now - timedelta(days=1))
    future = now + timedelta(hours=2)
    _stamp(world, future)

    # The failure the stamp caused: the real sync with the window the stamp gives.
    sync = world.sync_class()
    try:
        assert sync.run(incremental=True, since=future - timedelta(hours=1)) is False
    finally:
        _label_everything(raw_driver)
    assert "EDGEGUARD_SYNC_MIN_EVENTS" in (sync._last_sync_failure_reason or ""), sync._last_sync_failure_reason
    assert not _in_graph(raw_driver, "203.0.113.31")

    with caplog.at_level(logging.WARNING):
        assert _run(dag_module, world, raw_driver, now)
    assert _in_graph(raw_driver, "203.0.113.31"), "the fixed window lists the event of yesterday"
    fixed_start = int((now - timedelta(days=4)).timestamp())
    assert misp.listed[-1] is None, misp.listed  # the curated re-read's listing (S1b) follows the windowed one
    assert fixed_start <= _windowed(misp)[-1] <= fixed_start + 60, misp.listed
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("treated as unreadable" in m and "is later than now" in m for m in messages), messages
    assert any("falling back to the fixed EDGEGUARD_SYNC_INTERVAL_DAYS window" in m for m in messages), messages
    assert _stamped(world) == now, "the run stamps its own start, so the next run reads from it"
