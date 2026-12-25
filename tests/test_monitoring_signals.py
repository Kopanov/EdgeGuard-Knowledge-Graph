"""Monitoring signals that reported the wrong state (2026-10, confirmed on main 6590719).

* Node gauges: ``edgeguard_neo4j_nodes`` was set to 0 after every sync (the sync task read
  attributes ``MISPToNeo4jSync`` does not have); the counts are now read from the graph.
* DAG run state: the start gauge was refreshed on every task success and never cleared, so
  ``EdgeGuardDAGRunStuck`` fired after every run. It now marks the run in progress only, from the
  Airflow listener plugin ``plugins/edgeguard_dag_run_state.py`` (scheduler and API server hooks).
* Alert thresholds that fired on a normal schedule: the per-DAG last-success limit, the 304 and
  skipped collector runs, the MISP to Neo4j sync staleness at month ends.
* Collection counter: every collector run added its count twice to
  ``edgeguard_indicators_collected_total`` (and its duration twice to the MISP push histogram).

The DAG callables run for real; only Neo4j, MISP and the Airflow Variable store are replaced.
The multi-process tests record in child processes against a temporary metrics directory, the way
the Airflow task processes, the scheduler, the API server and the ``metrics`` service of the
compose deployment do; the listener tests load the plugin through Airflow's own plugin manager.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import logging
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from itertools import pairwise
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml
from croniter import croniter
from prometheus_client import REGISTRY, generate_latest
from prometheus_client.parser import text_string_to_metric_families

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
_DAGS = _ROOT / "dags"
sys.path.insert(0, str(_SRC))

import metrics_exporter  # noqa: E402
import metrics_server  # noqa: E402
import neo4j_client  # noqa: E402
from collectors.collector_utils import make_skipped_optional_source, make_status  # noqa: E402

_RULES = yaml.safe_load((_ROOT / "prometheus" / "alerts.yml").read_text())
_DAG_IDS = {
    "edgeguard_pipeline",
    "edgeguard_medium_freq",
    "edgeguard_low_freq",
    "edgeguard_daily",
    "edgeguard_neo4j_sync",
    "edgeguard_baseline",
}


def _rule(name: str, key: str = "alert") -> dict:
    found = [r for g in _RULES["groups"] for r in g["rules"] if r.get(key) == name]
    assert len(found) == 1, (name, len(found))
    return found[0]


def _norm(expr: str) -> str:
    return " ".join(expr.split())


def _label_map(record: str, label: str) -> dict:
    expr = _rule(record, key="record")["expr"]
    pairs = re.findall(r'label_replace\(vector\((\d+)\), "%s", "([a-z0-9_]+)", "", ""\)' % label, expr)
    assert len(pairs) == expr.count("label_replace("), "every branch of the map must parse"
    return {value: int(seconds) for seconds, value in pairs}


def _sample(name: str, labels: dict | None = None):
    return REGISTRY.get_sample_value(name, labels or {})


class _StubVariable:
    """Airflow Variable stand-in: get() returns the caller's default."""

    @staticmethod
    def get(key, default=None):
        return default

    @staticmethod
    def set(key, value):
        return None


@pytest.fixture(scope="module")
def dag_module():
    """The DAG file loaded as an isolated module (Airflow is a declared dependency)."""
    spec = importlib.util.spec_from_file_location("_dag_module_monitoring_signals", _DAGS / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def dags(dag_module):
    from airflow import DAG

    found = {d.dag_id: d for d in vars(dag_module).values() if isinstance(d, DAG)}
    assert set(found) == _DAG_IDS
    return found


@pytest.fixture()
def compose_metrics(dag_module, monkeypatch, tmp_path):
    """The compose configuration in this process: metrics enabled, metrics_server's collectors bound
    in the DAG module (as its import does when the multi-process directory is set), no in-task HTTP
    server, no baseline lock."""
    monkeypatch.setattr(dag_module, "ENABLE_PROMETHEUS_METRICS", True)
    monkeypatch.setattr(dag_module, "PROMETHEUS_AVAILABLE", True)
    for name in (
        "DAG_LAST_SUCCESS",
        "NEO4J_NODES",
        "INDICATORS_COLLECTED",
        "MISP_PUSH_DURATION",
        "NEO4J_SYNC_DURATION",
    ):
        monkeypatch.setattr(dag_module, name, getattr(metrics_server, name), raising=False)
    monkeypatch.setattr(dag_module, "ensure_metrics_server", lambda: None)
    monkeypatch.setattr(dag_module, "Variable", _StubVariable)
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
    monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("EDGEGUARD_COLLECT_SOURCES", raising=False)
    assert dag_module.METRICS_SERVER_AVAILABLE
    return metrics_server


# ---------------------------------------------------------------------------
# Node gauges
# ---------------------------------------------------------------------------


class _FakeSession:
    def __init__(self, rows, queries):
        self._rows, self._queries = rows, queries

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, parameters=None, **kwargs):
        self._queries.append((query, kwargs))
        return iter(self._rows(query) if callable(self._rows) else self._rows)


class _FakeDriver:
    def __init__(self, rows):
        self.rows, self.sessions, self.queries = rows, [], []

    def session(self, **kwargs):
        self.sessions.append(kwargs)
        return _FakeSession(self.rows, self.queries)

    def close(self):
        self.closed = True


def _client_with_rows(rows):
    """A client whose driver is the production timeout proxy around a recording fake driver."""
    client = neo4j_client.Neo4jClient(uri="bolt://unused:7687", user="neo4j", password="x")
    fake = _FakeDriver(rows)
    client.driver = neo4j_client._TimeoutDriver(fake)
    return client, fake


_COUNT_THEN_NAME = re.compile(r"^MATCH \(n:(\w+)\) WITH count\(n\) AS c RETURN '(\w+)' AS label, c AS count$")
_NAME_IN_AGGREGATION = re.compile(r"^MATCH \(n:(\w+)\) RETURN '(\w+)' AS label, count\(n\) AS count$")


def _cypher_count_rows(store: dict):
    """Rows Cypher returns for a ``UNION ALL`` of per-label count branches, from ``store`` (label -> nodes).

    An aggregation without a grouping key yields one row even on empty input; one whose RETURN also
    projects a literal (``RETURN 'Alert' AS label, count(n)``) groups by it and yields no row when
    no node matches. Any other branch shape fails the test.
    """

    def rows(statement) -> list:
        out = []
        for branch in (b.strip() for b in statement.text.split("UNION ALL")):
            if m := _COUNT_THEN_NAME.match(branch):
                out.append({"label": m.group(2), "count": store.get(m.group(1), 0)})
            elif m := _NAME_IN_AGGREGATION.match(branch):
                if store.get(m.group(1), 0):
                    out.append({"label": m.group(2), "count": store[m.group(1)]})
            else:
                raise AssertionError(f"unexpected count branch: {branch!r}")
        return out

    return rows


class TestNodeCountQuery:
    def test_one_read_only_query_counts_every_label_edgeguard_writes(self):
        labels = neo4j_client.NODE_COUNT_LABELS
        client, fake = _client_with_rows([{"label": label, "count": 10 * i} for i, label in enumerate(labels)])

        counts = client.count_nodes_by_label()

        assert counts == {label: 10 * i for i, label in enumerate(labels)}
        assert fake.sessions == [{"default_access_mode": neo4j_client.READ_ACCESS}]
        assert len(fake.queries) == 1, "one query for all labels"
        statement, _ = fake.queries[0]
        assert statement.timeout and statement.timeout > 0, "a server-side transaction timeout"
        query = statement.text
        branches = [b.strip() for b in query.split("UNION ALL")]
        assert branches == [
            f"MATCH (n:{label}) WITH count(n) AS c RETURN '{label}' AS label, c AS count" for label in labels
        ]
        assert not re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE|DETACH)\b", query)
        assert {"Indicator", "Vulnerability", "CVE", "Malware", "ThreatActor", "Technique", "Source"} <= set(labels)

    def test_a_label_without_nodes_is_counted_as_zero(self):
        """Alert has no nodes in the compose deployment, Campaign none before the first enrichment.

        With the label as a literal next to count(n) in one RETURN, Cypher returned no row for them,
        the row check raised, and no count was ever recorded.
        """
        store = {label: 100 + i for i, label in enumerate(neo4j_client.NODE_COUNT_LABELS)}
        store.update(Alert=0, Campaign=0)
        client, _ = _client_with_rows(_cypher_count_rows(store))

        assert client.count_nodes_by_label() == store

        # The fake follows Cypher for the former shape too: those labels would have no row.
        former = SimpleNamespace(
            text="\nUNION ALL\n".join(
                f"MATCH (n:{label}) RETURN '{label}' AS label, count(n) AS count" for label in ("Alert", "Indicator")
            )
        )
        assert _cypher_count_rows(store)(former) == [{"label": "Indicator", "count": store["Indicator"]}]

    def test_missing_rows_and_no_connection_raise_instead_of_reporting_zero(self):
        labels = neo4j_client.NODE_COUNT_LABELS
        client, _ = _client_with_rows([{"label": label, "count": 5} for label in labels[1:]])
        with pytest.raises(RuntimeError, match="expected"):
            client.count_nodes_by_label()
        client.driver = None
        with pytest.raises(RuntimeError, match="not connected"):
            client.count_nodes_by_label()


def _install_client(monkeypatch, client_class) -> None:
    """Serve ``client_class`` to the DAG helper's ``from neo4j_client import Neo4jClient``.

    Patched through ``sys.modules``: other test modules re-import ``neo4j_client``, so the module
    object imported at the top of this file is not necessarily the one the import resolves to.
    """
    monkeypatch.setitem(sys.modules, "neo4j_client", SimpleNamespace(Neo4jClient=client_class))


def _fake_client_class(*, counts=None, connect=True, error=None):
    class _Client:
        closed = []

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            return connect

        def count_nodes_by_label(self):
            if error is not None:
                raise error
            return dict(counts or {})

        def close(self):
            type(self).closed.append(True)

    return _Client


def test_a_sync_run_exports_each_of_its_counts_to_its_own_gauge():
    """The alerts on failed report steps, failed level steps, failed retractions and incompletely read events read
    these gauges. A count that is not handed over leaves its alert silent."""
    import run_misp_to_neo4j

    sync = run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=MagicMock())
    source, rejected = "probe_export", {"source": "probe_export", "reason": "rejected/probe"}
    before = _sample("edgeguard_sync_report_records_rejected_total", rejected) or 0
    sync.stats.update(
        report_records={source: {"written": 11}},
        report_nodes_deleted={source: {"row_deleted": 12}},
        report_errors=13,
        report_members_unresolved={source: {"malware": 14}},
        report_records_rejected={source: {"rejected/probe": 15}},
        link_tlp_links_settled={"INDICATES": 16, "ATTRIBUTED_TO:Malware->ThreatActor": 17},
        link_tlp_refs_restricted=18,
        link_tlp_refs_opened=19,
        link_tlp_missing_refs={source: 20},
        link_tlp_unjoined=21,
        link_tlp_errors=22,
        link_rows_report_feed_without_ref=23,
        records_retracted=24,
        records_closed=25,
        records_moved_unconfirmed=26,
        records_retraction_refused=27,
        record_retraction_errors=28,
        events_incomplete=29,
    )

    sync._export_report_metrics()

    expected = [
        ("report_records", {"source": source, "outcome": "written"}, 11),
        ("report_nodes_deleted", {"source": source, "reason": "row_deleted"}, 12),
        ("report_errors", {}, 13),
        ("report_members_unresolved", {"source": source, "kind": "malware"}, 14),
        ("report_records_rejected_total", rejected, before + 15),
        ("link_tlp_links_settled", {"rel_type": "INDICATES", "kind": ""}, 16),
        (
            "link_tlp_links_settled",
            {"rel_type": "ATTRIBUTED_TO", "kind": "ATTRIBUTED_TO:Malware->ThreatActor"},
            17,
        ),
        ("link_tlp_refs", {"outcome": "restricted"}, 18),
        ("link_tlp_refs", {"outcome": "opened"}, 19),
        ("link_tlp_missing_refs", {"source": source}, 20),
        ("link_tlp_unjoined_links", {}, 21),
        ("link_tlp_errors", {}, 22),
        ("link_rows_report_feed_without_ref", {}, 23),
        ("record_entries", {"outcome": "retracted"}, 24),
        ("record_entries", {"outcome": "closed"}, 25),
        ("record_entries", {"outcome": "moved_unconfirmed"}, 26),
        ("record_entries", {"outcome": "refused"}, 27),
        ("record_retraction_errors", {}, 28),
        ("events_incomplete", {}, 29),
    ]
    assert {(n, *labels.values()): _sample(f"edgeguard_sync_{n}", labels) for n, labels, _ in expected} == {
        (n, *labels.values()): value for n, labels, value in expected
    }

    run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=MagicMock())._export_report_metrics()
    alerting = ("report_errors", "link_tlp_errors", "record_retraction_errors", "events_incomplete")
    assert [_sample(f"edgeguard_sync_{n}") for n in alerting] == [0] * 4, "the next run without errors clears them"


class TestNodeGauges:
    def test_counts_are_recorded_per_label_with_the_zone_the_alerts_read(
        self, dag_module, compose_metrics, monkeypatch
    ):
        counts = {"Indicator": 345678, "Vulnerability": 120034, "Source": 14}
        client_class = _fake_client_class(counts=counts)
        _install_client(monkeypatch, client_class)

        assert dag_module.record_neo4j_node_counts() is True

        for label, count in counts.items():
            assert _sample("edgeguard_neo4j_nodes", {"label": label, "zone": "all"}) == count
        assert client_class.closed == [True]

    @pytest.mark.parametrize(
        "client_kwargs",
        [{"error": RuntimeError("count query timed out")}, {"connect": False}],
        ids=["query-fails", "connect-fails"],
    )
    def test_a_failed_count_keeps_the_previous_values(
        self, dag_module, compose_metrics, monkeypatch, caplog, client_kwargs
    ):
        metrics_server.NEO4J_NODES.labels(label="Malware", zone="all").set(4321)
        _install_client(monkeypatch, _fake_client_class(**client_kwargs))

        with caplog.at_level(logging.WARNING):
            assert dag_module.record_neo4j_node_counts() is False

        assert _sample("edgeguard_neo4j_nodes", {"label": "Malware", "zone": "all"}) == 4321
        assert any("node counts not recorded" in r.getMessage() for r in caplog.records)

    def _fake_sync(self, monkeypatch, success=True):
        class _Sync:
            _last_sync_failure_reason = None

            def run(self, incremental=True, since=None):
                return success

        monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", SimpleNamespace(MISPToNeo4jSync=_Sync))

    def test_scheduled_sync_observes_once_and_reads_the_counts(self, dag_module, compose_metrics, monkeypatch):
        """Before: the duration was observed twice, and every label was set to 0 under zone=unknown."""
        self._fake_sync(monkeypatch)
        node_reads = []
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: node_reads.append(1) or True)
        metrics_server.NEO4J_NODES.labels(label="Indicator", zone="unknown").set(55)
        observed = _sample("edgeguard_neo4j_sync_duration_seconds_count") or 0.0
        started = time.time()

        dag_module.run_neo4j_sync()

        assert _sample("edgeguard_neo4j_sync_duration_seconds_count") == observed + 1
        assert _sample("edgeguard_neo4j_sync_last_success_timestamp") >= started
        assert node_reads == [1]
        assert _sample("edgeguard_neo4j_nodes", {"label": "Indicator", "zone": "unknown"}) == 55, "no 0 written"

    def test_a_label_without_nodes_is_recorded_as_zero(self, dag_module, compose_metrics, monkeypatch):
        """End to end through the real client and query: a label without nodes (Alert in the compose
        deployment) is recorded as 0 instead of failing the whole count."""
        store = {label: 50 + i for i, label in enumerate(neo4j_client.NODE_COUNT_LABELS)}
        store["Alert"] = 0
        metrics_server.NEO4J_NODES.labels(label="Alert", zone="all").set(9)

        class _Client(neo4j_client.Neo4jClient):
            def __init__(self, *args, **kwargs):
                super().__init__(uri="bolt://unused:7687", user="neo4j", password="x")
                self.driver = neo4j_client._TimeoutDriver(_FakeDriver(_cypher_count_rows(store)))

            def connect(self):
                return True

        _install_client(monkeypatch, _Client)

        assert dag_module.record_neo4j_node_counts() is True

        assert _sample("edgeguard_neo4j_nodes", {"label": "Alert", "zone": "all"}) == 0
        assert _sample("edgeguard_neo4j_nodes", {"label": "Indicator", "zone": "all"}) == store["Indicator"]

    def test_baseline_full_sync_counts_as_a_sync_without_node_counts(self, dag_module, compose_metrics, monkeypatch):
        """The full sync stamps the sync; the node counts wait for the enrichment (no Campaign yet)."""
        self._fake_sync(monkeypatch)
        monkeypatch.setattr(dag_module, "_require_baseline_start", lambda *args, **kwargs: None)
        node_reads = []
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: node_reads.append(1) or True)
        observed = _sample("edgeguard_neo4j_sync_duration_seconds_count") or 0.0
        started = time.time()

        assert dag_module.run_baseline_full_sync() == {
            "synced": True,
            "report_records": {},
            "report_items_unreadable": {},
            "report_members_unresolved": {},
        }

        assert _sample("edgeguard_neo4j_sync_last_success_timestamp") >= started
        assert _sample("edgeguard_neo4j_sync_duration_seconds_count") == observed + 1
        assert node_reads == []

    def _fake_enrichment(self, monkeypatch, events, error=None):
        def run_all_enrichment_jobs(client):
            events.append("enrichment")
            if error is not None:
                raise error
            return {"campaigns": 3}

        class _Client:
            def connect(self):
                return True

            def close(self):
                events.append("closed")

        monkeypatch.setitem(
            sys.modules,
            "enrichment_jobs",
            SimpleNamespace(run_all_enrichment_jobs=run_all_enrichment_jobs, LinkCompileFailed=LookupError),
        )
        _install_client(monkeypatch, _Client)

    @pytest.mark.parametrize("task", ["run_baseline_enrichment", "run_enrichment_jobs"])
    def test_counts_are_taken_after_a_successful_enrichment(self, dag_module, compose_metrics, monkeypatch, task):
        events = []
        self._fake_enrichment(monkeypatch, events)
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: events.append("counts") or True)

        getattr(dag_module, task)()

        assert events == ["enrichment", "closed", "counts"]

    @pytest.mark.parametrize("task", ["run_baseline_enrichment", "run_enrichment_jobs"])
    def test_a_failed_enrichment_records_no_counts(self, dag_module, compose_metrics, monkeypatch, task):
        events = []
        self._fake_enrichment(monkeypatch, events, error=RuntimeError("campaign builder failed"))
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: events.append("counts") or True)

        with pytest.raises(Exception, match="nrichment failed"):
            getattr(dag_module, task)()

        assert "counts" not in events

    def test_failed_sync_records_nothing(self, dag_module, compose_metrics, monkeypatch):
        self._fake_sync(monkeypatch, success=False)
        node_reads = []
        monkeypatch.setattr(dag_module, "record_neo4j_node_counts", lambda: node_reads.append(1) or True)
        observed = _sample("edgeguard_neo4j_sync_duration_seconds_count") or 0.0

        with pytest.raises(Exception, match="Neo4j sync failed"):
            dag_module.run_neo4j_sync()

        assert node_reads == []
        assert (_sample("edgeguard_neo4j_sync_duration_seconds_count") or 0.0) == observed


def _dashboard_node_panels() -> dict:
    dashboard = json.loads((_ROOT / "grafana" / "dashboards" / "edgeguard-overview.json").read_text())

    def walk(panels):
        for panel in panels:
            yield panel
            yield from walk(panel.get("panels", []))

    return {
        panel["title"]: [(t["expr"], t.get("legendFormat")) for t in panel.get("targets", [])]
        for panel in walk(dashboard["panels"])
        if any("edgeguard_neo4j_nodes" in t.get("expr", "") for t in panel.get("targets", []))
    }


def test_dashboard_reads_the_per_label_series_the_sync_records():
    """The zone="unknown" series the former code left at 0 stay in the metrics directory: a panel
    without the zone filter drew them as flat zero lines next to the real counts."""
    panels = _dashboard_node_panels()
    assert panels["Neo4j Node Counts by Label"] == [('edgeguard_neo4j_nodes{zone="all"}', "{{label}}")]
    assert panels["Neo4j Node Count Change (24 h) by Label"] == [
        ('edgeguard_neo4j_nodes{zone="all"} - (edgeguard_neo4j_nodes{zone="all"} offset 1d)', "{{label}}")
    ]
    assert panels["Neo4j Total Nodes"] == [("sum(edgeguard_neo4j_nodes)", "Total Nodes")], "zeros add nothing"


def _written_metrics() -> tuple[dict, set]:
    """``({metric name: its variable in metrics_server}, {variables some code writes to})``. A write inside a function
    counts only when something uses that function: ``metrics_server`` defines recorders nothing calls."""
    files = [*(_ROOT / "src").rglob("*.py"), *(_ROOT / "dags").glob("*.py"), *(_ROOT / "plugins").glob("*.py")]
    trees = [ast.parse(path.read_text()) for path in files]
    names = {
        node.value.args[0].value: node.targets[0].id
        for tree in trees
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and isinstance(node.value, ast.Call)
        and node.value.args
        and isinstance(node.value.args[0], ast.Constant)
        and str(node.value.args[0].value).startswith("edgeguard_")
    }
    used = {
        node.id if isinstance(node, ast.Name) else node.attr
        for tree in trees
        for node in ast.walk(tree)
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
    }
    written = set()
    for tree in trees:
        for top in tree.body:
            if isinstance(top, ast.FunctionDef) and top.name not in used:
                continue
            for node in ast.walk(top):
                if isinstance(node, ast.Attribute) and node.attr in {"labels", "inc", "dec", "set", "observe"}:
                    if isinstance(node.value, (ast.Name, ast.Attribute)):
                        written.add(node.value.id if isinstance(node.value, ast.Name) else node.value.attr)
    return names, written


def test_every_dashboard_query_reads_a_metric_some_code_writes():
    """A panel on a metric nothing writes is empty for ever and looks like a fault of the installation."""
    names, written = _written_metrics()
    assert names["edgeguard_misp_events_total"] in written, "premise: a metric that is written is recognised"
    assert names["edgeguard_misp_attributes_total"] not in written, "premise: so is one that is only defined"
    text = (_ROOT / "grafana" / "dashboards" / "edgeguard-overview.json").read_text()
    queries = [e for e in re.findall(r'"expr": "((?:[^"\\]|\\.)*)"', text) if "edgeguard_" in e]
    assert len(queries) >= 15
    read = {
        re.sub(r"_(bucket|sum|count)$", "", name) for query in queries for name in re.findall(r"edgeguard_\w+", query)
    }
    assert {name for name in read if names.get(name) not in written} == set()


# ---------------------------------------------------------------------------
# DAG run in progress
# ---------------------------------------------------------------------------


_PLUGIN = _ROOT / "plugins" / "edgeguard_dag_run_state.py"


@pytest.fixture()
def run_state_listener(monkeypatch):
    """The plugin's listener, from the plugins-folder file loaded the way Airflow's plugin manager
    loads it (module named after the file, registered in ``sys.modules`` before it runs)."""
    spec = importlib.util.spec_from_file_location(_PLUGIN.stem, _PLUGIN)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    (listener,) = module.EdgeGuardDagRunStatePlugin.listeners
    return SimpleNamespace(module=module, listener=listener)


def _in_progress(dag_id: str):
    return _sample("edgeguard_dag_run_in_progress_start_timestamp", {"dag_id": dag_id})


def _callbacks(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


class TestDagRunInProgress:
    def test_the_run_hooks_mark_a_started_run_and_clear_it_when_it_ends(
        self, run_state_listener, monkeypatch, tmp_path
    ):
        # The hooks write only in the multi-process mode; the values land in this process's registry.
        monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
        listener = run_state_listener.listener
        start = datetime(2026, 10, 15, 2, 0, tzinfo=timezone.utc)
        run = SimpleNamespace(dag_id="edgeguard_daily", run_id="scheduled__probe", start_date=start)

        listener.on_dag_run_running(dag_run=run, msg="started")
        assert _in_progress("edgeguard_daily") == start.timestamp()
        listener.on_dag_run_failed(dag_run=run, msg="Dag Run's state was manually set to `failed`.")
        assert _in_progress("edgeguard_daily") == 0

        restarted = SimpleNamespace(
            dag_id="edgeguard_daily", run_id="scheduled__probe", start_date=start + timedelta(hours=1)
        )
        listener.on_dag_run_running(dag_run=restarted, msg="started")
        assert _in_progress("edgeguard_daily") == restarted.start_date.timestamp()
        listener.on_dag_run_success(dag_run=restarted, msg="success")
        assert _in_progress("edgeguard_daily") == 0

    def test_an_older_run_ending_keeps_the_mark_of_the_run_in_progress(self, run_state_listener, monkeypatch, tmp_path):
        """Marking an older run failed by hand fires the same hook while the current run goes on."""
        monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
        from airflow.models.dagrun import DagRun

        start = datetime(2026, 10, 15, 2, 0, tzinfo=timezone.utc)
        live = SimpleNamespace(dag_id="edgeguard_daily", run_id="scheduled__live", start_date=start)
        old = SimpleNamespace(dag_id="edgeguard_daily", run_id="manual__old", start_date=start - timedelta(days=1))
        running: list = [live]
        monkeypatch.setattr(DagRun, "find", staticmethod(lambda **kw: list(running)))
        listener = run_state_listener.listener

        listener.on_dag_run_running(dag_run=live, msg="started")
        listener.on_dag_run_failed(dag_run=old, msg="Dag Run's state was manually set to `failed`.")
        assert _in_progress("edgeguard_daily") == start.timestamp(), "the live run stays marked"

        running.clear()
        listener.on_dag_run_success(dag_run=live, msg="success")
        assert _in_progress("edgeguard_daily") == 0

    def test_an_unreadable_run_list_clears_the_mark(self, run_state_listener, monkeypatch, tmp_path, caplog):
        monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
        from airflow.models.dagrun import DagRun

        def unreadable(**_kw):
            raise RuntimeError("metadata database unavailable")

        monkeypatch.setattr(DagRun, "find", staticmethod(unreadable))
        run = SimpleNamespace(
            dag_id="edgeguard_low_freq", run_id="r", start_date=datetime(2026, 10, 15, tzinfo=timezone.utc)
        )
        run_state_listener.listener.on_dag_run_running(dag_run=run, msg="started")
        with caplog.at_level(logging.WARNING):
            run_state_listener.listener.on_dag_run_failed(dag_run=run, msg="timed_out")
        assert _in_progress("edgeguard_low_freq") == 0
        assert any("Running runs of edgeguard_low_freq not read" in r.getMessage() for r in caplog.records)

    def test_the_end_hook_leaves_the_schedulers_session_alone(self, run_state_listener, monkeypatch, tmp_path):
        """The run list is read in a session of its own, and the run is not read again after it.

        Without a session, ``DagRun.find()`` uses Airflow's scoped session, which in the scheduler is
        the scheduling loop's own session. The commit that ``create_session()`` attempts on exit is
        refused by the scheduler's commit guard ("UNEXPECTED COMMIT"), so the session is rolled back
        and closed: the ``DagRun`` the scheduler is finishing loses its uncommitted end state and is
        expired and detached, and the scheduler's next read of it (``update_state`` reading
        ``_state``) raises ``DetachedInstanceError``, which stops the scheduler. The run stays running
        across restarts. The test below runs the same steps with Airflow's real session machinery.
        """
        monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
        from airflow.models.dagrun import DagRun

        module = run_state_listener.module
        sessions: list = []
        real_create_session = module.create_session

        def create_session(*args, **kwargs):
            sessions.append(kwargs.get("scoped", args[0] if args else True))
            return real_create_session(*args, **kwargs)

        monkeypatch.setattr(module, "create_session", create_session)

        class DetachedAfterFind:
            def __init__(self):
                self.detached = False
                self.run_id = "manual__probe"

            @property
            def dag_id(self):
                if self.detached:
                    raise RuntimeError("DagRun is not bound to a Session")
                return "edgeguard_baseline"

        run = DetachedAfterFind()
        seen: dict = {}

        def find(**kwargs):
            seen.update(kwargs)
            run.detached = True
            return []

        monkeypatch.setattr(DagRun, "find", staticmethod(find))
        run_state_listener.listener.on_dag_run_success(dag_run=run, msg="success")

        assert sessions == [False], "the run list is read in a non-scoped session"
        assert seen.get("session") is not None
        assert _in_progress("edgeguard_baseline") == 0

    def test_the_end_hook_inside_the_schedulers_commit_guard(self, run_state_listener, monkeypatch, tmp_path):
        """The scheduler ends a run in its loop's session under ``prohibit_commit`` and calls the end
        hook there; the run stays attached, keeps its end state and the scheduler's commit stores it.

        Airflow's real session machinery on a temporary SQLite metadata database: ``settings.Session``
        is a scoped session, as in the scheduler, and ``settings.NonScopedSession`` its factory, both
        configured as ``airflow.settings`` configures them (no autoflush, no expiry on commit).
        """
        monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
        from airflow import settings
        from airflow.models.dagrun import DagRun
        from airflow.utils.sqlalchemy import prohibit_commit
        from airflow.utils.state import DagRunState
        from sqlalchemy import create_engine, inspect, select
        from sqlalchemy.orm import scoped_session, sessionmaker

        engine = create_engine(f"sqlite:///{tmp_path / 'airflow.db'}")
        DagRun.__table__.metadata.tables["log_template"].create(engine)  # dag_run.log_template_id
        DagRun.__table__.create(engine)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        loop_sessions = scoped_session(factory)
        monkeypatch.setattr(settings, "engine", engine)
        monkeypatch.setattr(settings, "NonScopedSession", factory)
        monkeypatch.setattr(settings, "Session", loop_sessions)

        dag_id, run_id = "edgeguard_pipeline", "scheduled__probe"
        start = datetime(2026, 10, 16, 1, 0, tzinfo=timezone.utc)
        with factory.begin() as setup:
            setup.execute(
                DagRun.__table__.insert().values(
                    dag_id=dag_id,
                    run_id=run_id,
                    run_type="scheduled",
                    state=DagRunState.RUNNING,
                    start_date=start,
                    run_after=start,
                    logical_date=start,
                    clear_number=0,
                )
            )
        listener = run_state_listener.listener

        session = settings.Session()  # the scheduling loop's session
        try:
            with prohibit_commit(session) as guard:
                run = session.scalars(select(DagRun).where(DagRun.run_id == run_id)).one()
                listener.on_dag_run_running(dag_run=run, msg="started")
                assert _in_progress(dag_id) == start.timestamp()

                # DagRun.update_state: the end state, the end hook, then the run's _state read again.
                run.set_state(DagRunState.SUCCESS)
                listener.on_dag_run_success(dag_run=run, msg="success")
                assert run._state == DagRunState.SUCCESS
                assert not inspect(run).detached
                guard.commit()
            with factory() as check:
                stored = check.scalars(select(DagRun.state).where(DagRun.run_id == run_id)).one()
        finally:
            loop_sessions.remove()
            engine.dispose()

        assert stored == DagRunState.SUCCESS, "the scheduler's guarded commit stores the end state"
        assert _in_progress(dag_id) == 0

    def test_outside_the_multi_process_mode_the_hooks_write_nothing(self, run_state_listener, monkeypatch):
        """The scheduler's own registry is served by nothing; only the shared directory reaches Prometheus."""
        monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
        metrics_server.DAG_RUN_START.labels(dag_id="probe_no_multiproc").set(123)

        run_state_listener.listener.on_dag_run_failed(dag_run=SimpleNamespace(dag_id="probe_no_multiproc"), msg="x")

        assert _in_progress("probe_no_multiproc") == 123

    def test_a_metrics_failure_never_reaches_the_scheduler(self, run_state_listener, monkeypatch, caplog):
        def unwritable():
            raise OSError("metrics directory is read-only")

        monkeypatch.setattr(run_state_listener.module, "_run_start_gauge", unwritable)
        run = SimpleNamespace(dag_id="edgeguard_daily", start_date=None)

        with caplog.at_level(logging.WARNING):
            run_state_listener.listener.on_dag_run_running(dag_run=run, msg="started")
            run_state_listener.listener.on_dag_run_failed(dag_run=run, msg="timed_out")

        assert sum("in-progress mark of edgeguard_daily not written" in r.getMessage() for r in caplog.records) == 2

    def test_the_compose_deployment_loads_the_plugin(self):
        airflow = yaml.safe_load((_ROOT / "docker-compose.yml").read_text())["services"]["airflow"]
        folder = airflow["environment"]["AIRFLOW__CORE__PLUGINS_FOLDER"]
        assert f"./{_PLUGIN.parent.name}:{folder}:ro" in airflow["volumes"]
        assert airflow["environment"]["PROMETHEUS_MULTIPROC_DIR"], "the hooks write in the multi-process mode only"

    def test_no_dag_or_task_callback_writes_the_mark(self, dag_module, dags):
        """A DAG-level end callback runs late in the DAG processor and can clear the next run's mark,
        and none runs when a run is marked failed by hand; the listener hooks are the only writer."""
        assert "DAG_RUN_START" not in (_DAGS / "edgeguard_pipeline.py").read_text()
        for dag in dags.values():
            assert dag.tasks, dag.dag_id
            for task in dag.tasks:
                # DAG_LAST_SUCCESS (EdgeGuardDAGLastSuccessStale).
                assert dag_module._on_task_success in _callbacks(task.on_success_callback), task.task_id

    def test_the_former_series_is_no_longer_read_or_written(self):
        exprs = [r["expr"] for g in _RULES["groups"] for r in g["rules"]]
        assert exprs and not any("edgeguard_dag_run_start_timestamp" in e for e in exprs)
        assert metrics_server.DAG_RUN_START._name == "edgeguard_dag_run_in_progress_start_timestamp"
        assert '"edgeguard_dag_run_start_timestamp"' not in (_DAGS / "edgeguard_pipeline.py").read_text()


# ---------------------------------------------------------------------------
# Alert thresholds
# ---------------------------------------------------------------------------


def _cron_fires(expression: str, start: datetime, end: datetime) -> list:
    iterator = croniter(expression, start)
    fires = []
    while True:
        fire = iterator.get_next(datetime)
        if fire > end:
            return fires
        fires.append(fire)


def _longest_interval(expression: str) -> float:
    fires = _cron_fires(
        expression, datetime(2027, 1, 1, tzinfo=timezone.utc), datetime(2029, 1, 1, tzinfo=timezone.utc)
    )
    return max((b - a).total_seconds() for a, b in pairwise(fires))


class TestDagAlerts:
    def test_run_stuck_fires_only_for_a_run_in_progress_past_its_timeout(self, dags):
        expr = _norm(_rule("EdgeGuardDAGRunStuck")["expr"])
        assert expr == (
            "(time() - (edgeguard_dag_run_in_progress_start_timestamp > 0)) "
            "> on (dag_id) group_left () edgeguard:dag_run_max_seconds"
        )
        limits = _label_map("edgeguard:dag_run_max_seconds", "dag_id")
        assert limits == {dag_id: int(dag.dagrun_timeout.total_seconds()) + 900 for dag_id, dag in dags.items()}

    def test_the_comment_table_gives_each_dags_dagrun_timeout(self, dags):
        # 2026-10: the table above the record lists the timeouts the record adds 15 minutes to; the sync's
        # row gave the record's value (68 h 15 min) where the others give the timeout.
        text = (_ROOT / "prometheus" / "alerts.yml").read_text()
        table = text.split("# 2026-10: the longest a run of each DAG may be in progress", 1)[1]
        table = table.split("- record: edgeguard:dag_run_max_seconds", 1)[0]
        rows = dict(re.findall(r"(edgeguard_\w+)\s+(\d+ h(?: \d+ min)?)", table))

        def seconds(value: str) -> int:
            hours, _, rest = value.partition(" h")
            return int(hours) * 3600 + (int(rest.split()[0]) * 60 if rest.strip() else 0)

        assert {dag_id: seconds(v) for dag_id, v in rows.items()} == {
            dag_id: int(dag.dagrun_timeout.total_seconds()) for dag_id, dag in dags.items()
        }

    def test_a_task_success_moves_the_last_success_of_its_dag_and_a_failure_does_not(
        self, dag_module, compose_metrics, monkeypatch
    ):
        """``EdgeGuardDAGLastSuccessStale`` reads the time of this stamp."""
        monkeypatch.setattr(dag_module, "ENABLE_SLACK_ALERTS", False)
        monkeypatch.setattr(dag_module, "PIPELINE_ERRORS", metrics_server.PIPELINE_ERRORS, raising=False)
        context = {"dag": SimpleNamespace(dag_id="probe_dag"), "task_instance": SimpleNamespace(task_id="probe_task")}
        labels = {"dag_id": "probe_dag"}
        metrics_server.DAG_LAST_SUCCESS.labels(**labels).set(1)

        failures = {"task": "probe_task", "error_type": "task_failure", "source": "probe_dag"}
        before = _sample("edgeguard_pipeline_errors_total", failures) or 0
        dag_module._on_task_failure(context)
        assert _sample("edgeguard_pipeline_errors_total", failures) == before + 1
        assert _sample("edgeguard_dag_last_success_timestamp", labels) == 1

        started = time.time()
        dag_module._on_task_success(context)
        assert _sample("edgeguard_dag_last_success_timestamp", labels) >= started

    def test_last_success_limit_follows_each_dags_schedule(self, dags):
        expr = _norm(_rule("EdgeGuardDAGLastSuccessStale")["expr"])
        assert expr == (
            "(time() - (edgeguard_dag_last_success_timestamp > 0)) "
            "> on (dag_id) group_left () edgeguard:dag_max_success_gap_seconds"
        )
        gaps = _label_map("edgeguard:dag_max_success_gap_seconds", "dag_id")
        scheduled = {dag_id: dag for dag_id, dag in dags.items() if dag.schedule is not None}
        watched_elsewhere = {
            "edgeguard_daily": "EdgeGuardDailyDAGStale",
            "edgeguard_neo4j_sync": "EdgeGuardNeo4jSyncStale",
        }
        assert set(gaps) | set(watched_elsewhere) == set(scheduled), "every scheduled DAG is watched once"
        assert not set(gaps) & set(watched_elsewhere)
        assert "edgeguard_baseline" not in scheduled, "manual"
        for dag_id, gap in gaps.items():
            dag = scheduled[dag_id]
            interval = _longest_interval(dag.schedule)
            # One interval to the next run's first task, plus the longest a run (any task) can last.
            assert gap == interval + dag.dagrun_timeout.total_seconds(), dag_id
        # The single 6 h limit was shorter than edgeguard_low_freq's own interval: it fired every cycle.
        assert _longest_interval(scheduled["edgeguard_low_freq"].schedule) > 21600
        daily = _norm(_rule("EdgeGuardDailyDAGStale")["expr"])
        assert "> 90000" in daily and _longest_interval(scheduled["edgeguard_daily"].schedule) < 90000


class TestBuildRelationshipsSilentDeath:
    def test_compares_the_last_sync_with_the_last_completion(self):
        """build_relationships runs directly after a successful sync (scheduled DAG and baseline): a
        sync completed longer ago than every attempt can take, with no completion stamped since, is a
        silent death. The former rule ("no completion in 6 h while a baseline task succeeded in the
        last 6 h") fired through every collection phase of a baseline."""
        expr = _norm(_rule("EdgeGuardBuildRelationshipsSilentDeath")["expr"])
        assert expr == (
            "( edgeguard_neo4j_sync_last_success_timestamp > on() "
            "(edgeguard_build_relationships_last_completion_timestamp or on() vector(0)) ) "
            "and on() ( (time() - edgeguard_neo4j_sync_last_success_timestamp) > (15 * 60 * 60 + 25 * 60) ) "
            "and on() ( (time() - edgeguard_neo4j_sync_last_success_timestamp) < (36 * 60 * 60) ) "
            'unless on() ( edgeguard_dag_run_in_progress_start_timestamp{dag_id="edgeguard_baseline"} > 0 )'
        )
        assert "edgeguard_dag_last_success_timestamp" not in expr, "no longer tied to any baseline task"

    def test_silent_while_a_baseline_run_is_in_progress(self, dags):
        """2026-10-16: the sync DAG's build_relationships skips while a baseline holds the baseline lock. A
        run_neo4j_sync that started before the lock completes and stamps the sync; the build_relationships
        after it skips and stamps no completion, and the rule fired 15 h 25 min later although nothing
        died. It is now silent while a run of the baseline DAG is in progress, read from the gauge the
        listener plugin writes (0 once the run ends), as EdgeGuardDAGRunStuck reads it."""
        expr = _norm(_rule("EdgeGuardBuildRelationshipsSilentDeath")["expr"])
        clause = expr.split(" unless on() ", 1)
        assert len(clause) == 2 and " unless " not in clause[0], "the suppression applies to the whole rule"
        selector = re.fullmatch(r"\( (edgeguard_\w+)\{dag_id=\"(\w+)\"\} > 0 \)", clause[1])
        assert selector is not None, clause[1]
        assert selector.group(1) == metrics_server.DAG_RUN_START._name
        assert selector.group(2) in dags and dags[selector.group(2)].schedule is None, "the manual baseline DAG"
        # The task whose skip leaves the sync stamp without a completion goes through the lock check.
        source = (_DAGS / "edgeguard_pipeline.py").read_text()
        body = source.split("def run_build_relationships(", 1)[1].split("\ndef ", 1)[0]
        assert '_skip_while_baseline_holds_lock("build_relationships", context)' in body

    def test_the_threshold_waits_for_every_attempt(self, dags):
        """A first attempt killed at its limit is retried: the rule must not page while a retry may still
        complete. Its threshold is the longest any build_relationships task can take, every attempt and
        retry delay included, plus 15 minutes."""
        worst = {
            dag_id: (task.retries + 1) * task.execution_timeout + task.retries * task.retry_delay
            for dag_id, dag in dags.items()
            for task in dag.tasks
            if task.task_id == "build_relationships"
        }
        assert set(worst) == {"edgeguard_neo4j_sync", "edgeguard_baseline"}
        assert not any(
            task.retry_exponential_backoff
            for d in dags.values()
            for task in d.tasks
            if task.task_id == "build_relationships"
        )
        assert max(worst.values()) + timedelta(minutes=15) == timedelta(hours=15, minutes=25), worst
        assert timedelta(hours=36) > timedelta(hours=15, minutes=25), "the rule has a firing window"

    def test_a_completion_stamps_the_gauge(self):
        before = _sample("edgeguard_build_relationships_last_completion_timestamp") or 0
        time.sleep(0.01)
        metrics_server.record_build_relationships_completion()
        after = _sample("edgeguard_build_relationships_last_completion_timestamp")
        assert after is not None and after > before and abs(after - time.time()) < 5


class TestFullSyncRequestPendingAlert:
    """2026-10: run_neo4j_sync's failure callback counts a requested full sync (``NEO4J_FULL_SYNC``) that
    failed on its last attempt; no rule read that series, so the request could keep every scheduled run
    a full sync, with no incremental sync, without an alert."""

    _LABELS = {"task": "run_neo4j_sync", "error_type": "full_sync_request_pending", "source": "edgeguard_neo4j_sync"}

    def test_the_rule_reads_the_series_the_failure_callback_counts(
        self, dag_module, dags, compose_metrics, monkeypatch
    ):
        class _Pending(_StubVariable):
            @staticmethod
            def get(key, default=None):
                return "true" if key == "NEO4J_FULL_SYNC" else default

        monkeypatch.setattr(dag_module, "Variable", _Pending)
        monkeypatch.setattr(dag_module, "PIPELINE_ERRORS", metrics_server.PIPELINE_ERRORS, raising=False)
        monkeypatch.setattr(dag_module, "_on_task_failure", lambda context: None)
        monkeypatch.setattr(dag_module, "ENABLE_SLACK_ALERTS", False)
        before = _sample("edgeguard_pipeline_errors_total", self._LABELS) or 0
        dag_module._on_neo4j_sync_failure(
            {"dag": dags["edgeguard_neo4j_sync"], "task_instance": SimpleNamespace(task_id="run_neo4j_sync")}
        )
        assert _sample("edgeguard_pipeline_errors_total", self._LABELS) == before + 1

        rule = _rule("EdgeGuardNeo4jFullSyncRequestPending")
        selectors = re.findall(r"\b(edgeguard_\w+)\{([^}]*)\}", rule["expr"])
        assert len(selectors) == 3, "the increase clause and both sides of the first-failure clause"
        wanted = {k: v for k, v in self._LABELS.items() if k != "source"}
        for metric, matchers in selectors:
            assert metric == "edgeguard_pipeline_errors_total"
            assert dict(re.findall(r'(\w+)="([^"]*)"', matchers)) == wanted
        # Every alert names metrics src/metrics_server.py defines.
        assert '"edgeguard_pipeline_errors_total"' in (_SRC / "metrics_server.py").read_text()

    def test_the_first_failure_fires_and_the_window_covers_two_failed_runs(self, dag_module, dags):
        """2026-11-28: the 3-day window is no longer the schedule interval. With the daily schedule the runs of a
        request that keeps failing follow back to back, each failing all three attempts: two failures are one such run
        apart, at the default limit and at the 22 h cap of run_neo4j_sync."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        sync = sync_dag.get_task("run_neo4j_sync")
        before = _worst_run(sync_dag.get_task("check_sync_needed")) + _worst_run(
            sync_dag.get_task("neo4j_health_check")
        )
        cap = timedelta(hours=dag_module._NEO4J_SYNC_TIMEOUT_MAX_HOURS)
        failing_run_at_cap = before + (sync.retries + 1) * cap + sync.retries * sync.retry_delay
        assert before + _worst_run(sync) == timedelta(hours=24, minutes=42)
        assert failing_run_at_cap == timedelta(hours=66, minutes=42) < timedelta(days=3)
        rule = _rule("EdgeGuardNeo4jFullSyncRequestPending")
        selector = 'edgeguard_pipeline_errors_total{task="run_neo4j_sync", error_type="full_sync_request_pending"}'
        assert _norm(rule["expr"]) == (
            f"sum by (source) ( increase({selector}[3d]) ) > 0 or "
            f"( sum by (source) ({selector}) unless sum by (source) ({selector} offset 3d) )"
        ), "increase() is 0 for a new series: the second clause catches the first failure"
        assert rule["for"] == "0m" and rule["labels"]["severity"] == "warning"

    def test_the_docs_name_it(self):
        table = (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text()
        assert "| `EdgeGuardNeo4jFullSyncRequestPending` |" in table
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        section = runbook.split("## Requesting a full MISP → Neo4j sync", 1)[1].split("\n## ", 1)[0]
        assert "`EdgeGuardNeo4jFullSyncRequestPending`" in section

    def test_the_readme_counts_the_rules(self):
        """The launch-day step of the README and the Prometheus guide state how many rules there are to load."""
        rules = str(sum("alert" in rule for group in _RULES["groups"] for rule in group["rules"]))
        readme = (_ROOT / "README.md").read_text()
        assert re.findall(r"(\d+) alert rules across (\d+) groups", readme) == [(rules, str(len(_RULES["groups"])))]
        setup = (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text().split("\n## History", 1)[0]
        assert set(re.findall(r"(\d+) alert rules", setup)) == {rules}


def _write_state(state_dir: Path, last_sync: datetime) -> None:
    state_dir.mkdir(mode=0o700, exist_ok=True)
    (state_dir / "edgeguard_last_neo4j_sync.json").write_text(json.dumps({"last_sync": last_sync.isoformat()}))


def _sync_starts(dag_module, monkeypatch, state_dir: Path, fires: list, last_start: datetime) -> list:
    """Sync start times the real should_run_neo4j_sync admits for runs starting at ``fires``.

    The guard's wall clock (``_utcnow``) is pinned to the time each run starts, and the state file holds the start
    of the last sync. A sync stamps its start one minute after its run starts. No assertion depends on the hour the
    suite runs at.
    """
    starts = []
    for fire in fires:
        _write_state(state_dir, last_start)
        monkeypatch.setattr(dag_module, "_utcnow", lambda fire=fire: fire)
        if dag_module.should_run_neo4j_sync():
            last_start = fire + timedelta(minutes=1)
            starts.append(last_start)
    return starts


def _core_timetable(dag):
    from airflow.serialization.encoders import coerce_to_core_timetable

    return coerce_to_core_timetable(dag.timetable)


def _next_run(dag, monkeypatch, *, last: datetime | None, now: datetime):
    """The scheduler's next run of ``dag`` after the scheduled run due at ``last``, asked at ``now`` (Airflow 3: the
    core timetable's ``next_dagrun_info_v2`` with the DAG's start date and ``catchup``, which the DAG processor calls
    on every parse, ``DagModel.calculate_dagrun_date_fields``). The timetable's clock is pinned to ``now``."""
    import airflow.timetables.trigger as trigger
    from airflow.timetables.base import DagRunInfo, TimeRestriction

    monkeypatch.setattr(trigger, "utcnow", lambda: now)
    restriction = TimeRestriction(earliest=dag.start_date, latest=None, catchup=dag.catchup)
    last_info = None if last is None else DagRunInfo.interval(last, last)
    return _core_timetable(dag).next_dagrun_info_v2(last_dagrun_info=last_info, restriction=restriction)


def _timetable_runs(dag, monkeypatch, first: datetime, count: int) -> list:
    """``count`` scheduled runs of ``dag`` after ``first`` from its own timetable, each asked when the run before it
    is due (so each run is due on time)."""
    runs, last = [], first
    for _ in range(count):
        last = _next_run(dag, monkeypatch, last=last, now=last).run_after
        runs.append(last)
    return runs


def _worst_run(task) -> timedelta:
    """Every attempt of a task at its limit, with the retry delays between them."""
    return (task.retries + 1) * task.execution_timeout + task.retries * task.retry_delay


def _tail(dag) -> timedelta:
    """The longest the rest of a sync DAG run can take after its sync succeeded: the tasks after run_neo4j_sync, every
    attempt at its limit. The next run, due at the next 03:00 UTC, starts when this one ends (max_active_runs=1)."""
    downstream, task = [], dag.get_task("run_neo4j_sync")
    while task.downstream_list:
        assert len(task.downstream_list) == 1, "one sequential chain"
        task = task.downstream_list[0]
        downstream.append(task)
    assert [t.task_id for t in downstream] == ["build_relationships", "run_enrichment_jobs", "check_neo4j_quality"]
    return sum((_worst_run(t) for t in downstream), timedelta())


def _time_to_success(dag) -> timedelta:
    """The longest from the start of a run to its sync's success: the attempts of the two tasks before the sync and
    every attempt of run_neo4j_sync at its limit."""
    return (
        _worst_run(dag.get_task("check_sync_needed"))
        + _worst_run(dag.get_task("neo4j_health_check"))
        + _worst_run(dag.get_task("run_neo4j_sync"))
    )


_STALE_EXPR = re.compile(
    r"time\(\) - edgeguard_neo4j_sync_last_success_timestamp > (\d+) \+ (\d+) \* scalar\(clamp_min\("
    r"\(max\(edgeguard_neo4j_sync_task_limit_seconds\) or vector\((\d+)\)\) - (\d+), 0\)\) "
    r"and edgeguard_neo4j_sync_last_success_timestamp > 0"
)


def _stale_threshold(limit_seconds) -> timedelta:
    """EdgeGuardNeo4jSyncStale's threshold, evaluated from the rule's expression as Prometheus evaluates it.

    ``limit_seconds`` is the value of ``edgeguard_neo4j_sync_task_limit_seconds`` (``None``: no series).
    ``max(...)`` and ``vector(d)`` both have an empty label set, so ``or`` yields ``d`` only without a
    series; ``scalar()`` reads that one sample, ``clamp_min`` keeps the excess over the offset at 0 or more.
    """
    match = _STALE_EXPR.fullmatch(_norm(_rule("EdgeGuardNeo4jSyncStale")["expr"]))
    assert match, _rule("EdgeGuardNeo4jSyncStale")["expr"]
    base, factor, fallback, offset = (int(g) for g in match.groups())
    value = fallback if limit_seconds is None else limit_seconds
    return timedelta(seconds=base + factor * max(value - offset, 0))


def _load_dag_file(module_name: str):
    """A fresh load of the DAG file, so it reads EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS as Airflow's parse does.

    ``tests/test_graphql_api.py`` registers MagicMock placeholders for ``airflow.*`` and
    ``opentelemetry.*`` when it is imported first; those are dropped (only then) so the real Airflow
    is imported."""
    if isinstance(sys.modules.get("airflow"), MagicMock):
        for key in list(sys.modules):
            # Airflow itself, not sibling modules such as ``airflow_client`` that other test modules
            # patch by object identity.
            if key in ("airflow", "opentelemetry") or key.startswith(("airflow.", "opentelemetry.")):
                del sys.modules[key]
    spec = importlib.util.spec_from_file_location(module_name, _DAGS / "edgeguard_pipeline.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# A fixed first run: the schedule is simulated with pinned clocks, never the hour the suite runs at.
_FIRST_SYNC_RUN = datetime(2027, 1, 1, 3, 0, tzinfo=timezone.utc)


def _simulate_sync_schedule(dag_module, monkeypatch, dag, state_dir: Path) -> SimpleNamespace:
    """Sync starts of the sync DAG's schedule through the real cadence guard over four years (a leap day included).

    ``gaps``: hours between consecutive scheduled sync starts. ``after_baseline``: hours from a sync between two runs
    (a baseline's full sync or a forced sync, which stamp the state file) to the next scheduled sync start, for such a
    sync starting every 7 minutes over six days. ``after_retry``: the next start after a sync that began on its third
    attempt (two failed attempts at the limit, two retry delays, and the attempts of the two tasks before it).
    """
    first = _FIRST_SYNC_RUN
    fires = [first] + _timetable_runs(dag, monkeypatch, first, 4 * 366)
    starts = _sync_starts(dag_module, monkeypatch, state_dir, fires[1:], fires[0] + timedelta(minutes=1))
    after_baseline = []
    for step in range(0, 6 * 24 * 60, 7):
        baseline_start = fires[10] + timedelta(minutes=step)
        upcoming = [f for f in fires if f > baseline_start][:3]
        nxt = _sync_starts(dag_module, monkeypatch, state_dir, upcoming, baseline_start)[0]
        after_baseline.append((nxt - baseline_start).total_seconds() / 3600)
    sync_task = dag.get_task("run_neo4j_sync")
    late_start = (
        _worst_run(dag.get_task("check_sync_needed"))
        + _worst_run(dag.get_task("neo4j_health_check"))
        + sync_task.retries * (sync_task.execution_timeout + sync_task.retry_delay)
    )
    retried = _sync_starts(dag_module, monkeypatch, state_dir, fires[21:22], fires[20] + late_start)
    return SimpleNamespace(
        fires=fires,
        starts=starts,
        gaps=[(b - a).total_seconds() / 3600 for a, b in pairwise(starts)],
        after_baseline=after_baseline,
        after_retry=retried,
        late_start=late_start,
    )


class TestSyncStaleness:
    """2026-11-28: the sync runs daily at 03:00 UTC, one hour after the daily collection, and skips a run only when the
    last sync started at or after the latest 02:00 UTC; the staleness thresholds are derived from that and from the
    tasks' limits. The 72 h timedelta schedule with its 24 h guard needed 122 h (and 98 h for misp_to_neo4j)."""

    def test_the_schedule_is_daily_at_03_00_utc_one_hour_after_the_collection(self, dag_module, dags, monkeypatch):
        from airflow.timetables.trigger import CronTriggerTimetable

        sync_dag, daily_dag = dags["edgeguard_neo4j_sync"], dags["edgeguard_daily"]
        assert sync_dag.schedule == dag_module.NEO4J_SYNC_SCHEDULE == "0 3 * * *"
        assert daily_dag.schedule == dag_module.DAILY_COLLECTION_SCHEDULE == "0 2 * * *"
        assert dag_module.NEO4J_SYNC_HOUR_UTC == dag_module.DAILY_COLLECTION_HOUR_UTC + 1
        for dag in (sync_dag, daily_dag):
            timetable = _core_timetable(dag)
            assert isinstance(timetable, CronTriggerTimetable), "Airflow 3: a run is due at the cron time"
            assert timetable.serialize()["timezone"] == "UTC" and timetable.serialize()["interval"] == 0.0
            assert dag.catchup is False and dag.max_active_runs == 1
        runs = _timetable_runs(sync_dag, monkeypatch, _FIRST_SYNC_RUN, 2)
        assert runs[1] - runs[0] == dag_module.NEO4J_SYNC_EVERY == timedelta(days=1), "the constant is the spacing"

    def test_the_data_interval_of_a_scheduled_run_is_the_time_it_is_due(self, dags, monkeypatch):
        """A trigger timetable: the data interval of a scheduled run is the instant the run is due, 03:00 UTC of the
        next day."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        info = _next_run(sync_dag, monkeypatch, last=_FIRST_SYNC_RUN, now=_FIRST_SYNC_RUN)
        due = _FIRST_SYNC_RUN + timedelta(days=1)
        assert info.run_after == info.data_interval.start == info.data_interval.end == due

    def test_missed_runs_collapse_into_one_run_for_the_latest_03_00(self, dags, monkeypatch):
        """catchup=False: after a run that outlasted two slots, a pause or an outage, the next run is the latest
        03:00 UTC at or before now (it starts at once), never one per missed day."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        day = _FIRST_SYNC_RUN
        now = day + timedelta(days=2, hours=7)  # 10:00 UTC two days after the last scheduled run
        assert _next_run(sync_dag, monkeypatch, last=day, now=now).run_after == day + timedelta(days=2)
        long_after = day + timedelta(days=9, hours=-1, minutes=-1)  # 01:59 UTC, nine days on
        assert _next_run(sync_dag, monkeypatch, last=day, now=long_after).run_after == day + timedelta(days=8)

    def test_the_switch_from_the_72_hour_schedule(self, dags, monkeypatch):
        """After the deploy, the DAG processor computes the next run from the last run of the 72 h schedule (22:30
        UTC hosted): the later of the latest 03:00 UTC at or before now and the first 03:00 UTC after that run. A run is
        due at once whenever a 03:00 UTC has passed since the last 72 h run. A pull before 03:00 UTC waits only on the
        night right after that run; on the second and third night it starts a run at once, for the day before's 03:00
        UTC (2026-11-29 review: the docs said a pull before that day's 03:00 UTC started none)."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        last_delta_run = datetime(2027, 1, 4, 22, 30, tzinfo=timezone.utc)
        deploy = datetime(2027, 1, 5, 10, 0, tzinfo=timezone.utc)
        assert _next_run(sync_dag, monkeypatch, last=last_delta_run, now=deploy).run_after == datetime(
            2027, 1, 5, 3, 0, tzinfo=timezone.utc
        )
        early = datetime(2027, 1, 5, 1, 0, tzinfo=timezone.utc)
        assert _next_run(sync_dag, monkeypatch, last=last_delta_run, now=early).run_after == datetime(
            2027, 1, 5, 3, 0, tzinfo=timezone.utc
        ), "the night right after the 72 h run: it waits for 03:00 UTC"
        for evenings_back in (2, 3):
            last = last_delta_run - timedelta(days=evenings_back - 1)
            info = _next_run(sync_dag, monkeypatch, last=last, now=early)
            assert info.run_after == datetime(2027, 1, 4, 3, 0, tzinfo=timezone.utc) < early, evenings_back
        # Every half hour of the three days after a 72 h run: due at once exactly when a 03:00 UTC has passed since it.
        first_after = datetime(2027, 1, 5, 3, 0, tzinfo=timezone.utc)
        for step in range(1, 3 * 48 + 1):
            now = last_delta_run + timedelta(minutes=30 * step)
            due_at_once = _next_run(sync_dag, monkeypatch, last=last_delta_run, now=now).run_after <= now
            assert due_at_once is (first_after <= now), now
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        note = runbook.split("- **Deploying the daily schedule.**", 1)[1].split("\n- **", 1)[0]
        assert "a run starts within a minute of the pull whenever a 03:00 UTC has passed since the last 72-hour" in (
            " ".join(note.split())
        )
        assert "pause `edgeguard_neo4j_sync` before it" in note
        dag_text = " ".join((_DAGS / "edgeguard_pipeline.py").read_text().replace("#", " ").split())
        assert "a run starts at once whenever a 03:00 UTC has passed since that run" in dag_text
        for text in (runbook, dag_text):
            assert "when that day's 03:00 UTC has passed" not in " ".join(text.split())

    @pytest.mark.parametrize("hours", range(1, 23))
    def test_a_regular_run_is_skipped_only_from_a_limit_of_12_hours(
        self, dag_module, dags, compose_metrics, monkeypatch, tmp_path, hours
    ):
        """The previous run started on time and its sync started on its third attempt, every attempt before it at the
        limit: 32 min of check_sync_needed / neo4j_health_check attempts plus two attempts and two retry delays after
        its run was due. The next run (24 h later) syncs unless that start is at or after its 02:00 UTC: 32 min +
        2 × (L + 5 min) >= 23 h, L >= 11 h 9 min. The real guard decides. A run that started late needs less (next
        test)."""
        dag = dags["edgeguard_neo4j_sync"]
        sync = dag.get_task("run_neo4j_sync")
        before = _worst_run(dag.get_task("check_sync_needed")) + _worst_run(dag.get_task("neo4j_health_check"))
        assert before == timedelta(minutes=32)
        limit = timedelta(hours=hours)
        latest_start = _FIRST_SYNC_RUN + before + sync.retries * (limit + sync.retry_delay)
        # The next run is due 24 h later; while the previous run is still running it waits and starts when that run
        # ends (max_active_runs=1), at the earliest just after that sync started.
        next_run = max(_FIRST_SYNC_RUN + dag_module.NEO4J_SYNC_EVERY, latest_start + timedelta(minutes=1))
        starts = _sync_starts(dag_module, monkeypatch, tmp_path / "state", [next_run], latest_start)
        assert bool(starts) is (hours <= 11), (hours, latest_start)
        bound = (timedelta(hours=23) - before) / sync.retries - sync.retry_delay
        assert bound == timedelta(hours=11, minutes=9)
        assert (limit < bound) is bool(starts)

    def test_after_a_run_that_started_late_a_regular_run_can_be_skipped_at_the_default_limit(
        self, dag_module, dags, compose_metrics, monkeypatch, tmp_path
    ):
        """2026-11-29 review: the bound above assumes the previous run started at its 03:00 UTC. Run A's sync succeeds
        at once and the tasks after it run to their limits; run B, due at the next 03:00 UTC, starts when A ends, 7 h
        16 min late (max_active_runs=1, the real timetable). B's guard lets it sync; with two failed attempts at the
        default 8 h limit its third attempt starts after the next 02:00 UTC, and the real guard skips run C. Any start
        D + 32 min + 2 × (L + 5 min) >= 23 h late does this, D >= 6 h 18 min at 8 h. The docs no longer say "never"."""
        dag = dags["edgeguard_neo4j_sync"]
        sync = dag.get_task("run_neo4j_sync")
        assert sync.execution_timeout == timedelta(hours=8)
        before = _worst_run(dag.get_task("check_sync_needed")) + _worst_run(dag.get_task("neo4j_health_check"))
        failed = sync.retries * (sync.execution_timeout + sync.retry_delay)
        state = tmp_path / "state"
        a_sync = _FIRST_SYNC_RUN + timedelta(minutes=1)
        a_end = a_sync + _tail(dag)
        b_due = _next_run(dag, monkeypatch, last=_FIRST_SYNC_RUN, now=a_end).run_after
        assert b_due == _FIRST_SYNC_RUN + timedelta(days=1) < a_end, "B starts when A ends"
        assert a_end - b_due == timedelta(hours=7, minutes=16)
        assert _sync_starts(dag_module, monkeypatch, state, [a_end], a_sync), "B syncs"
        b_stamp = a_end + before + failed
        c_due = b_due + timedelta(days=1)
        assert dag_module.last_daily_collection_due(c_due) <= b_stamp < c_due, "after C's 02:00 UTC"
        assert _sync_starts(dag_module, monkeypatch, state, [c_due + timedelta(minutes=40)], b_stamp) == [], "C skips"
        assert _sync_starts(dag_module, monkeypatch, state, [c_due + timedelta(days=1)], b_stamp), "the next run syncs"

        late = timedelta(hours=23) - before - failed
        assert late == timedelta(hours=6, minutes=18)
        for delay, skipped in ((late, True), (late - timedelta(minutes=1), False)):
            stamp = b_due + delay + before + failed
            starts = _sync_starts(dag_module, monkeypatch, state, [max(c_due, stamp + timedelta(minutes=1))], stamp)
            assert (not starts) is skipped, delay
        assert late < _tail(dag) - timedelta(days=1), "the tail of a run makes such a delay possible"
        for name in (
            "dags/edgeguard_pipeline.py",
            "docs/RUNBOOK.md",
            "docs/AIRFLOW_DAGS.md",
            "docs/AIRFLOW_DAG_DESIGN.md",
        ):
            flat = " ".join((_ROOT / name).read_text().split("\n## History", 1)[0].replace("#", " ").split())
            assert "6 h 18 min" in flat, name
            assert "never at the default 8 h" not in flat and "is never skipped by the guard" not in flat, name

    def test_threshold_covers_the_longest_gap_of_the_schedule(
        self, dag_module, dags, compose_metrics, monkeypatch, tmp_path
    ):
        sync_dag = dags["edgeguard_neo4j_sync"]
        sim = _simulate_sync_schedule(dag_module, monkeypatch, sync_dag, tmp_path / "state")
        assert {round(g, 6) for g in sim.gaps} == {24.0}, "every scheduled run syncs, 24 h apart"
        assert len(sim.starts) == len(sim.fires) - 1
        assert sim.after_retry, "the run after a sync that started on its third attempt is not skipped"
        # A sync between two runs: the next scheduled sync starts between about 1 h (a sync just before 02:00 UTC) and
        # 25 h after it (a sync at 02:00 UTC skips that day's run).
        assert 1 < min(sim.after_baseline) < 1.2 and round(max(sim.after_baseline), 6) == round(25 + 1 / 60, 6)

        expr = _norm(_rule("EdgeGuardNeo4jSyncStale")["expr"])
        assert expr == (
            "time() - edgeguard_neo4j_sync_last_success_timestamp > 205200 + 3 * scalar(clamp_min(("
            "max(edgeguard_neo4j_sync_task_limit_seconds) or vector(28800)) - 28800, 0)) "
            "and edgeguard_neo4j_sync_last_success_timestamp > 0"
        )
        sync_limit = sync_dag.get_task("run_neo4j_sync").execution_timeout
        assert sync_limit == timedelta(hours=8)
        threshold = _stale_threshold(sync_limit.total_seconds())
        assert threshold == _stale_threshold(None) == timedelta(seconds=205200), "no series: the default limit"
        # The stamp is written when run_neo4j_sync succeeds. The next success is at most the rest of that run (the next
        # run starts when it ends) or the longest start-to-start gap, plus the next run's time to success.
        assert _tail(sync_dag) == timedelta(hours=31, minutes=15)
        assert _time_to_success(sync_dag) == timedelta(hours=24, minutes=42)
        start_gap = timedelta(hours=max(max(sim.gaps), max(sim.after_baseline)))
        assert start_gap < _tail(sync_dag), "the tail of a run is the longest wait for the next run"
        worst = _tail(sync_dag) + _time_to_success(sync_dag)
        assert worst == timedelta(hours=55, minutes=57)
        assert worst < threshold <= worst + timedelta(hours=2), "covers the worst case, with a margin of at most 2 h"
        assert _rule("EdgeGuardNeo4jSyncStale")["for"] == "1h"
        assert "57 hours" in _rule("EdgeGuardNeo4jSyncStale")["annotations"]["description"]
        # One lost daily run does not reach it (48 h plus the next run's time to success at the most common start).
        assert timedelta(days=2) < threshold

    @pytest.mark.parametrize("hours, threshold_hours", [(8, 57), (12, 69), (22, 99)])
    def test_the_threshold_follows_the_sync_task_limit(self, monkeypatch, tmp_path, hours, threshold_hours):
        """2026-10-25: with EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS=N the attempt records N h when it starts (also
        an attempt that then fails), and the threshold covers the worst case at that limit: the rest of a run after
        its sync plus every attempt of the next sync, with a margin of at most 2 h. The operator no longer edits
        prometheus/alerts.yml for a larger limit."""
        monkeypatch.setenv("EDGEGUARD_NEO4J_SYNC_TIMEOUT_HOURS", str(hours))
        module = _load_dag_file(f"_dag_module_sync_limit_{hours}")
        task = module.run_neo4j_sync_task
        assert task.execution_timeout == timedelta(hours=hours)

        monkeypatch.setattr(module, "ensure_metrics_server", lambda: None)
        monkeypatch.setattr(module, "Variable", _StubVariable)
        monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "no_such.lock"))
        monkeypatch.setenv("EDGEGUARD_STATE_DIR", str(tmp_path / "state"))
        assert module.METRICS_SERVER_AVAILABLE

        class _FailingSync:
            _last_sync_failure_reason = "scripted failure"

            def run(self, incremental=True, since=None):
                return False

        monkeypatch.setitem(sys.modules, "run_misp_to_neo4j", SimpleNamespace(MISPToNeo4jSync=_FailingSync))
        metrics_server.NEO4J_SYNC_TASK_LIMIT.set(1)
        with pytest.raises(Exception, match="Neo4j sync failed"):
            module.run_neo4j_sync(task=task)
        recorded = _sample("edgeguard_neo4j_sync_task_limit_seconds")
        assert recorded == hours * 3600, "set when the attempt starts, before the sync runs"

        threshold = _stale_threshold(recorded)
        assert threshold == timedelta(hours=threshold_hours)
        dag = module.neo4j_sync_dag
        worst = _tail(dag) + _time_to_success(dag)
        assert worst < threshold <= worst + timedelta(hours=2), (worst, threshold)
        assert threshold - worst == timedelta(hours=1, minutes=3), "the same margin at every limit"

    def test_a_limit_below_the_default_keeps_the_default_threshold(self):
        assert _stale_threshold(4 * 3600) == _stale_threshold(8 * 3600) == timedelta(hours=57)

    def test_misp_to_neo4j_staleness_covers_the_longest_gap_between_two_syncs(
        self, dag_module, dags, compose_metrics, monkeypatch, tmp_path
    ):
        """``misp_to_neo4j`` is stamped when a sync connects (and again on a clean run). The longest gap between two
        stamps is the rest of a run after its sync (the next run starts when it ends) plus the attempts of the tasks
        before the next connect; two attempts of one run connect at most one limit plus a retry delay apart, also at
        the 22 h cap. The 72 h schedule needed 98 h."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        sim = _simulate_sync_schedule(dag_module, monkeypatch, sync_dag, tmp_path / "state")
        before = _worst_run(sync_dag.get_task("check_sync_needed")) + _worst_run(
            sync_dag.get_task("neo4j_health_check")
        )
        start_gap = timedelta(hours=max(max(sim.gaps), max(sim.after_baseline)))
        longest = max(_tail(sync_dag), start_gap) + before
        assert longest == timedelta(hours=31, minutes=47)
        sync = sync_dag.get_task("run_neo4j_sync")
        cap = timedelta(hours=dag_module._NEO4J_SYNC_TIMEOUT_MAX_HOURS)
        assert cap + sync.retry_delay < longest, "between two attempts of one run, at every limit"
        limit = timedelta(seconds=_label_map("edgeguard:collector_max_stale_seconds", "source")["misp_to_neo4j"])
        assert longest < limit <= longest + timedelta(hours=3), "covers the longest gap, with at most 3 h margin"

    def test_the_doctor_threshold_covers_the_longest_wait_between_two_stamps_up_to_a_10_hour_limit(
        self, dag_module, dags
    ):
        """2026-11-29 review: ``edgeguard doctor`` warns when the state file's stamp (the start of the last successful
        sync) is older than LAST_SYNC_WARN_AFTER. The next successful sync replaces it when it ends: at the latest the
        stamped attempt at its limit, the rest of its run (the next run starts when it ends) and the next run's time to
        success, 4 L + 31 h 57 min, derived from the DAG's tasks. Under 3 days up to a 10 h limit; above it a run on its
        slowest path passes it, which the code comment and docs/CLI.md state."""
        import edgeguard

        dag = dags["edgeguard_neo4j_sync"]
        sync = dag.get_task("run_neo4j_sync")
        before = _worst_run(dag.get_task("check_sync_needed")) + _worst_run(dag.get_task("neo4j_health_check"))

        def longest(limit: timedelta) -> timedelta:
            time_to_success = before + (sync.retries + 1) * limit + sync.retries * sync.retry_delay
            return limit + _tail(dag) + time_to_success

        default = sync.execution_timeout
        assert longest(default) == default + _tail(dag) + _time_to_success(dag) == timedelta(hours=63, minutes=57)
        assert longest(default) < edgeguard.LAST_SYNC_WARN_AFTER == timedelta(days=3)
        cap = dag_module._NEO4J_SYNC_TIMEOUT_MAX_HOURS
        held = [h for h in range(1, cap + 1) if longest(timedelta(hours=h)) < edgeguard.LAST_SYNC_WARN_AFTER]
        assert held == list(range(1, 11)), held
        source = (_SRC / "edgeguard.py").read_text().split("LAST_SYNC_WARN_AFTER =", 1)[0]
        assert "Up to a limit of 10 h" in " ".join(source.replace("#", " ").split())
        cli = " ".join((_ROOT / "docs" / "CLI.md").read_text().split("\n## History", 1)[0].split())
        assert "up to a limit of `run_neo4j_sync` of 10 hours" in cli


class TestSyncRunFailedAlert:
    """2026-11-28: with the daily sync one lost run already takes the oldest record not yet in the graph to 48 h plus
    the run, while EdgeGuardNeo4jSyncStale fires at 58 h and misp_to_neo4j stays quiet when the failed run connected.
    The failure callback counted every failed task, and no rule read the series."""

    _SELECTOR = 'edgeguard_pipeline_errors_total{source="edgeguard_neo4j_sync", error_type="task_failure"}'

    @pytest.fixture()
    def errors(self, dag_module, compose_metrics, monkeypatch):
        """The failure counter in a registry of its own, bound where the DAG module reads it (Slack off), so every
        value starts from nothing whatever the suite ran before. ``value(task)`` reads one series."""
        from prometheus_client import CollectorRegistry, Counter

        registry = CollectorRegistry()
        counter = Counter(
            "edgeguard_pipeline_errors_total",
            "Total pipeline errors",
            ["task", "error_type", "source"],
            registry=registry,
        )
        monkeypatch.setattr(dag_module, "PIPELINE_ERRORS", counter, raising=False)
        monkeypatch.setattr(dag_module, "ENABLE_SLACK_ALERTS", False)

        def value(task_id: str, error_type: str = "task_failure"):
            labels = {"task": task_id, "error_type": error_type, "source": "edgeguard_neo4j_sync"}
            return registry.get_sample_value("edgeguard_pipeline_errors_total", labels)

        return SimpleNamespace(counter=counter, value=value)

    @staticmethod
    def _fail(sync_dag, task) -> None:
        """Each of the task's own failure callbacks, as Airflow calls them once the task has failed for good."""
        context = {"dag": sync_dag, "task_instance": SimpleNamespace(task_id=task.task_id), "exception": "scripted"}
        callback = task.on_failure_callback
        assert callback, task.task_id
        for cb in callback if isinstance(callback, list) else [callback]:
            cb(context)

    def test_the_rule_reads_the_series_the_failure_callbacks_count(self, dag_module, dags, errors):
        sync_dag = dags["edgeguard_neo4j_sync"]
        for task_id in ("build_relationships", "run_neo4j_sync"):
            before = errors.value(task_id) or 0
            self._fail(sync_dag, sync_dag.get_task(task_id))
            assert errors.value(task_id) == before + 1, task_id

        rule = _rule("EdgeGuardNeo4jSyncRunFailed")
        selectors = re.findall(r"\b(edgeguard_\w+)\{([^}]*)\}", rule["expr"])
        assert len(selectors) == 1, "the increase clause alone"
        for metric, matchers in selectors:
            assert metric == "edgeguard_pipeline_errors_total"
            assert dict(re.findall(r'(\w+)="([^"]*)"', matchers)) == {
                "source": sync_dag.dag_id,
                "error_type": "task_failure",
            }

    def test_every_task_of_the_sync_dag_counts_its_failure_and_a_retry_does_not(self, dag_module, dags, errors):
        """Every task's failure callbacks add 1 to its own series once it has failed for good (2026-11-29 review: the
        test checked only that a callback was set, so a callback that counts nothing passed). A retry calls
        on_retry_callback, which no task sets, so a task that succeeds on a retry raises no alert."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        assert len(sync_dag.tasks) == 6
        for task in sync_dag.tasks:
            assert not task.on_retry_callback, task.task_id
            before = errors.value(task.task_id) or 0
            self._fail(sync_dag, task)
            assert errors.value(task.task_id) == before + 1, task.task_id
            assert errors.value(task.task_id, "full_sync_request_pending") in (None, 0), task.task_id

    def test_check_sync_needed_creates_the_failure_series_of_every_task_at_zero(
        self, dag_module, dags, errors, monkeypatch, tmp_path
    ):
        """2026-11-29 review: the rule reads the series with increase() alone, so each must exist at 0 before its task
        can fail. The first task of every run creates them, also in a run the guard skips; a series that exists keeps
        its value. The former "present now, absent 26 h ago" clause fired for every task that ever failed after any gap
        in the samples 26 h earlier, since the series never go away."""
        sync_dag = dags["edgeguard_neo4j_sync"]
        task_ids = [t.task_id for t in sync_dag.tasks]
        check = sync_dag.get_task("check_sync_needed")
        assert sync_dag.roots == [check], "the first task of every run"
        assert [errors.value(t) for t in task_ids] == [None] * len(task_ids)
        monkeypatch.setattr(dag_module, "_utcnow", lambda: _FIRST_SYNC_RUN)
        _write_state(tmp_path / "state", _FIRST_SYNC_RUN - timedelta(minutes=30))
        assert check.python_callable() is False, "a run the guard skips"
        assert {t: errors.value(t) for t in task_ids} == dict.fromkeys(task_ids, 0.0)
        self._fail(sync_dag, sync_dag.get_task("build_relationships"))
        assert check.python_callable() is False
        assert errors.value("build_relationships") == 1, "a series that exists keeps its value"
        retries = {t.task_id: t.retries for t in sync_dag.tasks}
        assert min(retries.values()) >= 1, "a last attempt fails at least one retry delay after the series exist"

    def test_the_first_failure_fires_and_the_window_outlasts_the_next_failure_at_the_default_limit(
        self, dag_module, dags, monkeypatch
    ):
        """26 h outlast the 24 h to the next run. A sync that keeps timing out: its run ends at the last failure, and
        the next run, due at a 03:00 UTC that has passed, starts at once (the real timetable), so two failures are one
        failing run apart, or 24 h when that run ends before the next 03:00 UTC. That stays inside the window up to the
        default 8 h limit only (2026-11-29 review: the comment said a run that keeps failing keeps it on at any limit);
        the comment and the docs say so."""
        rule = _rule("EdgeGuardNeo4jSyncRunFailed")
        selector = self._SELECTOR
        assert _norm(rule["expr"]) == f"sum by (source, task) ( increase({selector}[26h]) ) > 0", (
            "increase() alone: the series start at 0 (check_sync_needed)"
        )
        assert rule["for"] == "0m" and rule["labels"] == {"severity": "warning", "component": "neo4j"}
        window = timedelta(hours=int(re.search(r"\[(\d+)h\]", rule["expr"]).group(1)))
        dag = dags["edgeguard_neo4j_sync"]
        runs = _timetable_runs(dag, monkeypatch, _FIRST_SYNC_RUN, 2)
        assert runs[1] - runs[0] < window, "longer than the 24 h to the next run"
        sync = dag.get_task("run_neo4j_sync")
        before = _worst_run(dag.get_task("check_sync_needed")) + _worst_run(dag.get_task("neo4j_health_check"))

        def between_failures(limit: timedelta) -> timedelta:
            end = _FIRST_SYNC_RUN + before + (sync.retries + 1) * limit + sync.retries * sync.retry_delay
            nxt = _next_run(dag, monkeypatch, last=_FIRST_SYNC_RUN, now=end).run_after
            return max(nxt, end) - _FIRST_SYNC_RUN

        assert between_failures(sync.execution_timeout) == timedelta(hours=24, minutes=42) < window
        cap = dag_module._NEO4J_SYNC_TIMEOUT_MAX_HOURS
        held = [h for h in range(1, cap + 1) if between_failures(timedelta(hours=h)) < window]
        assert held == list(range(1, 9)), held
        comment = (_ROOT / "prometheus" / "alerts.yml").read_text().split("- alert: EdgeGuardNeo4jSyncRunFailed", 1)[1]
        comment = " ".join(comment.split("expr:", 1)[0].replace("#", " ").split())
        assert "At the default 8 h limit of run_neo4j_sync a sync that keeps timing out fails again" in comment
        assert "From a limit of 9 h on" in comment and "keeps it on" not in comment
        row = next(
            line
            for line in (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text().splitlines()
            if line.startswith("| `EdgeGuardNeo4jSyncRunFailed` |")
        )
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        schedule = runbook.split("## MISP → Neo4j sync schedule", 1)[1].split("\n## ", 1)[0]
        for text in (row, schedule):
            assert "from a limit of 9 hours" in text
        assert "appeared for the first time" not in row
        assert "{{ $labels.task }}" in rule["annotations"]["summary"]
        assert "clears 26 hours after the last failure" in rule["annotations"]["description"]

    def test_the_docs_name_it(self):
        setup = (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text().split("\n## History", 1)[0]
        assert "| `EdgeGuardNeo4jSyncRunFailed` |" in setup
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        severity = runbook.split("## Prometheus alert → paging severity", 1)[1].split("\n## ", 1)[0]
        assert "| `EdgeGuardNeo4jSyncRunFailed` | warning |" in severity
        schedule = runbook.split("## MISP → Neo4j sync schedule", 1)[1].split("\n## ", 1)[0]
        assert "`EdgeGuardNeo4jSyncRunFailed`" in schedule


class TestCollectorOutcomes:
    def test_outcome_gauge_keeps_exactly_one_outcome_per_source(self):
        metrics_server.record_collector_outcome("outcome_unit_probe", "collected")
        metrics_server.record_collector_outcome("outcome_unit_probe", "not_modified")
        values = {
            o: _sample("edgeguard_collector_last_run_outcome", {"source": "outcome_unit_probe", "outcome": o})
            for o in metrics_server.COLLECTOR_RUN_OUTCOMES
        }
        assert values == {o: (1.0 if o == "not_modified" else 0.0) for o in metrics_server.COLLECTOR_RUN_OUTCOMES}
        with pytest.raises(ValueError):
            metrics_server.record_collector_outcome("outcome_unit_probe", "unchanged")

    def test_make_status_flags_not_modified_only_when_asked(self):
        assert make_status("mitre", True, count=0, not_modified=True)["not_modified"] is True
        assert "not_modified" not in make_status("mitre", True, count=0)

    @pytest.mark.parametrize(
        "result, outcome, status",
        [
            (make_status("probe_collected", True, count=7), "collected", "success"),
            (make_status("probe_empty", True, count=0), "empty", "success"),
            (make_status("probe_not_modified", True, count=0, not_modified=True), "not_modified", "not_modified"),
            (
                make_skipped_optional_source(
                    "probe_skipped", skip_reason="no API key configured", skip_reason_class="missing_probe_key"
                ),
                "skipped",
                "skipped",
            ),
        ],
    )
    def test_a_run_records_its_outcome_and_adds_its_count_once(
        self, dag_module, compose_metrics, result, outcome, status
    ):
        source = result["source"]

        class _Collector:
            def __init__(self, misp_writer=None, **kwargs):
                pass

            def collect(self, limit=None, push_to_misp=True):
                return dict(result)

        labels = {"source": source, "zone": "global", "status": status}
        before = _sample("edgeguard_indicators_collected_total", labels) or 0.0
        pushes = _sample("edgeguard_misp_push_duration_seconds_count", {"source": source}) or 0.0

        dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)

        for candidate in metrics_server.COLLECTOR_RUN_OUTCOMES:
            assert _sample("edgeguard_collector_last_run_outcome", {"source": source, "outcome": candidate}) == (
                1.0 if candidate == outcome else 0.0
            ), candidate
        assert _sample("edgeguard_indicators_collected_total", labels) == before + result["count"]
        assert _sample("edgeguard_misp_push_duration_seconds_count", {"source": source}) == pushes + 1

    def test_failed_and_disabled_runs_record_their_outcome(self, dag_module, compose_metrics, monkeypatch):
        class _Failing:
            def __init__(self, misp_writer=None, **kwargs):
                pass

            def collect(self, limit=None, push_to_misp=True):
                return make_status("probe_failed", False, count=0, failed=3)

        with pytest.raises(Exception, match="success=false"):
            dag_module.run_collector_with_metrics("probe_failed", _Failing, MagicMock(), limit=10)
        assert _sample("edgeguard_collector_last_run_outcome", {"source": "probe_failed", "outcome": "failed"}) == 1

        monkeypatch.setattr(dag_module, "is_collector_enabled_by_allowlist", lambda name: False)
        dag_module.run_collector_with_metrics("probe_disabled", _Failing, MagicMock(), limit=10)
        assert _sample("edgeguard_collector_last_run_outcome", {"source": "probe_disabled", "outcome": "skipped"}) == 1

    @staticmethod
    def _outcomes(source: str) -> dict:
        return {
            o: _sample("edgeguard_collector_last_run_outcome", {"source": source, "outcome": o})
            for o in metrics_server.COLLECTOR_RUN_OUTCOMES
        }

    @pytest.mark.parametrize(
        "path, outcome",
        [
            ("baseline_in_progress", "skipped"),
            ("not_a_status_dict", "failed"),
            ("parent_dag_aborted", "skipped"),
            ("transient_external_error", "skipped"),
            ("catastrophic_error", "failed"),
        ],
    )
    def test_every_other_exit_path_records_its_outcome(self, dag_module, compose_metrics, monkeypatch, path, outcome):
        """Each path overwrites the previous outcome; a path that wrote none would leave ``collected``."""
        import baseline_lock
        from parent_dag_liveness import AbortedByDagFailureException

        source = f"probe_path_{path}"
        metrics_server.record_collector_outcome(source, "collected")
        monkeypatch.setattr(dag_module, "send_slack_alert", lambda *args, **kwargs: None)

        def collect():
            if path == "not_a_status_dict":
                return []  # the shape a collector returns with push_to_misp=False
            if path == "parent_dag_aborted":
                raise AbortedByDagFailureException("edgeguard_baseline", "manual__probe", "failed")
            if path == "transient_external_error":
                raise ConnectionError("Connection reset by peer")
            if path == "catastrophic_error":
                raise TypeError("unsupported operand type(s) for +: 'int' and 'NoneType'")
            return make_status(source, True, count=7)

        class _Collector:
            def __init__(self, misp_writer=None, **kwargs):
                pass

            def collect(self, limit=None, push_to_misp=True):
                return collect()

        if path == "baseline_in_progress":
            assert baseline_lock.acquire_baseline_lock() is True  # a legacy process-held sentinel
        try:
            if path == "not_a_status_dict":
                with pytest.raises(dag_module.AirflowException, match="expected a status dict"):
                    dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)
            elif path == "catastrophic_error":
                with pytest.raises(TypeError, match="unsupported operand"):
                    dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)
            else:
                result = dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)
                assert result["skipped"] is True and result["skip_reason_class"] == path
        finally:
            if path == "baseline_in_progress":
                baseline_lock.release_baseline_lock()

        assert self._outcomes(source) == {
            o: (1.0 if o == outcome else 0.0) for o in metrics_server.COLLECTOR_RUN_OUTCOMES
        }

    @pytest.mark.parametrize(
        "path, stamped",
        [
            ("collected", True),
            ("empty", True),
            ("not_modified", True),
            ("skipped", False),
            ("disabled", False),
            ("baseline_in_progress", False),
            ("failed", False),
            ("parent_dag_aborted", False),
            ("transient_external_error", False),
            ("catastrophic_error", False),
        ],
    )
    def test_only_a_run_that_read_its_source_moves_the_last_success(
        self, dag_module, compose_metrics, monkeypatch, path, stamped
    ):
        """``EdgeGuardCollectionStale`` (critical) reads this gauge alone. A skipped run is a green task, so a stamp
        there hides a source that never delivers (a rejected key); a missing stamp raises the alert for a working one."""
        import baseline_lock
        from parent_dag_liveness import AbortedByDagFailureException

        source = f"probe_last_success_{path}"
        gauge = {"source": source}
        dag_module.LAST_SUCCESS.labels(**gauge).set(1)
        monkeypatch.setattr(dag_module, "send_slack_alert", lambda *args, **kwargs: None)
        answers = {
            "empty": make_status(source, True, count=0),
            "not_modified": make_status(source, True, count=0, not_modified=True),
            "skipped": make_skipped_optional_source(
                source, skip_reason="key rejected", skip_reason_class="auth_denied"
            ),
            "failed": make_status(source, False, count=0, failed=3),
            "parent_dag_aborted": AbortedByDagFailureException("edgeguard_baseline", "manual__probe", "failed"),
            "transient_external_error": ConnectionError("Connection reset by peer"),
            "catastrophic_error": TypeError("unsupported operand"),
        }

        class _Collector:
            def __init__(self, misp_writer=None, **kwargs):
                pass

            def collect(self, limit=None, push_to_misp=True):
                answer = answers.get(path, make_status(source, True, count=7))
                if isinstance(answer, Exception):
                    raise answer
                return answer

        if path == "disabled":
            monkeypatch.setattr(dag_module, "is_collector_enabled_by_allowlist", lambda name: False)
        if path == "baseline_in_progress":
            monkeypatch.setattr(baseline_lock, "baseline_skip_reason", lambda **_kwargs: "a baseline is running")
        started = time.time()
        if path in ("failed", "catastrophic_error"):
            with pytest.raises((dag_module.AirflowException, TypeError)):
                dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)
        else:
            dag_module.run_collector_with_metrics(source, _Collector, MagicMock(), limit=10)

        value = _sample("edgeguard_last_success_timestamp", gauge)
        assert value >= started if stamped else value == 1

    def test_no_indicators_alert_leaves_out_not_modified_and_skipped_sources(self):
        expr = _norm(_rule("EdgeGuardNoIndicatorsCollected")["expr"])
        assert expr == (
            "sum by (source) (increase(edgeguard_indicators_collected_total[26h])) == 0 "
            "and on (source) max by (source) (edgeguard_source_health) == 1 "
            "unless on (source) "
            'max by (source) (edgeguard_collector_last_run_outcome{outcome=~"not_modified|skipped"}) == 1'
        )
        assert {"not_modified", "skipped", "empty"} <= set(metrics_server.COLLECTOR_RUN_OUTCOMES)


# ---------------------------------------------------------------------------
# Multi-process: the compose deployment (task processes, DAG processor, metrics service)
# ---------------------------------------------------------------------------

_CHILD = r"""
import json
import sys
from unittest.mock import MagicMock

sys.path[:0] = [sys.argv[1], sys.argv[2]]
import edgeguard_pipeline as ep


class Probe:
    def __init__(self, misp_writer=None, **kwargs):
        pass

    def collect(self, limit=None, push_to_misp=True):
        return {"source": "o8_probe", "success": True, "count": 7, "failed": 0}


ep.run_collector_with_metrics("o8_probe", Probe, MagicMock(), limit=10)
flags = {
    "enabled": ep.ENABLE_PROMETHEUS_METRICS,
    "prometheus": ep.PROMETHEUS_AVAILABLE,
    "metrics_server": ep.METRICS_SERVER_AVAILABLE,
    "multiprocess": bool(ep.MULTIPROC_METRICS_DIR),
}
print("FLAGS=" + json.dumps(flags))
"""

# A scheduler or API server process: Airflow's listener manager loads the plugins folder named by
# AIRFLOW__CORE__PLUGINS_FOLDER, then each step changes the run's state the way Airflow does and
# calls the hook through Airflow's own code. After every step the process prints the mark as the
# ``metrics`` service would serve it (aggregated from the shared directory).
_LISTENER_CHILD = r"""
import json
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

sys.path.insert(0, sys.argv[1])
from airflow.api_fastapi.core_api.datamodels.dag_run import DagRunMutableStates
from airflow.api_fastapi.core_api.services.public import dag_run as dag_run_service
from airflow.listeners.listener import get_listener_manager
from airflow.models.dagrun import DagRun
from airflow.utils.state import DagRunState
from prometheus_client import generate_latest
from prometheus_client.parser import text_string_to_metric_families

import metrics_exporter

listeners = sorted(type(p).__module__ for p in get_listener_manager().pm.get_plugins())
print("LISTENERS=" + json.dumps(listeners))
dag_id = sys.argv[2]
run = DagRun(dag_id=dag_id, run_id="manual__probe", run_type="manual")


def mark():
    text = generate_latest(metrics_exporter.build_registry(None)).decode()
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            if sample.name == "edgeguard_dag_run_in_progress_start_timestamp" and sample.labels == {"dag_id": dag_id}:
                return sample.value
    return None


def set_state_in_database(*, dag, run_id, commit, session):
    # The database update of mark_tasks.set_dag_run_state_to_*; the listener call stays Airflow's.
    return [], []


for step in sys.argv[3:]:
    action, _, arg = step.partition("=")
    if action == "scheduler_start":
        # SchedulerJobRunner._start_queued_dagruns: RUNNING with start_date now, then the hook.
        run.state = DagRunState.RUNNING
        run.start_date = datetime.fromtimestamp(float(arg), timezone.utc)
        run.notify_dagrun_state_changed(msg="started")
    elif action == "scheduler_end":
        # DagRun.update_state, or the scheduler's dagrun_timeout branch for a failed run.
        run.state = DagRunState(arg)
        run.notify_dagrun_state_changed(msg="timed_out" if arg == "failed" else "success")
    elif action == "api":
        # PATCH /api/v2/dags/{dag_id}/dagRuns/{run_id} {"state": arg}: UI "Mark run as ...", `edgeguard dag kill`.
        dag_run_service.set_dag_run_state_to_failed = set_state_in_database
        dag_run_service.set_dag_run_state_to_success = set_state_in_database
        dag_run_service.patch_dag_run_state(
            dag=SimpleNamespace(dag_id=dag_id), dag_run=run, state=DagRunMutableStates(arg), session=None
        )
    else:
        raise SystemExit(f"unknown step {step}")
    print("MARK=" + json.dumps(mark()))
"""


def _child_env(tmp_path: Path, metrics_dir: Path) -> dict:
    env = dict(
        os.environ,
        PROMETHEUS_MULTIPROC_DIR=str(metrics_dir),
        NEO4J_PASSWORD="x",
        MISP_API_KEY="x",
        EDGEGUARD_ENV="dev",
        EDGEGUARD_BASELINE_LOCK_PATH=str(tmp_path / "no_such.lock"),
    )
    env.pop("EDGEGUARD_COLLECT_SOURCES", None)
    return env


def _run_child(tmp_path: Path, metrics_dir: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD, str(_DAGS), str(_SRC)],
        env=_child_env(tmp_path, metrics_dir),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-3000:]
    flags = [line for line in proc.stdout.splitlines() if line.startswith("FLAGS=")]
    assert flags and json.loads(flags[-1][len("FLAGS=") :]) == {
        "enabled": True,
        "prometheus": True,
        "metrics_server": True,
        "multiprocess": True,
    }, "the child must run in the compose metrics mode"


def _run_listener_child(tmp_path: Path, metrics_dir: Path, dag_id: str, *steps: str) -> list:
    """Run ``steps`` in a new Airflow process with the repository's plugins folder; the marks after each."""
    env = _child_env(tmp_path, metrics_dir)
    env.update(
        AIRFLOW_HOME=str(tmp_path / "airflow_home"),
        AIRFLOW__CORE__PLUGINS_FOLDER=str(_PLUGIN.parent),
        AIRFLOW__CORE__LOAD_EXAMPLES="false",
    )
    proc = subprocess.run(
        [sys.executable, "-c", _LISTENER_CHILD, str(_SRC), dag_id, *steps],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-3000:]
    lines = proc.stdout.splitlines()
    listeners = [json.loads(line[len("LISTENERS=") :]) for line in lines if line.startswith("LISTENERS=")]
    assert listeners == [[_PLUGIN.stem]], "Airflow loaded the plugin from the plugins folder"
    return [json.loads(line[len("MARK=") :]) for line in lines if line.startswith("MARK=")]


def _aggregate(metrics_dir: Path) -> dict:
    text = generate_latest(metrics_exporter.build_registry(str(metrics_dir))).decode()
    values = {}
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            values[(sample.name, tuple(sorted(sample.labels.items())))] = sample.value
    return values


def _value(values: dict, name: str, **labels) -> float | None:
    return values.get((name, tuple(sorted(labels.items()))))


class TestMultiProcess:
    def test_one_run_adds_its_count_once(self, tmp_path):
        metrics_dir = tmp_path / "metrics_multiproc"
        metrics_dir.mkdir()

        _run_child(tmp_path, metrics_dir)
        values = _aggregate(metrics_dir)
        collected = _value(
            values, "edgeguard_indicators_collected_total", source="o8_probe", zone="global", status="success"
        )
        assert collected == 7.0, "one run of 7 indicators adds 7 (it added 14 when both helpers counted)"
        assert _value(values, "edgeguard_misp_push_duration_seconds_count", source="o8_probe") == 1.0
        assert _value(values, "edgeguard_collector_last_run_outcome", source="o8_probe", outcome="collected") == 1.0

    def test_the_scheduler_and_the_api_server_keep_the_run_mark(self, tmp_path):
        """Each step runs in the process Airflow runs it in, so the ``mostrecent`` merge is exercised.

        A run marked failed by hand goes through the API server, which runs no DAG-level callback:
        with the former callbacks the mark kept the run's start and EdgeGuardDAGRunStuck fired once
        the start was older than the limit, until the DAG's next run.
        """
        metrics_dir = tmp_path / "metrics_multiproc"
        metrics_dir.mkdir()
        dag_id = "edgeguard_baseline"
        start = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc).timestamp()

        assert _run_listener_child(tmp_path, metrics_dir, dag_id, f"scheduler_start={start}") == [start]
        assert _run_listener_child(tmp_path, metrics_dir, dag_id, "api=failed") == [0.0]

        later = start + 3 * 86400
        steps = (f"scheduler_start={later}", "scheduler_end=failed", f"scheduler_start={later + 3600}")
        assert _run_listener_child(tmp_path, metrics_dir, dag_id, *steps) == [later, 0.0, later + 3600]
        assert _run_listener_child(tmp_path, metrics_dir, dag_id, "api=success") == [0.0]

        last = later + 7 * 86400
        steps = (f"scheduler_start={last}", "scheduler_end=success")
        assert _run_listener_child(tmp_path, metrics_dir, dag_id, *steps) == [last, 0.0]
        assert _value(_aggregate(metrics_dir), "edgeguard_dag_run_in_progress_start_timestamp", dag_id=dag_id) == 0.0


class TestReportRecordAlerts:
    """2026-11-28: the four report-record alerts (build spec §3.7, B27): the report_pending list of a collector
    (waiting more than a day, records given up) and the sync's report rows (rejected or invalid) and steps (failed)."""

    @staticmethod
    def _group_of(name: str) -> str:
        return next(g["name"] for g in _RULES["groups"] for r in g["rules"] if r.get("alert") == name)

    def test_report_pending_waiting(self):
        rule = _rule("EdgeGuardReportPendingWaiting")
        assert _norm(rule["expr"]) == (
            "edgeguard_report_pending_records > 0 and on (source) "
            "(time() - edgeguard_report_pending_oldest_failure_timestamp_seconds) > 86400"
        )
        assert rule["for"] == "30m" and rule["labels"] == {"severity": "warning", "component": "collector"}
        assert self._group_of("EdgeGuardReportPendingWaiting") == "edgeguard_collection"

    def test_report_pending_given_up_has_the_first_series_clause(self):
        rule = _rule("EdgeGuardReportPendingGivenUp")
        metric = "edgeguard_report_pending_given_up_total"
        assert _norm(rule["expr"]) == (
            f"sum by (source) (increase({metric}[24h])) > 0 or "
            f"( sum by (source) ({metric}) > 0 unless sum by (source) ({metric} offset 24h) )"
        )
        assert rule["for"] == "0m" and rule["labels"] == {"severity": "warning", "component": "collector"}

    def test_sync_report_records_rejected_reads_the_counter(self):
        rule = _rule("EdgeGuardSyncReportRecordsRejected")
        metric = "edgeguard_sync_report_records_rejected_total"
        assert _norm(rule["expr"]) == (
            f"sum by (source) (increase({metric}[4d])) > 0 or "
            f"( sum by (source) ({metric}) > 0 unless sum by (source) ({metric} offset 4d) )"
        ), "the window covers the longest gap between two syncs that count a row (about 64 h, the daily schedule)"
        assert "4 days" in rule["annotations"]["summary"]
        assert rule["for"] == "0m" and rule["labels"] == {"severity": "warning", "component": "sync"}
        assert self._group_of("EdgeGuardSyncReportRecordsRejected") == "edgeguard_sync_integrity"

    def test_sync_report_errors(self):
        rule = _rule("EdgeGuardSyncReportErrors")
        assert _norm(rule["expr"]) == "edgeguard_sync_report_errors > 0"
        assert rule["for"] == "10m" and rule["labels"] == {"severity": "warning", "component": "sync"}

    def test_the_docs_name_them(self):
        names = (
            "EdgeGuardReportPendingWaiting",
            "EdgeGuardReportPendingGivenUp",
            "EdgeGuardSyncReportRecordsRejected",
            "EdgeGuardSyncReportErrors",
        )
        setup = (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text().split("\n## History", 1)[0]
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        severity = runbook.split("## Prometheus alert → paging severity", 1)[1].split("\n## ", 1)[0]
        for name in names:
            assert f"| `{name}` |" in setup, name
            assert f"| `{name}` | warning |" in severity, name
        section = runbook.split("## Report records in the MISP → Neo4j sync", 1)[1].split("\n## ", 1)[0]
        for text in (
            "[REPORT-SYNC-FAILED]",
            "[REPORT-SYNC-RECONCILE-REFUSED]",
            "[REPORT-BINDING-ORG]",
            "EDGEGUARD_REPORT_SYNC_MAX_DELETIONS",
            "last_sync",
            "edgeguard_sync_report_errors",
        ):
            assert text in section, text
        for metric in (
            "edgeguard_sync_report_records",
            "edgeguard_sync_report_nodes_deleted",
            "edgeguard_sync_report_errors",
            "edgeguard_sync_report_members_unresolved",
            "edgeguard_sync_report_records_rejected_total",
        ):
            assert f"| `{metric}` |" in setup, metric

    def test_the_recorder_sets_every_pair_and_adds_the_rejected_rows(self):
        def sample(name, **labels):
            return REGISTRY.get_sample_value(name, labels)

        before = sample("edgeguard_sync_report_records_rejected_total", source="cisa_ics", reason="invalid/block") or 0
        records = {"cisa_ics": {"listed": 3, "written": 2, "invalid": 1, "rejected": 0}}
        metrics_server.record_sync_report_records(
            records,
            {"cisa_ics": {"row_deleted": 4, "event_gone": 0}},
            2,
            {"cisa_ics": {"cves": 7, "sectors": 0}},
            rejected={"cisa_ics": {"invalid/block": 1, "rejected/org": 0}},
        )
        assert sample("edgeguard_sync_report_records", source="cisa_ics", outcome="written") == 2
        assert sample("edgeguard_sync_report_records", source="cisa_ics", outcome="rejected") == 0
        assert sample("edgeguard_sync_report_nodes_deleted", source="cisa_ics", reason="row_deleted") == 4
        assert sample("edgeguard_sync_report_errors") == 2
        assert sample("edgeguard_sync_report_members_unresolved", source="cisa_ics", kind="cves") == 7
        assert sample("edgeguard_sync_report_records_rejected_total", source="cisa_ics", reason="invalid/block") == (
            before + 1
        )
        metrics_server.record_sync_report_records({"cisa_ics": {"written": 0}}, {}, 0, {})
        assert sample("edgeguard_sync_report_records", source="cisa_ics", outcome="written") == 0, "reset each run"
        assert sample("edgeguard_sync_report_errors") == 0


class TestRetractionSignals:
    """The gauges and alerts of what the sync takes off the graph (2026-12-24)."""

    def test_the_alerts(self):
        failed, incomplete = _rule("EdgeGuardSyncRetractionFailed"), _rule("EdgeGuardSyncEventsIncomplete")
        assert _norm(failed["expr"]) == "edgeguard_sync_record_retraction_errors > 0"
        assert (
            _norm(incomplete["expr"]) == "edgeguard_sync_events_incomplete > 0.01 * edgeguard_sync_events_index_total"
        )
        for rule in (failed, incomplete):
            assert rule["for"] == "10m" and rule["labels"] == {"severity": "warning", "component": "sync"}

    def test_the_docs_name_them(self):
        setup = (_ROOT / "docs" / "PROMETHEUS_SETUP.md").read_text().split("\n## History", 1)[0]
        runbook = (_ROOT / "docs" / "RUNBOOK.md").read_text()
        severity = runbook.split("## Prometheus alert → paging severity", 1)[1].split("\n## ", 1)[0]
        for name in ("EdgeGuardSyncRetractionFailed", "EdgeGuardSyncEventsIncomplete"):
            assert f"| `{name}` |" in setup and f"| `{name}` | warning |" in severity, name
        section = runbook.split("## What MISP no longer holds", 1)[1].split("\n## ", 1)[0]
        metrics = (
            "edgeguard_sync_record_entries",
            "edgeguard_sync_record_retraction_errors",
            "edgeguard_sync_events_incomplete",
        )
        for metric in metrics:
            assert f"| `{metric}` |" in setup and metric in section, metric
        source = (_ROOT / "src" / "run_misp_to_neo4j.py").read_text()
        for token in (
            "[RECORD-RETRACT]",
            "[RECORD-RETRACT-REFUSED]",
            "[RECORD-RETRACT-FAILED]",
            "[RECORD-RETRACT-INCOMPLETE]",
        ):
            assert token in section and token in source, token
        assert "EDGEGUARD_RECORD_RETRACTION_MAX" in section

    def test_every_outcome_is_set_and_reset(self):
        def sample(name, **labels):
            return REGISTRY.get_sample_value(name, labels)

        metrics_server.record_sync_retraction({"retracted": 4, "closed": 2}, 1, 3)
        got = {o: sample("edgeguard_sync_record_entries", outcome=o) for o in metrics_server.RETRACTION_OUTCOMES}
        assert got == {"retracted": 4, "closed": 2, "moved_unconfirmed": 0, "refused": 0}
        assert sample("edgeguard_sync_record_retraction_errors") == 1
        assert sample("edgeguard_sync_events_incomplete") == 3
        metrics_server.record_sync_retraction({}, 0, 0)
        assert all(sample("edgeguard_sync_record_entries", outcome=o) == 0 for o in metrics_server.RETRACTION_OUTCOMES)
        assert sample("edgeguard_sync_record_retraction_errors") == 0
