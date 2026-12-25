"""The backup gate of the fresh baseline under ``wipe_scope=all`` on a database shared with ResilMesh (2026-12-03).

The gate's clean-install skip ("nothing to back up") looked only at EdgeGuard-managed Neo4j nodes and
EdgeGuard MISP events. ``wipe_scope=all`` (CLI ``--wipe-all``) deletes every node (``clear_all``), so a
database holding only ResilMesh nodes passed as a clean install and was wiped without a backup, through
the CLI and through a DAG trigger alike. The skip now needs, under ``wipe_scope=all``, a readable total
node count of 0 (``baseline_clean.clean_install_skips_backup_gate``); an unreadable count enforces the
gate. The DAG trusts the CLI's ``backup_check_passed_cli`` under ``wipe_scope=all`` only together with
``backup_check_wipe_scope: "all"``.

Also here: ``probe_baseline_state()`` without a client read the total with the caller's ``None`` instead
of the connection it opened, so the blast radius of ``edgeguard fresh-baseline`` never showed the nodes
not created by EdgeGuard. And a COUNT query without a row (``Neo4jClient.run`` returns ``[]`` for a
terminal error) is a failed read, not a count of 0, for the total and for the EdgeGuard count alike.

The tests run the real ``probe_baseline_state`` and ``Neo4jClient`` statements against the in-memory
graph of ``test_clear_neo4j_script`` (MISP and the checkpoint file are stubbed as empty). On the DAG
path the real ``reset_baseline_data`` runs when the gate lets the wipe through, so a gate that fails
open deletes the graph's nodes.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import List

import pytest
from stub_cleanup import dag_module_import
from test_clear_neo4j_script import _client, _Graph

import baseline_clean
import destructive_ops_audit
import edgeguard
import neo4j_client

_REPO = Path(__file__).resolve().parent.parent
_ALL_NODES_COUNT = "MATCH (n) RETURN count(n) AS cnt"
_EDGEGUARD_COUNT = "MATCH (n) WHERE n.edgeguard_managed = true RETURN count(n) AS cnt"


def _partner_only() -> _Graph:
    """ResilMesh's nodes and no EdgeGuard node: a first install on a shared database."""
    g = _Graph()
    host = g.add_node("Host", hostname="srv-01")
    vuln = g.add_node("Vulnerability", cve_id="CVE-2023-9999", status="open")
    g.add_node("CVE", cve_id="CVE-2023-9999")
    g.add_rel(host, "HAS_VULNERABILITY", vuln)
    return g


def _shared() -> _Graph:
    """Two EdgeGuard nodes beside the three partner nodes."""
    g = _partner_only()
    g.add_node("Indicator", value="203.0.113.7", edgeguard_managed=True)
    g.add_node("Malware", name="emotet", edgeguard_managed=True)
    return g


@pytest.fixture
def stores(monkeypatch, tmp_path):
    """Neo4j is the in-memory graph set by ``use``; MISP holds no EdgeGuard event, the checkpoint file is empty."""
    holder = SimpleNamespace(graph=_Graph())

    def use(graph: _Graph) -> _Graph:
        holder.graph = graph
        return graph

    real_class = neo4j_client.Neo4jClient

    def _new_client(*_a, **_kw):
        # ``_client`` builds the real class on ``neo4j_client.Neo4jClient``: restore it for the build.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(neo4j_client, "Neo4jClient", real_class)
            return _client(holder.graph)

    monkeypatch.setattr(neo4j_client, "Neo4jClient", _new_client)
    monkeypatch.setattr(baseline_clean, "_probe_misp", lambda *a, **kw: (0, None))
    monkeypatch.setattr(baseline_clean, "_probe_checkpoint", lambda: (0, None))
    monkeypatch.setattr(baseline_clean, "_wipe_checkpoints", lambda: None)
    monkeypatch.setattr(baseline_clean, "_wipe_misp_events", lambda *a, **kw: 0)
    monkeypatch.setattr(baseline_clean.time, "sleep", lambda _s: None)
    monkeypatch.setenv(destructive_ops_audit.AUDIT_PATH_ENV, str(tmp_path / "destructive_ops.jsonl"))
    monkeypatch.setenv("EDGEGUARD_BASELINE_LOCK_PATH", str(tmp_path / "baseline_in_progress.lock"))
    monkeypatch.delenv("EDGEGUARD_LAST_BACKUP_AT", raising=False)
    return use


def _swallowed_error(graph: _Graph, statement: str) -> None:
    """The first ``statement`` raises a terminal Neo4j error, which ``Neo4jClient.run`` turns into ``[]``."""
    graph.fail_nth = (statement, 1, neo4j_client.neo4j_exceptions.CypherSyntaxError("injected terminal error"))


def _recent_backup(monkeypatch) -> None:
    monkeypatch.setenv("EDGEGUARD_LAST_BACKUP_AT", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


# --------------------------------------------------------------------------- #
# The probe: the total is read with the connection the probe opened
# --------------------------------------------------------------------------- #


class TestProbeTotal:
    def test_the_probe_without_a_client_reads_the_total_and_the_blast_radius_shows_it(self, stores):
        stores(_shared())
        state = baseline_clean.probe_baseline_state()
        assert (state.neo4j_count, state.neo4j_total_count, state.neo4j_total_ok) == (2, 5, True)
        assert "3 not created by EdgeGuard" in state.render_summary()

    def test_an_unreadable_total_is_reported_as_such(self, stores):
        graph = stores(_shared())
        graph.fail_on = _ALL_NODES_COUNT
        state = baseline_clean.probe_baseline_state()
        assert state.neo4j_ok and state.neo4j_count == 2
        assert state.neo4j_total_ok is False

    def test_an_unreadable_total_is_named_in_the_blast_radius(self, stores):
        """The summary says the total is unreadable instead of leaving the line out."""
        graph = stores(_shared())
        graph.fail_on = _ALL_NODES_COUNT
        text = baseline_clean.probe_baseline_state().render_summary()
        line = next(ln for ln in text.splitlines() if "Neo4j nodes in total:" in ln)
        assert "unreadable" in line

    def test_a_total_without_a_row_is_unreadable_not_zero(self, stores):
        """``Neo4jClient.run`` returns ``[]`` for a terminal error; a COUNT query always returns one row."""
        graph = stores(_partner_only())
        _swallowed_error(graph, _ALL_NODES_COUNT)
        state = baseline_clean.probe_baseline_state()
        assert state.neo4j_ok and state.neo4j_count == 0
        assert state.neo4j_total_ok is False

    def test_an_edgeguard_count_without_a_row_is_a_failed_probe(self, stores):
        graph = stores(_shared())
        _swallowed_error(graph, _EDGEGUARD_COUNT)
        state = baseline_clean.probe_baseline_state()
        assert state.neo4j_ok is False and state.neo4j_error
        assert state.neo4j_total_ok is False

    def test_an_empty_database_still_reads_zero(self, stores):
        stores(_Graph())
        state = baseline_clean.probe_baseline_state()
        assert (state.neo4j_ok, state.neo4j_count, state.neo4j_total_ok, state.neo4j_total_count) == (True, 0, True, 0)

    def test_an_unreachable_neo4j_has_no_readable_total(self, stores, monkeypatch):
        stores(_shared())
        client = neo4j_client.Neo4jClient()
        client.connect = lambda: False  # type: ignore[method-assign]
        monkeypatch.setattr(neo4j_client, "Neo4jClient", lambda *a, **kw: client)
        state = baseline_clean.probe_baseline_state()
        assert not state.neo4j_ok and not state.neo4j_total_ok


# --------------------------------------------------------------------------- #
# CLI: edgeguard fresh-baseline
# --------------------------------------------------------------------------- #


@pytest.fixture
def cli(monkeypatch):
    """Airflow is ready (its check has its own tests); the trigger is recorded instead of sent."""
    triggered: List[dict] = []

    def _trigger(conf_json: str):
        triggered.append(json.loads(conf_json))
        return 0, "manual__2026-12-03T00:00:00+00:00"

    monkeypatch.setattr(edgeguard, "_baseline_trigger_gate", lambda **kwargs: None)
    monkeypatch.setattr(edgeguard, "_trigger_baseline_dag", _trigger)
    return triggered


def _fresh_baseline(capsys, **overrides):
    fields = dict(days=30, force=True, skip_backup_check=False, wipe_all=False, skip_airflow_check=False)
    fields.update(overrides)
    code = edgeguard.cmd_fresh_baseline(argparse.Namespace(**fields))
    captured = capsys.readouterr()
    return code, captured.out + captured.err


class TestCliGate:
    def test_wipe_all_on_partner_nodes_only_refuses_without_backup(self, stores, cli, capsys):
        stores(_partner_only())
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 2, out
        assert cli == []
        assert "BACKUP GATE FAILED" in out
        assert "the database holds 3 node(s)" in out
        assert "auto-skipped" not in out

    def test_wipe_all_on_an_empty_database_skips_as_before(self, stores, cli, capsys):
        stores(_Graph())
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 0, out
        assert "auto-skipped" in out
        assert cli == [
            {
                "fresh_baseline": True,
                "baseline_days": 30,
                "wipe_scope": "all",
                "backup_check_passed_cli": True,
                "backup_check_wipe_scope": "all",
            }
        ]

    def test_wipe_all_with_an_unreadable_total_refuses(self, stores, cli, capsys):
        graph = stores(_partner_only())
        graph.fail_on = _ALL_NODES_COUNT
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 2, out
        assert cli == []
        assert "an unreadable number of nodes" in out

    def test_wipe_all_with_a_total_without_a_row_refuses(self, stores, cli, capsys):
        """A terminal error swallowed into ``[]`` is not a total of 0: the partner nodes need the backup."""
        graph = stores(_partner_only())
        _swallowed_error(graph, _ALL_NODES_COUNT)
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 2, out
        assert cli == []
        assert "auto-skipped" not in out

    def test_edgeguard_scope_with_an_edgeguard_count_without_a_row_refuses(self, stores, cli, capsys):
        """The EdgeGuard count read as no row is a failed probe, not a clean install."""
        graph = stores(_shared())
        _swallowed_error(graph, _EDGEGUARD_COUNT)
        code, out = _fresh_baseline(capsys)
        assert code == 2, out
        assert cli == []
        assert "auto-skipped" not in out

    def test_edgeguard_scope_on_an_empty_database_skips_as_before(self, stores, cli, capsys):
        stores(_Graph())
        code, out = _fresh_baseline(capsys)
        assert code == 0, out
        assert "auto-skipped" in out
        assert cli[0]["backup_check_wipe_scope"] == "edgeguard"

    def test_edgeguard_scope_on_partner_nodes_only_skips_as_before(self, stores, cli, capsys):
        stores(_partner_only())
        code, out = _fresh_baseline(capsys)
        assert code == 0, out
        assert "auto-skipped" in out
        assert cli == [
            {
                "fresh_baseline": True,
                "baseline_days": 30,
                "backup_check_passed_cli": True,
                "backup_check_wipe_scope": "edgeguard",
            }
        ]

    def test_wipe_all_with_a_recent_backup_shows_the_partner_nodes_it_deletes(self, stores, cli, capsys, monkeypatch):
        stores(_shared())
        _recent_backup(monkeypatch)
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 0, out
        blast = out[out.index("You are about to permanently delete:") :]
        assert "Neo4j nodes in total:" in blast and "3 not created by EdgeGuard" in blast
        assert cli[0]["backup_check_wipe_scope"] == "all"

    def test_wipe_all_with_a_recent_backup_names_an_unreadable_total(self, stores, cli, capsys, monkeypatch):
        """The gate passes on the backup; the display must not silently omit the partner count."""
        graph = stores(_shared())
        graph.fail_on = _ALL_NODES_COUNT
        _recent_backup(monkeypatch)
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 0, out
        blast = out[out.index("You are about to permanently delete:") :]
        line = next(ln for ln in blast.splitlines() if "Neo4j nodes in total:" in ln)
        assert "unreadable" in line


# --------------------------------------------------------------------------- #
# reset_baseline_data: the verify of wipe_scope=all needs a total that was read
# --------------------------------------------------------------------------- #


def _reset(wipe_scope: str):
    return baseline_clean.reset_baseline_data(
        settle_seconds=0,
        verify_timeout_seconds=0.2,
        verify_poll_interval_seconds=0,
        wipe_scope=wipe_scope,
    )


class TestVerifyTotal:
    def test_wipe_all_verifies_on_a_readable_total_of_zero(self, stores):
        graph = stores(_shared())
        result = _reset(baseline_clean.WIPE_SCOPE_ALL)
        assert graph.node_ids() == set()
        assert result.after.neo4j_total_ok and result.after.neo4j_total_count == 0

    def test_wipe_all_with_an_unreadable_total_is_not_verified(self, stores):
        """The EdgeGuard counts read 0 after the wipe, but an unreadable total (reported as 0) is no
        evidence that the database is empty: the verify fails instead of reporting success."""
        graph = stores(_shared())
        graph.fail_on = _ALL_NODES_COUNT
        with pytest.raises(baseline_clean.BaselineCleanError, match="Neo4j total=unreadable") as exc:
            _reset(baseline_clean.WIPE_SCOPE_ALL)
        after = exc.value.partial_state
        assert after is not None and after.all_zero and not after.neo4j_total_ok

    def test_edgeguard_scope_verifies_without_the_total(self, stores):
        """Unchanged: the EdgeGuard-only wipe keeps the partner nodes and does not need the total."""
        graph = stores(_shared())
        graph.fail_on = _ALL_NODES_COUNT
        result = _reset(baseline_clean.WIPE_SCOPE_EDGEGUARD)
        assert len(graph.node_ids()) == 3
        assert result.after.all_zero


# --------------------------------------------------------------------------- #
# DAG: _baseline_clean with dag_run.conf
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def dag_module():
    spec = importlib.util.spec_from_file_location(
        "_dag_module_backup_gate_wipe_scope", _REPO / "dags" / "edgeguard_pipeline.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with dag_module_import():
        spec.loader.exec_module(module)
    return module


@pytest.fixture
def real_baseline_clean(monkeypatch):
    """The DAG imports ``baseline_clean`` lazily: the real module, whatever another test left in ``sys.modules``."""
    monkeypatch.setitem(sys.modules, "baseline_clean", baseline_clean)


def _baseline_clean(dag_module, conf: dict) -> None:
    dag_module._baseline_clean(dag_run=SimpleNamespace(conf=conf))


class TestDagGate:
    def test_wipe_all_on_partner_nodes_only_refuses_without_backup(self, dag_module, real_baseline_clean, stores):
        graph = stores(_partner_only())
        before = graph.node_ids()
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert graph.node_ids() == before, "the partner nodes must survive the refused wipe"

    def test_wipe_all_on_an_empty_database_skips_as_before(self, dag_module, real_baseline_clean, stores):
        graph = stores(_Graph())
        _baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert graph.node_ids() == set()
        assert any("DETACH DELETE" in q for q in graph.statements), "the wipe ran"

    def test_wipe_all_with_an_unreadable_total_refuses(self, dag_module, real_baseline_clean, stores):
        graph = stores(_partner_only())
        graph.fail_on = _ALL_NODES_COUNT
        before = graph.node_ids()
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert graph.node_ids() == before

    def test_wipe_all_with_a_total_without_a_row_refuses(self, dag_module, real_baseline_clean, stores):
        graph = stores(_partner_only())
        _swallowed_error(graph, _ALL_NODES_COUNT)
        before = graph.node_ids()
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, {"fresh_baseline": True, "wipe_scope": "all"})
        assert graph.node_ids() == before, "the partner nodes must survive the refused wipe"

    def test_edgeguard_scope_with_an_edgeguard_count_without_a_row_refuses(
        self, dag_module, real_baseline_clean, stores
    ):
        graph = stores(_shared())
        _swallowed_error(graph, _EDGEGUARD_COUNT)
        before = graph.node_ids()
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, {"fresh_baseline": True})
        assert graph.node_ids() == before

    @pytest.mark.parametrize("unreadable", ["neo4j", "misp", "checkpoint"])
    def test_a_store_that_cannot_be_read_is_no_clean_install(
        self, dag_module, real_baseline_clean, stores, monkeypatch, unreadable
    ):
        """A store that fails just when the gate reads it, and answers again afterwards: its count of 0 is no
        reason to skip the backup, else a run started in the Airflow UI deletes what it could not see."""

        def fails_once(failure, answer):
            answers = iter([failure])
            return lambda *a, **kw: next(answers, answer)

        graph = stores(_Graph())
        if unreadable == "neo4j":
            client = neo4j_client.Neo4jClient()
            client.connect = fails_once(False, True)  # type: ignore[method-assign]
            monkeypatch.setattr(neo4j_client, "Neo4jClient", lambda *a, **kw: client)
        elif unreadable == "misp":
            monkeypatch.setattr(baseline_clean, "_probe_misp", fails_once((0, "ConnectionError: refused"), (0, None)))
        else:
            monkeypatch.setattr(baseline_clean, "_probe_checkpoint", fails_once((0, "PermissionError"), (0, None)))
        wiped: List[str] = []
        monkeypatch.setattr(baseline_clean, "_wipe_misp_events", lambda *a, **kw: wiped.append("misp") or 0)
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, {"fresh_baseline": True})
        assert wiped == [] and not any("DELETE" in q for q in graph.statements)

    def test_edgeguard_scope_on_partner_nodes_only_skips_and_keeps_them(self, dag_module, real_baseline_clean, stores):
        graph = stores(_partner_only())
        before = graph.node_ids()
        _baseline_clean(dag_module, {"fresh_baseline": True})
        assert graph.node_ids() == before

    def test_a_cli_attestation_without_the_all_scope_does_not_cover_wipe_all(
        self, dag_module, real_baseline_clean, stores
    ):
        """The conf of an earlier CLI (or one written by hand) attests the EdgeGuard-only rule."""
        graph = stores(_partner_only())
        before = graph.node_ids()
        conf = {"fresh_baseline": True, "wipe_scope": "all", "backup_check_passed_cli": True}
        with pytest.raises(Exception, match="BASELINE_CLEAN refused"):
            _baseline_clean(dag_module, conf)
        assert graph.node_ids() == before

    def test_the_cli_conf_of_an_empty_database_runs_the_wipe_all(
        self, dag_module, real_baseline_clean, stores, cli, capsys
    ):
        """End to end: the conf the CLI sends after its scope-aware gate is trusted by the DAG."""
        graph = stores(_Graph())
        code, out = _fresh_baseline(capsys, wipe_all=True)
        assert code == 0, out
        graph.add_node("Host", hostname="added-after-the-cli-gate")
        _baseline_clean(dag_module, cli[0])
        assert graph.node_ids() == set()
