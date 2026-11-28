"""The report labels reach every place that lists node labels (2026-11-28; build spec PR4-13).

``ThreatReport`` (one node per OTX pulse record) and ``VulnerabilityAdvisory`` (one per CISA ICS advisory record)
are counted wherever EdgeGuard counts its labels: ``edgeguard stats`` (``STATS_LABEL_ORDER``), the health check's
node counts and its report, and the DAG's ``check_neo4j_quality`` (``tests/test_neo4j_quality_check_task.py``). The other
touchpoints are pinned where they live: ``_ALLOWED_NODE_LABELS`` / ``NODE_COUNT_LABELS`` /
``SECTOR_LABELLED_NODE_LABELS`` in ``tests/test_round26_invariants.py``, ``_REQUIRED_NODE_LABELS`` in
``tests/test_neo4j_client_guards.py``, the acceptance lists in ``tests/test_verify_fresh_baseline.py``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

REPORT_LABELS = ("ThreatReport", "VulnerabilityAdvisory")


def _assigned_tuple(path: Path, name: str):
    """The literal value of the module-level assignment *name* in *path* (read without importing)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        target = (
            node.target
            if isinstance(node, ast.AnnAssign)
            else (node.targets[0] if isinstance(node, ast.Assign) else None)
        )
        if isinstance(target, ast.Name) and target.id == name:
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} is not assigned in {path}")


def test_the_cli_stats_show_every_counted_label():
    """``edgeguard stats`` prints the labels of ``STATS_LABEL_ORDER`` only: a counted label missing there is
    counted and never shown."""
    order = _assigned_tuple(ROOT / "src" / "edgeguard.py", "STATS_LABEL_ORDER")
    counted = _assigned_tuple(ROOT / "src" / "neo4j_client.py", "_STATS_NODE_LABELS")
    assert len(order) == len(set(order))
    assert set(order) == set(counted) | {"Sources"}
    for label in REPORT_LABELS:
        assert label in order


def test_the_cli_reads_the_constant():
    source = (ROOT / "src" / "edgeguard.py").read_text(encoding="utf-8")
    assert "label_order = STATS_LABEL_ORDER" in source


def test_the_dag_quality_check_counts_the_report_labels():
    labels = _assigned_tuple(ROOT / "dags" / "edgeguard_pipeline.py", "_QUALITY_CHECK_LABELS")
    for label in REPORT_LABELS:
        assert label in labels


@pytest.fixture
def health_check(monkeypatch):
    import health_check as module

    stats = {
        "Vulnerability": 1, "Indicator": 2, "CVE": 3, "Malware": 4, "ThreatActor": 5, "Technique": 6,
        "Sources": 7, "sourced_relationships": 8, "ThreatReport": 9, "VulnerabilityAdvisory": 10,
    }  # fmt: skip

    class _Client:
        def __init__(self, **_kwargs):
            pass

        def connect(self):
            return True

        def get_stats(self):
            return dict(stats)

        def close(self):
            pass

    monkeypatch.setattr(module, "Neo4jClient", _Client)
    return module


def test_the_health_check_counts_the_report_nodes(health_check):
    counts = health_check.get_neo4j_node_counts(neo4j_uri="bolt://127.0.0.1:9", neo4j_user="u", neo4j_password="p")
    assert counts["threat_reports"] == 9
    assert counts["vulnerability_advisories"] == 10
    assert counts["indicators"] == 2 and counts["relationships"] == 8


def test_the_health_report_prints_the_report_counts(health_check):
    status = {
        "overall_healthy": True, "timestamp": "2026-11-28T00:00:00+00:00", "misp_healthy": True, "misp_details": {},
        "neo4j_healthy": True, "neo4j_details": {}, "last_pipeline_run": None,
        "node_counts": {"threat_reports": 9, "vulnerability_advisories": 10},
    }  # fmt: skip
    text = health_check.format_health_status(status)
    assert "Threat Reports: 9" in text and "Vulnerability Advisories: 10" in text
