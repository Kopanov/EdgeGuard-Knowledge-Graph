"""``edgeguard doctor`` warns when the last MISP -> Neo4j sync started more than 3 days ago (2026-11-28).

The sync runs daily at 03:00 UTC. The state file holds the start of the last successful sync until the next one
succeeds, at most 63 h 57 min at the default limit of ``run_neo4j_sync``; with the 72 h schedule the check warned only
after 7 days, so six missed daily syncs passed it. The threshold is checked against the DAG's own tasks in
``tests/test_monitoring_signals.py`` (``TestSyncStaleness``, with the stale-alert derivations; 2026-11-29 review: this
file summed fixed numbers). ``check_last_sync`` reads ``<repo>/state`` first; the tests point the repository root at a
temporary directory, so nothing is written to the checkout.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import edgeguard  # noqa: E402


@pytest.fixture
def state_file(tmp_path, monkeypatch):
    """The state file ``check_last_sync`` reads first, under a temporary repository root."""
    monkeypatch.setattr(edgeguard, "SCRIPT_DIR", str(tmp_path / "src"))
    (tmp_path / "state").mkdir()
    return tmp_path / "state" / "edgeguard_last_neo4j_sync.json"


def _stamp(path, started: datetime) -> None:
    path.write_text(json.dumps({"last_sync": started.isoformat(), "report_nodes": 3}))


def test_a_sync_less_than_3_days_ago_passes(state_file):
    _stamp(state_file, datetime.now(timezone.utc) - timedelta(days=2, hours=23))
    ok, message = edgeguard.check_last_sync()
    assert ok is True and "h ago" in message, message


def test_a_sync_more_than_3_days_ago_warns(state_file):
    _stamp(state_file, datetime.now(timezone.utc) - timedelta(days=3, minutes=5))
    ok, message = edgeguard.check_last_sync()
    assert ok is False and "(3d ago)" in message, message


def test_doctor_only_warns_on_it():
    """The check reports through ``warn``: it never fails doctor."""
    source = open(edgeguard.__file__, encoding="utf-8").read()
    block = source.split("ok_flag, msg = check_last_sync()", 1)[1].split("# Check sources", 1)[0]
    assert "warn(msg)" in block and "all_ok = False" not in block
