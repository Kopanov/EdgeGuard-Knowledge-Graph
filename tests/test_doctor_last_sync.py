"""``edgeguard doctor`` warns when the last MISP -> Neo4j sync started more than 3 days ago (2026-11-28).

The sync runs daily at 03:00 UTC. The state file holds the start of the last successful sync until the next one
succeeds, at most about 64 h at the default limit of ``run_neo4j_sync``; with the 72 h schedule the check warned only
after 7 days, so six missed daily syncs passed it. ``check_last_sync`` reads ``<repo>/state`` first; the tests point
the repository root at a temporary directory, so nothing is written to the checkout.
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


def test_the_threshold_is_above_the_longest_normal_wait():
    """At most about 64 h between two stamps at the default 8 h limit: the successful attempt, the rest of its run,
    the next run's two failed attempts with their delays and its third attempt."""
    assert edgeguard.LAST_SYNC_WARN_AFTER == timedelta(days=3)
    longest = (
        timedelta(hours=8)
        + timedelta(hours=31, minutes=15)
        + timedelta(minutes=32)
        + 2 * timedelta(hours=8, minutes=5)
        + timedelta(hours=8)
    )
    assert longest < edgeguard.LAST_SYNC_WARN_AFTER


def test_doctor_only_warns_on_it():
    """The check reports through ``warn``: it never fails doctor."""
    source = open(edgeguard.__file__, encoding="utf-8").read()
    block = source.split("ok_flag, msg = check_last_sync()", 1)[1].split("# Check sources", 1)[0]
    assert "warn(msg)" in block and "all_ok = False" not in block
