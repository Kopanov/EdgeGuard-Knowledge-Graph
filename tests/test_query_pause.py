"""The pause between two writes to Neo4j (``query_pause``).

By default nothing sleeps: a fixed pause between batches adds hours of idle time to a full sync. An operator whose Neo4j
is short of memory sets ``EDGEGUARD_QUERY_PAUSE_SECONDS``, so every loop that sends batch after batch has to call the
pause between two of them, and no loop may sleep on its own.
"""

from __future__ import annotations

import ast
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import build_relationships  # noqa: E402
import enrichment_jobs  # noqa: E402
import link_tlp  # noqa: E402
import query_pause  # noqa: E402
import run_misp_to_neo4j  # noqa: E402

# ---------------------------------------------------------------------------
# query_pause helper — direct contract
# ---------------------------------------------------------------------------


def test_query_pause_seconds_default_is_zero(monkeypatch):
    monkeypatch.delenv("EDGEGUARD_QUERY_PAUSE_SECONDS", raising=False)
    from query_pause import query_pause_seconds

    assert query_pause_seconds() == 0.0


def test_query_pause_seconds_reads_env_value(monkeypatch):
    """Operators on memory-constrained Neo4j can opt in to pacing."""
    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "1.5")
    from query_pause import query_pause_seconds

    assert query_pause_seconds() == 1.5


def test_query_pause_seconds_handles_malformed_env_gracefully(monkeypatch):
    """Operator typo (``"abc"`` or ``"3 seconds"``) must not crash —
    fall back to 0 with a debug log."""
    from query_pause import query_pause_seconds

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "abc")
    assert query_pause_seconds() == 0.0

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "3 seconds")
    assert query_pause_seconds() == 0.0

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "")
    assert query_pause_seconds() == 0.0


def test_query_pause_seconds_negative_treated_as_zero(monkeypatch):
    """Defensive: a negative value (operator typo with the sign) must
    NOT crash time.sleep — clamp to 0."""
    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "-5")
    from query_pause import query_pause_seconds

    assert query_pause_seconds() == 0.0


def test_query_pause_seconds_inf_clamped_to_max(monkeypatch):
    """``inf`` is a number to ``float()``; a worker that sleeps for it never comes back."""
    from query_pause import _MAX_PAUSE_SECS, query_pause_seconds

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "inf")
    result = query_pause_seconds()
    assert result == float(_MAX_PAUSE_SECS), f"inf must be clamped to _MAX_PAUSE_SECS ({_MAX_PAUSE_SECS}); got {result}"

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "Infinity")
    assert query_pause_seconds() == float(_MAX_PAUSE_SECS)


def test_query_pause_seconds_absurdly_large_clamped_to_max(monkeypatch):
    """Same cap applies to large finite values — operator setting
    ``999999`` (10+ days) typed too many digits; refuse silently."""
    from query_pause import _MAX_PAUSE_SECS, query_pause_seconds

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "999999")
    assert query_pause_seconds() == float(_MAX_PAUSE_SECS)


def test_query_pause_seconds_value_at_cap_is_returned_unchanged(monkeypatch):
    """Boundary: exactly ``_MAX_PAUSE_SECS`` is allowed."""
    from query_pause import _MAX_PAUSE_SECS, query_pause_seconds

    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", str(_MAX_PAUSE_SECS))
    assert query_pause_seconds() == float(_MAX_PAUSE_SECS)


def test_query_pause_skips_sleep_when_env_unset(monkeypatch):
    """The skipping must be at the call-site level — query_pause()
    must NOT call time.sleep() at all when seconds is 0. Otherwise
    we still pay context-switch overhead millions of times across
    a baseline run."""
    monkeypatch.delenv("EDGEGUARD_QUERY_PAUSE_SECONDS", raising=False)

    with patch.object(time, "sleep") as mock_sleep:
        from query_pause import query_pause

        query_pause()
        mock_sleep.assert_not_called()


def test_query_pause_calls_sleep_when_env_set(monkeypatch):
    """When operator opts in, time.sleep IS called with the configured value."""
    monkeypatch.setenv("EDGEGUARD_QUERY_PAUSE_SECONDS", "0.5")

    # Patch time.sleep at the query_pause module level (where it's imported)
    import query_pause as qp_mod

    with patch.object(qp_mod.time, "sleep") as mock_sleep:
        qp_mod.query_pause()
        mock_sleep.assert_called_once_with(0.5)


# ---------------------------------------------------------------------------
# The loops that pause
# ---------------------------------------------------------------------------


@pytest.fixture
def events(monkeypatch):
    """What the loop under test does, in order; ``pause`` for the helper. A sleep of its own fails the test."""
    happened: list = []
    for module in (build_relationships, run_misp_to_neo4j):
        monkeypatch.setattr(module, "query_pause", lambda: happened.append("pause"))
    monkeypatch.setattr(time, "sleep", lambda seconds: pytest.fail(f"slept {seconds} s outside query_pause"))
    return happened


def test_the_sync_pauses_between_two_chunks(events, monkeypatch):
    monkeypatch.setenv("EDGEGUARD_NEO4J_SYNC_CHUNK_SIZE", "2")
    sync = run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=MagicMock())
    monkeypatch.setattr(sync, "_sync_to_neo4j_chunk", lambda items: events.append(len(items)) or (len(items), 0))
    items = [{"type": "malware", "name": f"Family{n}", "tag": "alienvault_otx"} for n in range(5)]
    assert sync.sync_to_neo4j(items) == (5, 0)
    assert events == [2, "pause", 2, "pause", 1]


def test_the_sync_pauses_between_two_pages_of_a_large_event(events, monkeypatch):
    sync = run_misp_to_neo4j.MISPToNeo4jSync(neo4j_client=MagicMock())
    monkeypatch.setattr(sync, "_ATTR_PAGE_SIZE", 1)
    monkeypatch.setattr(sync, "sync_to_neo4j", lambda items: events.append([i["value"] for i in items]) or (1, 0))
    values = ("192.0.2.1", "192.0.2.2")
    attributes = [
        {"id": str(n), "uuid": f"a-{n}", "type": "ip-dst", "value": value, "Tag": [{"name": "source:AlienVault-OTX"}]}
        for n, value in enumerate(values, 1)
    ]
    event = {"id": "7", "uuid": "e-7", "info": "EdgeGuard-ENERGY-alienvault_otx-indicators-2026-11-01", "Tag": []}
    assert sync._process_large_event_paged("7", event, attributes) == (2, 0)
    assert events[:3] == [[values[0]], "pause", [values[1]]]


def test_the_relationship_build_pauses_after_each_group_of_writes(events, monkeypatch):
    """One pause after the node writes and one after the link writes: both write over the whole graph."""
    br = build_relationships
    monkeypatch.setattr(br, "Neo4jClient", MagicMock)
    monkeypatch.setattr(br, "_read_link_levels", lambda client: link_tlp.EMPTY_LINK_LEVELS)
    monkeypatch.setattr(br, "_revoked_ids_step", lambda client: "ok")
    monkeypatch.setattr(br, "_otx_node_lists_step", lambda client, params: events.append("node lists") or "ok")
    monkeypatch.setattr(br, "_compile_nodes_step", lambda client, levels: events.append("nodes") or "ok")
    monkeypatch.setattr(br, "_compile_kinds_step", lambda client, levels, stats: events.append("links") or 0)
    br.build_relationships()
    assert events == ["node lists", "nodes", "pause", "links", "pause"]


def test_enrichment_jobs_uses_query_pause_in_hot_paths():
    """Read in the source: each loop that sends batch after batch pauses. A new loop adds a pause, and one here."""
    tree = ast.parse(Path(enrichment_jobs.__file__).read_text(encoding="utf-8"))
    calls = [ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert calls.count("query_pause") == 11 and "time.sleep" not in calls


def test_query_pause_module_has_docstring_documenting_env_var():
    assert "EDGEGUARD_QUERY_PAUSE_SECONDS" in query_pause.__doc__
