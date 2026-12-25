"""
Tests for the batching logic in build_relationships.py.

Verifies that _safe_run_batched correctly constructs apoc.periodic.iterate
Cypher and handles success/partial-failure/error cases.
"""

import logging
import os
import sys
from unittest.mock import MagicMock

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from build_relationships import _safe_run_batched  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_client():
    """Return a MagicMock that acts as a Neo4jClient for _safe_run_batched."""
    client = MagicMock()
    return client


# ===========================================================================
# 1. _safe_run_batched constructs correct apoc.periodic.iterate Cypher
# ===========================================================================


class TestBatchedCypherConstruction:
    """Verify the Cypher string passed to client.run()."""

    def test_contains_apoc_periodic_iterate(self):
        client = _mock_client()
        client.run.return_value = [{"count": 10, "batches": 1, "errorMessages": []}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "test_key")
        query = client.run.call_args[0][0]
        assert "CALL apoc.periodic.iterate" in query

    def test_contains_batch_size_5000(self):
        client = _mock_client()
        client.run.return_value = [{"count": 10, "batches": 1, "errorMessages": []}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "test_key")
        query = client.run.call_args[0][0]
        assert "batchSize: 5000" in query

    def test_contains_parallel_false(self):
        client = _mock_client()
        client.run.return_value = [{"count": 10, "batches": 1, "errorMessages": []}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "test_key")
        query = client.run.call_args[0][0]
        assert "parallel: false" in query

    def test_custom_batch_size(self):
        client = _mock_client()
        client.run.return_value = [{"count": 10, "batches": 1, "errorMessages": []}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "test_key", batch_size=500)
        query = client.run.call_args[0][0]
        assert "batchSize: 500" in query


# ===========================================================================
# 2. _safe_run_batched handles successful result
# ===========================================================================


class TestBatchedSuccess:
    """Verify stats and return value on a clean run."""

    def test_returns_true(self):
        client = _mock_client()
        client.run.return_value = [{"count": 100, "batches": 5, "errorMessages": []}]
        stats = {}
        result = _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "ok_key")
        assert result is True

    def test_stats_updated(self):
        client = _mock_client()
        client.run.return_value = [{"count": 100, "batches": 5, "errorMessages": []}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "ok_key")
        assert stats["ok_key"] == 100

    def test_empty_result(self):
        """apoc.periodic.iterate always returns one row, even when the
        outer query matches nothing (checked on Neo4j 2026 + APOC 2026.03.1:
        total=0, batches=1). Neo4jClient.run returns [] only when it swallowed
        a syntax or terminal database error, so [] is a failed step, not
        "0 (no matches)"."""
        client = _mock_client()
        client.run.return_value = []
        stats = {}
        result = _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "empty_key")
        assert result is False
        assert stats["empty_key"] == 0


# ===========================================================================
# 3. _safe_run_batched handles partial failure
# ===========================================================================


class TestBatchedPartialFailure:
    """Verify behaviour when apoc.periodic.iterate reports errorMessages."""

    def test_returns_false_on_partial(self):
        """PR #33 round 13: errorMessages > 0 now flips the return value to
        False so the caller's failures counter reflects partial APOC errors.
        Prior to round 13 this returned True (silent partial-failure)."""
        client = _mock_client()
        client.run.return_value = [{"count": 80, "batches": 5, "errorMessages": {"some error": 1}}]
        stats = {}
        result = _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "partial_key")
        assert result is False, (
            "round 13: partial APOC errorMessages must flip return value to False — previously returned True silently"
        )

    def test_stats_updated_on_partial(self):
        client = _mock_client()
        client.run.return_value = [{"count": 80, "batches": 5, "errorMessages": {"some error": 1}}]
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "partial_key")
        assert stats["partial_key"] == 80

    def test_warning_logged_on_partial(self, caplog):
        client = _mock_client()
        client.run.return_value = [{"count": 80, "batches": 5, "errorMessages": {"some error": 1}}]
        stats = {}
        with caplog.at_level(logging.WARNING):
            _safe_run_batched(client, "test-label", "MATCH (n) RETURN n", "SET n.x = 1", stats, "partial_key")
        assert any("PARTIAL" in rec.message and "test-label" in rec.message for rec in caplog.records)


# ===========================================================================
# 4. _safe_run_batched handles complete failure (exception)
# ===========================================================================


class TestBatchedCompleteFailure:
    """Verify behaviour when client.run() raises an exception."""

    def test_returns_false(self):
        client = _mock_client()
        client.run.side_effect = Exception("Neo4j OOM")
        stats = {}
        result = _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "fail_key")
        assert result is False

    def test_stats_set_to_zero(self):
        client = _mock_client()
        client.run.side_effect = Exception("Neo4j OOM")
        stats = {}
        _safe_run_batched(client, "test", "MATCH (n) RETURN n", "SET n.x = 1", stats, "fail_key")
        assert stats["fail_key"] == 0
