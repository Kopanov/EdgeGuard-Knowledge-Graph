"""
PR-M3a + PR-M3b — Tier-A merge-determinism critical-bug fixes.

Two CRITICAL findings from the 2026-04-20 comprehensive audit — each
would silently corrupt a 730-day baseline graph even if every other
Tier-A fix landed.

## §5-MD-C1 (PR-M3a) — Indicator value canonicalization

``merge_indicators_batch`` canonicalizes ``value`` via
``canonicalize_merge_key`` before MERGE (e.g. lowercases SHA256
hashes + IPv4 + hostnames + domains). But ``create_misp_relationships_batch``
built row dicts directly from ``fk.get("value")`` — the raw, un-
canonicalized MISP payload string. For any upstream source that
emits mixed-case hashes (SHA256 as ``DEADBEEF...``, hostname as
``Example.Com``), the relationship MATCH finds zero nodes → edge
SILENTLY DROPPED. ``_dropped_rels`` counter doesn't catch it (only
counts missing-endpoint rows BEFORE the query runs).

Fix: canonicalize ``fk`` and ``tk`` in the dispatch loop BEFORE row
append. Also make ``indicator_type`` an optional kwarg on the three
single-item helpers so STIX-import callers can opt in.

## §8-RI-S4-Decay (PR-M3b) — decay idempotency

The original `decay_ioc_confidence` Cypher had no idempotency marker.
Every enrichment run matched the same nodes in the same tier and
re-applied ``× 0.85`` (or ``× 0.70``). A node sitting in the 180-365d
tier for 100 runs got ``× 0.70^100`` ≈ 0, floored at 0.10, within ~7
runs. All indicators in a tier collapse to the 0.10 floor — losing
all discriminatory power for filtering / ranking.

Fix (PR-M3b): a ``n.last_decayed_tier`` marker gated the multiply to once
per tier crossing. Superseded 2026-10-16 (``indicator_aging``): the job
no longer multiplies the stored value at all. It recomputes
``confidence_score = max(0.10, round(source_confidence * factor, 2))``
from the confidence a source gave, so a missed or repeated run gives the
same value, and it writes only the nodes whose values change; the
marker and ``last_decayed_at`` are gone.

## Test strategy

Both fixes touch Cypher + Python dispatch logic. No live Neo4j in
unit tests (that's the integration test's job). We use:
- **Source-pin tests** — regex over the source to verify the fix
  pattern is present AND the old broken pattern is gone.
- **Behavioral tests** — mock the Neo4j driver / session, feed
  specific inputs through ``create_misp_relationships_batch`` /
  ``decay_ioc_confidence``, assert the Cypher / params sent to the
  driver reflect the canonicalization / idempotency contract.

Source-pins catch regressions on the code path; behavioral tests
catch the bug in its actual trigger condition.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


# ===========================================================================
# §5-MD-C1 — Indicator value canonicalization
# ===========================================================================


class TestCampaignCanonicalizationInBatchDispatch:
    """``create_misp_relationships_batch`` canonicalises the natural key of a row's ends with ``canonicalize_merge_key``,
    so the MATCH finds the node the node writers stored. 2026-12-23: no row of the batch writer starts at an Indicator any
    more (the link compiler reads the indicator's own records); the Campaign row stays."""

    def test_a_campaign_row_has_the_canonical_name(self):
        from neo4j_client import Neo4jClient
        from node_identity import canonicalize_merge_key

        captured: list = []

        def capture(query, **kwargs):
            captured.append((query, list(kwargs.get("rows") or [])))
            result = MagicMock()
            result.consume.return_value.counters.relationships_created = 0
            return result

        session = MagicMock()
        session.run = capture
        session.__enter__ = lambda s: s
        session.__exit__ = lambda *a: False
        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client.driver.session.return_value = session
        row = {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "  Operation One "},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.6,
            "misp_event_id": "17",
        }
        client.create_misp_relationships_batch([row], source_id="otx")
        rows = [r for query, batch in captured if "EMPLOYS_TECHNIQUE" in query for r in batch]
        assert [r["campaign"] for r in rows] == [
            canonicalize_merge_key("Campaign", {"name": "  Operation One "})["name"]
        ]
        assert rows[0]["campaign"] != row["from_key"]["name"]


# 2026-12-19 (S1b): the single-item link writers are gone; the batch dispatch below is the one path.


class TestSourcePinBatchDispatchCanonicalizes:
    """The dispatch loop in ``create_misp_relationships_batch`` MUST
    canonicalize ``fk`` and ``tk`` before row append. Source-pin so
    a future refactor can't silently revert."""

    def test_dispatch_loop_canonicalizes_fk_tk(self) -> None:
        src = (SRC / "neo4j_client.py").read_text()
        dispatch_start = src.find("def create_misp_relationships_batch")
        assert dispatch_start > 0
        # End at the next top-level `def ` after a reasonable window.
        dispatch_end = src.find("\n    def ", dispatch_start + 1)
        body = src[dispatch_start:dispatch_end]

        # The canonicalization block must appear inside the dispatch body.
        assert 'canonicalize_merge_key("Indicator", fk)' in body, (
            "PR-M3a §5-MD-C1: dispatch must canonicalize Indicator from_key"
        )
        assert 'canonicalize_merge_key("Indicator", tk)' in body, (
            "PR-M3a §5-MD-C1: dispatch must canonicalize Indicator to_key"
        )
        # The canonicalize_merge_key function name is the exact marker
        # of the fix — if someone deletes that but leaves a comment, this
        # still fails.
        pre_fix_marker = 'fk = rel.get("from_key") or {}'
        # After the fix, the very next lines should include a canonicalize call.
        idx = body.find(pre_fix_marker)
        assert idx > 0
        # Slice the next ~500 chars — should contain the canonicalize call.
        near = body[idx : idx + 1500]
        assert "canonicalize_merge_key" in near, (
            "canonicalize_merge_key must appear IMMEDIATELY after fk/tk assignment in the dispatch loop"
        )


# ===========================================================================
# §8-RI-S4-Decay — Decay idempotency
# ===========================================================================


class TestDecayIsIdempotentWithinTier:
    """The aging job is idempotent by construction (2026-10-16): the value is recomputed from
    ``source_confidence``, never multiplied in place, and only changed nodes are written."""

    def test_the_job_recomputes_from_source_confidence(self) -> None:
        import enrichment_jobs
        from indicator_aging import AgingPolicy, aging_map, changed_predicate

        outer, inner, count = enrichment_jobs._aging_job_statements(AgingPolicy())
        assert aging_map("n", enrichment_jobs.AGING_JOB_TIME, AgingPolicy()) in inner
        assert "round(n.source_confidence * [1.0, 0.85, 0.7, 0.55][_tier], 2)" in inner
        assert "n.confidence_score *" not in inner, "never the stored, already aged value"
        assert f"WHERE {changed_predicate('n', 'aged')} SET n += aged" in inner, "only changed nodes are written"
        assert changed_predicate("n", "aged") in count

    def test_the_old_marker_is_gone(self) -> None:
        src = (SRC / "enrichment_jobs.py").read_text()
        idx = src.find("def decay_ioc_confidence")
        body = src[idx : src.find("\ndef ", idx + 1)]
        code = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))
        assert "last_decayed_tier" not in code and "last_decayed_at" not in code
        assert "$tier_label" not in code

    def test_python_rule_is_order_free(self) -> None:
        """The Python form of the rule (``AgingPolicy.confidence``): the value at an age does not
        depend on the ages evaluated before it, unlike the old in-place multiply."""
        from indicator_aging import AgingPolicy

        p = AgingPolicy()
        assert p.confidence(0.8, 200) == p.confidence(0.8, 200) == 0.56
        assert [p.confidence(0.8, d) for d in (10, 100, 200, 400)] == [0.8, 0.68, 0.56, 0.44]
        assert p.confidence(0.15, 400) == 0.10, "floor"


class TestRetireTierStillIdempotentViaActiveFlag:
    """Retirement is a value of the rule (2026-10-16): ``active = false`` from the retire days,
    ``retired_at`` = basis + retire days (not the time of the run), so a second run computes the
    same values and writes nothing."""

    def test_retirement_is_derived_from_the_basis(self) -> None:
        from indicator_aging import aging_map

        body = aging_map("n", "datetime($as_of)")
        assert "WHEN _age >= 730 THEN false ELSE true END" in body
        assert "WHEN _age >= 730 THEN _basis + duration({days: 730}) ELSE null END" in body
        assert "retired_at = datetime()" not in body and "datetime()" not in body
