"""
PR-N8 — relationship/merge hotfix bundle.

Four findings from the 5-agent audit of `build_relationships` + merge
logic (run 2026-04-21 after PR-N7 merged). All four are Tier-B or above
with cross-agent corroboration:

  #1 [BLOCK-MERGE] Q9 in ``build_relationships.py`` re-inflated
     calibrator-demoted INDICATES edges every run. The guard on
     ``r.calibrated_at`` that fixed it was removed on 2026-10-18 with
     the co-occurrence calibration job, the only writer of that stamp;
     Q9's confidence keeps the maximum of 0.8 and the stored value.

  #2 [HIGH] REFERS_TO / RUNS / PART_OF(malware) edges have no
     ``created_at`` / ``updated_at``. Cloud delta-sync + STIX
     incremental export filter by ``r.updated_at >= cutoff`` — these
     three edge classes are invisible to delta consumers.

  #3 [HIGH] ``_safe_run_batched`` blanket ``except Exception``
     swallows Neo4j transient errors (ServiceUnavailable,
     TransientError) instead of re-raising for retry. A 30-sec
     Neo4j restart mid-pipeline silently zeros a step.

  #4 [HIGH] Canonicalization parity: ``m.name`` is NFC+strip+lower'd
     at ingest via ``canonicalize_merge_key`` but ``i.malware_family``
     / ``m.attributed_to`` are stored raw. Same-semantic strings
     silently miss the match (e.g. "Emotet " vs "emotet"). Fix
     applies ``trim() + toLower()`` to both sides at the Cypher
     comparison.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from stub_cleanup import drop_modules_for_test  # noqa: E402

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-pr-n8")
os.environ.setdefault("MISP_API_KEY", "test-key-pr-n8")


# ===========================================================================
# Fix #1 — Q9 confidence (the calibrator guard was removed on 2026-10-18)
# ===========================================================================


def _g9_body() -> str:
    """The link compiler's g9 (K6; build step 9 until 2026-12-19, S2c)."""
    import link_compiler as lc
    import link_kinds as lk

    return {g.gid: g.body for g in lc.get_kind(lk.K6).generators}["g9"]


class TestFix1Q9Confidence:
    """Q9's confidence keeps the maximum of 0.8 and the stored value. The guard that kept a
    calibrated confidence (``r.calibrated_at``) went with the co-occurrence calibration job. Since 2026-12-19 (S2c)
    the link compiler's g9 states 0.8 per record with a family label; the link's confidence is the highest of its
    assertions (``link_tlp``), computed from the records, never from the stored value."""

    def test_q9_case_branches_semantics(self):
        body = _g9_body()
        assert 'label: "malware_family", conf: 0.8' in body
        assert "confidence_score" not in body and "calibrated_at" not in body


# ===========================================================================
# Fix #2 — REFERS_TO / RUNS / PART_OF(malware) timestamp stamping (HIGH)
# ===========================================================================


class TestFix2EnrichmentEdgeTimestamps:
    """Enrichment edges (RUNS, PART_OF malware, REFERS_TO both directions)
    must stamp ``created_at`` on first merge + ``updated_at`` on every
    re-merge so they're visible to cloud delta-sync + STIX incremental."""

    def _src(self) -> str:
        return (SRC / "enrichment_jobs.py").read_text()

    def test_runs_edge_stamps_both_timestamps(self):
        """Campaign RUNS (ThreatActor→Campaign) edge must stamp both
        created_at and updated_at in build_campaign_nodes."""
        src = self._src()
        # Find the RUNS MERGE block; scan until the RETURN to capture
        # full MERGE + ON CREATE + SET clauses.
        idx = src.find("MERGE (a)-[r_runs:RUNS {{edgeguard_managed: true}}]")
        assert idx != -1
        end = src.find("RETURN count(DISTINCT c)", idx)
        assert end != -1, "could not find end of RUNS MERGE block"
        block = src[idx:end]
        assert "r_runs.created_at = datetime()" in block, "RUNS ON CREATE must stamp created_at"
        assert "r_runs.updated_at = datetime()" in block, "RUNS SET must stamp updated_at"

    def test_part_of_malware_stamps_both_timestamps(self):
        """PART_OF (Malware→Campaign) edge in the link_malware Cypher
        must stamp created_at + updated_at."""
        src = self._src()
        idx = src.find("link_malware = ")
        assert idx != -1
        # Find the triple-quote block
        block_end = src.find('"""', idx + 20)
        block_end = src.find('"""', block_end + 3)
        block = src[idx : block_end + 3]
        assert "r.created_at = datetime()" in block, "PART_OF(malware) ON CREATE must stamp created_at"
        assert "r.updated_at = datetime()" in block, "PART_OF(malware) SET must stamp updated_at"

    def test_refers_to_stamps_both_timestamps_both_directions(self):
        """The link compiler writes ``REFERS_TO`` in both directions (2026-12-23), each with its timestamps."""
        import link_compiler
        import link_kinds

        for kind in (link_kinds.K23, link_kinds.K24):
            statement = link_compiler.compile_statement(link_compiler.get_kind(kind))
            assert "[_lc_r:REFERS_TO {edgeguard_managed: true}]" in statement, kind
            assert "created_at: CASE WHEN" in statement and "updated_at: CASE WHEN" in statement, kind


# ===========================================================================
# Fix #3 — narrow _safe_run_batched exception catch (HIGH)
# ===========================================================================


class TestFix3NarrowExceptionCatch:
    """``_safe_run_batched`` must re-raise Neo4j transient errors so
    the caller (or retry decorator) can retry. Non-transient errors
    (syntax, constraint) still caught-and-continue."""

    def _src(self) -> str:
        return (SRC / "build_relationships.py").read_text()

    def test_transient_exception_classes_named(self):
        """The three Neo4j transient classes must be listed."""
        src = self._src()
        for cls_name in ("ServiceUnavailable", "SessionExpired", "TransientError"):
            assert cls_name in src, f"Fix #3: transient class {cls_name!r} must be named in the exception guard"

    def test_transient_raise_branch_exists(self):
        """The raise-on-transient branch must exist in the except block."""
        src = self._src()
        # Find _safe_run_batched's except
        fn_idx = src.find("def _safe_run_batched(")
        assert fn_idx != -1
        next_def = src.find("\ndef ", fn_idx + 1)
        body = src[fn_idx : next_def if next_def != -1 else len(src)]
        assert "isinstance(e, _transient_classes)" in body, "Fix #3: must isinstance-check against transient classes"
        # Must have a bare `raise` — using a sentinel that's less likely to false-match
        assert "            raise\n" in body, "Fix #3: must have a bare `raise` to propagate transients"

    def test_behaviour_transient_exception_reraised(self, monkeypatch):
        """Given a mocked client.run that raises ServiceUnavailable,
        _safe_run_batched must re-raise (not silently count+continue)."""
        import importlib

        drop_modules_for_test(monkeypatch, "build_relationships")
        build_relationships = importlib.import_module("build_relationships")

        try:
            from neo4j import exceptions as _neo4j_exc
        except ImportError:
            import pytest

            pytest.skip("neo4j package not available; transient-class test requires it")

        client = MagicMock()
        # Pre-count call succeeds with 0 (no rows to count). Main apoc call raises transient.
        client.run.side_effect = [
            [{"c": 0}],  # pre-count
            _neo4j_exc.ServiceUnavailable("simulated 30s restart"),  # main apoc
        ]
        stats: dict = {}
        import pytest

        with pytest.raises(_neo4j_exc.ServiceUnavailable):
            build_relationships._safe_run_batched(
                client,
                "TEST",
                "MATCH (n) RETURN n",
                "SET n.x = 1",
                stats,
                "k",
            )

    def test_behaviour_non_transient_caught_and_continued(self, monkeypatch):
        """Non-transient ``ValueError`` (stand-in for ClientError/
        SyntaxError) must be caught+logged+returns False, NOT raised."""
        import importlib

        drop_modules_for_test(monkeypatch, "build_relationships")
        build_relationships = importlib.import_module("build_relationships")

        client = MagicMock()
        client.run.side_effect = [
            [{"c": 0}],  # pre-count
            ValueError("simulated syntax error"),  # main apoc (not a transient)
        ]
        stats: dict = {}
        result = build_relationships._safe_run_batched(
            client,
            "TEST",
            "MATCH (n) RETURN n",
            "SET n.x = 1",
            stats,
            "k",
        )
        assert result is False, "non-transient error must return False (not raise)"
        assert stats["k"] == 0


# ===========================================================================
# Fix #4 — Canonicalization parity (HIGH)
# ===========================================================================


class TestFix4CanonicalizationParity:
    """Q2 (Malware→ThreatActor) and Q9 (Indicator→Malware family)
    must apply ``trim() + toLower()`` on BOTH sides of every string
    comparison so ingest-time canonicalization (PR #37) doesn't miss."""

    def _src(self) -> str:
        return (SRC / "build_relationships.py").read_text()

    def test_q9_inner_and_skip_look_the_stored_label_up_in_the_resolved_map(self):
        """Since 2026-11-02 Q9 compares no strings: the inner and the skip statement look the label up, as
        stored, in ``$family_targets``, which ``family_resolution.resolve_feed_families`` builds with the
        trim()+toLower() parity (next test), so the two never disagree on what matches."""
        # 2026-12-19 (S2c): the link compiler's g9 looks each record's label (``mf``) up the same way.
        body = _g9_body()
        assert (
            "UNWIND coalesce($family_targets[_k6g_rec.mf], []) AS _k6g_name MATCH (e:Malware {name: _k6g_name})" in body
        )
        assert "MATCH (e:Malware) " not in body, "no scan of every Malware node per indicator"
        assert ".family" not in body, "Malware.family is written by no writer"

    def test_the_resolver_applies_trim_and_lower_on_both_sides(self):
        """The guarantee the Cypher comparison carried before 2026-11-02, now in the resolver: a label with
        surrounding whitespace or another case matches the node's name and a stored alias of another case."""
        from family_resolution import resolve_feed_families

        resolution = resolve_feed_families(
            ["Emotet ", "eMotet", " heodo", "QakBot"],
            [{"name": "emotet", "aliases": [" Heodo ", "Emotet - S0367"]}, {"name": "qakbot "}],
        )
        assert resolution.targets == {
            "Emotet ": ["emotet"],
            "eMotet": ["emotet"],
            " heodo": ["emotet"],
            "QakBot": ["qakbot "],
        }

    def test_r1_outer_filters_reject_whitespace_only_values(self):
        """Bugbot PR-N8 R1 LOW: outer filters must use ``size(trim(x))
        > 0`` (not just ``size(x) > 0``) so whitespace-only values
        (e.g. ``"   "``) are rejected before reaching the comparison.
        Belt-and-suspenders against the same bug class the coalesce
        removal prevents."""
        src = self._src()
        # Q9: since 2026-12-19 (S2c) the link compiler's g9 keeps a record whose label trims to something only.
        assert src.count("_safe_run_batched(") > 0
        assert ' WHERE _k6g_c.mf IS NOT NULL AND trim(_k6g_c.mf) <> ""] AS _k6g_rec ' in _g9_body()


# ===========================================================================
# Cross-cutting: module imports cleanly
# ===========================================================================


class TestModuleImportsCleanly:
    def test_build_relationships_imports(self):
        import build_relationships  # noqa: F401

    def test_enrichment_jobs_imports(self):
        import enrichment_jobs  # noqa: F401
