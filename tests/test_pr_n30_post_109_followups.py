"""
PR-N30 — post-PR-#109 audit follow-ups that touch files PR #109 created
or modified. Couldn't split into PR-N29 (which branched off main before
PR #109 merged), so these stack on PR #109's merge.

Three fixes (each numbered as in the original follow-up list):

2. **Cross-Checker H-2** — ``CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200`` cap
   applied symmetrically to every forward-write SET clause. Pre-N30 Q4 had
   the cap but the others didn't — same (i, m) edge could carry a
   200-element array under Q4 but a 250-element array under the other paths.

3. **Cross-Checker M-1** — empty-string filter on every forward-write SET
   clause (Path A parity). Pre-N30 Path A filtered via
   ``_dedup_concat_optional_clause(..., require_nonempty_string=True)``
   but Path B (build_relationships) didn't. An Indicator whose
   ``misp_event_ids[]`` contained an empty string would propagate the
   empty string onto downstream edges.

4. **Test Coverage REC-B1** — proper behavioural test for the PR-N27
   sentinel via mocked Airflow context. Pre-N30 all sentinel tests were
   literal-pins; Bugbot round 2 caught the ``get_flat_relatives``
   overcorrection because behaviour wasn't pinned. This file adds the
   behavioural layer — executes the callable with mocked Airflow
   context and asserts AirflowSkipException is raised iff a critical-
   chain task (not a collector) is in failed/upstream_failed state.
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from stub_cleanup import dag_module_import

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
DAGS = REPO_ROOT / "dags"

for _p in (str(SRC), str(DAGS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-pr-n30")
os.environ.setdefault("MISP_API_KEY", "test-key-pr-n30")


def _import_dag_module():
    """Defer import of ``edgeguard_pipeline``. Mirrors the pattern in
    tests/test_dag_non_blocking_collectors.py::_import_dag_module —
    purges Airflow + opentelemetry so we get the REAL Airflow for DAG
    instantiation.
    """
    for key in list(sys.modules):
        if (
            key == "edgeguard_pipeline"
            # airflow itself, not sibling modules such as ``airflow_client`` that other test modules
            # patch by object identity
            or key == "airflow"
            or key.startswith("airflow.")
            or key == "opentelemetry"
            or key.startswith("opentelemetry.")
        ):
            del sys.modules[key]
    return importlib.import_module("edgeguard_pipeline")


def _import_dag_module_or_skip():
    """Wrapper that pytest-skips only where Airflow is not installed; with
    Airflow installed an import error fails the test. The DAG file needs no
    Airflow metadata DB to import. Where it skips, the source-text pins in
    test_pr_n26_edge_misp_traceability.py cover the contract.
    """
    with dag_module_import():
        return _import_dag_module()


# ===========================================================================
# Fix 2 — Cross-Checker H-2: CRITICAL_MAX_EVENT_IDS_PER_EDGE cap alignment
# ===========================================================================


class TestPRN30CrossCheckerH2EventIdCap:
    """CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200 applied symmetrically to
    every forward-write Cypher site in build_relationships.py."""

    BUILD_RELS = SRC / "build_relationships.py"

    def test_constant_defined_in_build_relationships(self):
        text = self.BUILD_RELS.read_text()
        assert "CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200" in text, (
            "PR-N30 H-2: src/build_relationships.py must define the canonical cap"
        )

    def test_forward_write_cap_applied_to_all_five_sites(self):
        """All forward-write Cypher cap sites use the canonical
        ``CRITICAL_MAX_EVENT_IDS_PER_EDGE`` constant via f-string.

        PR-N30 Bugbot round 1 (MED) caught: pre-fix Q4 still had a
        hardcoded ``[0..200]`` even though PR-N30 introduced the
        constant for the 5 OTHER PR-N26 SET clauses. A future bump
        of the constant from 200 → e.g. 500 would silently leave Q4
        at 200, re-introducing the exact "different content depending
        on write path" drift the constant was created to prevent.

        2026-10 (fresh-baseline PR): Q4 — the whole-event co-occurrence
        query — was removed and the 2026-10 sector-focus build added Q7c / Q7d
        (ThreatActor / Malware → Sector), and the 2026-10 pulse-scoped linking added
        Q9b (Indicator → Malware named in the same pulse), so the forward-write cap
        sites are now exactly 8 (Q3a, Q3b, Q7a, Q7b, Q7c, Q7d, Q9, Q9b). Pin the exact
        count so a re-added event-id pairing query (or a dropped cap) is noticed."""
        text = self.BUILD_RELS.read_text()
        # 2026-10 (relationship provenance): every step reads its MISP events through ONE
        # fragment, ``relationship_provenance.prov_with`` (19 steps), which caps them with
        # ``MAX_EVENT_IDS_PER_EDGE``; step 2d intersects two nodes' events and applies the
        # f-string cap itself. One cap, one constant — the drift this test was written for
        # cannot come back by editing a single step.
        import build_relationships
        import relationship_provenance

        assert relationship_provenance.MAX_EVENT_IDS_PER_EDGE == build_relationships.CRITICAL_MAX_EVENT_IDS_PER_EDGE
        # 2026-12-19 (S1b): the events are capped by the fixed rule of ``capped_event_ids``, cut by the same constant.
        assert f"[0..{relationship_provenance.MAX_EVENT_IDS_PER_EDGE}]][0] AS _prov_events" in (
            relationship_provenance.prov_with("i", relationship_provenance.OTX_FEEDS)
        )
        # 2026-10-16: the sector steps 7a-7d bind the events of the feeds that gave each sector through
        # ``zone_prov_with`` (one builder: its inner statement and its count), cut by the same constant.
        zone_sites = text.count("_zone_prov_with(")
        assert zone_sites == 2, "the sector step builder: inner statement and skip count"
        # 14 steps: step 2 runs no query since 2026-11-02 (no writer produces Malware.attributed_to). 2026-11-30: steps 5
        # and 6 share one builder (``_attack_technique_inner``), and so do 5b and 6b (``_reported_technique_inner``):
        # 12 sites in the text. The strip of the removal of 5b and 6b (``_strip_inner``) recomputes the ATT&CK part
        # through it too: 13. 2026-12-19 (S2c): steps 9 and 9b are the link compiler's (its derive caps the events with
        # ``link_tlp.cap_event_ids``' rule and the same constant): 11. 2026-12-23: so are steps 1, 1b and 10: 8.
        assert text.count("_prov_with(") - zone_sites == 8, "every other step binds its events via prov_with"
        import link_tlp

        assert link_tlp.MAX_RESTRICTED_EVENT_IDS == build_relationships.CRITICAL_MAX_EVENT_IDS_PER_EDGE
        for builder in (
            build_relationships._attack_technique_inner,
            build_relationships._reported_technique_inner,
            build_relationships._strip_inner,
        ):
            for label in ("ThreatActor", "Malware"):
                assert f"[0..{relationship_provenance.MAX_EVENT_IDS_PER_EDGE}]][0] AS _prov_events" in builder(label)
        assert f")[0..{relationship_provenance.MAX_EVENT_IDS_PER_EDGE}]][0] AS _prov_events" in (
            relationship_provenance.zone_prov_with("v", '["energy"]')
        )
        # 2026-12-19 (S1b): step 2d capped its intersection by the fixed rule of ``capped_event_ids``; since S2c the step
        # is the link compiler's K5.
        assert text.count("CRITICAL_MAX_EVENT_IDS_PER_EDGE)") == 0
        assert "_q4_inner" not in text, "Q4 co-occurrence query must stay removed (2026-10)"
        # Negative pin: no hardcoded ``[0..200]`` should remain in actual
        # code (comments may legitimately reference the literal in
        # audit-history docs — strip those before scanning).
        code_only = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        assert "[0..200]" not in code_only, (
            "PR-N30 Bugbot round 1: no hardcoded [0..200] should remain in code — "
            "use the f-string {CRITICAL_MAX_EVENT_IDS_PER_EDGE} constant for "
            "symmetric cap maintenance"
        )


# ===========================================================================
# Fix 3 — Cross-Checker M-1: empty-string filter on Path B
# ===========================================================================


class TestPRN30CrossCheckerM1EmptyStringFilter:
    """Path A (neo4j_client.create_misp_relationships_batch) filters
    empty strings via require_nonempty_string=True. Path B (forward-write
    in build_relationships) must match that contract."""

    BUILD_RELS = SRC / "build_relationships.py"

    def test_forward_write_filters_empty_strings(self):
        """Forward-write filter uses ``size(x) > 0`` (not ``x <> ''``).
        Pre-existing PR-N7 guard in build_relationships.py enforces this:
        ``<> ''`` inside apoc.periodic.iterate's single-quoted inner
        query would break the quote wrapper and cause silent zero-edge
        failures. ``size(x) > 0`` has identical semantics for strings
        without the quote conflict."""
        text = self.BUILD_RELS.read_text()
        # 2026-10 (relationship provenance): the forward-write filter lives in the one shared
        # fragment every step uses (``relationship_provenance.prov_with``).
        import relationship_provenance

        fragment = relationship_provenance.prov_with("i", relationship_provenance.OTX_FEEDS)
        # 2026-12-19 (S1b): the filter reads an id stored as a number as its string; the empty string is written with
        # double quotes, which the single-quoted inner statement of apoc.periodic.iterate leaves intact.
        assert 'WHERE toString(_e) <> ""' in fragment
        assert "<> ''" not in fragment and "'" not in fragment
        # Negative pin: the unsafe ``<> ''`` pattern must NOT be present
        # (the PR-N7 module-import guard catches this at runtime, but we
        # also pin it here for clarity).
        assert "x IS NOT NULL AND x <> ''" not in text, (
            "PR-N30 M-1: do NOT use ``<> ''`` — conflicts with apoc.periodic.iterate's "
            "single-quoted inner-query wrapper. Use ``size(x) > 0`` (PR-N7 guard)."
        )


# ===========================================================================
# Fix 4 — Test Coverage REC-B1: behavioural sentinel test
# ===========================================================================


class TestPRN30TestCoverageRECB1BehaviouralSentinel:
    """PR-N27's postcheck sentinel (raise AirflowSkipException when a
    critical-chain task failed) was previously pinned only via literal-
    text assertions on the source file. Bugbot round 2 caught the
    ``get_flat_relatives`` overcorrection precisely because the behaviour
    wasn't tested. This class adds REAL behavioural pins: exec the
    callable with a mocked Airflow context and assert the control flow."""

    def _make_context(self, upstream_states: dict):
        """Build a fake Airflow context with the given upstream task states.

        ``upstream_states`` maps task_id → state string (e.g. "success",
        "failed", "upstream_failed", "skipped"). The mock task_instance
        routes get_task_instance(task_id) through this dict.
        """
        mock_ti = MagicMock()
        mock_dag_run = MagicMock()

        def _get_task_instance(task_id):
            ti_obj = MagicMock()
            ti_obj.state = upstream_states.get(task_id, "success")
            return ti_obj

        mock_dag_run.get_task_instance.side_effect = _get_task_instance
        mock_ti.get_dagrun.return_value = mock_dag_run
        return {"task_instance": mock_ti}

    def test_collector_failure_does_NOT_skip_postcheck(self):
        """The OPEN bug from round 2: a tier1/tier2 collector failing
        (their trigger_rule is ALL_DONE, intentionally non-blocking)
        MUST NOT raise AirflowSkipException. PR-N29's revert to
        ``_BASELINE_CRITICAL_CHAIN`` fixes this — the sentinel only
        looks at sync/build_rels/enrichment."""
        ep = _import_dag_module_or_skip()

        # All critical chain tasks succeeded; a collector (bl_otx) failed.
        # The sentinel should NOT see bl_otx — it's not in the hardcoded
        # critical-chain list — so no AirflowSkipException.
        ctx = self._make_context(
            {
                "full_neo4j_sync": "success",
                "build_relationships": "success",
                "run_enrichment_jobs": "success",
                # Collectors aren't looked at by the sentinel, so setting
                # them here doesn't matter — but document for clarity:
                "bl_otx": "failed",
                "bl_nvd": "failed",
            }
        )
        # Patch Neo4jClient — imported INSIDE the function, so patch at
        # the source module, not at the DAG module.
        # 2026-11-02: the test asserts the outcome. It swallowed every exception other than the skip, so it
        # passed whatever the invariants did; the session now answers each statement with a non-violating
        # row, and the postcheck must complete without any exception.
        with patch("neo4j_client.Neo4jClient") as mock_client_cls:
            mock_client = MagicMock()
            mock_session = MagicMock()
            mock_session.__enter__.return_value = mock_session
            mock_session.__exit__.return_value = None
            # Non-violating counts for INV-1 to INV-3, and empty graph-shape rows (INV-4 to INV-6 judge
            # nothing without input: no Technique, no claim, no collector status in this context).
            mock_session.run.return_value.single.return_value = {
                "malware": [],  # 2026-11-06: the shared malware INV-1 reads first
                "qualifying_actors": 0,
                "campaigns": 0,
                "n": 10,  # Indicator/Source count
            }
            mock_session.run.return_value.data.return_value = []
            mock_client.driver.session.return_value = mock_session
            mock_client_cls.return_value = mock_client

            # The CORE contract being pinned: the postcheck does not raise
            # AirflowSkipException when only collectors failed (PR-N26 audit, round 2),
            # nor any other exception on a graph that holds the invariants.
            assert ep.assert_baseline_postconditions(**ctx) is None
            statements = [c.args[0] for c in mock_session.run.call_args_list]
            assert "MATCH (s:Source) RETURN count(s) AS n" in statements
            import graph_shape_checks

            assert graph_shape_checks.SOURCE_SOURCED_FROM_QUERY in statements

    def test_critical_chain_failure_DOES_skip_postcheck(self):
        """Positive side of the contract: when full_neo4j_sync fails,
        the sentinel MUST raise AirflowSkipException so baseline_complete
        skips and the DAG is correctly marked FAILED via the upstream."""
        ep = _import_dag_module_or_skip()

        from airflow.exceptions import AirflowSkipException

        ctx = self._make_context(
            {
                "full_neo4j_sync": "failed",
                "build_relationships": "upstream_failed",
                "run_enrichment_jobs": "upstream_failed",
            }
        )
        with patch("neo4j_client.Neo4jClient"):
            try:
                ep.assert_baseline_postconditions(**ctx)
                raise AssertionError(
                    "PR-N27 sentinel must raise AirflowSkipException when "
                    "full_neo4j_sync (critical-chain task) is in 'failed' state"
                )
            except AirflowSkipException:
                pass  # expected

    def test_build_relationships_failure_skips(self):
        """build_relationships failing should also skip postcheck."""
        ep = _import_dag_module_or_skip()

        from airflow.exceptions import AirflowSkipException

        ctx = self._make_context(
            {
                "full_neo4j_sync": "success",
                "build_relationships": "failed",
                "run_enrichment_jobs": "upstream_failed",
            }
        )
        with patch("neo4j_client.Neo4jClient"):
            try:
                ep.assert_baseline_postconditions(**ctx)
                raise AssertionError("sentinel must skip when build_relationships fails (critical chain)")
            except AirflowSkipException:
                pass

    def test_enrichment_failure_skips(self):
        """run_enrichment_jobs failing should also skip postcheck."""
        ep = _import_dag_module_or_skip()

        from airflow.exceptions import AirflowSkipException

        ctx = self._make_context(
            {
                "full_neo4j_sync": "success",
                "build_relationships": "success",
                "run_enrichment_jobs": "failed",
            }
        )
        with patch("neo4j_client.Neo4jClient"):
            try:
                ep.assert_baseline_postconditions(**ctx)
                raise AssertionError("sentinel must skip when run_enrichment_jobs fails")
            except AirflowSkipException:
                pass

    def test_skipped_critical_task_also_skips_postcheck(self):
        """``skipped`` state is in the sentinel's failed_or_skipped set —
        a critical task that was skipped (e.g. by an upstream sensor)
        should still trip the sentinel."""
        ep = _import_dag_module_or_skip()

        from airflow.exceptions import AirflowSkipException

        ctx = self._make_context(
            {
                "full_neo4j_sync": "skipped",
                "build_relationships": "upstream_failed",
                "run_enrichment_jobs": "upstream_failed",
            }
        )
        with patch("neo4j_client.Neo4jClient"):
            try:
                ep.assert_baseline_postconditions(**ctx)
                raise AssertionError("sentinel must skip when a critical task is in 'skipped' state")
            except AirflowSkipException:
                pass
