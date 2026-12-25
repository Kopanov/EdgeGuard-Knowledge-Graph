"""
PR-N1 — Tier-A audit hotfix:
  A1. alert_processor.py:440 Query 5 ignored ``alert_id`` parameter,
      cross-contaminating ResilMesh enrichment payloads with assets +
      users from every Alert in the graph.
  A2. alert_processor.py:386 query alternation ``EMPLOYS_TECHNIQUE|USES``
      kept the legacy ``USES`` edge type alive after the 2026-04
      PR #41 refactor; backward-compat shim in
      ``neo4j_client.create_misp_relationships_batch`` was dead code
      that masked schema drift.

Both surfaced by the 7-agent comprehensive audit (Logic Tracker F4
and Cross-Checker F1, see ``docs/flow_audits/09_comprehensive_audit.md``
Tier A).

This PR removes the legacy ``USES`` edge type **fully** — not just from
the alert-enrichment query, but also the backward-compat read shim in
``neo4j_client.py`` and the misleading historical comments in
``mitre_collector.py`` / ``query_api.py``.

The current valid technique edge types (per
``docs/KNOWLEDGE_GRAPH.md``) are:
  * ``EMPLOYS_TECHNIQUE``  — ThreatActor / Campaign → Technique (attribution)
  * ``IMPLEMENTS_TECHNIQUE`` — Malware / Tool → Technique (capability)
  * ``USES_TECHNIQUE`` — Indicator → Technique (the indicator's OTX report lists the technique)

The bare ``USES`` edge type (no suffix) was retired and must not appear
in any active Cypher fragment, query, MERGE site, or backward-compat
shim. ``USES_TECHNIQUE`` is fine — distinct edge type with the
``_TECHNIQUE`` suffix.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from test_alert_enrichment_demo import _alert, _connected_processor, _Graph, _Result  # noqa: E402

# ===========================================================================
# A1 — alert_id binding in Query 5
# ===========================================================================


class TestAlertEnrichmentBindsAlertId:
    """The Cypher in ``_enrich_alert``'s Query 5 must bind on
    ``Alert {alert_id: $alert_id}`` so the asset/user enrichment is
    scoped to the current alert. Pre-PR-N1 the parameter was bound but
    not used in the query → cross-contamination across all alerts."""

    def _read(self) -> str:
        return (SRC / "alert_processor.py").read_text()

    def test_query_5_matches_alert_by_alert_id(self) -> None:
        src = self._read()
        # Positive pin: the new MATCH form is present
        assert "MATCH (a:Alert {alert_id: $alert_id})" in src, (
            "Query 5 in alert_processor must bind ``Alert`` on its natural "
            "key ``alert_id`` (constraint at neo4j_client.py:794). Without "
            "this, the query matches ALL :Alert nodes in the graph and "
            "returns the cartesian product of every alert's assets + users."
        )

    def test_query_5_uses_optional_match_for_assets_and_users(self) -> None:
        """An alert with no associated assets / users must still return
        a single row with empty lists — preserving the original return
        shape."""
        src = self._read()
        assert "OPTIONAL MATCH (a)-[:TARGETS]->(asset:Asset)" in src
        assert "OPTIONAL MATCH (a)-[:INVOLVES_USER]->(u:User)" in src

    def test_query_5_no_unbound_alert_match(self) -> None:
        """Negative pin: the buggy form ``MATCH (a:Alert)-[:TARGETS]->...``
        with no key binding must NOT reappear. Strip comment-only lines
        before scanning so historical breadcrumbs explaining the bug
        are allowed."""
        src = self._read()
        # Active code only
        active = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
        # The bare un-bound form
        assert "MATCH (a:Alert)-[:TARGETS]->(asset:Asset)" not in active, (
            "Regression: the un-bound ``MATCH (a:Alert)-[:TARGETS]->...`` "
            "form (no alert_id filter) silently cross-contaminates "
            "enrichment payloads. PR-N1 fixed this — must not return."
        )
        assert "MATCH (a:Alert)-[:INVOLVES_USER]->(u:User)" not in active, (
            "Same regression for the INVOLVES_USER half of the query."
        )

    def test_an_alert_gets_its_own_assets_and_users(self) -> None:
        """Two alerts in the graph, each with an asset and a user: the enrichment names only those of the alert it is
        for."""

        class TwoAlerts(_Graph):
            held = {"a-1": ("host-one", "user-one"), "a-2": ("host-two", "user-two")}

            def answer(self, query, params):
                if "as assets" not in query:
                    return super().answer(query, params)
                bound = "Alert {alert_id: $alert_id}" in query
                found = [self.held[i] for i in self.held if not bound or i == params.get("alert_id")]
                return _Result(
                    [{"assets": [{"hostname": h} for h, _ in found], "users": [{"username": u} for _, u in found]}]
                )

        processor = _connected_processor(TwoAlerts())
        for alert_id, (host, user) in TwoAlerts.held.items():
            enrichment = processor.enrich_alert_read_only({**_alert(), "alert_id": alert_id}).enrichment
            assert (enrichment["assets"], enrichment["users"]) == ([{"hostname": host}], [{"username": user}])


# ===========================================================================
# A2 — legacy USES edge type fully removed
# ===========================================================================


class TestLegacyUsesEdgeTypeFullyRemoved:
    """The bare ``USES`` edge type was retired in 2026-04 (PR #41).
    The fresh-start model writes only the specialized forms
    ``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` / ``USES_TECHNIQUE``.
    PR-N1 removes ALL remaining traces:
      * the alternation ``[:EMPLOYS_TECHNIQUE|USES]`` in alert_processor
      * the ``rt == "USES" and to_type == "Technique"`` backward-compat
        shim in the sync's former batch link writer
      * misleading historical comments referencing ``USES``
    """

    @staticmethod
    def _strip_comments(src: str) -> str:
        """Strip whole-line ``#`` Python comments so historical
        breadcrumbs explaining what was removed don't false-match."""
        return "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))

    def test_alert_processor_no_uses_alternation(self) -> None:
        src = (SRC / "alert_processor.py").read_text()
        active = self._strip_comments(src)
        assert "EMPLOYS_TECHNIQUE|USES" not in active, (
            "Regression: the legacy ``EMPLOYS_TECHNIQUE|USES`` Cypher "
            "alternation in alert_processor.py:386 was removed in PR-N1. "
            "It was dead defensive code that masked schema drift."
        )
        # Positive pin: the bare specialized form (2026-11-29: with its link variable, read only when open)
        assert "OPTIONAL MATCH (a)-[_at:EMPLOYS_TECHNIQUE]->(t:Technique)" in src

    def test_neo4j_client_no_legacy_uses_routing_shim(self) -> None:
        src = (SRC / "neo4j_client.py").read_text()
        active = self._strip_comments(src)
        # The dead shim form
        assert 'rt == "USES" and rel.get("to_type") == "Technique"' not in active, (
            "Regression: the backward-compat ``rt == 'USES' and to_type == "
            "'Technique'`` routing shim was removed in PR-N1. Verified no "
            "caller anywhere emits ``rel_type='USES'``."
        )

    def test_no_bare_uses_edge_in_active_cypher_anywhere(self) -> None:
        """Sweep all Python source under ``src/`` for any active Cypher
        fragment that uses the bare ``[:USES]`` or ``[:USES|`` /
        ``|USES]`` / ``|USES->`` shape. ``USES_TECHNIQUE`` is allowed
        (it's a distinct current edge type with the ``_TECHNIQUE``
        suffix)."""
        # Exclude collector pyc + test files
        py_files = [p for p in SRC.rglob("*.py") if "__pycache__" not in str(p)]
        # Build a regex that matches the bare USES edge type but NOT
        # USES_TECHNIQUE. Word-boundary guard ensures we don't match
        # the longer suffix.
        bad = re.compile(r":USES(?!_)|\|USES(?!_)|USES(?!_)\|")
        offenders = []
        for p in py_files:
            text = p.read_text()
            # Strip comment-only lines
            active_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
            active = "\n".join(active_lines)
            for m in bad.finditer(active):
                # Find the source line for the offender
                line_no = active[: m.start()].count("\n") + 1
                line = active.splitlines()[line_no - 1] if line_no <= len(active.splitlines()) else ""
                offenders.append(f"{p.relative_to(REPO_ROOT)}:{line_no}: {line.strip()!r}")
        assert not offenders, (
            "Legacy bare ``USES`` edge type found in active code. "
            "Use one of the specialized types instead "
            "(EMPLOYS_TECHNIQUE / IMPLEMENTS_TECHNIQUE / USES_TECHNIQUE):\n" + "\n".join(f"  - {o}" for o in offenders)
        )


# ===========================================================================
# Cross-check: $alert_id parameter is referenced inside the Cypher text
# ===========================================================================
