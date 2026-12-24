"""2026-10 aging logic check (how the updates and the aging of the weights work).

Two fixes:
1. Aging and reactivation. Since 2026-10-16 one rule ages every Indicator, whoever supplied it
   (``indicator_aging``): every Indicator write records its report forward only and splices the
   single definition of the rule, so a newer report reactivates a decay-retired node in the same
   write and a re-sync of unchanged data changes nothing; a manual decommission (``retired_at``
   without the ``'decay'`` tag) wins. No other label ages: ``active = true`` on create only, no
   ``active`` / ``retired_*`` / decay property on MATCH. (Before 2026-10-16 every node write
   reactivated a decay-retired node and restored its confidence, so a full sync undid the decay.)
2. The sync's edge SET never lowers an edge: ``match_type`` follows the stronger evidence and
   ``confidence_score`` keeps the maximum (the TLP ladder rule, applied to edges).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import indicator_aging as ia  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client as nc  # noqa: E402
import node_view  # noqa: E402
import relationship_provenance as rp  # noqa: E402
from enrichment_jobs import _ACTOR_ALIAS_MERGE_PROPERTY_STRATEGY as _STRATEGY  # noqa: E402

_CLIENT_SRC = (_SRC / "neo4j_client.py").read_text()
_ENRICH_SRC = (_SRC / "enrichment_jobs.py").read_text()

_LIFECYCLE_PROPS = ("active", "retired_at", "retired_by", "last_decayed", "aging_", "source_confidence")


def _client():
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = MagicMock()
    client._connection_healthy = True
    session = MagicMock()
    session.run.return_value.single.return_value = None
    client.driver.session.return_value.__enter__ = MagicMock(return_value=session)
    client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
    return client, session


def _cyphers(session):
    return "\n".join(c.args[0] for c in session.run.call_args_list if c.args)


def _node_merge(session, label):
    return next(c.args[0] for c in session.run.call_args_list if c.args and f"MERGE (n:{label} " in c.args[0])


def _assert_rule_in_its_own_clause(query: str, var: str, recorded: tuple) -> None:
    """2026-10-16: the aging map is applied once, in a ``SET`` clause of its own that follows the
    ``SET`` clause recording ``recorded`` (``source_confidence`` and, on a report, the report items).
    A clause reads the node as the previous clause left it; items of one clause would depend on the
    order in which Neo4j applies them."""
    clause = ia.aging_set_clause(var)
    assert clause == f"SET {ia.aging_set_item(var)}"
    assert query.count(ia.aging_set_item(var)) == 1, "the rule is applied once"
    start = query.index(clause)
    line_start = query.rfind("\n", 0, start) + 1
    assert not query[line_start:start].strip(), "the aging clause begins its own line"
    lines = [ln.strip() for ln in query[:line_start].splitlines()]
    code = [ln for ln in lines if ln and not ln.startswith("//")]
    assert not code[-1].endswith(","), "the clause before it is complete: the rule is no item of it"
    head = max(i for i, ln in enumerate(code) if ln.startswith("SET "))
    previous = "\n".join(code[head:])
    for fragment in recorded:
        assert fragment in previous, f"recorded in the SET clause before the rule: {fragment[:60]}"


class TestDecayTagsItsRetirements:
    def test_the_rule_tags_its_retirements_decay(self):
        body = ia.aging_map("n", "datetime()")
        assert "retired_by: CASE WHEN" in body and "THEN 'decay' ELSE null END" in body
        assert "retired_at: CASE WHEN" in body and "_basis + duration({days: 730})" in body

    def test_alias_merge_treats_retired_by_as_a_node_local_scalar(self):
        assert _STRATEGY["retired_by"] == "discard" and _STRATEGY["retired_at"] == "discard"
        assert "last_decayed_tier" not in _STRATEGY and "last_decayed_at" not in _STRATEGY


class TestEveryIndicatorWriteAppliesTheOneRule:
    """The old per-write reactivation (``retired_by = 'decay'`` cleared on every write, the decay tier
    reset, confidence restored by max-wins) is gone; every Indicator write splices the one rule."""

    def test_old_reactivation_text_is_gone(self):
        assert not hasattr(nc, "_reactivation_clauses")
        code = "\n".join(line for line in _CLIENT_SRC.splitlines() if not line.lstrip().startswith("#"))
        assert not re.search(r"retired_by, ''\) = 'decay' THEN null", code)
        assert "last_decayed_tier" not in code
        assert "last_decayed" not in _ENRICH_SRC.split("def decay_ioc_confidence", 1)[1].split("\ndef ", 1)[0]

    def test_indicator_batch_splices_the_rule_last(self):
        client, session = _client()
        client.merge_indicators_batch(
            [{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": "otx", "zone": ["global"]}], source_id="misp"
        )
        cy = _cyphers(session)
        node_set = cy.split("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)", 1)[0]
        assert ia.source_confidence_item("n", "item.confidence") in node_set
        assert ia.node_report_items("n", "item.report", "item.source_id") in node_set
        _assert_rule_in_its_own_clause(
            node_set,
            "n",
            (
                ia.source_confidence_item("n", "item.confidence"),
                ia.node_report_items("n", "item.report", "item.source_id"),
            ),
        )
        assert node_set.split("WITH n, item", 1)[0].rstrip().endswith(ia.aging_set_clause("n") + ")"), (
            "the rule is the last node clause before WITH"
        )
        assert "n.confidence_score = CASE" not in node_set, "confidence_score comes from the rule only"
        assert ia.edge_report_items("r", "item.report", "item.source_id") in cy

    def test_single_indicator_merge_sends_the_batch_statement(self):
        """2026-11-28: ``merge_indicator`` writes through ``merge_indicators_batch``: the batch's statement, with
        the rule last before ``WITH n, item``, and one row."""
        client, session = _client()
        client.merge_indicator(
            {"indicator_type": "ipv4", "value": "203.0.113.6", "tag": "stix_import", "zone": ["global"]},
            source_id="stix_import",
        )
        single = _node_merge(session, "Indicator")
        rows = next(c.kwargs["batch"] for c in session.run.call_args_list if c.args and c.args[0] == single)
        batch_client, batch_session = _client()
        batch_client.merge_indicators_batch(
            [{"indicator_type": "ipv4", "value": "203.0.113.6", "tag": "stix_import", "zone": ["global"]}],
            source_id="stix_import",
        )
        assert single == _node_merge(batch_session, "Indicator") and len(rows) == 1
        node_set = single.split("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)", 1)[0]
        assert node_set.split("WITH n, item", 1)[0].rstrip().endswith(ia.aging_set_clause("n") + ")")
        assert ia.edge_report_items("r", "item.report", "item.source_id") in single

    def test_alert_path_and_its_fallback_apply_the_rule_in_a_second_statement(self):
        """2026-10-16: the alert path applies the rule in a second statement of the same transaction,
        after its MERGE statement (primary and fallback alike). In the MERGE statement the planner
        reads the basis with the MERGE, before the SET takes the node's write lock; the second
        statement reads the node under the lock the transaction holds from that SET."""
        client, session = _client()
        tx = session.begin_transaction.return_value.__enter__.return_value
        tx.run.side_effect = [RuntimeError("primary failed"), MagicMock(), MagicMock()]
        assert client.create_indicator_from_alert("203.0.113.9", "ipv4", "global", alert_data={"a": 1}) is True
        assert not session.run.called, "both statements run in an explicit transaction"
        assert session.begin_transaction.call_count == 2, "the primary attempt, then the fallback"
        primary, fallback, aging = (c.args[0] for c in tx.run.call_args_list)
        assert tx.commit.call_count == 1, "the fallback transaction commits; the failed one does not"
        for query in (primary, fallback):
            assert query.lstrip().startswith("MERGE (i:Indicator {indicator_type: $indicator_type, value: $value})")
            assert ia.source_confidence_item("i", "$confidence_score") in query
            assert "aging_" not in query, "the rule is not in the MERGE statement"
            assert "last_reported_at:" not in query, "an alert records no report"
            assert "i.confidence_score = CASE" not in query
        assert " ".join(aging.split()) == (
            "MATCH (i:Indicator {indicator_type: $indicator_type, value: $value}) "
            f"WHERE NOT {node_view.judged('i')} OR {link_tlp.node_open('i')} " + ia.aging_set_clause("i")
        ), "2026-12-24: of an indicator with records only while it is open"
        assert tx.run.call_args_list[2].kwargs == {"indicator_type": "ipv4", "value": "203.0.113.9"}
        assert "$" not in ia.aging_set_clause("i"), "the rule reads the database's current time, no parameter"

    def test_the_writes_pass_no_aging_time(self):
        """2026-10-16: every Indicator write evaluates the rule at the database's current time, lifted to
        the node's ``aging_evaluated_at``; the rule in a write statement reads no parameter."""
        assert ia.aging_set_clause("n") == f"SET n += {ia.aging_map('n', ia.DATABASE_TIME)}"
        assert ia.DATABASE_TIME == "datetime()" and "$" not in ia.aging_set_clause("n")
        client, session = _client()
        client.merge_indicators_batch(
            [{"indicator_type": "ipv4", "value": "203.0.113.5", "tag": "otx", "zone": ["global"]}], source_id="misp"
        )
        client.merge_indicator(
            {"indicator_type": "ipv4", "value": "203.0.113.6", "tag": "otx", "zone": ["global"]}, source_id="misp"
        )
        writes = [c for c in session.run.call_args_list if c.args and "MERGE (n:Indicator" in c.args[0]]
        assert len(writes) == 2
        for call in writes:
            assert ia.aging_set_clause("n") in call.args[0]

    def test_a_single_merge_with_more_items_still_ends_its_clause_before_the_rule(self):
        """``merge_indicator`` (2026-11-28: through the batch) records the MISP ids and the TLP in the node's
        ``SET`` clause; the report's clause and the rule's follow all of them."""
        client, session = _client()
        client.merge_indicator(
            {
                "indicator_type": "ipv4",
                "value": "203.0.113.7",
                "tag": "otx",
                "zone": ["global"],
                "misp_event_id": "41",
                "misp_attribute_id": "9",
                "tlp": "amber",
            },
            source_id="misp",
        )
        node = _node_merge(session, "Indicator").split("MERGE (n)-[r:SOURCED_FROM {edgeguard_managed: true}]->(s)", 1)[
            0
        ]
        assert node.index("n.misp_attribute_ids = ") < node.index(ia.aging_set_clause("n"))
        assert (
            node.index("n.misp_event_ids = ") < node.index("n.misp_attribute_ids = ") < node.index("FOREACH (_open IN ")
        )
        _assert_rule_in_its_own_clause(node, "n", (ia.node_report_items("n", "item.report", "item.source_id"),))
        (row,) = next(
            c.kwargs["batch"] for c in session.run.call_args_list if c.args and "MERGE (n:Indicator" in c.args[0]
        )
        assert (row["misp_event_id"], row["misp_attribute_id"], row["tlp"]) == ("41", "9", "amber")

    def test_manual_decommission_still_wins(self):
        body = ia.aging_map("n", "datetime()")
        manual = ia.manual_decommission_expr("n")
        assert manual == "(n.retired_at IS NOT NULL AND coalesce(n.retired_by, 'manual') <> 'decay')"
        for key in ("active", "retired_at", "retired_by"):
            assert f"{key}: CASE WHEN _age IS NULL OR {manual} THEN n.{key}" in body, key


class TestOtherLabelsGetNoLifecycleOnMatch:
    """CVE, CVSS, Vulnerability, Malware, ThreatActor, Technique, Tactic and Tool never age:
    ``active = true`` on create only, nothing on MATCH (a CASM- or ISIM-created node keeps its own
    lifecycle)."""

    def _assert_create_only(self, query: str, var: str = "n"):
        on_create, rest = query.split("ON MATCH SET", 1)
        assert f"{var}.active = true" in on_create
        for prop in _LIFECYCLE_PROPS:
            assert f"{var}.{prop}" not in rest, prop

    def test_actor_cve_malware_technique(self):
        client, session = _client()
        client.merge_actor({"name": "apt28", "tag": "mitre_attck", "zone": ["global"]}, source_id="mitre_attck")
        self._assert_create_only(_node_merge(session, "ThreatActor"))
        client.merge_cve({"cve_id": "CVE-2024-3400", "zone": ["global"]}, source_id="nvd")
        self._assert_create_only(_node_merge(session, "CVE"))
        client.merge_malware({"name": "emotet", "zone": ["global"]}, source_id="mitre_attck")
        self._assert_create_only(_node_merge(session, "Malware"))

    def test_partner_label_helpers_write_no_lifecycle(self):
        """The ResilMesh-model helpers (no caller in the pipeline) write no EdgeGuard lifecycle
        property: an IP, Host or partner CVE keeps the partner's own lifecycle (2026-11-28: EdgeGuard writes no
        ``Vulnerability``, ResilMesh's finding)."""
        client, session = _client()
        client.merge_ip({"address": "203.0.113.40", "version": 4, "tag": ["dmz"], "status": "known"})
        client.merge_host({"hostname": "gw01"})
        client.merge_resilmesh_cve({"cve_id": "CVE-2023-4966", "description": "Citrix Bleed"})
        writes = [c.args[0] for c in session.run.call_args_list if c.args and "MERGE" in c.args[0]]
        assert len(writes) >= 3
        for query in writes:
            for prop in _LIFECYCLE_PROPS:
                assert f".{prop}" not in query, (prop, query[:80])

    def test_a_deprecated_attack_object_keeps_its_flag_and_no_lifecycle_write(self):
        """The ATT&CK ``x_mitre_deprecated`` rule (``n.deprecated = true``, node and links kept) is a
        lifecycle of its own and still holds; no aging property is written on the match path."""
        client, session = _client()
        client.merge_technique(
            {"mitre_id": "T1086", "name": "PowerShell", "deprecated": True, "zone": ["global"]},
            source_id="mitre_attck",
        )
        query = _node_merge(session, "Technique")
        assert "n.deprecated = $deprecated" in query
        self._assert_create_only(query)

    def test_no_label_but_indicator_carries_the_rule(self):
        assert "MATCH (n:Indicator)" in _ENRICH_SRC.split("def _aging_job_statements", 1)[1].split("\ndef ", 1)[0]
        assert '("Vulnerability",' not in _ENRICH_SRC.split("def decay_ioc_confidence", 1)[1].split("\ndef ", 1)[0]


class TestSyncEdgesNeverDowngrade:
    # 2026-11-29: the sync's write clause sets the label and the confidence under the open-view rule
    # (``relationship_provenance.open_view_set``, mode ``max``): among the writes that may set them, a weaker later
    # row never lowers an edge. Both items read the stored values bound before the SET (``_old_confidence``,
    # ``_old_match_type``), so their order does not matter.
    MAX = rp.open_view_set(
        "r", "row.match_type", "row.confidence", "max", cited="row.cited_ids", times=("imported_at",)
    )

    def test_confidence_keeps_the_maximum(self):
        assert (
            "r.confidence_score = CASE WHEN (_write_open AND NOT _was_open) THEN coalesce(row.confidence, _old_confidence) "
            "WHEN (_write_open OR NOT _was_open) AND (_old_confidence IS NULL OR row.confidence > _old_confidence) "
            "THEN coalesce(row.confidence, _old_confidence) ELSE _old_confidence END"
        ) in self.MAX
        assert "r.confidence_score = row.confidence" not in self.MAX, "the unconditional overwrite is gone"

    def test_label_follows_the_stronger_evidence_and_reads_the_previous_confidence(self):
        assert (
            "r.match_type = CASE WHEN (_write_open AND NOT _was_open) THEN coalesce(row.match_type, _old_match_type) "
            "WHEN (_write_open OR NOT _was_open) AND (_old_confidence IS NULL OR row.confidence >= _old_confidence) "
            "THEN coalesce(row.match_type, _old_match_type) ELSE _old_match_type END"
        ) in self.MAX
        assert "r.confidence_score IS NULL" not in self.MAX, "the label reads the confidence bound before the SET"

    def test_rendered_query_carries_both_ladders(self):
        client, session = _client()
        client.create_misp_relationships_batch(
            [
                {
                    "rel_type": "EMPLOYS_TECHNIQUE",
                    "from_type": "Campaign",
                    "from_key": {"name": "operation one"},
                    "to_type": "Technique",
                    "to_key": {"mitre_id": "T1566"},
                    "confidence": 0.6,
                    "match_type": "otx_pulse",
                    "misp_event_id": "7",
                }
            ],
            source_id="misp",
        )
        cy = _cyphers(session)
        assert self.MAX in cy
