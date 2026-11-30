"""Regression pins for the three Cursor Bugbot findings on PR #134 (2026-10).

1. **Dedup drops extra pulse links** (High) — the OTX collector's same-run dedup kept only the
   first pulse per malware / actor / IOC, so report-scoped linking paired the entity with that one
   pulse. Later pulses now fold their id into ``report_ids`` (and their ATT&CK ids into
   ``reported_techniques``); the id list round-trips through MISP as
   ``MITRE_USES_TECHNIQUES.rids`` / ``OTX_META.report_ids`` and the sync groups on
   ``[pulse_id] + report_ids``.
2. **Zone and tag match_type never written** (Medium) — only the ``ATTRIBUTED_TO`` and ``INDICATES``
   row builders copied ``match_type`` into the batch rows; ``TARGETS`` / ``AFFECTS`` /
   ``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` / ``EXPLOITS`` rows now carry it too, and
   ``build_relationships`` Q7a-Q7d label the edges the sync created first (since 2026-10-16 with the
   label they compute from the sector evidence, ``sector_evidence``).
3. **STIX path loses ATTRIBUTED_TO source** (Medium) — fixed in the in-process STIX loader of
   ``run_pipeline.py``, which is retired with its pins (2026-11-02).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from collectors import otx_collector as otx  # noqa: E402
from collectors.misp_writer import _technique_meta  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _dedupe_parsed_items  # noqa: E402

_EVENT = {"id": 4242, "info": "EdgeGuard-alienvault_otx-2026-10-01", "date": "2026-10-01", "Tag": []}


def _attr(attr_type: str, value: str, comment: str = "", tags=()):
    return {
        "type": attr_type,
        "value": value,
        "uuid": "10000000-0000-0000-0000-00000000abcd",
        "comment": comment,
        "Tag": [{"name": t} for t in tags],
    }


def _pulse_item(kind: str, name: str, pid: str, rts=()):
    base = {"type": kind, "name": name, "pulse_id": pid, "reported_techniques": list(rts), "tag": "alienvault_otx"}
    return base


# --------------------------------------------------------------------------- 1. collector dedup
class TestCollectorDedupFoldsLaterPulses:
    def test_second_pulse_naming_the_same_malware_contributes_report_id_and_techniques(self):
        items = [
            _pulse_item("malware", "Emotet", "p1", ["T1566"]),
            _pulse_item("malware", "Emotet", "p2", ["T1059", "T1566"]),
        ]
        out = otx._dedupe_pulse_items(items)
        assert len(out) == 1
        kept = out[0]
        assert kept["pulse_id"] == "p1", "the first pulse stays the primary id"
        assert kept["report_ids"] == ["p2"]
        assert kept["reported_techniques"] == ["T1566", "T1059"], "union, first-seen order, no duplicates"

    def test_actor_and_indicator_duplicates_fold_the_same_way(self):
        ioc = {"indicator_type": "ipv4", "value": "1.2.3.4", "pulse_id": "p1"}
        ioc2 = {"indicator_type": "ipv4", "value": "1.2.3.4", "pulse_id": "p2"}
        out = otx._dedupe_pulse_items(
            [_pulse_item("actor", "APT28", "p1"), ioc, _pulse_item("actor", "APT28", "p3"), ioc2]
        )
        by = {(i.get("type") or "indicator", i.get("name") or i.get("value")): i for i in out}
        assert by[("actor", "APT28")]["report_ids"] == ["p3"]
        assert by[("indicator", "1.2.3.4")]["report_ids"] == ["p2"]
        assert "reported_techniques" not in by[("indicator", "1.2.3.4")], "indicators do not grow a techniques list"

    def test_same_pulse_twice_adds_nothing_and_distinct_items_are_untouched(self):
        out = otx._dedupe_pulse_items(
            [_pulse_item("malware", "A", "p1"), _pulse_item("malware", "A", "p1"), _pulse_item("malware", "B", "p1")]
        )
        assert [i["name"] for i in out] == ["A", "B"]
        assert "report_ids" not in out[0] and "report_ids" not in out[1]

    def test_fold_never_mutates_lists_shared_with_sibling_items(self):
        """Bugbot round 2: ``reported_techniques`` is the pulse's ``pulse_attack_ids`` object, shared
        with ``attack_ids`` in ``pulse_meta`` and with every sibling of that pulse. Folding a later
        pulse must not write its ATT&CK ids onto them."""
        shared = ["T1566"]  # one list object, as the collector builds it per pulse
        pulse_meta = {"pulse_id": "p1", "attack_ids": shared}
        emotet = {"type": "malware", "name": "Emotet", "reported_techniques": shared, **pulse_meta}
        trickbot = {"type": "malware", "name": "TrickBot", "reported_techniques": shared, **pulse_meta}
        ioc = {"indicator_type": "ipv4", "value": "1.2.3.4", **pulse_meta}
        later = {"type": "malware", "name": "Emotet", "pulse_id": "p2", "reported_techniques": ["T1059"]}
        out = otx._dedupe_pulse_items([emotet, trickbot, ioc, later])
        kept = next(i for i in out if i.get("name") == "Emotet")
        assert kept["reported_techniques"] == ["T1566", "T1059"] and kept["report_ids"] == ["p2"]
        assert shared == ["T1566"], "the shared pulse list must be untouched"
        assert trickbot["reported_techniques"] == ["T1566"] and ioc["attack_ids"] == ["T1566"]
        assert kept["reported_techniques"] is not shared, "copy-on-write: the kept item owns a new list"

    def test_items_without_an_identity_are_dropped_as_before(self):
        assert (
            otx._dedupe_pulse_items([{"type": "malware", "name": ""}, {"indicator_type": "ipv4", "value": None}]) == []
        )

    def test_collect_uses_the_helper(self):
        src = Path(otx.__file__).read_text()
        assert "unique = _dedupe_pulse_items(processed)" in src


class TestReportIdsRoundTripThroughMisp:
    def test_technique_meta_carries_rids(self):
        assert _technique_meta({"pulse_id": "p1", "report_ids": ["p2", "p3"]}) == {"pid": "p1", "rids": ["p2", "p3"]}
        assert _technique_meta({"pulse_id": "p1", "report_ids": []}) == {"pid": "p1"}, "no key when empty"
        meta = _technique_meta({"pulse_id": "p1", "report_ids": [f"p{i}" for i in range(50)]})
        assert len(meta["rids"]) == 50, (
            "50 ids fit — the cap is 500 (2026-10 audit: 32 cut every link beyond the 33rd pulse)"
        )
        meta = _technique_meta({"pulse_id": "p1", "report_ids": [f"p{i}" for i in range(700)]})
        assert len(meta["rids"]) == 500, "capped at 500 so the MISP comment (TEXT, 64 KB) stays small"

    @pytest.fixture
    def syncer(self) -> MISPToNeo4jSync:
        return MISPToNeo4jSync(neo4j_client=MagicMock())

    def test_parser_rehydrates_rids_on_malware_and_actor(self, syncer):
        comment = 'MITRE_USES_TECHNIQUES:{"rt":["T1059"],"pid":"p1","rids":["p2"," p3 ",""]}'
        mal, _ = syncer.parse_attribute(_attr("malware-type", "Emotet", comment=comment), _EVENT)
        assert mal["pulse_id"] == "p1" and mal["report_ids"] == ["p2", "p3"]
        act, _ = syncer.parse_attribute(_attr("threat-actor", "APT28", comment=comment), _EVENT)
        assert act["pulse_id"] == "p1" and act["report_ids"] == ["p2", "p3"]

    def test_parser_rehydrates_report_ids_on_indicators(self, syncer):
        comment = 'OTX_META:{"pulse_id":"p1","report_ids":["p2"],"pulse_name":"x"}'
        ioc, _ = syncer.parse_attribute(_attr("ip-src", "1.2.3.4", comment=comment), _EVENT)
        assert ioc["pulse_id"] == "p1" and ioc["report_ids"] == ["p2"]
        ioc2, _ = syncer.parse_attribute(_attr("ip-src", "5.6.7.8", comment='OTX_META:{"pulse_id":"p1"}'), _EVENT)
        assert "report_ids" not in ioc2

    def test_sync_dedupe_merges_report_ids_the_duplicate_already_carried(self):
        items = [
            {"type": "malware", "name": "Emotet", "pulse_id": "p1", "report_ids": ["p2"]},
            {"type": "malware", "name": "Emotet", "pulse_id": "p3", "report_ids": ["p4", "p1"]},
        ]
        out = _dedupe_parsed_items(items)
        assert len(out) == 1 and out[0]["report_ids"] == ["p2", "p3", "p4"], (
            "p1 is the kept pulse id and is not repeated"
        )

    def test_cross_item_linking_pairs_on_every_report_id(self):
        syncer = MISPToNeo4jSync(neo4j_client=MagicMock())
        items = [
            {"type": "malware", "name": "Emotet", "pulse_id": "p1", "report_ids": ["p2"], "misp_event_id": "7"},
            {"indicator_type": "ipv4", "value": "1.1.1.1", "pulse_id": "p2", "misp_event_id": "7"},
            {"indicator_type": "ipv4", "value": "2.2.2.2", "pulse_id": "p9", "misp_event_id": "7"},
        ]
        rels = syncer._build_cross_item_relationships(items)
        pairs = {
            (r["from_key"]["value"], r["to_key"]["name"], r["report_id"]) for r in rels if r["rel_type"] == "INDICATES"
        }
        assert pairs == {("1.1.1.1", "Emotet", "p2")}, "the folded-in pulse links; the unrelated pulse does not"


# --------------------------------------------------------------------------- 2. evidence labels land
def _capturing_client():
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    client._connection_healthy = True
    captured: list[tuple[str, list]] = []

    def run(query, **kwargs):
        rows = kwargs.get("rows")
        if rows is not None:
            captured.append((query, list(rows)))
        result = MagicMock()
        result.consume.return_value.counters.relationships_created = 0
        return result

    session = MagicMock()
    session.run = run
    session.__enter__ = lambda s: s
    session.__exit__ = lambda *a: False
    client.driver.session.return_value = session
    return client, captured


class TestBatchRowsCarryMatchType:
    _RELS = [
        {
            "rel_type": "TARGETS",
            "from_type": "Indicator",
            "from_key": {"value": "1.1.1.1"},
            "to_type": "Sector",
            "to_key": {"name": "energy"},
            "confidence": 0.5,
            "match_type": "zone_classification",
        },
        {
            "rel_type": "AFFECTS",
            "from_type": "CVE",
            "from_key": {"cve_id": "CVE-2026-0001"},
            "to_type": "Sector",
            "to_key": {"name": "finance"},
            "confidence": 0.5,
            "match_type": "zone_classification",
        },
        {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "ThreatActor",
            "from_key": {"name": "APT28"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.7,
            "match_type": "misp_attribute_tag",
        },
        {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "Op X"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.7,
            "match_type": "misp_attribute_tag",
        },
        {
            "rel_type": "IMPLEMENTS_TECHNIQUE",
            "from_type": "Malware",
            "from_key": {"name": "Emotet"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.7,
            "match_type": "misp_attribute_tag",
        },
        {
            "rel_type": "IMPLEMENTS_TECHNIQUE",
            "from_type": "Tool",
            "from_key": {"mitre_id": "S0005"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.7,
            "match_type": "misp_attribute_tag",
        },
        {
            "rel_type": "EXPLOITS",
            "from_type": "Indicator",
            "from_key": {"value": "1.1.1.1"},
            "to_type": "CVE",
            "to_key": {"cve_id": "CVE-2026-0001"},
            "confidence": 0.9,
            "match_type": "misp_attribute_tag",
        },
        {
            "rel_type": "ATTRIBUTED_TO",
            "from_type": "Malware",
            "from_key": {"name": "Emotet"},
            "to_type": "ThreatActor",
            "to_key": {"name": "APT28"},
            "confidence": 0.6,
            "match_type": "otx_pulse",
            "report_id": "p1",
        },
        {
            "rel_type": "INDICATES",
            "from_type": "Indicator",
            "from_key": {"value": "1.1.1.1"},
            "to_type": "Malware",
            "to_key": {"name": "Emotet"},
            "confidence": 0.6,
            "match_type": "otx_pulse",
            "report_id": "p1",
        },
    ]

    def test_every_row_of_every_type_carries_the_producers_match_type(self):
        client, captured = _capturing_client()
        client.create_misp_relationships_batch(self._RELS, source_id="misp")
        rows = [r for _, batch in captured for r in batch]
        # AFFECTS and EXPLOITS fan out to both the Vulnerability and the CVE target label,
        # so 9 definitions become 11 rows; every one of them must carry the label.
        assert len(rows) == 11, f"expected 9 rels → 11 rows, got {len(rows)}"
        missing = [r for r in rows if not r.get("match_type")]
        assert not missing, missing
        labels = sorted({r["match_type"] for r in rows})
        assert labels == ["misp_attribute_tag", "otx_pulse", "zone_classification"]

    def test_set_clause_reads_the_row_label(self):
        client, captured = _capturing_client()
        client.create_misp_relationships_batch(self._RELS, source_id="misp")
        for query, _ in captured:
            # 2026-11-29: the label item of the open-view rule reads the row's label.
            assert "THEN coalesce(row.match_type, _old_match_type) ELSE _old_match_type END" in query or (
                'coalesce("cve_tag", _old_match_type)' in query
            ), query[:200]

    def test_q7_label_edges_the_sync_created_without_a_label(self):
        """2026-10-16: an edge the sync created first gets the label the step computes when it has none
        (``ELSE _label``), keeps a stronger label of the table and any label outside it; the old
        ``coalesce(r.match_type, "zone_classification")`` labelled every such edge an inference."""
        import build_relationships as br

        for name in ("_Q7A_STATEMENTS", "_Q7B_STATEMENTS", "_Q7C_STATEMENTS", "_Q7D_STATEMENTS"):
            body = getattr(br, name).inner
            assert (
                "WHEN r.match_type IS NOT NULL AND NOT r.match_type IN keys($sector_confidence) THEN r.match_type"
                in body
            )
            assert "THEN r.match_type ELSE _label END AS _kept SET r.match_type = _kept" in body
            assert 'coalesce(r.match_type, "zone_classification")' not in body
            assert "r.edgeguard_managed = true" in body


def _split_on_create(cypher: str) -> tuple[str, str]:
    """``(ON CREATE SET clause, unconditional SET clause)`` of a MERGE inner query."""
    _, _, rest = cypher.partition("ON CREATE SET ")
    on_create, _, after = rest.partition(" SET ")
    return on_create, after


# --------------------------------------------------------------------------- #136 round: label upgrade
class TestMitreExplicitUpgradesExistingEdges:
    """Bugbot on #136: Q5 / Q6 / Q10 stamped ``mitre_explicit`` / 0.95 only ON CREATE, so a pair first
    written as ``otx_pulse`` 0.6 (Q5b / Q6b or the sync's ``misp_attribute_tag`` rows) was never upgraded
    when MITRE's explicit ``uses`` asserted it."""

    @staticmethod
    def _inner_strings() -> list[str]:
        import ast

        text = (Path(_SRC) / "build_relationships.py").read_text()
        out = []
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Assign) and any(isinstance(x, ast.Name) and x.id == "_inner" for x in node.targets):
                parts = [
                    c.value for c in ast.walk(node.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)
                ]
                out.append("".join(parts))
        return out

    def test_every_mitre_explicit_step_upgrades_in_the_unconditional_set(self):
        explicit = [q for q in self._inner_strings() if "uses_techniques AS _cited" in q]
        # 2026-11-30 (build spec L2-2): Q5 and Q6 are built by ``_attack_technique_inner`` (below); Q10 is unchanged.
        assert len(explicit) == 1, "Q10 tool"
        for q in explicit:
            on_create, after = _split_on_create(q)
            assert "match_type" not in on_create, "label must not be ON CREATE-only"
            assert 'r.match_type = "mitre_explicit"' in after and "r.confidence_score = 0.95" in after

    def test_q5_and_q6_upgrade_under_the_open_view_rule(self):
        """2026-11-30 (build spec L2-2, 0.5): Q5 and Q6 set ``mitre_explicit`` / 0.95 on every write that may (an open
        ATT&CK write, or a write on a link with no open assertion), never ON CREATE only."""
        import build_relationships as br
        import relationship_provenance as rp

        for label in ("ThreatActor", "Malware"):
            q = br._attack_technique_inner(label)
            assert "ON CREATE" not in q
            view = rp.open_view_set(
                "r",
                '"mitre_explicit"',
                "0.95",
                "explicit",
                cited="CASE WHEN tid = _cited THEN [] ELSE [toString(_cited)] END",
                times=("created_at",),
            )
            assert view in q
            assert 'r.match_type = CASE WHEN (_write_open OR NOT _was_open) THEN coalesce("mitre_explicit"' in view

    def test_reported_steps_never_downgrade_a_mitre_edge(self):
        """2026-11-30: Q5b and Q6b set ``otx_pulse`` / 0.6 only on a link without a label, or when the first open
        assertion reaches a link that had none (open-view mode ``create``)."""
        import build_relationships as br
        import relationship_provenance as rp

        for label in ("ThreatActor", "Malware"):
            q = br._reported_technique_inner(label)
            assert "ON CREATE" not in q
            view = rp.open_view_set("r", '"otx_pulse"', "0.6", "create", times=("created_at",))
            assert view in q
            assert (
                "r.match_type = CASE WHEN (_write_open AND NOT _was_open) OR (NOT _was_open AND _old_match_type IS NULL) "
                'THEN coalesce("otx_pulse", _old_match_type) ELSE _old_match_type END'
            ) in view
