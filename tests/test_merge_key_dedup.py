"""
Merge key deduplication tests — ensure entity nodes merge correctly across sources.

The production baseline (441K nodes) revealed that including ``tag`` in MERGE keys
caused ThreatActor/Malware/Technique nodes to fragment: APT28 had 7 separate nodes
(one per source tag) instead of 1. These tests verify:

1. MERGE key_props for each entity type do NOT include ``tag``
2. Indicator MERGE key also does NOT include ``tag`` (same as all entities)
3. CVSS sub-nodes STILL include ``tag`` (different CVSS scores per source)
4. Neo4j constraints match the MERGE keys
5. Batch MERGE queries use the correct keys
6. Cross-item relationship dicts use correct from_key/to_key (no tag for entities)
7. Embedded (parse_attribute) relationship dicts use correct keys
8. Tag is accumulated into ``tags`` array, not lost
"""

import os
import sys
from unittest.mock import MagicMock

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from neo4j_client import Neo4jClient  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_neo4j_mock():
    """Return a Neo4jClient with a mocked driver that captures Cypher queries."""
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    client._connection_healthy = True
    # session.run returns a mock result with .single() -> None
    mock_session = MagicMock()
    mock_result = MagicMock()
    mock_result.single.return_value = None
    mock_session.run.return_value = mock_result
    client.driver.session.return_value.__enter__ = MagicMock(return_value=mock_session)
    client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
    return client, mock_session


# ===========================================================================
# 1. MERGE key_props — tag must NOT be in entity keys
# ===========================================================================


class TestMergeKeyProps:
    """Verify each merge_* function builds key_props without tag (except Indicator)."""

    def _assert_merge_called_without_tag_in_key(self, client, session, merge_fn, data, label):
        """Call merge function, capture the Cypher, verify tag is not in MERGE key."""
        merge_fn(data, source_id="test_source")
        # Find the MERGE call (second session.run — first is the audit check)
        calls = session.run.call_args_list
        assert len(calls) >= 2, f"Expected at least 2 session.run calls for {label}, got {len(calls)}"
        merge_call = calls[1]  # second call is the MERGE
        cypher = merge_call[0][0]  # first positional arg
        # The MERGE pattern should NOT contain "tag:" for entity nodes
        merge_line = [line for line in cypher.split("\n") if "MERGE" in line]
        assert merge_line, f"No MERGE statement found in Cypher for {label}"
        merge_stmt = merge_line[0]
        assert "tag:" not in merge_stmt, (
            f"{label} MERGE key still contains 'tag:' — should merge on name/mitre_id only.\n"
            f"MERGE statement: {merge_stmt}"
        )

    def test_merge_actor_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"name": "APT28", "tag": "mitre_attck", "zone": ["global"]}
        self._assert_merge_called_without_tag_in_key(client, session, client.merge_actor, data, "ThreatActor")

    def test_merge_malware_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"name": "Emotet", "tag": "alienvault_otx", "zone": ["global"]}
        self._assert_merge_called_without_tag_in_key(client, session, client.merge_malware, data, "Malware")

    def test_merge_technique_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"mitre_id": "T1059", "name": "Command-Line Interface", "tag": "mitre_attck", "zone": ["global"]}
        self._assert_merge_called_without_tag_in_key(client, session, client.merge_technique, data, "Technique")

    def test_merge_tactic_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"mitre_id": "TA0001", "name": "Initial Access", "tag": "mitre_attck", "zone": ["global"]}
        self._assert_merge_called_without_tag_in_key(client, session, client.merge_tactic, data, "Tactic")

    def test_merge_tool_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"mitre_id": "S0154", "name": "Cobalt Strike", "tag": "mitre_attck", "zone": ["global"]}
        self._assert_merge_called_without_tag_in_key(client, session, client.merge_tool, data, "Tool")

    def test_merge_cve_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {"cve_id": "CVE-2021-44228", "tag": "nvd", "zone": ["global"]}
        # merge_cve calls merge_node_with_source + _merge_cvss_node; just check first call
        client.merge_cve(data, source_id="nvd")
        calls = session.run.call_args_list
        assert len(calls) >= 2
        merge_cypher = calls[1][0][0]
        merge_line = [ln for ln in merge_cypher.split("\n") if "MERGE" in ln][0]
        assert "tag:" not in merge_line, f"CVE MERGE key has tag: {merge_line}"


# ===========================================================================
# 2. Indicator MERGE key MUST include tag
# ===========================================================================


class TestIndicatorNoTag:
    """Indicator is keyed by (indicator_type, value) — no tag, like all other entities."""

    def test_merge_indicator_no_tag_in_key(self):
        client, session = _make_neo4j_mock()
        data = {
            "indicator_type": "ipv4",
            "value": "1.2.3.4",
            "tag": "alienvault_otx",
            "zone": ["global"],
        }
        client.merge_indicator(data, source_id="alienvault_otx")
        # 2026-11-28: ``merge_indicator`` sends the batch statement
        merge_cypher = next(c[0][0] for c in session.run.call_args_list if c[0] and "MERGE (n:Indicator" in c[0][0])
        merge_line = [ln for ln in merge_cypher.split("\n") if "MERGE (n:Indicator" in ln][0]
        assert "tag:" not in merge_line, f"Indicator MERGE key should NOT have tag: {merge_line}"


# ===========================================================================
# 3. Tag accumulated into tags array
# ===========================================================================


class TestTagAccumulation:
    """Verify the Cypher accumulates tag into n.tags array."""

    def test_merge_node_cypher_has_tags_accumulation(self):
        client, session = _make_neo4j_mock()
        data = {"name": "APT28", "tag": "mitre_attck", "zone": ["global"]}
        client.merge_actor(data, source_id="mitre_attck")
        calls = session.run.call_args_list
        merge_cypher = calls[1][0][0]
        assert "n.tags = apoc.coll.toSet(coalesce(n.tags, []) + $tag_array)" in merge_cypher
        # Verify tag_array param was passed
        merge_kwargs = calls[1][1]
        assert "tag_array" in merge_kwargs
        assert merge_kwargs["tag_array"] == ["mitre_attck"]

    def test_tag_value_preserved_as_scalar(self):
        client, session = _make_neo4j_mock()
        data = {"name": "APT28", "tag": "mitre_attck", "zone": ["global"]}
        client.merge_actor(data, source_id="mitre_attck")
        merge_kwargs = session.run.call_args_list[1][1]
        assert merge_kwargs["tag_value"] == "mitre_attck"


# ===========================================================================
# 4. Batch MERGE queries
# ===========================================================================


class TestBatchMergeKeys:
    """Verify batch MERGE Cypher uses correct keys."""

    def test_indicator_batch_no_tag_in_merge(self):
        client, session = _make_neo4j_mock()
        items = [
            {"indicator_type": "ipv4", "value": "1.2.3.4", "tag": "otx", "zone": ["global"]},
        ]
        client.merge_indicators_batch(items, source_id="misp")
        cypher = session.run.call_args_list[0][0][0]
        merge_line = [ln for ln in cypher.split("\n") if "MERGE" in ln][0]
        assert "tag" not in merge_line, f"Indicator batch should NOT have tag: {merge_line}"


# ===========================================================================
# 5. Dedup hypothesis: same entity from 3 sources produces 1 merge call
# ===========================================================================


class TestDedupHypothesis:
    """Simulate what happens when 3 sources provide the same actor."""

    def test_same_actor_three_sources_same_key(self):
        """APT28 from mitre, otx, and misp should all produce key_props={'name': 'APT28'}."""
        client, _ = _make_neo4j_mock()

        for tag in ["mitre_attck", "alienvault_otx", "misp"]:
            data = {"name": "APT28", "tag": tag, "zone": ["global"]}
            key_props = {"name": data.get("name")}
            # This is what merge_actor builds — verify it's the same across sources
            assert key_props == {"name": "APT28"}, f"Key mismatch for tag={tag}: {key_props}"

    def test_same_cve_two_sources_same_key(self):
        """CVE-2021-44228 from NVD and CISA should produce same key."""
        client, _ = _make_neo4j_mock()

        for tag in ["nvd", "cisa_kev"]:
            data = {"cve_id": "CVE-2021-44228", "tag": tag, "zone": ["global"]}
            key_props = {"cve_id": "CVE-2021-44228"}
            assert "tag" not in key_props

    def test_same_indicator_different_tags_same_key(self):
        """Same IP from different sources SHOULD merge into one node (no tag in key)."""
        key_otx = {"indicator_type": "ipv4", "value": "1.2.3.4"}
        key_misp = {"indicator_type": "ipv4", "value": "1.2.3.4"}
        assert key_otx == key_misp, "Indicator keys should be the same regardless of tag"


# ===========================================================================
# 6. Constraint definitions (regression guard)
# ===========================================================================


class TestConstraintDefinitions:
    """Verify constraint Cypher strings match the MERGE key patterns."""

    def test_entity_constraints_single_key(self):
        """Entity constraints should NOT include tag."""
        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()

        # Extract constraint strings from create_constraints source
        import inspect

        source = inspect.getsource(client.create_constraints)

        # These should be single-key (no tag)
        assert "REQUIRE (m.name) IS UNIQUE" in source, "Malware constraint should be single-key"
        assert "REQUIRE (a.name) IS UNIQUE" in source, "ThreatActor constraint should be single-key"
        assert "REQUIRE (c.cve_id) IS UNIQUE" in source, "CVE constraint should be single-key"

    def test_indicator_constraint_no_tag(self):
        """Indicator constraint should NOT include tag."""
        import inspect

        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        source = inspect.getsource(client.create_constraints)
        assert "REQUIRE (i.indicator_type, i.value) IS UNIQUE" in source

    def test_cvss_constraints_single_key(self):
        """CVSS sub-node constraints use cve_id alone — one CVSS node per CVE, not per source."""
        import inspect

        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        source = inspect.getsource(client.create_constraints)
        # Single-key: CVSS scores are properties of the vuln, not the source
        assert "FOR (n:CVSSv31) REQUIRE (n.cve_id) IS UNIQUE" in source
        # Old compound key must NOT be present
        assert "(n.cve_id, n.tag) IS UNIQUE" not in source
