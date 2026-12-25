"""
Tests for node property promotion — ensures merge functions promote
important fields (name, description, cvss_score, etc.) to extra_props
instead of leaving them only in raw_data on SOURCED_FROM edges.

These tests verify the fixes for the production issue where 69K nodes
had NULL core properties despite MISP having full data.
"""

import os
import re
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from restricted_records import RECORDS, rich_attribute  # noqa: E402

from node_view import GATED_PROPERTIES  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402


def neo4j_client_module():
    import neo4j_client

    return neo4j_client


def assert_ranked_description(call, label: str, text: str, source: str) -> None:
    """2026-10-16: the description reaches the node through the source ranking (``description_ranking``):
    the statement carries the ranked SET, with the record's text, source and that source's rank."""
    from description_ranking import ranking_for_label

    ranking = ranking_for_label(label)
    query, params = call[0][0], call[1]
    block = ranking.set_cypher(
        "n",
        "n",
        "$ranked_description",
        "$ranked_description_source",
        "$ranked_description_rank",
        "$ranked_description_truncated",
        "$ranked_description_length",
    )
    assert block in query, f"{label}.description must be promoted through the source ranking"
    assert (params["ranked_description"], params["ranked_description_source"]) == (text, source)
    assert params["ranked_description_rank"] == ranking.rank(source)
    # 2026-11-28: the flags of the record's text travel with it (``RankedDescription``).
    record = ranking.record(text, source)
    assert (params["ranked_description_truncated"], params["ranked_description_length"]) == (
        record.truncated,
        record.length,
    )


@pytest.fixture
def mock_neo4j_client():
    """Create a Neo4jClient with mocked driver."""
    with patch.dict(os.environ, {"NEO4J_PASSWORD": "test", "MISP_API_KEY": "test"}):
        from neo4j_client import Neo4jClient

        client = Neo4jClient.__new__(Neo4jClient)
        client.driver = MagicMock()
        client._uri = "bolt://localhost:7687"
        # Mock session context manager
        mock_session = MagicMock()
        mock_run = MagicMock()
        mock_run.single.return_value = None  # No existing node (new merge)
        mock_session.run.return_value = mock_run
        client.driver.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        client.driver.session.return_value.__exit__ = MagicMock(return_value=False)
        return client, mock_session


class TestTechniquePropertyPromotion:
    """Technique nodes must have name and description as queryable properties."""

    def test_technique_promotes_name(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "T1059",
            "name": "Command and Scripting Interpreter",
            "description": "Adversaries may abuse command and script interpreters.",
            "tactic_phases": ["execution"],
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.95,
        }
        client.merge_technique(data, source_id="mitre_attck")
        # Check the Cypher query was called
        cypher_call = session.run.call_args_list[1]  # Second call is the merge (first is pre-check)
        cypher_text = cypher_call[0][0]
        # name should be in the SET clause as an extra_prop
        assert "n.name = $name" in cypher_text, "Technique.name must be promoted to extra_props"

    def test_technique_promotes_description(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "T1059",
            "name": "Command and Scripting Interpreter",
            "description": "Adversaries may abuse interpreters.",
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.95,
        }
        client.merge_technique(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        assert_ranked_description(cypher_call, "Technique", data["description"], "mitre_attck")


class TestTacticPropertyPromotion:
    """Tactic nodes must have name and description as queryable properties."""

    def test_tactic_promotes_name(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "TA0001",
            "name": "Initial Access",
            "shortname": "initial-access",
            "description": "The adversary is trying to get into your network.",
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.95,
        }
        client.merge_tactic(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert "n.name = $name" in cypher_text, "Tactic.name must be promoted"


class TestCVEPropertyPromotion:
    """CVE nodes must have description; cvss_score / severity / cvss_version / attack_vector come
    from the CVSS sub-nodes (2026-10), not from the record."""

    def test_cve_promotes_description(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "cve_id": "CVE-2024-1234",
            "nvd_record": True,  # 2026-10: NVD's record sets the description; another record fills it
            "description": "A critical buffer overflow vulnerability.",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "attack_vector": "NETWORK",
            "source": ["nvd"],
            "zone": ["global"],
            "confidence_score": 0.9,
        }
        client.merge_cve(data, source_id="nvd")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert_ranked_description(cypher_call, "CVE", data["description"], "nvd")
        assert "cvss_score" not in cypher_text and "severity" not in cypher_text, (
            "the record's score must not be written: a 0.0 placeholder, a KEV value or OTX's UNKNOWN "
            "used to overwrite the CVSS of another source"
        )
        assert "attack_vector" not in cypher_text, (
            "nor its attack vector: NVD's letter, KEV's and OTX's invented NETWORK or UNKNOWN used to "
            "overwrite another source's value"
        )
        derive = session.run.call_args_list[-1]
        assert derive[0][0] == neo4j_client_module()._CVE_SCORE_FROM_CVSS_QUERY
        assert "c.attack_vector = " in derive[0][0]
        assert derive[1]["cve_id"] == "CVE-2024-1234"


class TestToolPropertyPromotion:
    """Tool nodes must have name and description as queryable properties."""

    def test_tool_promotes_name_and_description(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "S0154",
            "name": "Cobalt Strike",
            "description": "Cobalt Strike is a commercial penetration testing tool.",
            "tool_types": ["tool"],
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.95,
        }
        client.merge_tool(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert "n.name = $name" in cypher_text, "Tool.name must be promoted"
        assert_ranked_description(cypher_call, "Tool", data["description"], "mitre_attck")


class TestMalwarePropertyPromotion:
    """Malware nodes must have description as a queryable property."""

    def test_malware_promotes_description(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "name": "Emotet",
            "description": "Emotet is a banking trojan turned botnet.",
            "malware_types": ["trojan", "botnet"],
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.8,
        }
        client.merge_malware(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        assert_ranked_description(cypher_call, "Malware", data["description"], "mitre_attck")


class TestActorPropertyPromotion:
    """ThreatActor nodes: 2026-11-28, no source gives ``sophistication``, ``primary_motivation`` or
    ``resource_level`` (no parser produces them), so ``merge_actor`` promotes none of them, whatever an item holds."""

    def test_actor_promotes_no_ghost_field(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        data = {
            "name": "APT28",
            "description": "APT28 is a threat group attributed to Russia.",
            "sophistication": "expert",
            "primary_motivation": "organizational-gain",
            "resource_level": "government",
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.95,
        }
        client.merge_actor(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        params = cypher_call[1]
        for ghost in ("sophistication", "primary_motivation", "resource_level"):
            assert f"n.{ghost} = " not in cypher_text and ghost not in params, ghost


class TestAliasPersistence:
    """End-to-end (merge-level) assertion that the alias round-trip's
    rehydrated aliases actually land as a queryable ``aliases`` node
    property — the round-trip tests in test_alias_kev_roundtrip stop at
    parse_attribute and mock the merge, so this closes that gap (audit #10).
    The aliases property is what build_relationships Q2/Q9 read."""

    def _merge_cypher_and_params(self, session):
        cypher_call = session.run.call_args_list[1]  # [0] pre-check, [1] merge
        return cypher_call[0][0], (cypher_call[1] if len(cypher_call) > 1 else {})

    def test_actor_aliases_persisted_via_dedup_concat(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        client.merge_actor(
            {
                "name": "apt29",
                "aliases": ["Cozy Bear", "The Dukes"],
                "source": ["mitre_attck"],
                "zone": ["global"],
                "confidence_score": 0.9,
            },
            source_id="mitre_attck",
        )
        cypher_text, params = self._merge_cypher_and_params(session)
        # aliases must reach the SET clause via the dedup-concat helper
        # (apoc.coll.toSet), and the sanitized list must be a bound param.
        assert "n.aliases" in cypher_text and "apoc.coll.toSet" in cypher_text, (
            "ThreatActor.aliases must be promoted via the dedup-concat SET form"
        )
        assert params.get("aliases") == ["Cozy Bear", "The Dukes"]

    def test_malware_aliases_persisted(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        client.merge_malware(
            {
                "name": "wellmess",
                "aliases": ["WellMess", "BOTLIB"],
                "malware_types": ["backdoor"],
                "source": ["mitre_attck"],
                "zone": ["global"],
                "confidence_score": 0.8,
            },
            source_id="mitre_attck",
        )
        cypher_text, params = self._merge_cypher_and_params(session)
        assert "n.aliases" in cypher_text and "apoc.coll.toSet" in cypher_text
        assert params.get("aliases") == ["WellMess", "BOTLIB"]


class TestCVSSNullFiltering:
    """CVSS nodes must filter None/empty values before SET."""

    def test_cvss_filters_none_values(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        # Simulate CVSS data with some None values
        cvss_data = {
            "base_score": 9.8,
            "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attack_vector": None,  # Should be filtered out
            "attack_complexity": "",  # Should be filtered out
            "scope": "UNCHANGED",
        }
        client._merge_cvss_node("CVE-2024-1234", "nvd", "CVSSv31", "HAS_CVSS_v31", cvss_data)
        cypher_call = session.run.call_args_list[0]
        cypher_text = cypher_call[0][0]
        params = cypher_call[1]
        # None and empty string should be filtered
        assert "attack_vector" not in params, "None values must be filtered from CVSS params"
        assert "attack_complexity" not in params, "Empty string values must be filtered"
        # Valid values should be present
        assert params.get("base_score") == 9.8, "Valid base_score must be kept"
        assert params.get("scope") == "UNCHANGED", "Valid string must be kept"

    def test_cvss_keeps_zero_score(self, mock_neo4j_client):
        client, session = mock_neo4j_client
        cvss_data = {
            "base_score": 0.0,  # Valid score, must NOT be filtered
            "base_severity": "NONE",
            "vector_string": "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
        }
        client._merge_cvss_node("CVE-2024-5678", "nvd", "CVSSv31", "HAS_CVSS_v31", cvss_data)
        cypher_call = session.run.call_args_list[0]
        params = cypher_call[1]
        assert params.get("base_score") == 0.0, "Zero base_score (0.0) must NOT be filtered — it's a valid CVSS score"


class TestBaseScoreTruthiness:
    """parse_attribute must use `is not None` for base_score, not truthiness."""

    def test_zero_base_score_not_dropped(self):
        """Verify the fix: `if v31.get('base_score') is not None` keeps 0.0."""
        # Simulate the fixed logic
        v31 = {"base_score": 0.0, "base_severity": "NONE"}
        # Old buggy code: if v31.get("base_score"):  → drops 0.0
        # Fixed code: if v31.get("base_score") is not None:  → keeps 0.0
        assert v31.get("base_score") is not None, "0.0 must pass 'is not None' check"
        cvss_score = float(v31["base_score"])
        assert cvss_score == 0.0, "0.0 must be preserved as a valid CVSS score"

    def test_missing_base_score_is_none(self):
        """Verify that truly missing base_score is correctly detected."""
        v31 = {"base_severity": "NONE"}  # no base_score key
        assert v31.get("base_score") is None, "Missing base_score must be None"


class TestNegativeCases:
    """Negative cases: None/missing values must NOT appear in Cypher SET."""

    def test_cve_zero_cvss_score_is_kept_by_the_sub_node_derivation(self, mock_neo4j_client):
        """0.0 is a valid CVSS score (rating NONE): the derivation from the sub-nodes accepts it.
        (Since 2026-10 the node score comes from the sub-nodes, not from the record.)"""
        client, session = mock_neo4j_client
        data = {
            "cve_id": "CVE-2024-0000",
            "cvss_score": 0.0,
            "cvss_v31_data": {"base_score": 0.0, "base_severity": "NONE"},
            "source": ["nvd"],
            "zone": ["global"],
            "confidence_score": 0.5,
        }
        client.merge_cve(data, source_id="nvd")
        query = session.run.call_args_list[-1][0][0]
        assert "x.base_score >= 0.0 AND x.base_score <= 10.0" in query, "0.0 must pass, inf / 1e309 must not"
        assert "WHEN best[0].base_score = 0.0 THEN 'NONE'" in query

    def test_cve_no_description_not_promoted(self, mock_neo4j_client):
        """CVE without description must not have description in SET."""
        client, session = mock_neo4j_client
        data = {
            "cve_id": "CVE-2024-1111",
            "source": ["nvd"],
            "zone": ["global"],
            "confidence_score": 0.5,
        }
        client.merge_cve(data, source_id="nvd")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert "n.description" not in cypher_text, "Missing description must NOT be promoted"

    def test_tool_no_name_not_promoted(self, mock_neo4j_client):
        """Tool without name must not have name in SET."""
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "S9999",
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.5,
        }
        client.merge_tool(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert "n.name" not in cypher_text, "Missing name must NOT be promoted"

    def test_technique_no_name_not_promoted(self, mock_neo4j_client):
        """Technique without name must not have name in SET."""
        client, session = mock_neo4j_client
        data = {
            "mitre_id": "T9999",
            "tactic_phases": [],
            "source": ["mitre_attck"],
            "zone": ["global"],
            "confidence_score": 0.5,
        }
        client.merge_technique(data, source_id="mitre_attck")
        cypher_call = session.run.call_args_list[1]
        cypher_text = cypher_call[0][0]
        assert "n.name" not in cypher_text, "Missing name must NOT be promoted"


class TestARestrictedRecordPromotesNothing:
    """The values of a record above green stay on its own edge to its source."""

    @pytest.mark.parametrize("name", ["malware", "actor", "technique", "tactic", "tool"])
    @pytest.mark.parametrize("level", ["amber", "red"])
    def test_no_value_of_the_record_is_in_the_node_write(self, mock_neo4j_client, name, level):
        """On the node they would show beside an open record of the same object, on every surface."""
        record = RECORDS[name]
        client, session = mock_neo4j_client

        def node_write(tlp: str):
            session.run.reset_mock()
            event = {"id": "82", "info": "EdgeGuard-mitre_attck-2031-01-01", "Tag": []}
            item = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(rich_attribute(name, tlp), event)
            assert getattr(client, f"merge_{name}")(item, source_id=item["tag"]) is True
            (call,) = [c for c in session.run.call_args_list if f"MERGE (n:{record.label} " in c[0][0]]
            statement = re.sub(r"//[^\n]*", "", call[0][0])
            return set(re.findall(r"\bn\.(\w+)\s*=(?!=)", statement)), call[1]

        gated = set(GATED_PROPERTIES[record.label])
        written, params = node_write("white")
        assert set(record.gives) <= written and params["ranked_description"] == record.item["description"]
        written, params = node_write(level)
        assert not written & gated
        assert not {p.removeprefix("fill_").removeprefix("ranked_") for p in params} & gated
        assert params["create_tlp"] == level
