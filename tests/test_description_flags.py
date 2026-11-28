"""A ranked description's flags (2026-11-28, C6): ``description_truncated`` and ``description_length``.

``description_length`` is the length of the whole source text after markup stripping (``text_caps.cap_text``'s
``full_length``), not the raw MISP length; both flags are set with the description under the one ranking decision
(``DescriptionRanking.set_cypher``), so they move only with the winning text, and they are refused as extra or fill
properties of ``merge_node_with_source``.

Records: the longest real texts of the fixtures, each through its collector, ``MISPWriter`` and the sync's
``parse_attribute``: NVD's CVE-2022-46169 (3,554 characters, no markup; ``cve_source_text_2026_11_07.json``),
ATT&CK's T1553.003 (4,668 characters raw, 4,011 after markup stripping) and T1136 (532 raw, 489 stripped: within the
cap although its raw text is not; ``attack_source_text_objects_2026_11_07.json``). The expected values come from
``text_caps.cap_text``, never from the raw length.
"""

from __future__ import annotations

import ast
import copy
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
for _p in (REPO / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import neo4j_client as nc  # noqa: E402
from collectors import mitre_collector as mc  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from collectors.nvd_collector import NVDCollector  # noqa: E402
from description_ranking import CVE_DESCRIPTIONS, ENTITY_DESCRIPTIONS  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402
from text_caps import CVE_DESCRIPTION_CAP, ENTITY_DESCRIPTION_CAP, cap_text  # noqa: E402

CVE_FIXTURE = json.loads((TESTS / "fixtures" / "cve_source_text_2026_11_07.json").read_text(encoding="utf-8"))
ATTACK_FIXTURE = json.loads(
    (TESTS / "fixtures" / "attack_source_text_objects_2026_11_07.json").read_text(encoding="utf-8")
)
WRITER = MISPWriter.__new__(MISPWriter)


class _Recorder:
    """A driver whose sessions record each statement and its parameters (no database)."""

    def __init__(self):
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    def session(self, *_a, **_k):
        recorder = self

        class _Result:
            def single(self):
                return None

            def consume(self):
                return MagicMock()

        class _Session:
            def run(self, query, *_a, **params):
                params.pop("timeout", None)
                recorder.calls.append((str(query), params))
                return _Result()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        return _Session()


def _client() -> nc.Neo4jClient:
    client = nc.Neo4jClient.__new__(nc.Neo4jClient)
    client.driver = _Recorder()
    return client


def _ranked_params(client: nc.Neo4jClient) -> Dict[str, Any]:
    (params,) = [p for q, p in client.driver.calls if "ranked_description" in p]
    return params


def _cve_item(cve_id: str) -> Dict[str, Any]:
    record = next(r for r in CVE_FIXTURE["nvd"] if r["cve"]["id"] == cve_id)
    collector = NVDCollector.__new__(NVDCollector)
    collector.tag = collector.source_name = "nvd"
    attribute = WRITER.create_vulnerability_attribute(dict(collector._vulnerability_item(record)))
    attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, cve_id)), event_id="601", timestamp="1")
    item, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
        attribute, {"id": "601", "info": "EdgeGuard-nvd-2026-11-07", "Tag": []}
    )
    return item


def _technique(attack_id: str) -> Tuple[Dict[str, Any], str]:
    collector = mc.MITRECollector(misp_writer=MagicMock())
    parsed = collector._parse_bundle(
        copy.deepcopy(ATTACK_FIXTURE["enterprise"]), domain=mc.ATTACK_DOMAIN_ENTERPRISE, kill_chain_name="mitre-attack"
    )
    (item,) = [i for i in parsed["techniques"] if i.get("mitre_id") == attack_id]
    raw = next(
        o["description"]
        for o in ATTACK_FIXTURE["enterprise"]
        if o.get("type") == "attack-pattern" and mc._attack_external_id(o) == attack_id
    )
    attribute = WRITER.create_technique_attribute(copy.deepcopy(item))
    attribute.update(uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, attack_id)), event_id="602", timestamp="1")
    synced, _ = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
        attribute, {"id": "602", "info": "EdgeGuard-mitre_attck-2026-11-07", "Tag": []}
    )
    return synced, raw


# ------------------------------------------------------------------------------------------ T13-11 lengths
class TestLengthsOfTheLongestRealTexts:
    def test_the_longest_cve_text(self):
        item = _cve_item("CVE-2022-46169")
        source = next(
            d["value"] for r in CVE_FIXTURE["nvd"] if r["cve"]["id"] == "CVE-2022-46169" for d in r["cve"]["descriptions"]
            if d["lang"] == "en"
        )  # fmt: skip
        assert len(source) == 3554
        client = _client()
        assert client.merge_cve(item, source_id="nvd")
        params = _ranked_params(client)
        text, truncated, full = cap_text(source, CVE_DESCRIPTION_CAP)
        assert full == 3554 and truncated
        assert (params["ranked_description"], params["ranked_description_truncated"]) == (text, True)
        assert params["ranked_description_length"] == full

    @pytest.mark.parametrize(
        ("attack_id", "raw_length", "stripped", "cut"), [("T1553.003", 4668, 4011, True), ("T1136", 532, 489, False)]
    )
    def test_the_attack_texts_are_measured_after_markup_stripping(self, attack_id, raw_length, stripped, cut):
        item, raw = _technique(attack_id)
        assert len(raw) == raw_length
        client = _client()
        assert client.merge_technique(item, source_id="mitre_attck")
        params = _ranked_params(client)
        expected = cap_text(raw, ENTITY_DESCRIPTION_CAP, older_cut=True, emphasis=True)
        assert expected[2] == stripped and expected[1] is cut
        assert params["ranked_description_length"] == stripped != raw_length
        assert params["ranked_description_truncated"] is cut
        assert params["ranked_description"] == expected[0]

    def test_record_keeps_all_three_values(self):
        assert CVE_DESCRIPTIONS.record("x " * 600, "nvd").truncated is True
        record = ENTITY_DESCRIPTIONS.record("[Name](https://example.org) text", "mitre_attck")
        assert (record.text, record.truncated, record.length) == ("Name text", False, 9)


# ------------------------------------------------------------------------------------------ the guard
class TestTheFlagsGoOnlyThroughTheRanking:
    @pytest.mark.parametrize("prop", ["description_truncated", "description_length"])
    @pytest.mark.parametrize("kind", ["extra_props", "fill_props"])
    def test_refused_as_extra_or_fill_properties(self, prop, kind):
        client = _client()
        with pytest.raises(ValueError, match="source ranking"):
            client.merge_node_with_source("Malware", {"name": "x"}, {"name": "x"}, "misp", **{kind: {prop: 1}})

    def test_every_set_cypher_call_passes_the_flags(self):
        """A source scan: each call of ``set_cypher`` in ``src/`` passes the seven arguments, the flags last, at the
        three call sites (2026-11-28: the two Vulnerability writers are gone)."""
        sites = []
        for path in sorted((REPO / "src").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "set_cypher"
                ):
                    args = [ast.literal_eval(a) if isinstance(a, ast.Constant) else ast.unparse(a) for a in node.args]
                    assert len(args) == 7 and not node.keywords, (path.name, node.lineno)
                    assert str(args[5]).endswith("description_truncated") and str(args[6]).endswith(
                        "description_length"
                    ), (
                        path.name,
                        node.lineno,
                    )
                    sites.append(path.name)
        assert sites.count("neo4j_client.py") == 3 and set(sites) == {"neo4j_client.py"}
