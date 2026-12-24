"""The compiled kinds of ATT&CK's own records, without a database: K1 ``IN_TACTIC``, K2 ``SUBTECHNIQUE_OF`` and K16
``IMPLEMENTS_TECHNIQUE`` from a Tool (``link_kinds``; the live half is ``test_link_kinds_attack_neo4j.py``).

* the generators read the node's own ``mitre_attck`` records and state no report assertion;
* K16 needs the revoked-id map: without it the kind fails and says so (owner decision 2026-12-22);
* the settle's lookups ask for the start nodes that name a touched end, and for the linked ones alone when the per-run
  values could not be read;
* the node lists the pairs come from are filled from ATT&CK's attributes only.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import attack_revoked  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds as lk  # noqa: E402
import link_tlp  # noqa: E402
import node_view  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync  # noqa: E402

SPECS = (lk.K1_SPEC, lk.K2_SPEC, lk.K16_SPEC)
IDS = ["K1", "K2", "K16"]


@pytest.fixture
def map_file(tmp_path, monkeypatch):
    """The path of the revoked-id map, a file of the test's own; the process cache is emptied around it."""
    path = tmp_path / "attack_revoked_ids.json"
    monkeypatch.setattr(attack_revoked, "MAP_PATH", path)
    attack_revoked.reset_cache()
    yield path
    attack_revoked.reset_cache()


@pytest.mark.parametrize("spec", SPECS, ids=IDS)
class TestContracts:
    def test_it_keeps_the_compiler_s_contracts(self, spec):
        lc.validate(spec)
        assert lc.get_kind(spec.kind).kind == spec.kind and spec.kind in link_tlp.COMPILED_KINDS

    def test_it_states_what_the_node_s_attack_records_say(self, spec):
        """One generator over the ``mitre_attck`` records, no report join and no facts."""
        (generator,) = spec.generators
        assert '"mitre_attck"' in generator.body
        assert "$k6_report_events" not in generator.body and "REPORTS_" not in generator.body
        assert not generator.report_feeds and not generator.report_join

    def test_it_names_the_end_label_among_its_reads(self, spec):
        """An end node a run created is visited: without it the link waits for the next build."""
        ends = [r for r in spec.generators[0].reads if r.label == spec.end and r.created]
        assert ends and all(r.lookup for r in ends) and spec.visit_lookup is not None


@pytest.mark.parametrize("spec", SPECS, ids=IDS)
def test_a_skipped_entry_is_counted_under_the_kind_s_type(spec):
    """2026-12-23: ``read`` names the relationship type of every kind; only an unknown text is ``other``."""
    import metrics_server

    def counted(read: str, kind: str) -> float:
        labels = {"read": read, "kind": kind}
        return metrics_server.REGISTRY.get_sample_value("edgeguard_link_entries_malformed_total", labels) or 0.0

    label = link_tlp.kind_label(spec.kind)
    before, other = counted(spec.kind[0], label), counted("other", "other")
    metrics_server.record_link_entries_malformed(label, 3)
    assert counted(spec.kind[0], label) == before + 3 and counted("other", "other") == other
    metrics_server.record_link_entries_malformed("no kind", 1)
    assert counted("other", "other") == other + 1


REVOKED_SPECS = [lk.K13_SPEC, lk.K15_SPEC, lk.K16_SPEC]


@pytest.mark.parametrize("spec", REVOKED_SPECS, ids=["K13", "K15", "K16"])
class TestRevokedMap:
    def test_the_params_are_the_map_s_technique_ids(self, spec):
        attack_revoked.reset_cache()
        got = spec.read_params(MagicMock())
        assert set(got) == set(spec.params) == {"revoked"}
        assert got["revoked"] == dict(attack_revoked.load_revoked_ids().techniques) and got["revoked"]

    @pytest.mark.parametrize("text", [None, "{", "[]"], ids=["missing", "not-json", "not-a-map"])
    def test_an_unreadable_map_fails_the_kind_and_says_so(self, map_file, caplog, text, spec):
        if text is not None:
            map_file.write_text(text, encoding="utf-8")
        with caplog.at_level(logging.ERROR), pytest.raises(RuntimeError):
            spec.read_params(MagicMock())
        (line,) = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert line.startswith("[ATTACK-REVOKED-MAP]") and str(map_file) in line and "none is deleted" in line
        assert f"the {spec.start} -> Technique links" in line


def test_the_other_two_kinds_need_no_map():
    assert lk.K1_SPEC.read_params is None and lk.K2_SPEC.read_params is None


class TestSettleLookup:
    @staticmethod
    def _asked(spec: lc.LinkKind, touched: lc.Touched, values: Any) -> List[Dict[str, Any]]:
        client = MagicMock()
        asked: List[Dict[str, Any]] = []

        def run_strict(query, params=None):
            asked.append({"query": query, **(params or {})})
            return [{"id": f"n{len(asked)}"}]

        client.run_strict = run_strict
        ids = spec.visit_lookup(client, touched, values)
        assert ids == [f"n{i + 1}" for i in range(len(asked))]
        return asked

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_no_touched_end_asks_nothing(self, spec):
        touched = lc.Touched(nodes={"Indicator": frozenset({"x"})}, sync_run=True)
        assert self._asked(spec, touched, {"revoked": {}}) == []

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_a_touched_or_created_end_asks_for_the_linked_and_the_naming_starts(self, spec):
        touched = lc.Touched(nodes={spec.end: frozenset({"b"})}, created={spec.end: frozenset({"a"})}, sync_run=True)
        linked, naming = self._asked(spec, touched, {"revoked": {"T1": "T2"}})
        assert linked["lc_ids"] == naming["lc_ids"] == ["a", "b"]
        assert f"[:{spec.rel_type} {{edgeguard_managed: true}}]" in linked["query"]
        assert ("revoked" in naming) is (spec is lk.K16_SPEC)

    @pytest.mark.parametrize("spec", SPECS, ids=IDS)
    def test_without_the_per_run_values_the_linked_starts_alone(self, spec):
        touched = lc.Touched(nodes={spec.end: frozenset({"a"})}, sync_run=True)
        (linked,) = self._asked(spec, touched, None)
        assert "edgeguard_managed: true" in linked["query"]


_TECHNIQUES = 'MITRE_USES_TECHNIQUES:{"t":["T1059"],"m":["s1072"],"s":["S0039"]}'
_BLOCKS = {
    "threat-actor": ("Fuzz Bear", _TECHNIQUES, ("uses_techniques", "uses_malware", "uses_tools")),
    "malware-type": ("fuzzbot", _TECHNIQUES, ("uses_techniques",)),
    "technique": ("T9001 - Fuzz", 'MITRE_TACTIC_PHASES:{"p":["impact"]}', ("tactic_phases",)),
    "tool": ("S9001 - Fuzz", _TECHNIQUES, ("uses_techniques",)),
}


def test_the_node_compile_drops_the_lists_the_parser_takes_from_attack_alone():
    labels = {"threat-actor": "ThreatActor", "malware-type": "Malware", "technique": "Technique", "tool": "Tool"}
    assert {label: _BLOCKS[what][2] for what, label in labels.items()} == node_view.ATTACK_LISTS
    for label, lists in node_view.ATTACK_LISTS.items():
        assert set(lists) <= set(node_view.GATED_PROPERTIES[label]), label


def _parsed(what: str, source: str) -> Dict[str, Any]:
    value, comment, _keys = _BLOCKS[what]
    attribute = {
        "uuid": "00000000-0000-4000-8000-000000000001",
        "id": "1",
        "event_id": "7",
        "type": what if "-" in what else "text",
        "value": value,
        "comment": comment,
        "Tag": [{"name": MISPWriter.SOURCE_TAGS[source]}, {"name": "tlp:white"}],
    }
    item, _links = MISPToNeo4jSync(neo4j_client=MagicMock()).parse_attribute(
        attribute, {"id": "7", "info": "EdgeGuard-fuzz-2026-12-23"}
    )
    assert item is not None, what
    return item


@pytest.mark.parametrize("what", sorted(_BLOCKS))
def test_the_node_lists_are_filled_from_attack_s_attributes_only(what):
    """2026-12-23: the links are stated at the level of the node's own ATT&CK records, so an id another source's
    attribute put on the list would read as ATT&CK's, open when ATT&CK's record is."""
    keys = _BLOCKS[what][2]
    ours, other = _parsed(what, "mitre_attck"), _parsed(what, "alienvault_otx")
    block = json.loads(_BLOCKS[what][1].split(":", 1)[1])
    letters = {"uses_techniques": "t", "uses_malware": "m", "uses_tools": "s", "tactic_phases": "p"}
    for key in keys:
        assert ours.get(key) == block[letters[key]], key
        assert not other.get(key), key
