"""The feed families of ``INDICATES`` Indicator -> Malware, resolved once per pass (2026-11-02; 2026-12-19, S2c).

A family label a feed gave an indicator names the Malware nodes ``family_resolution.resolve_feed_families`` finds
(the name or an alias; the name without separators when exactly one node has it, or when one of the nodes that have
it carries an ATT&CK id and every other is OTX-only). Until 2026-12-19 build step 9 resolved the labels of
``Indicator.malware_family`` into ``$family_targets``; since slice S2c the link compiler's K6 (``link_kinds``,
generator g9) reads the labels of the records (``mf``) once per pass (``read_k6_params``) and step 9 is gone. These
tests resolve the rows of the 730-day graph (``tests/fixtures/feed_family_labels_2026_11_01.json``) through
``read_k6_params``. The generator runs on a database in ``tests/test_link_kind_k6_neo4j.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

import build_relationships
import family_resolution as fr
import link_kinds as lk

FIXTURE = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "feed_family_labels_2026_11_01.json").read_text(encoding="utf-8")
)


class _Client:
    """Answers K6's per-run reads: the record family labels (the fixture's labels, as ``family`` / ``records``), the
    Malware names, no folded names and no report node."""

    def __init__(self, families: Optional[List[Dict[str, Any]]] = None, malware=None):
        self.families = FIXTURE["families"] if families is None else families
        self.malware = FIXTURE["malware"] if malware is None else malware

    def run_strict(self, query, params=None):
        if query == lk.FAMILY_LABELS_QUERY:
            return [{"family": r.get("family"), "records": r.get("indicators")} for r in self.families]
        if query == fr.CYPHER_MALWARE_NAMES_READ:
            return [dict(r) for r in self.malware]
        if query.endswith("AS malformed"):
            return [{"malformed": 0}]
        return []


def test_the_map_is_the_resolvers():
    targets = lk.read_k6_params(_Client())["family_targets"]
    expected = fr.resolve_feed_families([r["family"] for r in FIXTURE["families"]], FIXTURE["malware"]).targets
    assert targets == expected
    assert targets["SalatStealer"] == ["salat stealer"]
    assert targets["Formbook"] == ["formbook", "xloader"]
    assert "Unknown Loader" not in targets


def test_an_ambiguous_label_names_no_node():
    malware = [m for m in FIXTURE["malware"] if m["name"] in ("cobalt strike beacon", "cobaltstrike beacon", "emotet")]
    families = [{"family": "CobaltStrike-Beacon", "indicators": 4}, {"family": "Emotet", "indicators": 598}]
    assert lk.read_k6_params(_Client(families=families, malware=malware))["family_targets"] == {"Emotet": ["emotet"]}


def _redline_malware():
    """The 1 Nov rows of the ATT&CK node "redline stealer" (with the ``mitre_id`` the read returns since 2026-11-08,
    constructed: S1240) and of its OTX-only twin "red line stealer"; "RedLineStealer" is the MalwareBazaar label
    step 9 of the 8 Nov run reported as ambiguous."""
    rows = {m["name"]: dict(m) for m in FIXTURE["malware"] if m["name"] in ("redline stealer", "red line stealer")}
    rows["redline stealer"]["mitre_id"] = "S1240"
    return list(rows.values())


def test_a_label_of_an_attack_node_and_its_otx_only_twin_names_the_attack_node():
    families = [{"family": "RedLineStealer", "indicators": 1}]
    targets = lk.read_k6_params(_Client(families=families, malware=_redline_malware()))["family_targets"]
    assert targets == {"RedLineStealer": ["redline stealer"]}


def test_the_same_label_without_the_attack_id_stays_ambiguous():
    """Negative: the rows as read before the read returned ``mitre_id`` name no node."""
    malware = [{k: v for k, v in m.items() if k != "mitre_id"} for m in _redline_malware()]
    families = [{"family": "RedLineStealer", "indicators": 1}]
    assert lk.read_k6_params(_Client(families=families, malware=malware))["family_targets"] == {}


@pytest.mark.parametrize("rows", [[], [{"family": None, "indicators": 3}]])
def test_rows_without_a_label_resolve_to_an_empty_map(rows):
    assert lk.read_k6_params(_Client(families=rows))["family_targets"] == {}


def test_step_9_is_gone():
    """2026-12-19 (S2c, build spec S2-9): the build has no family step of its own; K6 reads the Malware names with
    the resolver module's read."""
    assert not hasattr(build_relationships, "_family_target_params")
    assert not hasattr(build_relationships, "_FEED_FAMILIES_READ")
    assert lk.CYPHER_MALWARE_NAMES_READ is fr.CYPHER_MALWARE_NAMES_READ
