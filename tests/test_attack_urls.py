"""ATT&CK page URLs (2026-11-28, ``src/attack_urls.py``): the ``attack_url`` of MITRE's nodes.

The derived URL must equal ATT&CK's own: every ``mitre-attack`` / ``mitre-ics-attack`` external reference on host
attack.mitre.org in the two ATT&CK fixtures (STIX objects copied verbatim from the ATT&CK 20.1 bundles of
mitre/cti; their ``_provenance`` says which): techniques, sub-techniques, the deprecated ICS techniques T0850 and
T0833, tactics, groups and software. ``BlackEnergy 3`` (S1002), whose own reference points to the retired ATT&CK for
ICS wiki, is pinned as the live check of 2026-11-28 found its page: ``https://attack.mitre.org/software/S1002``
answers with the BlackEnergy 3 page (as do S1001, S1003, S1004, S1005 and S1008).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

import attack_urls  # noqa: E402
from attack_urls import ATTACK_URL_MAX_CHARS, attack_page_url  # noqa: E402

FIXTURES = ("attack_source_text_objects_2026_11_07.json", "attack_software_galaxy_and_ics_ids_2026_11_08.json")


def _stix_objects(node):
    if isinstance(node, dict):
        if "external_references" in node and "type" in node:
            yield node
        for value in node.values():
            yield from _stix_objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from _stix_objects(value)


def _attack_references():
    out = []
    for name in FIXTURES:
        document = json.loads((TESTS / "fixtures" / name).read_text(encoding="utf-8"))
        for obj in _stix_objects(document):
            for ref in obj["external_references"]:
                if ref.get("source_name") in ("mitre-attack", "mitre-ics-attack") and ref.get("url"):
                    out.append((obj["type"], ref["external_id"], ref["url"]))
    return out


REFERENCES = _attack_references()
ON_THE_SITE = [r for r in REFERENCES if urlparse(r[2]).hostname == "attack.mitre.org"]


def test_the_fixtures_hold_every_kind():
    kinds = {kind for kind, _, _ in ON_THE_SITE}
    assert {"attack-pattern", "x-mitre-tactic", "intrusion-set", "malware", "tool"} <= kinds
    ids = {mitre_id for _, mitre_id, _ in ON_THE_SITE}
    assert {"T1553.003", "T1136.001", "T0850", "T0833", "TA0004", "G0034", "S0039", "S1072"} <= ids
    assert len(ON_THE_SITE) == 19


@pytest.mark.parametrize(("kind", "mitre_id", "url"), ON_THE_SITE)
def test_the_derived_url_is_attacks_own(kind, mitre_id, url):
    assert attack_page_url(mitre_id) == url
    assert len(url) <= ATTACK_URL_MAX_CHARS


def test_blackenergy_3_is_pinned_as_the_live_check_found_it():
    own = next(url for _, mitre_id, url in REFERENCES if mitre_id == "S1002")
    assert urlparse(own).hostname == "collaborate.mitre.org"
    assert attack_page_url("S1002") == "https://attack.mitre.org/software/S1002"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (" t1059.001 ", "https://attack.mitre.org/techniques/T1059/001"),
        ("TA0001", "https://attack.mitre.org/tactics/TA0001"),
        ("G0016", "https://attack.mitre.org/groups/G0016"),
        ("M1036", "https://attack.mitre.org/mitigations/M1036"),
        ("C0024", "https://attack.mitre.org/campaigns/C0024"),
        ("S0154.001", None),
        ("TA0001.001", None),
        ("T105", None),
        ("X1234", None),
        ("T1059 - PowerShell", None),
        ("", None),
        (None, None),
        (1059, None),
    ],
)
def test_ids_and_non_ids(value, expected):
    assert attack_page_url(value) == expected


def test_the_stix_export_takes_the_same_form():
    """2026-11-28: the STIX export's ATT&CK pages (a relationship's ``mitre_attck`` records, a tool's reference) are
    ``attack_page_url``, ATT&CK's own form without a trailing slash, the value of the ``attack_url`` node property."""
    import stix_exporter

    for record_id in ("T1566.001", "T1059", "TA0001", "G0016", "S0002", "M1032", "C0047", "not-an-id", "T1234.567x"):
        assert stix_exporter._record_url("mitre_attck", record_id) == attack_urls.attack_page_url(record_id)
    assert stix_exporter._record_url("mitre_attck", "T1566.001") == "https://attack.mitre.org/techniques/T1566/001"
    assert not hasattr(stix_exporter, "_ATTACK_URL_PATHS")
