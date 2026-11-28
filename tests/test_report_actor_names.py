"""The actor names of an OTX pulse, shared by the collector and the report links (2026-11-28; build spec PR5-3,
the ``report_actor_names`` parts of test T5-7).

``report_actor_names(adversary, families, reference)`` is the chain the OTX collector ran inline: the actor-name
hygiene, then the reference's no-actor names, then the names the pulse also lists as a malware family. The collector
makes its actor items of ``kept`` and logs the dropped names; the link phase will link a ``ThreatReport`` to the actors
of the same names, read from the pulse's report record. Both must give the same names.

Real data:

* the OTX records of ``tests/fixtures/report_records_live_2026_11_27/records`` (TLP:WHITE, descriptions neutral):
  ``otx_actor_malware_industries`` (adversary Conti), ``otx_actor_malware_energy`` (CyberAv3ngers),
  ``otx_cve_revoked_technique`` (Stanley, also its malware family);
* the adversary and family names of white records of the 2026-11-27 pull of the test MISP (``reports_all.jsonl`` of
  the verification notes): ``alienvault_otx:6ada5f1e04fbf3494e4114a7`` (``UAC-0099, Sandworm``),
  ``alienvault_otx:6ad8db024c84442cd0085496`` (``INC Ransom, The Gentlemen``),
  ``alienvault_otx:67cc2ca27d4672d04ef4eb01`` (``Multiple Russian state-backed groups``),
  ``alienvault_otx:69f36a0940fe2fa665ebe32e`` (``ClickFix``);
* the pulses of ``tests/fixtures/otx_pulse_values_and_lists_2026_11_08.json`` (read from OTX on 2026-11-08).

The reference is the repository's canonical threat-actor reference (``load_canonical_reference``).
"""

from __future__ import annotations

import copy
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import test_pulse_scoped_linking as _pulse_scoped  # noqa: E402  (its collector harness)

import canonical_threat_actors as cta  # noqa: E402
import report_actor_names as ran  # noqa: E402
import report_records as rr  # noqa: E402
from collectors import otx_collector as oc  # noqa: E402

LIVE = TESTS / "fixtures" / "report_records_live_2026_11_27" / "records"
VALUES = json.loads((TESTS / "fixtures" / "otx_pulse_values_and_lists_2026_11_08.json").read_text("utf-8"))
_HARNESS = _pulse_scoped.TestCollectorStampsPulseFamiliesAndAdversariesOnIndicators()

# (record, adversary, malware_families) of white records of the 2026-11-27 pull.
LIVE_ADVERSARIES = [
    (
        "alienvault_otx:6ada5f1e04fbf3494e4114a7",
        "UAC-0099, Sandworm",
        ["MATCHBOIL", "MATCHWOK", "MythicRatatoskr", "SDelete"],
    ),
    (
        "alienvault_otx:6ad8db024c84442cd0085496",
        "INC Ransom, The Gentlemen",
        [
            "Athena",
            "BloodHound",
            "Chisel",
            "Ghost C2",
            "INC Ransomware",
            "Ligolo-ng",
            "NetExec",
            "Phantom",
            "QuickLine",
            "RevSocks",
            "Sliver",
            "WormGPT",
        ],
    ),  # fmt: skip
    ("alienvault_otx:67cc2ca27d4672d04ef4eb01", "Multiple Russian state-backed groups", ["WhisperGate - S0689"]),
    ("alienvault_otx:69f36a0940fe2fa665ebe32e", "ClickFix", ["CastleLoader", "CastleStealer", "NetSupport RAT"]),
]


@pytest.fixture(scope="module")
def reference():
    return cta.load_canonical_reference()


def _record(name: str) -> Dict[str, Any]:
    payload = json.loads((LIVE / f"alienvault_otx_{name}.json").read_text("utf-8"))
    record = rr.record_from_content(payload["event_report_index_row"]["EventReport"]["content"])
    assert record is not None
    return record


def _names(adversary: Any, families: Any, reference) -> ran.ReportActorNames:
    return ran.report_actor_names(adversary, families, reference)


# --------------------------------------------------------------------------- the names of real records


@pytest.mark.parametrize(
    "name, kept", [("otx_actor_malware_industries", ["Conti"]), ("otx_actor_malware_energy", ["CyberAv3ngers"])]
)
def test_a_record_s_single_adversary_is_kept(name, kept, reference):
    record = _record(name)
    assert _names(record["adversary"], record["malware_families"], reference) == ran.ReportActorNames(kept, [], [], [])


def test_conti_stays_an_actor_although_the_pulse_lists_conti_as_a_family(reference):
    """The industries record lists ``Conti - S0575`` among its families: the reference resolves Conti (to the actor
    the galaxies name as its operator), so the family rule keeps it."""
    record = _record("otx_actor_malware_industries")
    assert "conti" in ran.pulse_family_keys(record["malware_families"])
    assert reference.canonical_for("Conti") is not None


def test_an_adversary_the_record_also_lists_as_its_family_is_dropped_and_counted(reference):
    record = _record("otx_cve_revoked_technique")
    assert (record["adversary"], record["malware_families"]) == ("Stanley", ["Stanley"])
    assert _names(record["adversary"], record["malware_families"], reference) == ran.ReportActorNames(
        [], [], ["Stanley"], []
    )
    assert _names(record["adversary"], record["malware_families"], None).kept == ["Stanley"], "no reference: kept"


@pytest.mark.parametrize(
    "ref, adversary, families, expected",
    [
        (LIVE_ADVERSARIES[0][0], *LIVE_ADVERSARIES[0][1:], ran.ReportActorNames(["UAC-0099", "Sandworm"], [], [], [])),
        (
            LIVE_ADVERSARIES[1][0],
            *LIVE_ADVERSARIES[1][1:],
            ran.ReportActorNames(["INC Ransom", "The Gentlemen"], [], [], []),
        ),
        (LIVE_ADVERSARIES[2][0], *LIVE_ADVERSARIES[2][1:], ran.ReportActorNames([], [], [], [])),
        (LIVE_ADVERSARIES[3][0], *LIVE_ADVERSARIES[3][1:], ran.ReportActorNames([], ["ClickFix"], [], [])),
    ],
)
def test_live_adversary_fields(ref, adversary, families, expected, reference):
    """Composites give one name each, a description none, a name the reference lists as no actor is dropped and
    counted."""
    assert _names(adversary, families, reference) == expected, ref


def test_without_the_reference_no_name_is_dropped_as_no_actor():
    assert _names("ClickFix", ["CastleLoader"], None) == ran.ReportActorNames(["ClickFix"], [], [], [])


def test_country_names_are_returned_apart():
    assert _names("APT37, North Korea", [], None) == ran.ReportActorNames(["APT37"], [], [], ["North Korea"])


def test_kept_names_are_not_capped(reference):
    adversary = ", ".join(f"Storm-{n:04d}" for n in range(1, 13))
    assert len(_names(adversary, [], reference).kept) == 12 > oc._MAX_PULSE_ADVERSARIES


def test_an_empty_or_missing_adversary_names_nobody(reference):
    for adversary in (None, "", "   "):
        assert _names(adversary, ["Conti"], reference) == ran.ReportActorNames([], [], [], [])


# --------------------------------------------------------------------------- the collector gives the same names


def _pulses() -> List[Dict[str, Any]]:
    """The 8 real pulses of 2026-11-08, and the shape of the first one carrying each adversary field above."""
    real = [copy.deepcopy(p["pulse"]) for p in VALUES["pulses"].values()]
    shape = real[0]
    built = []
    adversaries = [(a, f) for _ref, a, f in LIVE_ADVERSARIES]
    adversaries += [
        ("Conti", _record("otx_actor_malware_industries")["malware_families"]),
        ("CyberAv3ngers", ["IOCONTROL"]),
        ("Stanley", ["Stanley"]),
        ("APT37, North Korea", ["ROKRAT"]),
    ]
    for n, (adversary, families) in enumerate(adversaries):
        pulse = copy.deepcopy(shape)
        pulse.update(id=f"6b00000000000000000000{n:02d}", adversary=adversary, malware_families=families)
        built.append(pulse)
    return real + built


def _collect(pulse: Dict[str, Any]) -> List[Dict[str, Any]]:
    items = _HARNESS._collect([copy.deepcopy(pulse)])
    assert any(i.get("indicator_type") or i.get("type") == "vulnerability" for i in items), "the pulse was processed"
    return items


@pytest.mark.parametrize("pulse", _pulses(), ids=lambda p: f"{p['id']}:{p.get('adversary') or '-'}")
def test_the_collector_makes_its_actor_items_of_the_kept_names(pulse, reference, caplog):
    """The collector's actor items are the ``kept`` names, and its ``[ACTOR-NAMES]`` lines carry the dropped ones;
    the pulse's report record gives the same names as the pulse."""
    expected = _names(pulse.get("adversary", ""), pulse.get("malware_families", []), reference)
    with caplog.at_level(logging.INFO, logger="collectors.otx_collector"):
        items = _collect(pulse)
    assert [i["name"] for i in items if i.get("type") == "actor"] == expected.kept
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[ACTOR-NAMES]")]
    for name in expected.not_actors:
        assert any("lists as no actors" in line and name.lower() in line for line in lines), name
    for name in expected.named_as_family:
        assert any("as a malware family" in line and name.lower() in line for line in lines), name
    for name in expected.geopolitical:
        assert any("country, state" in line and name.lower() in line for line in lines), name
    record = rr.otx_pulse_record(pulse, oc._record_pairs(pulse, _HARNESS._collector().map_indicator_type))
    assert _names(record["adversary"], record["malware_families"], reference) == expected


def test_the_collector_asks_report_actor_names(monkeypatch):
    """One chain for both sides: the collector takes its names from ``report_actor_names``."""
    calls = []

    def names(adversary, families, reference):
        calls.append((adversary, list(families)))
        return ran.ReportActorNames(["Probe Actor"], [], [], [])

    monkeypatch.setattr(oc, "report_actor_names", names)
    pulse = copy.deepcopy(next(iter(VALUES["pulses"].values()))["pulse"])
    items = _collect(pulse)
    assert [i["name"] for i in items if i.get("type") == "actor"] == ["Probe Actor"]
    assert calls == [(pulse["adversary"], pulse["malware_families"])]


def test_the_old_collector_names_are_the_module_s_functions():
    assert oc._family_entry_name is ran.family_entry_name
    assert oc._pulse_family_keys is ran.pulse_family_keys
    assert oc._adversaries_not_named_as_pulse_families is ran.adversaries_not_named_as_pulse_families
    assert oc._adversaries_not_listed_as_no_actors is ran.adversaries_not_listed_as_no_actors
