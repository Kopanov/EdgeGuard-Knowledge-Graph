"""Pins for the 2026-10 sector-focus build (energy / finance demo questions).

* L3 — ``(ThreatActor|Malware)-[:TARGETS]->(Sector)`` (since 2026-10-16 with the label the sector evidence gives,
  ``zone_classification`` for an inference; since 2026-12-23 written by the link compiler).
* L1 — the CPE-driven zone detector tags ICS / energy vendors and product families (and payment /
  ATM vendors for finance) that the vocabulary previously missed; generic vendors stay ``global``.
* The acceptance script reports sector coverage (informational).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import link_compiler  # noqa: E402
import link_tlp  # noqa: E402
import sector_evidence  # noqa: E402
from collectors.nvd_collector import configurations_to_zone_text  # noqa: E402
from config import SECTOR_KEYWORDS, VALID_ZONES, detect_zones_from_item  # noqa: E402

_BUILD_REL = _SRC / "build_relationships.py"


# --------------------------------------------------------------------------- L3: actor / malware → Sector
class TestActorAndMalwareTargetSector:
    def test_the_link_compiler_writes_the_links_of_actors_and_malware(self):
        """2026-12-23: the two steps are kinds of the link compiler (behaviour: test_link_kinds_sectors_neo4j.py)."""
        for start in ("ThreatActor", "Malware"):
            kind = ("TARGETS", start, "Sector")
            assert kind in link_tlp.COMPILED_KINDS
            statement = link_compiler.compile_statement(link_compiler.get_kind(kind))
            assert "SOURCED_FROM" in statement and "MERGE (n)-[_lc_r:TARGETS {edgeguard_managed: true}]" in statement

    def test_targets_links_carry_only_the_otx_statement_label(self):
        """2026-10-18: an OTX report's industries are the one targeting statement (``otx_industries``);
        CISA's deployment statement stays on AFFECTS."""
        assert sector_evidence.STATEMENT_LABELS == {
            "TARGETS": {"alienvault_otx": "otx_industries"},
            "AFFECTS": {"cisa_ics": "advisory_sector"},
        }

    def test_the_steps_keep_their_slots(self):
        text = _BUILD_REL.read_text()
        assert '"[LINK] 7a/20 to 7d/20 links to the Sector nodes: compiled in step 2d (link compiler)"' in text
        banners = re.findall(r"\[LINK\] (\w+)/(\d+) ", text)
        assert {t for _, t in banners} == {"20"}
        # 1 and 1b share a line, 2b and 2c, 3a and 3b, 7a to 7d, 9 and 9b too; 2d has two; the regex does not match that
        # of 5, 5b, 6 and 6b
        assert [s for s, _ in banners] == ["2d", "2d", "1", "2", "2b", "3a", "7a", "8", "9", "10"]
        assert 'failures=%d/%d "' in text, "the summary counts the compiled kinds"


# --------------------------------------------------------------------------- L1: CPE vocabulary
def _cfg(*criteria: str) -> list:
    return [{"nodes": [{"cpeMatch": [{"criteria": c} for c in criteria]}]}]


def _zones_for_cpe(*criteria: str, description: str = "A vulnerability was found.") -> list:
    item = {"description": description}
    cpe_text = configurations_to_zone_text(_cfg(*criteria))
    if cpe_text.strip():
        item["comment"] = cpe_text
    return detect_zones_from_item(item)


class TestCpeVendorVocabulary:
    @pytest.mark.parametrize(
        "cpe",
        [
            "cpe:2.3:o:siemens:simatic_s7-1500_firmware:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:rockwellautomation:factorytalk_view:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:abb:rtu500_firmware:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:schneider-electric:ecostruxure_control_expert:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:phoenixcontact:axc_f_2152_firmware:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:growatt:shinewifi-x_firmware:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:advantech:webaccess:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:hitachienergy:rtu500_firmware:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:fujielectric:tellus_lite_v-simulator:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:deltaww:diaenergie:*:*:*:*:*:*:*:*",
        ],
    )
    def test_ics_vendor_cpe_tags_energy(self, cpe):
        assert _zones_for_cpe(cpe) == ["energy"], cpe

    @pytest.mark.parametrize(
        "cpe",
        [
            "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:huawei:emui:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:sap:netweaver:*:*:*:*:*:*:*:*",
        ],
    )
    def test_generic_vendors_stay_global(self, cpe):
        assert _zones_for_cpe(cpe) == ["global"], cpe

    @pytest.mark.parametrize(
        "cpe",
        [
            "cpe:2.3:a:dieboldnixdorf:vynamic_security:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:temenos:transact:*:*:*:*:*:*:*:*",
            "cpe:2.3:h:ingenico:telium_2:*:*:*:*:*:*:*:*",
        ],
    )
    def test_payment_and_banking_vendor_cpe_tags_finance(self, cpe):
        assert _zones_for_cpe(cpe) == ["finance"], cpe

    def test_vocabulary_hygiene(self):
        for zone, kws in SECTOR_KEYWORDS.items():
            assert zone in VALID_ZONES
            assert all(kw == kw.lower().strip() and kw for kw in kws), zone
            assert len(set(kws)) == len(kws), f"duplicate keywords in {zone}: {[k for k in kws if kws.count(k) > 1]}"
        assert "siemens" in SECTOR_KEYWORDS["energy"] and "diebold nixdorf" in SECTOR_KEYWORDS["finance"]
        for too_generic in ("ge", "sel", "oracle", "sap", "cisco", "huawei", "honeywell"):
            assert too_generic not in SECTOR_KEYWORDS["energy"] and too_generic not in SECTOR_KEYWORDS["finance"]

    @pytest.mark.parametrize(
        "cpe",
        [
            "cpe:2.3:a:siemens_healthineers:syngo:*:*:*:*:*:*:*:*",
            # Bugbot on #137: the common NVD form — vendor token "siemens", Healthineers only in prose
            "cpe:2.3:a:siemens:syngo:*:*:*:*:*:*:*:*",
        ],
    )
    def test_siemens_healthineers_is_not_energy(self, cpe):
        zones = _zones_for_cpe(
            cpe,
            description="Siemens Healthineers syngo medical imaging software allows an attacker to access patient data.",
        )
        assert zones == ["healthcare"], zones

    def test_negative_keywords_are_module_level_and_cross_field(self):
        from config import SECTOR_NEGATIVE_KEYWORDS, _excluded_sectors

        assert "healthineers" in SECTOR_NEGATIVE_KEYWORDS["energy"]
        assert _excluded_sectors("siemens healthineers syngo") == {"energy"}
        zones = detect_zones_from_item(
            {"description": "Healthineers patient data exposure", "comment": "siemens syngo"}
        )
        assert "energy" not in zones


# --------------------------------------------------------------------------- acceptance script
class TestAcceptanceSectorCoverage:
    def test_sector_coverage_is_informational(self):
        script = (_SRC.parent / "scripts" / "verify_fresh_baseline.py").read_text()
        assert 'rep.add("sector_coverage", None, cov)' in script
        assert "[r:TARGETS|AFFECTS]->(s:Sector)" in script
