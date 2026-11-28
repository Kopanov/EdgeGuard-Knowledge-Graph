"""CISA critical infrastructure sectors (``src/ics_sectors.py``, 2026-11-28; build spec PR6b-1, tests T6-1, T6-2).

The sector -> zone table and ``map_sectors_to_zones`` moved here from the CISA ICS collector, which re-exports them;
the canonical sector names, ``normalise_sector(s)`` and ``deployment_zones`` are new. Fixtures: the 20 distinct
``deployment_sectors`` values of the 1,030 CISA ICS records the test MISP held on 2026-11-27, and every record's
``(record_ref, deployment_sectors)`` (``tests/fixtures/report_records_live_2026_11_27``).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

_SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import ics_sectors  # noqa: E402

LIVE = Path(__file__).resolve().parent / "fixtures" / "report_records_live_2026_11_27"

# Each live value and the canonical name it must read as (T6-1).
LIVE_SECTORS = {
    "Critical Manufacturing": "Critical Manufacturing",
    "Energy": "Energy",
    "Transportation Systems": "Transportation Systems",
    "Commercial Facilities": "Commercial Facilities",
    "Healthcare and Public Health": "Healthcare and Public Health",
    "Government Services and Facilities": "Government Services and Facilities",
    "Financial Services": "Financial Services",
    "Information Technology": "Information Technology",
    "Communications": "Communications",
    "Water and Wastewater": "Water and Wastewater Systems",
    "Chemical": "Chemical",
    "Food and Agriculture": "Food and Agriculture",
    "Water and Wastewater Systems": "Water and Wastewater Systems",
    "Defense Industrial Base": "Defense Industrial Base",
    "Multiple": "Multiple",
    "Emergency Services": "Emergency Services",
    "Dams": "Dams",
    "Critical manufacturing": "Critical Manufacturing",
    "Government Facilities": "Government Services and Facilities",
    "Commercial Facilities Sector": "Commercial Facilities",
}


def _live_values():
    return json.loads((LIVE / "ics_sector_strings.json").read_text(encoding="utf-8"))["values"]


def test_the_fixture_holds_the_20_live_values():
    values = _live_values()
    assert len(values) == 20
    assert {v for v, _n in values} == set(LIVE_SECTORS)
    assert sum(n for _v, n in values) > 1030  # a record lists several sectors


@pytest.mark.parametrize("value", sorted(LIVE_SECTORS))
def test_every_live_value_reads_as_a_cisa_sector_or_multiple(value):
    canonical = ics_sectors.normalise_sector(value)
    assert canonical == LIVE_SECTORS[value]
    assert canonical in ics_sectors.CISA_SECTORS or canonical == ics_sectors.NOT_A_SECTOR


@pytest.mark.parametrize(
    "value, expected",
    [
        ("Healthcare and Public Health Sector", "Healthcare and Public Health"),
        ("Nuclear Reactors, Materials, and Waste", "Nuclear Reactors, Materials, and Waste"),
        ("  nuclear   reactors, materials, and waste  ", "Nuclear Reactors, Materials, and Waste"),
        ("and Energy", "Energy"),
        ("& Energy", "Energy"),
        ("ENERGY SECTOR", "Energy"),
        ("multiple", "Multiple"),
        ("Water and Wastewater Sector", "Water and Wastewater Systems"),
        ("Energy Services", None),
        ("Space Systems", None),
        ("Sector", None),
        ("", None),
        ("   ", None),
        (None, None),
        (7, None),
    ],
)
def test_normalise_sector(value, expected):
    assert ics_sectors.normalise_sector(value) == expected


def test_normalise_sectors_sorts_and_keeps_unknown_values():
    canonical, unknown = ics_sectors.normalise_sectors(
        ["Energy", "energy sector", "Water and Wastewater", "  Space   Systems ", "Multiple", "", None, "Space Systems"]
    )
    assert canonical == ["Energy", "Multiple", "Water and Wastewater Systems"]
    assert unknown == ["Space Systems"]


def test_the_sixteen_cisa_sectors():
    assert len(ics_sectors.CISA_SECTORS) == len(set(ics_sectors.CISA_SECTORS)) == 16
    assert ics_sectors.NOT_A_SECTOR == "Multiple"
    assert set(ics_sectors.ICS_SECTOR_ZONE_MAP) <= set(ics_sectors.CISA_SECTORS)


@pytest.mark.parametrize(
    "canonical, zones",
    [
        (["Energy"], ["energy"]),
        (["Healthcare and Public Health", "Energy", "Financial Services"], ["energy", "finance", "healthcare"]),
        (["Critical Manufacturing", "Multiple"], []),
        ([], []),
    ],
)
def test_deployment_zones_never_give_global(canonical, zones):
    assert ics_sectors.deployment_zones(canonical) == zones


def test_map_sectors_to_zones_keeps_its_global_fallback():
    assert ics_sectors.map_sectors_to_zones(["Critical Manufacturing"]) == ["global"]
    assert ics_sectors.map_sectors_to_zones([]) == ["global"]
    assert ics_sectors.map_sectors_to_zones(["Healthcare and Public Health Sector", "Energy"]) == [
        "healthcare",
        "energy",
    ]


def test_every_live_record_gets_the_zones_its_items_get():
    """T6-2: for each of the 1,030 records, the node's deployment zones equal the item path's zones without
    ``global``."""
    records = json.loads((LIVE / "ics_record_sectors.json").read_text(encoding="utf-8"))["records"]
    assert len(records) == 1030
    with_zone = 0
    for record_ref, sectors in records:
        canonical, _unknown = ics_sectors.normalise_sectors(sectors)
        node_zones = ics_sectors.deployment_zones(canonical)
        item_zones = sorted(set(ics_sectors.map_sectors_to_zones(sectors)) - {"global"})
        assert node_zones == item_zones, record_ref
        with_zone += bool(node_zones)
    assert with_zone == 1030 - 543  # 543 advisories link no sector (build spec §4.2)


def test_the_table_targets_are_valid_zones():
    from config import VALID_ZONES

    assert set(ics_sectors.ICS_SECTOR_ZONE_MAP.values()) <= VALID_ZONES - {"global"}


def test_the_collector_re_exports_the_moved_names():
    from collectors import cisa_ics_collector

    assert cisa_ics_collector.map_sectors_to_zones is ics_sectors.map_sectors_to_zones
    assert cisa_ics_collector.ICS_SECTOR_ZONE_MAP is ics_sectors.ICS_SECTOR_ZONE_MAP
    assert cisa_ics_collector._ICS_SECTOR_ZONE_LOOKUP is ics_sectors._ICS_SECTOR_ZONE_LOOKUP
    assert cisa_ics_collector._SECTOR_SUFFIX_RE is ics_sectors._SECTOR_SUFFIX_RE


def test_the_table_version_is_stable_and_follows_the_tables(monkeypatch):
    assert ics_sectors.ICS_SECTOR_TABLE_VERSION.startswith("ics-sectors-v1:")
    assert ics_sectors._table_version() == ics_sectors.ICS_SECTOR_TABLE_VERSION
    monkeypatch.setitem(ics_sectors.ICS_SECTOR_ZONE_MAP, "Dams", "energy")
    assert ics_sectors._table_version() != ics_sectors.ICS_SECTOR_TABLE_VERSION


def test_the_module_imports_without_the_deployment_settings():
    """Standard library at import: ``config`` (which needs the deployment's secrets) is read only for a zone."""
    import subprocess

    env = {k: v for k, v in os.environ.items() if k not in ("NEO4J_PASSWORD", "MISP_API_KEY")}
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); import ics_sectors, country_codes, report_records, report_nodes;"
        "print(ics_sectors.normalise_sector('Energy'), country_codes.normalise_country('USA')[1], 'config' in sys.modules)"
    )
    # -B: no bytecode in the checkout (-I ignores PYTHONDONTWRITEBYTECODE).
    out = subprocess.run([sys.executable, "-I", "-B", "-c", code, _SRC], env=env, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == ["Energy", "US", "False"]
