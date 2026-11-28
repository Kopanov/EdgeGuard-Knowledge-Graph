"""CISA's critical infrastructure sectors as CISA ICS advisories name them (2026-11-28).

A CISA ICS CSAF advisory lists, in its document note "Critical infrastructure sectors", the sectors where the
affected product is *deployed* (never the sectors an adversary targets). Two readings of that list live here, so
the collector and the sync share them:

* the sector -> zone table (``ICS_SECTOR_ZONE_MAP``) and ``map_sectors_to_zones``, which the CISA ICS collector
  applies to its vulnerability items (an advisory with no mapped sector lands in ``global``). The collector
  re-exports both (``collectors.cisa_ics_collector``);
* the canonical sector names (``CISA_SECTORS``, the 16 sectors CISA lists, and ``NOT_A_SECTOR``, the
  advisories' "Multiple"), ``normalise_sector`` / ``normalise_sectors``, which read the names as the advisories
  spell them (``"Water and Wastewater"``, ``"Critical manufacturing"``, ``"Commercial Facilities Sector"``), and
  ``deployment_zones``, the specific zones of canonical names (never ``global``). The sync stores the canonical
  names on a ``VulnerabilityAdvisory`` node (``deployment_sectors``) and the zones as its ``deployment_zones``.

``ICS_SECTOR_TABLE_VERSION`` changes whenever a table here changes; it is part of the report nodes' rule version
(``report_nodes.NODE_RULES_VERSION``). Standard library only; ``config.VALID_ZONES`` is read when a zone is
looked up, so the module imports without the deployment's settings.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Dict, Iterable, List, Optional, Tuple

# Sector -> zone mapping. EXACT table (2026-10): any other CISA sector contributes nothing; an advisory with no
# mapped sector lands in ``global`` (``map_sectors_to_zones``). Every target is a zone of ``config.VALID_ZONES``
# (checked when a zone is looked up, and at the CISA ICS collector's import).
ICS_SECTOR_ZONE_MAP: Dict[str, str] = {
    "Energy": "energy",
    "Healthcare and Public Health": "healthcare",
    "Financial Services": "finance",
}
_ICS_SECTOR_ZONE_LOOKUP: Dict[str, str] = {k.strip().lower(): v for k, v in ICS_SECTOR_ZONE_MAP.items()}
# A trailing word "Sector" (ICSMA-24-254-01 lists "Healthcare and Public Health Sector").
_SECTOR_SUFFIX_RE = re.compile(r"\s+sector$", re.IGNORECASE)
_LEADING_CONJUNCTION_RE = re.compile(r"^(?:and|&)\s+", re.IGNORECASE)

# The 16 critical infrastructure sectors, as CISA names them (Presidential Policy Directive 21).
CISA_SECTORS: Tuple[str, ...] = (
    "Chemical",
    "Commercial Facilities",
    "Communications",
    "Critical Manufacturing",
    "Dams",
    "Defense Industrial Base",
    "Emergency Services",
    "Energy",
    "Financial Services",
    "Food and Agriculture",
    "Government Services and Facilities",
    "Healthcare and Public Health",
    "Information Technology",
    "Nuclear Reactors, Materials, and Waste",
    "Transportation Systems",
    "Water and Wastewater Systems",
)
# The value an advisory gives for a product deployed in many sectors: kept as it is, it names no sector and
# maps to no zone.
NOT_A_SECTOR = "Multiple"
# The other names the advisories use for a sector (measured on the 1,030 advisories MISP held on 2026-11-27:
# "Water and Wastewater" 59 times, "Government Facilities" 4 times), by their case-folded form.
SECTOR_VARIANTS: Dict[str, str] = {
    "water and wastewater": "Water and Wastewater Systems",
    "government facilities": "Government Services and Facilities",
}
_CANONICAL_LOOKUP: Dict[str, str] = {name.casefold(): name for name in (*CISA_SECTORS, NOT_A_SECTOR)}

assert set(ICS_SECTOR_ZONE_MAP) <= set(CISA_SECTORS), "ICS_SECTOR_ZONE_MAP names a sector outside CISA_SECTORS"
assert set(SECTOR_VARIANTS.values()) <= set(CISA_SECTORS), "SECTOR_VARIANTS maps to a sector outside CISA_SECTORS"


def _table_version() -> str:
    tables = {
        "zone_map": ICS_SECTOR_ZONE_MAP,
        "cisa_sectors": list(CISA_SECTORS),
        "not_a_sector": NOT_A_SECTOR,
        "variants": SECTOR_VARIANTS,
        "rules": "trim; collapse whitespace; drop a leading 'and '/'& ' and a trailing word 'Sector'; casefold",
    }
    blob = json.dumps(tables, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return "ics-sectors-v1:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


ICS_SECTOR_TABLE_VERSION = _table_version()


def _valid_zones() -> frozenset:
    from config import VALID_ZONES

    return VALID_ZONES


def map_sectors_to_zones(sectors: Iterable[str]) -> List[str]:
    """Map CISA sector names to EdgeGuard zones with the fixed table.

    Unknown sectors contribute nothing; no mapped sector → ``["global"]``.
    Every returned zone is validated against ``config.VALID_ZONES``. Case and a trailing word ``Sector`` are
    ignored (2026-11-07: ``"Healthcare and Public Health Sector"`` in ICSMA-24-254-01 mapped to nothing).
    """
    valid = _valid_zones()
    zones: List[str] = []
    for raw in sectors or []:
        zone = _ICS_SECTOR_ZONE_LOOKUP.get(_SECTOR_SUFFIX_RE.sub("", str(raw or "").strip()).lower())
        if zone and zone in valid and zone not in zones:
            zones.append(zone)
    return zones or ["global"]


def _clean(name: str) -> str:
    """*name* trimmed, whitespace runs as one space, a leading ``and `` / ``& `` and a trailing word ``Sector``
    removed."""
    text = " ".join(name.split())
    text = _LEADING_CONJUNCTION_RE.sub("", text)
    return _SECTOR_SUFFIX_RE.sub("", text).strip()


def normalise_sector(name: object) -> Optional[str]:
    """The canonical name (``CISA_SECTORS`` or ``NOT_A_SECTOR``) of a sector as an advisory spells it, or None for
    a name that is none of them. Whitespace, case, a leading ``and `` / ``& `` and a trailing word ``Sector`` are
    ignored; ``SECTOR_VARIANTS`` names the other spellings."""
    if not isinstance(name, str):
        return None
    key = _clean(name).casefold()
    if not key:
        return None
    return _CANONICAL_LOOKUP.get(key) or SECTOR_VARIANTS.get(key)


def normalise_sectors(names: Iterable[object]) -> Tuple[List[str], List[str]]:
    """``(canonical, unknown)``: the canonical names of *names*, sorted and each once, and the values that are no
    sector name, trimmed (whitespace runs as one space), sorted and each once. Blank values are left out. The sync
    keeps the unknown values beside the canonical ones and counts them (``ics_sector_values_unknown``)."""
    canonical = set()
    unknown = set()
    for name in names or []:
        found = normalise_sector(name)
        if found:
            canonical.add(found)
        elif isinstance(name, str) and name.strip():
            unknown.add(" ".join(name.split()))
    return sorted(canonical), sorted(unknown)


def deployment_zones(canonical: Iterable[str]) -> List[str]:
    """The specific zones canonical sector names map to (``ICS_SECTOR_ZONE_MAP``), sorted and each once; ``[]``
    (never ``["global"]``) when none does."""
    valid = _valid_zones()
    zones = set()
    for name in canonical or []:
        zone = _ICS_SECTOR_ZONE_LOOKUP.get(str(name or "").strip().lower())
        if zone and zone in valid and zone != "global":
            zones.add(zone)
    return sorted(zones)
