"""The evidence behind a link to a Sector: which label it carries and how confident it is (2026-10-16).

A link to a ``Sector`` node says one of two things:

* ``AFFECTS`` (``CVE`` or ``Vulnerability`` → ``Sector``): the vulnerable product is used in the sector;
* ``TARGETS`` (``Indicator``, ``ThreatActor`` or ``Malware`` → ``Sector``): the item was reported in
  connection with attacks on the sector.

The relationship types are unchanged (the ResilMesh contract). What a link rests on is its evidence
label, ``r.match_type``, with a confidence that follows from the label through one fixed table
(``LABEL_CONFIDENCE``). The link compiler writes the links (``link_kinds``, from the sectors of each
source record and the sector tags).

* ``zone_classification`` (0.5): EdgeGuard's own inference from text (sector keywords in an NVD
  description, CPE vendors and products, the KEV vendor and product, OTX pulse text, a feed's malware
  family), and a foreign MISP zone tag.
* ``otx_industries`` (0.6, 2026-10-18): the OTX report (pulse) classifies itself into industries (its
  ``industries`` field), i.e. its author states that the campaign it describes targets the sector. Only
  the zones those industries map to (``config.otx_industry_zones``, the collector's table) are stated; the
  pulse's keyword hits stay ``zone_classification``. It is a targeting statement, never a deployment one:
  it is allowed on ``TARGETS`` only, and the ``AFFECTS`` map of ``STATEMENT_LABELS`` has no entry for it,
  so a CVE the pulse names keeps ``zone_classification``.
* ``advisory_sector`` (0.9): CISA's ICS advisory names the sector in its "Critical infrastructure
  sectors" note, i.e. CISA states that the affected product is deployed there. It is a deployment
  statement, never a targeting claim: it is allowed on ``AFFECTS`` only, and the ``TARGETS`` map of
  ``STATEMENT_LABELS`` has no entry for it, so no writer can put it on a ``TARGETS`` link.

Which zones a record states is ``stated_zones``: every specific zone of a CISA ICS record
(``STATING_FEEDS``), the zones an OTX record's own industries map to (``INDUSTRY_STATING_FEEDS``), none
for every other feed. One OTX record can unite several pulses: the collector folds the pulses of a run that
list the same item into the first one's item, and the zones each later pulse's industries state travel with
it as ``"<zone>|<pulse id>"`` entries (``report_stated_zones``, read by ``report_zone_pairs``), so a
pulse's statement counts whichever pulse of the run listed the item first.

One link per (node, relationship type, sector) carries the strongest label among the records that gave
the sector, as for every other link type; ``r.sources`` names every feed that gave the sector, by
statement or by inference, and only those feeds. Which feed stated a sector is recorded on that feed's
``SOURCED_FROM`` edge of the node (``stated_zones``), next to the zones its records gave (``zones``).

``r.source_refs`` of a sector link cites the records that gave the sector, as far as the feed records them
per sector. A stating feed's records can each state other sectors (a CVE named by an ICS advisory for
Energy and a medical advisory for Healthcare), so the feed's ``SOURCED_FROM`` edge also records which of its records stated which sector
(the edge property ``stated_refs``, entries ``"<zone>|<source ref>"`` built by ``stated_refs``: the CISA ICS
advisories, the OTX pulses whose industries state the sector), and a sector link takes the feed's
references for its sector from there. A sector the feed records none for (an inferred one,
an inferring feed, or an edge written before 2026-10-16) gives all of its references: a sector an OTX record
inferred from its text cites every pulse of the record, since EdgeGuard records no per-pulse reference for a
keyword hit. Only for a feed of ``STATING_FEEDS`` are the references recorded for a sector all the records
that gave it: an OTX record also gives zones by keyword, for which it records none.

The confidence of a statement label must stay above ``zone_classification``'s: the sync keeps the label
of the row with the higher confidence, so an equal value would let an inferred row take the label of a
stated link (asserted at import).

Standard library and ``source_registry`` only at import: the acceptance script reads the table. The OTX
industry table is read from ``config`` when a record's stated zones are computed (by the sync and the
pipeline, which load ``config`` anyway).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from source_registry import get_source

ZONE_CLASSIFICATION = "zone_classification"
OTX_INDUSTRIES = "otx_industries"
ADVISORY_SECTOR = "advisory_sector"

# The evidence labels a link to a Sector may carry, with the confidence each one gives the link.
LABEL_CONFIDENCE: Dict[str, float] = {
    ZONE_CLASSIFICATION: 0.5,
    OTX_INDUSTRIES: 0.6,
    ADVISORY_SECTOR: 0.9,
}

# Per relationship type: the feeds whose sector is their own statement, and the label it gives the link.
# A deployment sector (CISA ICS) is no targeting claim, a targeted industry (OTX) no deployment statement.
STATEMENT_LABELS: Dict[str, Dict[str, str]] = {
    "AFFECTS": {"cisa_ics": ADVISORY_SECTOR},
    "TARGETS": {"alienvault_otx": OTX_INDUSTRIES},
}

# Feeds whose every specific zone is their own statement (no keyword detection runs on their records):
# CISA ICS maps the advisory's "Critical infrastructure sectors" note through a fixed table
# (``ics_sectors.ICS_SECTOR_ZONE_MAP``). The references such a feed records for a sector
# (``stated_refs``) are all the records that gave the sector.
STATING_FEEDS = frozenset({"cisa_ics"})

# Feeds whose records classify themselves into industries: the zones those industries map to are the
# record's statement, its other zones EdgeGuard inferred (keyword detection on the report's text). OTX: the
# pulse's ``industries`` (``otx_industries`` on the record) through ``config.otx_industry_zones``.
INDUSTRY_STATING_FEEDS = frozenset({"alienvault_otx"})

# The "no sector" marker: never a sector, never stated.
GLOBAL_ZONE = "global"

# Between the zone and the record reference in ``stated_refs`` (``"healthcare|cisa_ics:ICSMA-26-283-01"``).
# A zone never contains it, so the reference is everything after the first one.
STATED_REF_SEPARATOR = "|"


def _check_table() -> None:
    """Import-time checks of the table: a typo or a weak statement label fails at import, not in a run."""
    labelled = {f for labels in STATEMENT_LABELS.values() for f in labels}
    for feed in sorted(STATING_FEEDS | INDUSTRY_STATING_FEEDS | labelled):
        src = get_source(feed)
        if src is None or src.canonical_id != feed:
            raise ValueError(f"sector_evidence: {feed!r} is not a canonical source_registry id")
    both = STATING_FEEDS & INDUSTRY_STATING_FEEDS
    if both:
        raise ValueError(f"sector_evidence: {sorted(both)} listed both as stating every zone and by industries")
    for feed in sorted(labelled - STATING_FEEDS - INDUSTRY_STATING_FEEDS):
        raise ValueError(f"sector_evidence: {feed!r} has a statement label but states no sector")
    floor = LABEL_CONFIDENCE[ZONE_CLASSIFICATION]
    for rel_type, labels in STATEMENT_LABELS.items():
        for feed, label in labels.items():
            if label not in LABEL_CONFIDENCE:
                raise ValueError(f"sector_evidence: {rel_type} label {label!r} of {feed!r} has no confidence")
            if not LABEL_CONFIDENCE[label] > floor:
                raise ValueError(
                    f"sector_evidence: {label!r} must be above {ZONE_CLASSIFICATION!r} ({floor}): the sync keeps "
                    "the label of the row with the higher confidence"
                )
    if any(ADVISORY_SECTOR == label for label in STATEMENT_LABELS.get("TARGETS", {}).values()):
        raise ValueError("sector_evidence: advisory_sector is a deployment statement and never labels TARGETS")
    if any(OTX_INDUSTRIES == label for label in STATEMENT_LABELS.get("AFFECTS", {}).values()):
        raise ValueError("sector_evidence: otx_industries is a targeting statement and never labels AFFECTS")
    for label, value in LABEL_CONFIDENCE.items():
        if not (0.0 <= value <= 1.0) or '"' in label or "'" in label:
            raise ValueError(f"sector_evidence: label {label!r} / confidence {value!r} is invalid")


_check_table()


def _zone_list(zones: Any) -> List[str]:
    """``zones`` as a list of strings: ``[]`` for null, ``[x]`` for a single string."""
    if zones is None:
        return []
    if isinstance(zones, str):
        return [zones] if zones else []
    return [str(z) for z in zones if z is not None and str(z) != ""]


def industry_zones(industries: Any) -> List[str]:
    """The zones a record's own ``industries`` map to: the collector's table, read through
    ``config.otx_industry_zones`` so the mapping has one definition. ``config`` (which reads the
    environment) is loaded on the first call, not when this module is imported."""
    from config import otx_industry_zones

    return otx_industry_zones(industries)


def report_zone_entry(zone: str, report_id: str) -> str:
    """The ``"<zone>|<report id>"`` entry of a zone a folded report stated (``report_zone_pairs`` reads it)."""
    return f"{zone}{STATED_REF_SEPARATOR}{report_id}"


def report_zone_pairs(entries: Any) -> List[Tuple[str, str]]:
    """``(zone, report id)`` of each ``"<zone>|<report id>"`` entry of ``entries`` (2026-10-18): the zones the
    other reports folded into a record stated, each with the report that stated it (OTX:
    ``report_stated_zones``, the later pulses of the run that listed the item). The zone is lower-cased;
    an entry that is not a string, has no separator, an empty part or the zone ``global`` is skipped, and
    so is ``entries`` when it is not a list."""
    if not isinstance(entries, (list, tuple)):
        return []
    pairs: List[Tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, str):
            continue
        zone, sep, report = entry.partition(STATED_REF_SEPARATOR)
        zone, report = zone.strip().lower(), report.strip()
        if sep and zone and report and zone != GLOBAL_ZONE and (zone, report) not in pairs:
            pairs.append((zone, report))
    return pairs


def stated_zones(source_id: Optional[str], zones: Any, industries: Any = None, report_zones: Any = None) -> List[str]:
    """The zones of a record that its feed states itself, sorted; ``[]`` for a feed that does not.

    ``zones`` are the record's zones, ``industries`` its own classification into industries (an OTX
    record's ``otx_industries``) and ``report_zones`` the zones the other reports folded into the record
    stated (``"<zone>|<report id>"``, ``report_zone_pairs``). For a feed of ``STATING_FEEDS`` every specific
    zone of the record (``global`` is no sector); for a feed of ``INDUSTRY_STATING_FEEDS`` the specific
    zones of the record that its industries, or a folded report's, map to, its keyword hits being
    inferred; for every other feed none, since EdgeGuard inferred them. A record without industries (an
    OTX attribute written without them, a STIX object) states nothing.
    """
    specific = sorted({z.lower() for z in _zone_list(zones) if z.lower() != GLOBAL_ZONE})
    if source_id in STATING_FEEDS:
        return specific
    if source_id in INDUSTRY_STATING_FEEDS:
        declared = set(industry_zones(industries)) | {zone for zone, _report in report_zone_pairs(report_zones)}
        return [z for z in specific if z in declared]
    return []


def link_evidence(
    source_id: Optional[str], zone: str, stated: Optional[Iterable[str]], rel_type: str
) -> Tuple[str, float]:
    """``(label, confidence)`` of the link ``rel_type`` to the sector ``zone`` that a record of ``source_id``
    gives, whose stated zones are ``stated``: the feed's statement label for ``rel_type`` when it stated
    the zone, otherwise ``zone_classification``."""
    label = STATEMENT_LABELS.get(rel_type, {}).get(source_id or "")
    if label is not None and zone in set(_zone_list(list(stated or []))):
        return label, LABEL_CONFIDENCE[label]
    return ZONE_CLASSIFICATION, LABEL_CONFIDENCE[ZONE_CLASSIFICATION]


def stated_refs(stated: Optional[Iterable[str]], refs_by_zone: Mapping[str, Iterable[str]]) -> List[str]:
    """Which of a record's references stated which of its stated zones, as sorted ``"<zone>|<ref>"`` strings.

    ``refs_by_zone`` maps a zone to the references of the records that gave it (CISA ICS: the advisories
    whose sector note names it, ``cisa_ics:<advisory id>``; OTX: the pulses whose industries state it,
    ``alienvault_otx:<pulse id>``); only the zones in ``stated`` are kept. The writer accumulates
    the result on the feed's ``SOURCED_FROM`` edge (``stated_refs``).
    """
    stated_set = set(_zone_list(list(stated or [])))
    out = {
        f"{zone}{STATED_REF_SEPARATOR}{ref}"
        for zone, refs in refs_by_zone.items()
        if zone in stated_set
        for ref in refs
        if isinstance(ref, str) and ref
    }
    return sorted(out)
