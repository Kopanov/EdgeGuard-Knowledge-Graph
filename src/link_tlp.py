"""Feed-link TLP levels (2026-11-29): one model for the level of a link that several records state.

A link built from source records (a feed link, ``FEED_LINK_TYPES``, or a campaign link, ``CAMPAIGN_LINK_TYPES``)
holds what each record asserts, kept apart by the record's level:

* ``sources``, ``source_refs`` and ``misp_event_ids`` name the open assertions only (white, clear or green,
  ``PUBLIC_TLP``). They are always lists, possibly empty, kept as sorted sets;
* ``restricted_refs`` holds one ``"<level>|<key>"`` entry per assertion that is not open (``entry``); the key is
  the record's ref (``"<feed>:<id>"``), or the source for an assertion without a ref. ``restricted_event_ids``
  holds the MISP events of those assertions. Both are null when there is none;
* ``claim_tlps`` holds ``"<level>|<key>"`` for each curated claim, open or not; null on a link without a claim;
* ``attribute_tlp`` is the least level among the open assertions of other feeds (ATT&CK, the feeds without
  report records, a partner's attribute), white included; null when there is none;
* ``tlp`` is the least level among all assertions, null when that level is white or clear (green is kept).

There are three kinds of assertion. A report record (R: an ``alienvault_otx:`` pulse or a ``cisa_ics:``
advisory) is at the current level of its report node (``REPORT_LABELS``), which the sync reads into the levels
map (``load_link_levels``); a record with no node counts as amber for a feed that has report nodes. A curated
claim (C) is at its package's level. Every other assertion (F) is at its attribute's level, fixed when it is
written. A level the model does not know counts as amber (``report_records.UNKNOWN_TLP_GATES_AS``).

The ranks and the open levels are ``report_records``' own (``TLP_RANK``, ``PUBLIC_TLP``): this module adds no
second table. The Cypher fragments that write the lists are in ``relationship_provenance``; this module holds the
Python side, the report-link join that tells which records state a link (``STATING_JOIN``,
``stated_pair_match``) and the reads of the levels map.

``derive`` (2026-12-11, build spec 0.3, 0.4, slice S1) is the one rule of the link compiler: the public fields of a
link from the set of assertions its generators state, with ``PRECEDENCE`` for labels and ``cap_event_ids`` for event
lists. The compiler writes with its Cypher form (``relationship_provenance.derive_with``); this one is what the
tests compare it with. ``expected_level`` (check 18c) takes its join condition (``r_join_applies``). Check
18f's statements (``LINK_INPUTS_COUNT_QUERY``, ``LINK_INPUTS_PAGE_QUERY``) read the record inputs of the links,
whose entries ``link_records`` encodes and judges (the acceptance script applies those rules).

Standard library only (``report_records``, ``source_registry`` and ``link_records`` import the standard library
only), so the acceptance script imports it without the driver.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from link_records import (
    ENTRY_PARAMS,
    LINK_FACTS,
    RECORD_TLPS,
    SETTLE_REFS_DUE,
    cypher_entries_of_form,
    cypher_skipped_entries,
)
from report_records import PUBLIC_TLP, REPORT_LABELS, TLP_LEVELS, TLP_RANK, UNKNOWN_TLP_GATES_AS, tlp_level
from source_registry import CURATED_OTHER_LABEL, curated_source_ids

__all__ = [
    "ASSERTION_KINDS",
    "Assertion",
    "CAMPAIGN_LINK_TYPES",
    "CHANGED_QUERY",
    "CHECK_LINK_LEVELS_QUERY",
    "CHECK_RESTRICTED_BREAKDOWN_QUERY",
    "CLOSED_FORM_FIELDS",
    "COMPILED_KINDS",
    "CURATED_SOURCES",
    "DERIVED_FIELDS",
    "EDGEGUARD_MATCH",
    "ENTRY_SEPARATOR",
    "F_TLP_KEY",
    "FEEDS_WITH_NODES_QUERY",
    "FEED_REFS_EXIST_QUERIES",
    "LEVELS_QUERY",
    "LINK_CHECK_DEFECTS",
    "LINK_INPUTS_COUNT_QUERY",
    "LINK_INPUTS_PAGE_QUERY",
    "LINK_INPUTS_PAGE_SIZE",
    "MAX_NUMERIC_EVENT_ID_DIGITS",
    "MAX_RESTRICTED_EVENT_IDS",
    "MALFORMED_REF_LEVEL",
    "MISSING_REFS_QUERIES",
    "OTX_FEED",
    "OTX_NODE_LIST_LABELS",
    "OTX_NODE_LIST_MAX",
    "OTX_NODE_LISTS_JUDGED",
    "OTX_REF_PREFIX",
    "OTX_TECHNIQUE_KINDS",
    "PRECEDENCE",
    "REPORT_PHASE_FAILED_QUERY",
    "REPORT_PHASE_RESULT_WRITE",
    "STAMP_QUERIES",
    "FEED_LINK_TYPES",
    "PUBLIC_TLP",
    "REPORT_FEEDS",
    "REPORT_LABELS",
    "REPORT_REF_PREFIXES",
    "STATING_JOIN",
    "TLP_LEVELS",
    "TECHNIQUE_ID_PATTERN",
    "TLP_RANK",
    "UNKNOWN_TLP_GATES_AS",
    "LinkLevels",
    "cap_event_ids",
    "closed_form",
    "check_link_levels_params",
    "cited_refs",
    "derive",
    "entry",
    "expected_level",
    "feed_link_level_rows_query",
    "is_open",
    "is_ref_key",
    "is_report_ref",
    "kind_label",
    "least_level",
    "least_of",
    "least_total",
    "link_inputs_params",
    "level_of",
    "load_link_levels",
    "most_restrictive",
    "note_malformed_entries",
    "otx_node_list_candidate",
    "otx_node_list_values",
    "otx_node_lists_query",
    "otx_node_open_reports",
    "otx_node_pulse_ids",
    "otx_node_report_techniques",
    "otx_node_reported_techniques",
    "otx_part",
    "otx_technique_check_params",
    "otx_technique_complete_query",
    "otx_technique_supported_query",
    "parse_entry",
    "r_join_applies",
    "rank",
    "read_report_phase_failed",
    "ref_feed",
    "report_phase_result_rows",
    "row_kind",
    "stated_pair_match",
    "strictest_total",
    "text_order",
]

# The feeds whose records have report nodes, and the ref prefix of each (``"<feed>:"``).
REPORT_FEEDS: Tuple[str, ...] = tuple(sorted(REPORT_LABELS))
REPORT_REF_PREFIXES: Tuple[str, ...] = tuple(f"{feed}:" for feed in REPORT_FEEDS)

# The names under which the sync records a curated claim in ``r.sources``: the registered curated sources and
# ``CURATED_OTHER_LABEL`` (a claim from a source that is not registered). ``campaign_evidence`` re-exports it.
CURATED_SOURCES: Tuple[str, ...] = tuple(sorted(set(curated_source_ids()) | {CURATED_OTHER_LABEL}))

# The source of a link EdgeGuard states itself, by an id two nodes share (2026-12-23, owner decision): ``REFERS_TO`` between
# a scanner's finding and its CVE. No feed: it has no ``Source`` node and cites no record.
EDGEGUARD_MATCH = "edgeguard"

# The separator of a ``"<level>|<key>"`` entry; an entry is split on its first one.
ENTRY_SEPARATOR = "|"
# At most this many ``restricted_event_ids`` per link (``relationship_provenance.MAX_EVENT_IDS_PER_EDGE``, the cap of
# every event list; pinned by a test).
MAX_RESTRICTED_EVENT_IDS = 200

# The link types built from source records, and the campaign link types built on them.
FEED_LINK_TYPES: Tuple[str, ...] = (
    "EMPLOYS_TECHNIQUE",
    "IMPLEMENTS_TECHNIQUE",
    "USES_TECHNIQUE",
    "ATTRIBUTED_TO",
    "INDICATES",
    "EXPLOITS",
    "TARGETS",
    "AFFECTS",
    "IN_TACTIC",
    "SUBTECHNIQUE_OF",
    "USES_MALWARE",
    "USES_TOOL",
    "REFERS_TO",
)
CAMPAIGN_LINK_TYPES: Tuple[str, ...] = ("RUNS", "PART_OF_CAMPAIGN")

# A kind of link: (type, start label, end label).
Kind = Tuple[str, str, str]


def kind_label(kind: Kind) -> str:
    """The text that names a kind in logs and metric labels (2026-12-19, S2a): ``"<type>:<start>-><end>"``, for
    example ``"ATTRIBUTED_TO:Malware->ThreatActor"``."""
    rel_type, start, end = kind
    return f"{rel_type}:{start}->{end}"


# The kinds a report states through two of its links, with the report link type to the start and to the end
# (build spec 0.4). Only EdgeGuard-managed report links of a ``ThreatReport`` count.
STATING_JOIN: Dict[Kind, Tuple[str, str]] = {
    ("USES_TECHNIQUE", "Indicator", "Technique"): ("REPORTS_INDICATOR", "REPORTS_TECHNIQUE"),
    ("INDICATES", "Indicator", "Malware"): ("REPORTS_INDICATOR", "REPORTS_MALWARE"),
    ("INDICATES", "Indicator", "CVE"): ("REPORTS_INDICATOR", "REPORTS_CVE"),
    ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"): ("REPORTS_ACTOR", "REPORTS_TECHNIQUE"),
    ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"): ("REPORTS_MALWARE", "REPORTS_TECHNIQUE"),
    ("ATTRIBUTED_TO", "Malware", "ThreatActor"): ("REPORTS_MALWARE", "REPORTS_ACTOR"),
}
# The label of the report nodes the join reads.
STATING_REPORT_LABEL = REPORT_LABELS["alienvault_otx"]

# The kinds whose links the link compiler writes (2026-12-19, slice S2c, build spec S2-6, S2-8, S2-9; 2026-12-23, slice
# S3: ATT&CK's own IN_TACTIC and SUBTECHNIQUE_OF, and the technique links of tools, actors, malware and indicators), in build
# order:
# ``link_kinds`` registers them; the sync writes no row of them and L1's settler does not visit them. The campaign links
# keep writers of their own (``enrichment_jobs.build_campaign_nodes``, and the sync's row for a campaign's technique).
COMPILED_KINDS: Tuple[Kind, ...] = (
    ("ATTRIBUTED_TO", "Malware", "ThreatActor"),
    ("INDICATES", "Indicator", "Malware"),
    ("INDICATES", "Indicator", "CVE"),
    ("IN_TACTIC", "Technique", "Tactic"),
    ("SUBTECHNIQUE_OF", "Technique", "Technique"),
    ("IMPLEMENTS_TECHNIQUE", "Tool", "Technique"),
    ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"),
    ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"),
    ("USES_TECHNIQUE", "Indicator", "Technique"),
    ("USES_MALWARE", "ThreatActor", "Malware"),
    ("USES_TOOL", "ThreatActor", "Tool"),
    ("EXPLOITS", "ThreatActor", "CVE"),
    ("EXPLOITS", "Malware", "CVE"),
    ("EXPLOITS", "Indicator", "Vulnerability"),
    ("EXPLOITS", "Indicator", "CVE"),
    ("TARGETS", "Indicator", "Sector"),
    ("TARGETS", "ThreatActor", "Sector"),
    ("TARGETS", "Malware", "Sector"),
    ("AFFECTS", "CVE", "Sector"),
    ("AFFECTS", "Vulnerability", "Sector"),
    ("REFERS_TO", "Vulnerability", "CVE"),
    ("REFERS_TO", "CVE", "Vulnerability"),
)

# The defect classes of check 18e, in report order (2026-12-22: the one list, read by ``link_compiler.check_kind`` and
# by the acceptance script, which loads the compiler only while the check runs). ``unowned_kind`` (an own feed link of a
# kind not compiled) comes with S3.
LINK_CHECK_DEFECTS: Tuple[str, ...] = ("differs", "missing", "stale", "beside_partner")

OTX_FEED = "alienvault_otx"
OTX_REF_PREFIX = f"{OTX_FEED}:"
# The technique kinds the OTX reports state (build spec L2; the link compiler's report join since 2026-12-23), by start
# label: their links cite the refs of the reports that state each pair, which need not be on any ``SOURCED_FROM`` edge.
OTX_TECHNIQUE_KINDS: Dict[str, Kind] = {
    "ThreatActor": ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique"),
    "Malware": ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique"),
}

# The item key that holds an item's F level (build spec 0.1): the most restrictive ``tlp:`` tag of the attribute and
# its event, never below the item's own ``tlp``. The sync sets it on every item with a level and folds it over the
# copies of one value in one event. The writers store it on the item's ``SOURCED_FROM`` edge (``r.tlp``) and keep it
# out of ``raw_data``; the node's own ``tlp`` keeps its rule (the first ``tlp:`` tag of the attribute).
F_TLP_KEY = "f_tlp"


# --------------------------------------------------------------------------- #
# Levels
# --------------------------------------------------------------------------- #


def level_of(value: Any) -> str:
    """The level *value* names (case and a ``tlp:`` prefix ignored); a value of no known level, None included,
    counts as amber (``UNKNOWN_TLP_GATES_AS``)."""
    return tlp_level(value) or UNKNOWN_TLP_GATES_AS


def rank(value: Any) -> int:
    """The rank of *value*'s level (``TLP_RANK``): white and clear 1 up to red 5; an unknown level ranks as amber.
    ``neo4j_client._tlp_rank_case`` ranks an unknown level 0 instead, on purpose: the node rule keeps a known level
    over an unknown one, while a link counts an unknown record as amber."""
    return TLP_RANK[level_of(value)]


def is_open(value: Any) -> bool:
    """Whether *value*'s level is open: white, clear or green (``PUBLIC_TLP``)."""
    return level_of(value) in PUBLIC_TLP


def least_of(values: Iterable[Any]) -> Optional[str]:
    """The least restrictive level among *values* (each read by ``level_of``), white kept; None for no value.
    Of two levels of one rank the first is kept."""
    best: Optional[str] = None
    for value in values:
        level = level_of(value)
        if best is None or TLP_RANK[level] < TLP_RANK[best]:
            best = level
    return best


def least_level(values: Iterable[Any]) -> Optional[str]:
    """A link's ``tlp`` from its assertions' levels: the least restrictive one, None when that is white or clear or
    when there is none; green is kept."""
    best = least_of(values)
    return None if best is None or TLP_RANK[best] <= TLP_RANK["white"] else best


def most_restrictive(values: Iterable[Any]) -> Optional[str]:
    """The most restrictive level among *values* (each read by ``level_of``); None for no value."""
    worst: Optional[str] = None
    for value in values:
        level = level_of(value)
        if worst is None or TLP_RANK[level] > TLP_RANK[worst]:
            worst = level
    return worst


def entry(level: Any, key: str) -> str:
    """A ``"<level>|<key>"`` entry; the level in lower case (``level_of``)."""
    return f"{level_of(level)}{ENTRY_SEPARATOR}{key}"


def parse_entry(text: Any) -> Optional[Tuple[str, str]]:
    """``(level, key)`` of an entry, split on its first ``|``, the level in lower case as stored; None when *text*
    is not a string with a non-empty level and key around a ``|``. The level is not judged here."""
    if not isinstance(text, str) or ENTRY_SEPARATOR not in text:
        return None
    level, key = text.split(ENTRY_SEPARATOR, 1)
    level = level.strip().lower()
    if not level or not key:
        return None
    return level, key


def is_report_ref(ref: Any) -> bool:
    """Whether *ref* is the ref of a report record (``REPORT_REF_PREFIXES``)."""
    return isinstance(ref, str) and ref.startswith(REPORT_REF_PREFIXES)


def ref_feed(key: str) -> str:
    """The feed of an entry key: the part of a ref before its first ``:``; a key without one is the feed itself."""
    return key.split(":", 1)[0]


def row_kind(source: Optional[str], refs: Sequence[Any], curated: bool = False) -> str:
    """The kind of a link row: ``"C"`` for a curated claim, ``"R"`` when its source is a report feed and it names
    at least one record of that feed, ``"F"`` otherwise (a report-feed row without a ref is F, counted by the sync
    as ``link_rows_report_feed_without_ref``)."""
    if curated:
        return "C"
    if source in REPORT_FEEDS and any(isinstance(r, str) and r.startswith(f"{source}:") for r in refs or ()):
        return "R"
    return "F"


def _cited_report_levels(row: Mapping[str, Any], levels: Mapping[str, str]) -> Tuple[List[str], List[str]]:
    """The report refs a link's lists cite (open ones in ``source_refs``, restricted ones as ``restricted_refs`` keys)
    and their levels: an open ref at its map level (white when not in the map), a restricted one at its entry's."""
    open_r = [ref for ref in row.get("source_refs") or [] if is_report_ref(ref)]
    entries = [p for p in (parse_entry(e) for e in row.get("restricted_refs") or []) if p is not None]
    r_levels = [levels.get(ref, "white") for ref in open_r] + [lvl for lvl, key in entries if is_report_ref(key)]
    cited = open_r + [key for _lvl, key in entries if is_report_ref(key)]
    return cited, r_levels


def r_join_applies(row: Mapping[str, Any], levels: Mapping[str, str]) -> bool:
    """Whether the report join decides the R part of a ``STATING_JOIN`` link (build spec 0.4.4.2, O-D27): a cited
    report level is above white. The derive's condition; ``expected_level`` and check 18c's ``unjoined`` count use it."""
    _cited, r_levels = _cited_report_levels(row, levels)
    return any(rank(level) > TLP_RANK["white"] for level in r_levels)


def expected_level(
    row: Mapping[str, Any], levels: Mapping[str, str], joined: Optional[Sequence[str]] = None
) -> Optional[str]:
    """The ``tlp`` a link must carry by the model (build spec 0.3, 0.4), from its stored lists.

    *row*: the link's ``source_refs``, ``restricted_refs``, ``claim_tlps`` and ``attribute_tlp``. *levels*: the
    levels map (``LinkLevels.as_param``): a report ref not in it is white. *joined*: for a ``STATING_JOIN`` kind,
    the refs among the cited report refs whose report states the link through its report links; None for any other
    kind. The R part is the cited report refs' levels (an open ref at its map level, a restricted one at its entry's
    level); for a ``STATING_JOIN`` kind whose cited report levels include one above white (``r_join_applies``,
    2026-12-11: the derive's condition, build spec 0.4.4.4; it was "cites a ref in the map") it is the joined reports'
    levels, a restricted one at its entry's level when that is stricter (a record stricter than the report it cites
    raises the ref, 2026-12-26), or, when no joined report remains, the most restrictive cited level (fail closed, counted as unjoined).
    ``tlp`` is the least of the R part, the restricted entries of other kinds, the claim levels and ``attribute_tlp``.

    With a levels map built from a link's assertions (each R key at its key level when above white) this is the
    derive's ``tlp``; with the real map the derive is never more open (build spec 0.4.4.4)."""
    cited, r_levels = _cited_report_levels(row, levels)
    entries = [p for p in (parse_entry(e) for e in row.get("restricted_refs") or []) if p is not None]
    if joined is not None and any(rank(level) > TLP_RANK["white"] for level in r_levels):
        stating = [[levels.get(ref, "white"), lvl] for ref, lvl in zip(cited, r_levels, strict=True) if ref in joined]
        worst = [most_restrictive(pair) for pair in stating or [r_levels]]
        r_levels = [level for level in worst if level is not None]
    other = [lvl for lvl, key in entries if not is_report_ref(key)]
    claims = [p[0] for p in (parse_entry(e) for e in row.get("claim_tlps") or []) if p is not None]
    attribute = [row["attribute_tlp"]] if row.get("attribute_tlp") else []
    return least_level(r_levels + other + claims + attribute)


# --------------------------------------------------------------------------- #
# The derive (build spec 0.3, 0.4; slice S1, 2026-12-11)
# --------------------------------------------------------------------------- #
# The one rule that turns the assertions of a pair (start node, end node) of one kind into the link's public fields
# (build spec A3). It reads the set of assertions only: no stored link, no clock, no state. The compiler's Cypher form
# (``relationship_provenance.derive_with``, slice S2) must give the same fields: ``tests/test_link_derive_with_neo4j.py`` compares them.

# The order of the labels among assertions of one confidence (build spec 0.4.5, GAP-1; frozen: a snapshot test pins
# it). A label not in it comes after them, by name.
PRECEDENCE: Tuple[str, ...] = (
    "kill_chain_phase",
    "mitre_explicit",
    "advisory_sector",
    "malware_family",
    "otx_pulse",
    "otx_industries",
    "otx_attack_ids",
    "cve_tag",
    "misp_attribute_tag",
    "zone_classification",
)
_PRECEDENCE_INDEX: Dict[str, int] = {label: i for i, label in enumerate(PRECEDENCE)}

# The public fields the derive gives (build spec A3), in the order of the golden corpus.
DERIVED_FIELDS: Tuple[str, ...] = (
    "sources",
    "source_refs",
    "restricted_refs",
    "misp_event_ids",
    "restricted_event_ids",
    "claim_tlps",
    "attribute_tlp",
    "tlp",
    "match_type",
    "confidence_score",
    "cited_ids",
)
ASSERTION_KINDS: Tuple[str, ...] = ("R", "F", "C")


class Assertion(NamedTuple):
    """One assertion a generator states for a pair (build spec 0.3).

    ``g``: the generator id; ``kind``: ``"R"`` (a report record), ``"F"`` (another feed or attribute) or ``"C"`` (a
    curated claim); ``feed``: the record's feed, or the claim's curated source; ``key``: the ref, else the feed (F) or
    the claim source (C); ``level``: the raw level; ``events``: its MISP event ids; ``label`` and ``conf``: the
    ``match_type`` and confidence it would give; ``cited``: cited ids; ``stated``: R on a ``STATING_JOIN`` kind whose
    report states the pair; ``rec``: the record identity (tests and logs only). ``ref``: what a generator says about
    the key; the derive never reads it (it computes ``is_ref_key(key)``), nor ``g`` or ``rec``."""

    g: str
    kind: str
    feed: str
    key: str
    level: Any
    events: Tuple[str, ...] = ()
    label: Optional[str] = None
    conf: Optional[float] = None
    cited: Tuple[str, ...] = ()
    stated: bool = False
    rec: str = ""
    ref: Optional[bool] = None

    @classmethod
    def of(cls, value: "AssertionLike") -> "Assertion":
        """An ``Assertion`` from an assertion map (the golden corpus, a Cypher row) or an ``Assertion``: event and
        cited ids as sorted string tuples, ``conf`` as a float (``1`` and ``1.0`` are one confidence, so the stored
        type does not depend on the input order). Fails closed (``ValueError``) on a malformed field instead of
        coercing it: ``kind``, ``feed`` and ``key`` not text, ``stated`` not a bool (a text ``"false"`` would read as
        true and open an unjoined link), ``events`` or ``cited`` not a list (a text would be read per character),
        ``label`` not text, ``conf`` not a number (2026-12-11)."""
        m = value._asdict() if isinstance(value, Assertion) else dict(value)
        for name in ("kind", "feed", "key"):
            if not isinstance(m.get(name), str):
                raise ValueError(f"Assertion: {name} must be text")
        stated = m.get("stated")
        stated = False if stated is None else stated  # a null (a Cypher row of an F or C assertion) is not stated
        if not isinstance(stated, bool):
            raise ValueError("Assertion: stated must be a bool")
        for name in ("events", "cited"):
            if m.get(name) is not None and not isinstance(m.get(name), (list, tuple)):
                raise ValueError(f"Assertion: {name} must be a list")
        label = m.get("label")
        if label is not None and not isinstance(label, str):
            raise ValueError("Assertion: label must be text")
        conf = m.get("conf")
        if conf is not None and (isinstance(conf, bool) or not isinstance(conf, (int, float))):
            raise ValueError("Assertion: conf must be a number")
        return cls(
            g=str(m.get("g") or ""),
            kind=m["kind"],
            feed=m["feed"],
            key=m["key"],
            level=m.get("level"),
            events=tuple(sorted({str(e) for e in m.get("events") or () if e is not None})),
            label=label,
            conf=None if conf is None else float(conf),
            cited=tuple(sorted({str(c) for c in m.get("cited") or () if c is not None})),
            stated=stated,
            rec=str(m.get("rec") or ""),
            ref=m.get("ref"),
        )


AssertionLike = Any  # an ``Assertion`` or a mapping with its fields


def is_ref_key(key: str) -> bool:
    """Whether an assertion key is a ref (``"<feed>:<id>"``): it holds a ``:`` (build spec 0.3)."""
    return ":" in key


def _order(level: str) -> Tuple[int, int]:
    """The total order of levels (build spec 0.4.1): by rank, then by position in ``TLP_LEVELS`` (white before
    clear)."""
    return (TLP_RANK[level], TLP_LEVELS.index(level))


def least_total(levels: Iterable[Any]) -> Optional[str]:
    """The least open of *levels* (each read by ``level_of``) in the total order; None for none. Unlike ``least_of``
    the result does not depend on the order of *levels* (white before clear)."""
    found = [level_of(x) for x in levels]
    return min(found, key=_order) if found else None


def strictest_total(levels: Iterable[Any]) -> Optional[str]:
    """The most restrictive of *levels* (each read by ``level_of``) in the total order; None for none."""
    found = [level_of(x) for x in levels]
    return max(found, key=_order) if found else None


# An event id counts as numeric with 1 to 18 ASCII digits (2026-12-19, S1b): every such id fits Neo4j's 64-bit integer,
# so ``relationship_provenance.capped_event_ids`` (a length of 1 to 18 and a digits-only test, then ``toInteger``)
# orders it the same way.
# MISP event ids are small integers; a longer run of digits is ordered as text with the other ids.
MAX_NUMERIC_EVENT_ID_DIGITS = 18


def text_order(value: str) -> bytes:
    """Sort key that orders text as Neo4j does (2026-12-19, S2a): by UTF-16 code unit (``apoc.coll.sort`` and Cypher's
    ``<`` alike), which differs from Python's code-point order only for text beyond the Basic Multilingual Plane. The
    derive and the event cap sort with it, so their lists equal those of ``relationship_provenance.derive_with`` for
    any text (``neo4j_client._cypher_order`` is the same key for the writers' node lists)."""
    return value.encode("utf-16-be", "surrogatepass")


def _is_digits(text: str) -> bool:
    """Whether *text* is a numeric event id: ASCII digits only (``"0"`` to ``"9"``), 1 to
    ``MAX_NUMERIC_EVENT_ID_DIGITS`` of them."""
    return 0 < len(text) <= MAX_NUMERIC_EVENT_ID_DIGITS and text.isascii() and text.isdigit()


def cap_event_ids(ids: Iterable[Any], limit: int = MAX_RESTRICTED_EVENT_IDS) -> List[str]:
    """The stored form of an event list (build spec 0.4.6): as strings; an id of 1 to 18 digits is numeric and
    normalised to its integer form (``"0362"`` is ``"362"``; ``"1.5"``, ``"-3"`` and 19 digits are not numeric); the
    numeric ids first, from the highest down, then the others sorted; distinct; at most *limit*. Python and the Cypher
    of ``relationship_provenance.capped_event_ids`` give the same list."""
    text = {str(i) for i in ids if i is not None}
    numeric = sorted({int(i) for i in text if _is_digits(i)}, reverse=True)
    others = sorted((i for i in text if not _is_digits(i)), key=text_order)
    return ([str(i) for i in numeric] + others)[:limit]


def _entry_text(level: str, key: str) -> str:
    return f"{level}{ENTRY_SEPARATOR}{key}"


def _label_order(a: Assertion) -> Tuple[float, int, bool, bytes]:
    """The label rule's order (build spec 0.4.5): confidence descending (none as -1), then ``PRECEDENCE``, then label
    (none last)."""
    conf = float(a.conf) if a.conf is not None else -1.0
    return (-conf, _PRECEDENCE_INDEX.get(a.label or "", len(PRECEDENCE)), a.label is None, text_order(a.label or ""))


def derive(assertions: Iterable[AssertionLike], kind: Kind) -> Dict[str, Any]:
    """The public fields of the link of *kind* that *assertions* state (build spec 0.4.7): ``DERIVED_FIELDS`` plus
    ``unjoined`` (for the stats; never stored). The input is read as a set: order and repeats do not matter, and
    ``g``, ``rec`` and ``ref`` are not read. Raises ``ValueError`` on no assertion (a pair with no assertion has no
    link) or an assertion kind other than R, F or C, and (2026-12-19, S1b, the owner's default D4) on an input outside
    the domain of 0.5.3: an R assertion whose key is not a report ref (``is_report_ref``), or an F assertion on one.

    Keys (0.4.2): a ref key is at the strictest level of its assertions; a key without a ref is open when one of its
    assertions is open, at the least open such level, else at the strictest. Lists (0.4.3): the open refs, the
    ``"level|key"`` entries of the keys that are not open, the feeds and events of the counted-open assertions (an open
    assertion of an open key), the events of every assertion of a key that is not open, the claim keys' levels, the
    least open F key level. ``tlp`` (0.4.4): the least of the R part and every other key's level, null for white or
    clear; on a ``STATING_JOIN`` kind with an R key above white the R part is the least stated R key level, or the
    strictest R key level when none is stated (``unjoined``). Label (0.4.5): from the counted-open assertions (every
    assertion when none) by confidence, ``PRECEDENCE`` and name."""
    items = {Assertion.of(a)._replace(g="", rec="", ref=None) for a in assertions}
    if not items:
        raise ValueError("derive: a pair with no assertion has no link")
    bad = sorted({a.kind for a in items if a.kind not in ASSERTION_KINDS})
    if bad:
        raise ValueError(f"derive: unknown assertion kind(s) {bad}")
    outside = sorted({a.kind for a in items if (a.kind == "R") != is_report_ref(a.key) and a.kind in ("R", "F")})
    if outside:
        # 2026-12-19 (S1b, the owner's default D4): outside the input domain of 0.5.3 the monotone property fails;
        # the compile handles the error per 0.8. Counts only: a key can be a record ref.
        raise ValueError(f"derive: assertion kind(s) {outside} outside the input domain (an R key is a report ref)")
    by_key: Dict[str, List[Assertion]] = {}
    for a in items:
        by_key.setdefault(a.key, []).append(a)
    key_level: Dict[str, str] = {}
    for key, group in by_key.items():
        levels = [level_of(a.level) for a in group]
        if is_ref_key(key):
            key_level[key] = strictest_total(levels) or UNKNOWN_TLP_GATES_AS
        else:
            open_levels = [lvl for lvl in levels if lvl in PUBLIC_TLP]
            key_level[key] = (least_total(open_levels) if open_levels else strictest_total(levels)) or "amber"
    open_keys = {key for key, lvl in key_level.items() if lvl in PUBLIC_TLP}
    counted = [a for a in items if a.key in open_keys and level_of(a.level) in PUBLIC_TLP]

    out: Dict[str, Any] = {}
    out["sources"] = sorted({a.feed for a in counted}, key=text_order)
    out["source_refs"] = sorted((key for key in open_keys if is_ref_key(key)), key=text_order)
    restricted = sorted((_entry_text(key_level[key], key) for key in key_level if key not in open_keys), key=text_order)
    out["restricted_refs"] = restricted or None
    out["misp_event_ids"] = cap_event_ids(e for a in counted for e in a.events)
    restricted_events = cap_event_ids(e for a in items if a.key not in open_keys for e in a.events)
    out["restricted_event_ids"] = (restricted_events or None) if restricted else None
    claim_keys = {a.key for a in items if a.kind == "C"}
    out["claim_tlps"] = sorted((_entry_text(key_level[key], key) for key in claim_keys), key=text_order) or None
    out["attribute_tlp"] = least_total(key_level[key] for key in open_keys if any(a.kind == "F" for a in by_key[key]))

    r_keys = {key for key, group in by_key.items() if any(a.kind == "R" for a in group)}
    parts = [key_level[key] for key in by_key if key not in r_keys]
    unjoined = False
    if r_keys:
        r_levels = {key: key_level[key] for key in r_keys}
        if kind in STATING_JOIN and any(TLP_RANK[lvl] > TLP_RANK["white"] for lvl in r_levels.values()):
            stated = [r_levels[key] for key in r_keys if any(a.kind == "R" and a.stated for a in by_key[key])]
            if stated:
                parts.append(least_total(stated) or "amber")
            else:
                unjoined = True
                parts.append(strictest_total(r_levels.values()) or "amber")
        else:
            parts.append(least_total(r_levels.values()) or "amber")
    tlp = least_total(parts)
    out["tlp"] = None if tlp is None or TLP_RANK[tlp] <= TLP_RANK["white"] else tlp

    pool = counted or list(items)
    best = min(pool, key=_label_order)
    out["match_type"], out["confidence_score"] = best.label, best.conf
    out["cited_ids"] = sorted({c for a in pool for c in a.cited}, key=text_order) or None
    out["unjoined"] = unjoined
    return out


def _stored_list(value: Any) -> List[str]:
    """A stored link value as a list of text (the closed form's reading): null as ``[]``, a scalar as a one-element
    list (a list stored as a string is one value), null items dropped, every item as its text."""
    if value is None:
        return []
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    return [str(x) for x in items if x is not None]


def _stored_entry(text: str) -> Tuple[str, str]:
    """``(level, key)`` of a stored ``"<level>|<key>"`` entry for the closed form: split on the first ``|``, the level
    read by ``level_of``; a text without ``|`` is a key at amber."""
    if ENTRY_SEPARATOR in text:
        level, key = text.split(ENTRY_SEPARATOR, 1)
        return level_of(level), key
    return UNKNOWN_TLP_GATES_AS, text


CLOSED_FORM_FIELDS: Tuple[str, ...] = (
    "sources",
    "source_refs",
    "misp_event_ids",
    "restricted_refs",
    "restricted_event_ids",
    "claim_tlps",
    "attribute_tlp",
    "tlp",
)


def closed_form(stored: Mapping[str, Any]) -> Dict[str, Any]:
    """The closed form of a stored own link (build spec 0.6.3, graft 3; 2026-12-19, S2a): the fields the link compiler
    writes on a stale link whose deletion is refused or held, and on the own links of a node it could not compile.
    It moves the stored values to the restricted side and opens nothing (``CLOSED_FORM_FIELDS``; ``match_type``,
    ``confidence_score``, ``cited_ids`` and the times are kept, ``updated_at`` is the writer's):

    * ``restricted_refs``: per key the strictest of its stored entry, ``amber|<ref>`` for each stored ``source_refs``
      entry and ``amber|<feed>`` for each stored ``sources`` feed that has no ref in ``source_refs``; sorted; null
      when none;
    * ``restricted_event_ids``: ``cap_event_ids`` of the stored restricted and open event lists; null when empty;
    * ``sources``, ``source_refs``, ``misp_event_ids``: ``[]``; ``attribute_tlp``: null;
    * ``claim_tlps``: each entry raised to at least amber; sorted, each once; null when none;
    * ``tlp``: the strictest of amber and the stored ``tlp``.

    The Python model of ``relationship_provenance.closed_form`` (a differential test ties them). A stored value is
    read as ``_stored_list`` reads it."""
    refs = _stored_list(stored.get("source_refs"))
    keyed: Dict[str, List[str]] = {}
    for text in _stored_list(stored.get("restricted_refs")):
        level, key = _stored_entry(text)
        keyed.setdefault(key, []).append(level)
    for ref in refs:
        keyed.setdefault(ref, []).append(UNKNOWN_TLP_GATES_AS)
    ref_feeds = {ref_feed(ref) for ref in refs}
    for feed in _stored_list(stored.get("sources")):
        if feed not in ref_feeds:
            keyed.setdefault(feed, []).append(UNKNOWN_TLP_GATES_AS)
    restricted = sorted(
        (_entry_text(strictest_total(levels) or UNKNOWN_TLP_GATES_AS, key) for key, levels in keyed.items()),
        key=text_order,
    )
    events = cap_event_ids(
        _stored_list(stored.get("restricted_event_ids")) + _stored_list(stored.get("misp_event_ids"))
    )
    claims = set()
    for text in _stored_list(stored.get("claim_tlps")):
        level, key = _stored_entry(text)
        claims.add(_entry_text(strictest_total([level, UNKNOWN_TLP_GATES_AS]) or UNKNOWN_TLP_GATES_AS, key))
    return {
        "sources": [],
        "source_refs": [],
        "misp_event_ids": [],
        "restricted_refs": restricted or None,
        "restricted_event_ids": events or None,
        "claim_tlps": sorted(claims, key=text_order) or None,
        "attribute_tlp": None,
        "tlp": strictest_total([UNKNOWN_TLP_GATES_AS, stored.get("tlp")]),
    }


# --------------------------------------------------------------------------- #
# The report-link join
# --------------------------------------------------------------------------- #


def stated_pair_match(
    kind: Kind,
    src: str,
    trg: str,
    *,
    report: str = "_sj_rp",
    start_link: str = "_sj_a",
    end_link: str = "_sj_b",
    ref_prefix: Optional[str] = None,
) -> str:
    """Cypher pattern and predicates (``<pattern> WHERE <predicates>``) of the reports that state a link of *kind*
    from *src* to *trg*: a ``ThreatReport`` with an EdgeGuard-managed report link of each of the kind's two types to
    the two ends (``STATING_JOIN``). It serves as a ``MATCH`` and inside a pattern comprehension. *ref_prefix*
    limits it to one feed's records (``"alienvault_otx:"``). Double quotes only.

    2026-11-30 (L2): the prefix is compared on ``toString(<report>.record_ref)``, which no index serves. Compared on the
    property itself, the planner answered a pattern whose ends are bound (a per-link ``EXISTS``) with a range seek of
    the unique ``record_ref`` index, so every row scanned every OTX report (396 s for the removal count of step 6b on
    the iMac graph of 2026-11-29); now the pattern expands from its bound ends."""
    if kind not in STATING_JOIN:
        raise ValueError(f"stated_pair_match: no report join for {kind!r}")
    start_type, end_type = STATING_JOIN[kind]
    predicates = [f"{start_link}.edgeguard_managed = true", f"{end_link}.edgeguard_managed = true"]
    if ref_prefix is not None:
        if '"' in ref_prefix or "\\" in ref_prefix:
            raise ValueError("stated_pair_match: ref_prefix holds a quote or backslash")
        predicates.append(f'toString({report}.record_ref) STARTS WITH "{ref_prefix}"')
    return (
        f"({src})<-[{start_link}:{start_type}]-({report}:{STATING_REPORT_LABEL})-[{end_link}:{end_type}]->({trg}) "
        f"WHERE {' AND '.join(predicates)}"
    )


# --------------------------------------------------------------------------- #
# The levels map
# --------------------------------------------------------------------------- #


def _cy_list(values: Iterable[str]) -> str:
    return "[" + ", ".join(f'"{v}"' for v in values) + "]"


_WHITE_LEVELS = _cy_list(sorted(level for level in TLP_LEVELS if TLP_RANK[level] == TLP_RANK["white"]))

# The report nodes whose level is not white, as ``record_ref`` and ``tlp`` (a null or unknown level included: it
# counts as amber), one statement per label.
LEVELS_QUERY = "\nUNION ALL\n".join(
    f'MATCH (n:{label}) WHERE n.record_ref IS NOT NULL AND NOT coalesce(toLower(toString(n.tlp)), "") IN '
    f"{_WHITE_LEVELS} RETURN n.record_ref AS record_ref, n.tlp AS tlp"
    for label in sorted(set(REPORT_LABELS.values()))
)
# The number of report nodes of each report feed.
FEEDS_WITH_NODES_QUERY = "\nUNION ALL\n".join(
    f'MATCH (n:{REPORT_LABELS[feed]}) RETURN "{feed}" AS feed, count(n) AS nodes' for feed in REPORT_FEEDS
)


def _record_refs_part(feed: str) -> str:
    """Cypher (a ``UNION`` part of ``missing_refs_query``; 2026-12-19, S2a, build spec S2-7): the refs ``r`` of the
    record entries (``record_tlps``) on the item edges to *feed*'s ``Source``, as ``ref``. Only the entries of the
    entry form are parsed (``link_records.cypher_entries_of_form``; 2026-12-19, S2c), as in every other read."""
    return (
        f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory AND sf.record_tlps IS NOT NULL "
        f"UNWIND {cypher_entries_of_form('sf.record_tlps', '_mr_x', RECORD_TLPS)} AS _mr_t "
        "UNWIND apoc.convert.fromJsonMap(_mr_t).r AS ref RETURN ref"
    )


def _fact_refs_part(feed: str) -> str:
    """Cypher (a ``UNION`` part of ``missing_refs_query``; 2026-12-19, S2a, build spec S2-7): the refs ``r`` of the R
    facts (``link_facts`` entries with ``q`` = ``"R"``) on the item edges to *feed*'s ``Source``, as ``ref``."""
    return (
        f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory AND sf.link_facts IS NOT NULL "
        f"UNWIND {cypher_entries_of_form('sf.link_facts', '_mr_x', LINK_FACTS)} AS _mr_f "
        "WITH apoc.convert.fromJsonMap(_mr_f) AS _mr_m "
        'WHERE _mr_m.q = "R" UNWIND _mr_m.r AS ref RETURN ref'
    )


def missing_refs_query(feed: str) -> str:
    """The distinct refs of *feed* that have no report node: what the levels map counts as amber. One statement per
    feed. The refs come from the inputs on the ``SOURCED_FROM`` edges of the graph's items to *feed*'s ``Source``
    (report nodes left out): the edge's ``source_refs``, the refs ``r`` of its record entries (``record_tlps``) and
    those of its R facts (``link_facts`` with ``q`` = ``"R"``; 2026-12-19, S2a, build spec S2-7: a ref is missing
    whatever input carries it, GAP-11). No link is read (2026-12-23, S3-11): a compiled link is written again from the
    inputs, and a deleted record's ref that only a link of another kind cites is not in the map: the settler keeps such
    a restricted entry itself (``REPORT_NODE_REFS_QUERIES``; 2026-12-22).

    2026-12-19 (S2c, follow-up b): it parses the entries of the entry form only (``link_records.has_entry_form``: an
    entry is corrupt exactly when it is not of that form, whether or not APOC could parse it) and returns two more columns:
    ``malformed``, the entries of another form on the feed's item edges (skipped; check 18f names the edges), and
    ``forced``, the refs of the feed the edges that hold one carry (their ``source_refs``, the
    sync's fold of the entries' ``r``): those refs read at ``MALFORMED_REF_LEVEL`` (red; 2026-12-19, S2c, owner
    decision) whether or not a report node has them and whatever its level, because the skipped entry's own refs and
    levels are unknown (``LinkLevels.forced``)."""
    if feed not in REPORT_LABELS:
        raise ValueError(f"missing_refs_query: {feed!r} is not a report feed")
    label = REPORT_LABELS[feed]
    parts = [
        f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory "
        "UNWIND coalesce(sf.source_refs, []) AS ref RETURN ref",
        _record_refs_part(feed),
        _fact_refs_part(feed),
    ]
    missing = (
        "CALL () { " + " UNION ".join(parts) + " } "
        f'WITH DISTINCT ref WHERE ref STARTS WITH "{feed}:" '
        f"AND NOT EXISTS {{ MATCH (:{label} {{record_ref: ref}}) }} "
    )
    as_list = 'CASE WHEN {x} IS NULL THEN [] WHEN valueType({x}) STARTS WITH "LIST" THEN {x} ELSE [{x}] END'.format
    return (
        missing + "WITH collect(ref) AS refs "
        "CALL () { "
        f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory "
        f"WITH sf, {cypher_skipped_entries('sf', '_mr_y')} AS _mr_bad WHERE _mr_bad > 0 "
        f"UNWIND {as_list(x='sf.source_refs')} + [null] AS _mr_ref "
        "WITH sf, _mr_bad, toString(_mr_ref) AS _mr_ref "
        "WITH sf, _mr_bad, collect(_mr_ref) AS _mr_refs "
        "RETURN sum(_mr_bad) AS malformed, "
        f"apoc.coll.toSet(reduce(_mr_a = [], _mr_l IN collect(_mr_refs) | _mr_a + _mr_l)) AS _mr_all }} "
        f'RETURN refs, malformed, [_mr_r IN _mr_all WHERE _mr_r STARTS WITH "{feed}:"] AS forced'
    )


MISSING_REFS_QUERIES: Dict[str, str] = {feed: missing_refs_query(feed) for feed in REPORT_FEEDS}

# The refs of ``$refs`` that have a report node, per report feed (2026-12-22; one index seek per ref). The settler asks
# it before it opens a restricted entry: a ref in no map entry reads white, whether its report is white or deleted.
REPORT_NODE_REFS_QUERIES: Dict[str, str] = {
    feed: f"UNWIND $refs AS ref MATCH (n:{REPORT_LABELS[feed]} {{record_ref: ref}}) RETURN DISTINCT ref"
    for feed in REPORT_FEEDS
}

# The report nodes whose level the settler has not yet carried to their links: the stamp ``link_tlp_settled``
# differs from ``tlp``; a node without a stamp counts only when its level is not white.
CHANGED_QUERY = "\nUNION ALL\n".join(
    f"MATCH (n:{label}) WHERE n.record_ref IS NOT NULL AND ("
    f'(n.link_tlp_settled IS NULL AND NOT coalesce(toLower(toString(n.tlp)), "") IN {_WHITE_LEVELS}) '
    'OR (n.link_tlp_settled IS NOT NULL AND n.link_tlp_settled <> coalesce(n.tlp, ""))) '
    "RETURN n.record_ref AS record_ref"
    for label in sorted(set(REPORT_LABELS.values()))
)


# 2026-12-26: the reports a settle has to carry on besides those whose level changed, read from the graph and not from the
# memory of the run that wrote them, which may have ended before its settle. ``record_ref``, and ``node``: true for a
# report without a stamp, one that was deleted (``link_records.SETTLE_REFS_DUE``) and one whose node was written since
# ``$since`` (edited, or given a level that was set back since): the nodes whose records cite it are visited; false for
# one of which only links were written since then: the ends of its links are. ``$since``: the start of the first run since
# the last settle that succeeded, null when every run settled.
REPORTS_DUE_QUERY = "\nUNION ALL\n".join(
    [
        f"MATCH (n:{label}) WHERE n.record_ref IS NOT NULL WITH n, coalesce(n.last_updated >= $since, false) "
        "OR (n.edgeguard_managed = true AND n.link_tlp_settled IS NULL) AS node "
        "WHERE node OR n.links_updated_at >= $since RETURN n.record_ref AS record_ref, node"
        for label in sorted(set(REPORT_LABELS.values()))
    ]
    + [
        f'MATCH (s:Source {{source_id: "misp"}}) UNWIND s.{SETTLE_REFS_DUE} AS record_ref RETURN record_ref, true AS node'
    ]
)


def feed_refs_exist_query(feed: str) -> str:
    """Whether *feed* has a ref on a ``SOURCED_FROM`` edge of the graph's items (report nodes left out): a report
    feed without report nodes is reported (``[LINK-TLP-NO-REPORT-NODES]``) only when it has refs whose links keep
    their write level."""
    if feed not in REPORT_LABELS:
        raise ValueError(f"feed_refs_exist_query: {feed!r} is not a report feed")
    return (
        f'RETURN EXISTS {{ MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory "
        f'AND any(ref IN coalesce(sf.source_refs, []) WHERE ref STARTS WITH "{feed}:") }} AS has_refs'
    )


FEED_REFS_EXIST_QUERIES: Dict[str, str] = {feed: feed_refs_exist_query(feed) for feed in REPORT_FEEDS}

# The report phase's result per report feed (2026-12-19, S2a, build spec S2-15, O-C9): at the end of every sync's
# report phase, ``Source.report_phase_failed_at`` is the time of a phase that failed for that feed, null after one that
# succeeded. The settle of the same run reads the run's own result (``MISPToNeo4jSync.report_phase_failed_feeds``),
# the build, a separate task, the stored one (``read_report_phase_failed``). The compiler's input health reads it
# (build spec 0.6.1): a report feed whose phase failed is unhealthy. A feed whose ``Source`` node does not exist
# stores nothing (it has no item edge, so no ref) and reads as not failed.
REPORT_PHASE_RESULT_WRITE = (
    "UNWIND $rows AS row MATCH (s:Source {source_id: row.feed}) "
    "SET s.report_phase_failed_at = CASE WHEN row.failed = true THEN datetime() ELSE null END "
    "RETURN count(s) AS written"
)
REPORT_PHASE_FAILED_QUERY = (
    f"MATCH (s:Source) WHERE s.source_id IN {_cy_list(REPORT_FEEDS)} "
    "RETURN s.source_id AS feed, s.report_phase_failed_at IS NOT NULL AS failed"
)


def report_phase_result_rows(failed: Iterable[str]) -> List[Dict[str, Any]]:
    """The ``$rows`` of ``REPORT_PHASE_RESULT_WRITE``: one row per report feed, ``failed`` true for the feeds in
    *failed*. Raises ``ValueError`` on a name that is not a report feed."""
    names = set(failed)
    unknown = sorted(names - set(REPORT_FEEDS))
    if unknown:
        raise ValueError(f"report_phase_result_rows: not a report feed: {unknown}")
    return [{"feed": feed, "failed": feed in names} for feed in REPORT_FEEDS]


def read_report_phase_failed(run: Run) -> Dict[str, bool]:
    """The stored result of the last report phase per report feed (``REPORT_PHASE_FAILED_QUERY``): True when it failed
    for that feed; False when it succeeded, was never recorded or the feed has no ``Source`` node. *run* as for
    ``load_link_levels``; raises what it raises."""
    out = dict.fromkeys(REPORT_FEEDS, False)
    for record in run(REPORT_PHASE_FAILED_QUERY, {}):
        feed = record.get("feed")
        if feed in out and record.get("failed") is True:
            out[feed] = True
    return out


# The settler's stamp (build spec L1-6 item 6): ``link_tlp_settled`` takes the node's ``tlp`` on every EdgeGuard
# report node the settler visited (``$changed``, the refs ``CHANGED_QUERY`` read) and on every one without a stamp.
# Written only after every link type was settled; a node without ``tlp`` is stamped "" (``CHANGED_QUERY`` compares
# with ``coalesce(tlp, "")``).
STAMP_QUERIES: Dict[str, str] = {
    label: (
        f"MATCH (n:{label}) WHERE n.record_ref IS NOT NULL AND n.edgeguard_managed = true "
        "AND (n.link_tlp_settled IS NULL OR n.record_ref IN $changed) "
        'SET n.link_tlp_settled = coalesce(n.tlp, "") RETURN count(n) AS stamped'
    )
    for label in sorted(set(REPORT_LABELS.values()))
}


_logger = logging.getLogger(__name__)


def note_malformed_entries(read: str, skipped: int, *, feed: str = "", refs: Optional[int] = None) -> None:
    """The line and the metric of a read that skipped entries not of the entry form (2026-12-19, S2c, the owner's
    accepted follow-up b): WARNING ``[LINK-ENTRIES-MALFORMED] <read>[ <feed>]: <n> record or fact entries skipped (not
    of the entry form)[; <refs> ref(s) of their edges read as red]`` and
    ``edgeguard_link_entries_malformed_total{read,kind}``. *read*: ``levels map``, or the kind that read (``kind_label``).
    Counts and names only; check 18f names the edges. The refs of such an edge read red on every link of every kind
    that cites them (``LinkLevels.forced``; 2026-12-19, S2c, owner decision): only the levels map, which forces them,
    gives *refs* (2026-12-20, S2c follow-up: a kind's read printed ``0 ref(s)``). A count is per read and pass, not of
    distinct entries: an entry every read of a pass meets is counted by each."""
    _logger.warning(
        "[LINK-ENTRIES-MALFORMED] %s%s: %d record or fact entries skipped (not of the entry form)%s",
        read,
        f" {feed}" if feed else "",
        skipped,
        "" if refs is None else f"; {refs} ref(s) of their edges read as red",
    )
    try:
        import metrics_server

        metrics_server.record_link_entries_malformed(read, skipped)
    except Exception:  # noqa: BLE001 - a metric never fails a read
        _logger.debug("link entries metric not recorded", exc_info=True)


# 2026-12-19 (S2c, owner decision): the level of a ref an item edge carries when one of the edge's ``record_tlps`` or
# ``link_facts`` entries is not of the entry form (``link_records.has_entry_form``, whether or not it parses): the
# strictest level, whatever its report node says. The skipped entry may have raised the ref above its report (0.5.3), up
# to red, so no lower level is safe.
MALFORMED_REF_LEVEL = max(TLP_RANK, key=lambda level: TLP_RANK[level])


class LinkLevels(NamedTuple):
    """The levels map of one run (``load_link_levels``).

    ``levels``: report ref -> level, for every report node whose level is not white (an unknown level as amber).
    ``missing``: per report feed that has report nodes, the refs without a node that the items' ``SOURCED_FROM`` edges
    carry (in ``source_refs``, in the record entries' ``r`` and in the R facts' ``r``: ``missing_refs_query``); the refs
    of ``forced`` too (the settle visits the links that cite a ref of this list).
    ``feeds_without_nodes``: the report feeds with no report node; their refs keep their write level.
    ``forced`` (2026-12-19, S2c, owner decision): the refs of the item edges that hold an entry not of the entry form
    (``link_records.has_entry_form``; ``missing_refs_query``); they read at ``MALFORMED_REF_LEVEL`` on every link of
    every kind that cites them.
    ``found`` (2026-12-19, S2c): the refs the read found without a report node (``missing`` before the refs of
    ``forced`` joined it; None when not known), so ``unforced_param`` can tell a forced ref without a node from one
    whose node is white."""

    levels: Dict[str, str]
    missing: Dict[str, List[str]]
    feeds_without_nodes: Tuple[str, ...]
    forced: Tuple[str, ...] = ()
    found: Optional[Tuple[str, ...]] = None

    def as_param(self) -> Dict[str, str]:
        """The ``$link_levels`` parameter: ``levels``, ``"amber"`` for every missing ref without a node (0.5.3) and
        ``MALFORMED_REF_LEVEL`` for every ref of ``forced``, whatever its node's level. A ref not in it is white."""
        out = dict(self.levels)
        for refs in self.missing.values():
            for ref in refs:
                out.setdefault(ref, UNKNOWN_TLP_GATES_AS)
        for ref in self.forced:
            out[ref] = MALFORMED_REF_LEVEL
        return out

    def unforced_param(self) -> Dict[str, str]:
        """The ``$link_unforced`` parameter (2026-12-19, S2c): for every ref of ``forced``, the level ``as_param``
        would give it if no entry were corrupt: its report node's level, amber for a ref the read found without a
        node (``found``), else ``""`` (white, or, for a feed without report nodes, the carrying record's level). A
        record's level is raised to a ref it carries only when no other report ref it carries explains it (0.5.3,
        O-C10, ``link_kinds._raised``); that test reads the other refs through this map, so a ref forced red by a
        corrupt entry on some other edge never explains a record's level away and so never opens a link."""
        found = set(self.found or ())
        return {ref: self.levels.get(ref) or (UNKNOWN_TLP_GATES_AS if ref in found else "") for ref in self.forced}


EMPTY_LINK_LEVELS = LinkLevels({}, {}, ())

Run = Callable[[str, Dict[str, Any]], Sequence[Mapping[str, Any]]]


def load_link_levels(run: Run) -> LinkLevels:
    """Read the levels map: the report nodes above white, and, for each report feed that has report nodes, the refs
    without a node. *run* executes one statement with its parameters and returns its records (``Neo4jClient.run``).
    Raises what *run* raises: the caller decides what a failed read means."""
    counts = {str(r.get("feed")): int(r.get("nodes") or 0) for r in run(FEEDS_WITH_NODES_QUERY, {})}
    with_nodes = [feed for feed in REPORT_FEEDS if counts.get(feed, 0) > 0]
    missing: Dict[str, List[str]] = {}
    forced_all: set = set()
    found: set = set()
    for feed in with_nodes:
        refs: List[str] = []
        # 2026-12-19 (S2c, follow-up b): the entries of the entry form only; a failed read is raised (fail closed).
        records = list(run(MISSING_REFS_QUERIES[feed], dict(ENTRY_PARAMS)))
        skipped = sum(int(r.get("malformed") or 0) for r in records)
        forced = sorted({str(x) for r in records for x in (r.get("forced") or []) if x})
        refs.extend(forced)
        forced_all.update(forced)
        if skipped:
            note_malformed_entries("levels map", skipped, feed=feed, refs=len(forced))
        for record in records:
            found.update(str(x) for x in (record.get("refs") or []) if x)
            refs.extend(str(x) for x in (record.get("refs") or []) if x)
        missing[feed] = sorted(set(refs))
    levels: Dict[str, str] = {}
    for record in run(LEVELS_QUERY, {}):
        ref = record.get("record_ref")
        if isinstance(ref, str) and ref:
            levels[ref] = level_of(record.get("tlp"))
    bare = tuple(feed for feed in REPORT_FEEDS if feed not in with_nodes)
    return LinkLevels(levels, missing, bare, tuple(sorted(forced_all)), tuple(sorted(found)))


# --------------------------------------------------------------------------- #
# Acceptance checks 17z1, 17z2, 18a and 18b (build spec L1-10)
# --------------------------------------------------------------------------- #
# One scan over every EdgeGuard link but the skipped types (``$skip_types``: a node's ``SOURCED_FROM`` edge and a
# report's own links), limited to the links that carry a restricted list, ``claim_tlps``, a curated source or a ref of
# a record that is not open. It projects types, counts and link ids (``src_uuid -> trg_uuid``), never a property
# value of a node or a link. ``check_link_levels_params`` gives its parameters from the levels map.


def _cy_as_list(expr: str) -> str:
    """*expr* as a list (null as [], a scalar as a one-element list), with Cypher's own ``valueType``."""
    return f'CASE WHEN {expr} IS NULL THEN [] WHEN valueType({expr}) STARTS WITH "LIST" THEN {expr} ELSE [{expr}] END'


def cited_refs(rel_var: str) -> str:
    """Cypher list (2026-12-19, S2c, build spec S2-11, as L3 drafted it): every key the link *rel_var* cites, its
    ``source_refs`` and the keys of its ``restricted_refs`` entries. A record that is not open is cited in
    ``restricted_refs`` only, so a reader that asks which records a link rests on (checks 10a6 and 13b) reads both
    lists. Double quotes only."""
    entries = _cy_as_list(rel_var + ".restricted_refs")
    return f"({_cy_as_list(rel_var + '.source_refs')} + [_cr_e IN {entries} | {_cy_entry_key('_cr_e')}])"


def _cy_parsed(var: str) -> str:
    """Cypher map of a ``"<level>|<key>"`` entry: ``ok`` (a string with a level and a key around its first ``|``),
    ``l`` (the level, lower case) and ``k`` (the key)."""
    text = f"toString({var})"
    level = f'split({text}, "{ENTRY_SEPARATOR}")[0]'
    key = f"substring({text}, size({level}) + 1)"
    return (
        f'{{ok: {var} IS NOT NULL AND {text} CONTAINS "{ENTRY_SEPARATOR}" AND size(trim({level})) > 0 '
        f"AND size({key}) > 0, l: toLower(trim({level})), k: {key}}}"
    )


_IS_R = "any(_ck_p IN $report_prefixes WHERE {x} STARTS WITH _ck_p)"
_FEED = 'split({x}, ":")[0]'

CHECK_LINK_LEVELS_QUERY = (
    "MATCH ()-[r]->() WHERE r.edgeguard_managed = true AND NOT type(r) IN $skip_types "
    "AND (r.restricted_refs IS NOT NULL OR r.restricted_event_ids IS NOT NULL OR r.claim_tlps IS NOT NULL "
    f"OR (size($restricted_keys) > 0 AND any(x IN {_cy_as_list('r.source_refs')} WHERE x IN $restricted_keys)) "
    f"OR any(s IN {_cy_as_list('r.sources')} WHERE s IN $curated)) "
    f"WITH r, {_cy_as_list('r.source_refs')} AS refs, {_cy_as_list('r.restricted_refs')} AS entries, "
    f"{_cy_as_list('r.claim_tlps')} AS claims, {_cy_as_list('r.sources')} AS sources, "
    f"{_cy_as_list('r.restricted_event_ids')} AS revents "
    f"WITH r, refs, entries, claims, sources, revents, [e IN entries | {_cy_parsed('e')}] AS pe, "
    f"[c IN claims | {_cy_parsed('c')}] AS pc "
    "WITH r, refs, entries, claims, sources, revents, pe, pc, [e IN pe | e.k] AS ekeys, [c IN pc | c.k] AS ckeys, "
    "[c IN pc WHERE c.ok AND NOT c.l IN $public | c.k] AS closed_claims, "
    "[c IN pc WHERE c.ok AND c.l IN $public | c.k] AS open_claims, "
    "(r.tlp IS NULL OR toLower(toString(r.tlp)) IN $public) AS open_link "
    "WITH r, refs, entries, claims, sources, revents, pe, pc, ekeys, ckeys, closed_claims, open_claims, open_link, "
    f"[x IN refs WHERE {_IS_R.format(x='x')}] + [k IN ekeys WHERE {_IS_R.format(x='k')}] AS cited_r, "
    "[x IN refs WHERE x IN $restricted_keys OR x IN closed_claims] AS named, [x IN refs WHERE x IN ekeys] AS both "
    # 17z1: an open feed or campaign link that carries restricted_refs or cites a record that is not open
    "WITH r, refs, entries, claims, sources, revents, pe, pc, ekeys, ckeys, closed_claims, open_claims, named, both, "
    "type(r) IN $link_types AND open_link AND (r.restricted_refs IS NOT NULL OR any(x IN refs WHERE x IN "
    "$restricted_keys)) AS z1, "
    # (a campaign link carries no attribute_tlp or claim_tlps: its sources are those of the open evidence it rests on)
    "(size(sources) = 0 OR (NOT type(r) IN $campaign_types AND all(x IN cited_r WHERE x IN $restricted_keys) "
    "AND r.attribute_tlp IS NULL AND size(open_claims) = 0)) AS no_open, "
    # 18a: the restricted lists and claim_tlps are well formed (an R entry at least at its map level, 2026-12-19)
    "size([e IN pe WHERE NOT e.ok OR NOT e.l IN $restricted_levels]) AS bad_entries, "
    f"size([e IN pe WHERE e.ok AND {_IS_R.format(x='e.k')} AND {_FEED.format(x='e.k')} IN $settle_feeds "
    'AND $rank[e.l] < $rank[coalesce($link_levels[e.k], "white")]]) AS level_mismatch, '
    "size(ekeys) - size(apoc.coll.toSet(ekeys)) AS duplicate_keys, "
    "((r.restricted_refs IS NOT NULL AND size(entries) = 0) OR (r.restricted_event_ids IS NOT NULL "
    "AND size(revents) = 0) OR (r.claim_tlps IS NOT NULL AND size(claims) = 0)) AS empty_list, "
    "(r.restricted_event_ids IS NOT NULL AND r.restricted_refs IS NULL) AS events_alone, "
    "size(revents) > $max_events AS too_many_events, "
    "size([c IN pc WHERE NOT c.ok OR NOT c.l IN $known_levels]) AS bad_claims, "
    "size(ckeys) - size(apoc.coll.toSet(ckeys)) AS duplicate_claims, "
    # 18b: the curated claims of a feed link (a campaign link carries its evidence's curated sources, not claims)
    f'size([x IN refs WHERE {_FEED.format(x="x")} IN $curated AND x CONTAINS ":" AND NOT x IN ckeys]) + '
    f"size([k IN ekeys WHERE {_FEED.format(x='k')} IN $curated AND NOT k IN ckeys]) AS unclaimed, "
    'size([c IN pc WHERE c.ok AND ((c.l IN $public AND NOT (c.k IN refs OR (NOT c.k CONTAINS ":" '
    "AND c.k IN sources))) OR (NOT c.l IN $public AND NOT c.k IN ekeys))]) AS misplaced_claims, "
    f"size([s IN $curated WHERE (s IN sources) <> any(k IN open_claims WHERE {_FEED.format(x='k')} = s)]) "
    "AS curated_sources_disagree, "
    "(NOT type(r) IN $campaign_types AND (any(s IN sources WHERE s IN $curated) OR any(k IN ekeys WHERE "
    f"{_FEED.format(x='k')} IN $curated) OR r.claim_tlps IS NOT NULL)) AS b, "
    'coalesce(r.src_uuid + " -> " + r.trg_uuid, elementId(r)) AS ex '
    "WITH r, ex, z1, z1 AND no_open AS z1_defect, named, both, "
    "(size(entries) > 0 OR size(closed_claims) > 0 OR size(named) > 0) AS z2, "
    "size(named) + size(both) > 0 AS z2_defect, "
    "(r.restricted_refs IS NOT NULL OR r.restricted_event_ids IS NOT NULL OR r.claim_tlps IS NOT NULL) AS a, "
    "bad_entries, level_mismatch, duplicate_keys, empty_list, events_alone, too_many_events, bad_claims, "
    "duplicate_claims, b, unclaimed, misplaced_claims, curated_sources_disagree, "
    "bad_entries + level_mismatch + size(both) + duplicate_keys + bad_claims + duplicate_claims > 0 OR empty_list "
    "OR events_alone OR too_many_events AS a_defect, "
    "unclaimed + misplaced_claims + duplicate_claims + curated_sources_disagree > 0 AS b_defect "
    "RETURN type(r) AS type, count(*) AS scanned, "
    "sum(CASE WHEN z1 THEN 1 ELSE 0 END) AS z1_judged, sum(CASE WHEN z1_defect THEN 1 ELSE 0 END) AS z1_defects, "
    "collect(CASE WHEN z1_defect THEN ex END)[..5] AS z1_examples, "
    "sum(CASE WHEN z2 THEN 1 ELSE 0 END) AS z2_judged, sum(CASE WHEN z2_defect THEN 1 ELSE 0 END) AS z2_defects, "
    "sum(size(named)) AS z2_restricted_refs_named, sum(size(both)) AS z2_refs_in_both_lists, "
    "collect(CASE WHEN z2_defect THEN ex END)[..5] AS z2_examples, "
    "sum(CASE WHEN a THEN 1 ELSE 0 END) AS a_judged, sum(CASE WHEN a_defect THEN 1 ELSE 0 END) AS a_defects, "
    "sum(bad_entries) AS a_bad_entries, sum(level_mismatch) AS a_level_mismatch, "
    "sum(duplicate_keys) AS a_duplicate_keys, sum(CASE WHEN empty_list THEN 1 ELSE 0 END) AS a_empty_lists, "
    "sum(CASE WHEN events_alone THEN 1 ELSE 0 END) AS a_events_without_refs, "
    "sum(CASE WHEN too_many_events THEN 1 ELSE 0 END) AS a_too_many_events, sum(bad_claims) AS a_bad_claims, "
    "sum(duplicate_claims) AS a_duplicate_claims, collect(CASE WHEN a_defect THEN ex END)[..5] AS a_examples, "
    "sum(CASE WHEN b THEN 1 ELSE 0 END) AS b_judged, sum(CASE WHEN b AND b_defect THEN 1 ELSE 0 END) AS b_defects, "
    "sum(CASE WHEN b THEN unclaimed ELSE 0 END) AS b_unclaimed, "
    "sum(CASE WHEN b THEN misplaced_claims ELSE 0 END) AS b_misplaced_claims, "
    "sum(CASE WHEN b THEN curated_sources_disagree ELSE 0 END) AS b_curated_sources_disagree, "
    "collect(CASE WHEN b AND b_defect THEN ex END)[..5] AS b_examples "
    "ORDER BY type"
)

# Check 12's breakdown: the restricted entries per link type, feed and level (counts only).
CHECK_RESTRICTED_BREAKDOWN_QUERY = (
    'MATCH ()-[r]->() WHERE r.restricted_refs IS NOT NULL AND type(r) <> "SOURCED_FROM" '
    f"UNWIND {_cy_as_list('r.restricted_refs')} AS e "
    f"WITH type(r) AS type, {_cy_parsed('e')} AS p "
    f"RETURN type, {_FEED.format(x='p.k')} AS feed, p.l AS level, count(*) AS c ORDER BY type, feed, level"
)


def _cy_entry_key(var: str) -> str:
    """Cypher: the key of the ``"<level>|<key>"`` entry *var* (everything after its first ``|``)."""
    return f'substring(toString({var}), size(split(toString({var}), "{ENTRY_SEPARATOR}")[0]) + 1)'


# --------------------------------------------------------------------------- #
# The OTX technique links (build spec L2): checks 19a, 19b and 18c
# --------------------------------------------------------------------------- #
# The link compiler links (n, t) when one ``alienvault_otx`` report states the pair through its EdgeGuard report links
# (``stated_pair_match``), and a link no input states any more goes. The checks compare the links with the report links,
# beside check 18e (which compiles again and compares). They project counts, levels and ids (``<node uuid> ->
# <technique id>``) only.

# The report link types from a report to the start node of those kinds, and the link types of those kinds.
_OTX_NODE_REPORT_TYPES = "|".join(sorted({STATING_JOIN[kind][0] for kind in OTX_TECHNIQUE_KINDS.values()}))


def otx_part(rel_var: str) -> str:
    """Cypher predicate (build spec L2-5): whether the link carries an OTX part: ``alienvault_otx`` in ``sources``, an
    ``alienvault_otx:`` ref, or an ``alienvault_otx:`` key in ``restricted_refs``. An entry keyed by the feed alone
    (``<level>|alienvault_otx``, an OTX row without a ref that is not open) is no OTX part: no report states it."""
    r = rel_var
    return (
        f'("{OTX_FEED}" IN {_cy_as_list(r + ".sources")} '
        f'OR any(_op_x IN {_cy_as_list(r + ".source_refs")} WHERE toString(_op_x) STARTS WITH "{OTX_REF_PREFIX}") '
        f"OR any(_op_e IN {_cy_as_list(r + '.restricted_refs')} WHERE {_cy_entry_key('_op_e')} STARTS WITH "
        f'"{OTX_REF_PREFIX}"))'
    )


def _otx_stated_refs(kind: Kind, src: str, trg: str, var: str, ref_prefix: Optional[str] = OTX_REF_PREFIX) -> str:
    """Cypher list: the distinct refs of the reports that state (*src*, *trg*) of *kind* (OTX reports by default)."""
    pattern = stated_pair_match(
        kind, src, trg, report=f"{var}_rp", start_link=f"{var}_a", end_link=f"{var}_b", ref_prefix=ref_prefix
    )
    return f"apoc.coll.toSet([{pattern} | {var}_rp.record_ref])"


def _otx_stated_pairs(kind: Kind, src: str, var: str) -> str:
    """Cypher list: ``[technique element id, report ref]`` for every pair the OTX reports state from *src*, read once
    per node (one expansion from the node; a per-link pattern reads the same reports once per link)."""
    pattern = stated_pair_match(
        kind,
        src,
        f"{var}_t:Technique",
        report=f"{var}_rp",
        start_link=f"{var}_a",
        end_link=f"{var}_b",
        ref_prefix=OTX_REF_PREFIX,
    )
    return f"[{pattern} | [elementId({var}_t), {var}_rp.record_ref]]"


_REF_LEVEL = 'coalesce($link_levels[{x}], "white")'


def _closed_at_least(entry_var: str, ref: str) -> str:
    """Cypher boolean: the ``restricted_refs`` entry *entry_var* holds *ref* at its level in the levels map or at a
    stricter one (a record that carries the ref raises it, O-C10)."""
    entry_rank = f'$rank[toLower(trim(split(toString({entry_var}), "{ENTRY_SEPARATOR}")[0]))]'
    return (
        f"({_cy_entry_key(entry_var)} = {ref} "
        f'AND coalesce({entry_rank}, 0) >= coalesce($rank[{_REF_LEVEL.format(x=ref)}], $rank["{UNKNOWN_TLP_GATES_AS}"]))'
    )


def _fact_statements(node: str, kind: Kind, var: str) -> str:
    """Cypher list of ``{k: <technique id>, r: <refs, or the feed when it has none>}``: the technique links of *kind*
    the facts on *node*'s item edges state (a tag of the node's own attribute, a curated claim)."""
    entries = cypher_entries_of_form(f"{var}_l", f"{var}_x", LINK_FACTS)
    return (
        f"reduce({var}_a = [], {var}_l IN [({node})-[{var}_s:SOURCED_FROM]->(:Source) "
        f"WHERE {var}_s.link_facts IS NOT NULL | {var}_s.link_facts] | {var}_a + "
        f"reduce({var}_b = [], {var}_t IN {entries} | {var}_b + [{var}_f IN [apoc.convert.fromJsonMap({var}_t)] "
        f'WHERE {var}_f.t = "{kind[0]}" AND {var}_f.to = "{kind[2]}" | '
        f"{{k: {var}_f.k, r: CASE WHEN size({var}_f.r) = 0 THEN [{var}_f.f] ELSE {var}_f.r END}}]))"
    )


def otx_technique_complete_query(label: str) -> str:
    """Check 19a ``otx_technique_links_complete`` (reports -> links) for the start label *label*: per stated pair
    (n, t), whether the link exists (``pairs_without_link``) and names every stating record in its list
    (``links_missing_a_stating_record``: a record that is in ``restricted_refs`` neither at its level nor at a stricter
    one, and, when it is open, not in ``source_refs`` either). A pair without an EdgeGuard link that a partner's link of
    the kind joins (no ``edgeguard_managed``) is left to the partner: it counts as
    ``pairs_with_partner_link``, not as a pair without its link. Also the number of OTX report nodes
    (``report_nodes``). ``examples`` names pairs of both defects; ``unlinked_examples`` names pairs without their link
    only, which stay right under any levels map. The baseline post-check's INV-4 clause reads ``pairs_without_link``
    and ``unlinked_examples`` of the same statement, with an empty levels map."""
    kind = OTX_TECHNIQUE_KINDS[label]
    pairs = stated_pair_match(
        kind, f"n:{label}", "t", report="rp", start_link="_ca", end_link="_cb", ref_prefix=OTX_REF_PREFIX
    )
    lvl = _REF_LEVEL.format(x="x")
    partner = f"EXISTS {{ MATCH (n)-[_cp:{kind[0]}]->(t) WHERE coalesce(_cp.edgeguard_managed, false) <> true }}"
    return (
        f"CALL () {{ MATCH (rp:{STATING_REPORT_LABEL}) WHERE rp.record_ref STARTS WITH "
        f'"{OTX_REF_PREFIX}" RETURN count(rp) AS report_nodes }} '
        f"CALL () {{ MATCH {pairs} AND t:Technique "
        "WITH n, t, collect(DISTINCT rp.record_ref) AS stating "
        f"WITH n, t, stating, head([(n)-[_cr:{kind[0]}]->(t) WHERE _cr.edgeguard_managed = true | _cr]) AS r "
        f"WITH n, t, stating, r, CASE WHEN r IS NULL THEN {partner} ELSE false END AS partner "
        "WITH n, t, partner, r IS NULL AND NOT partner AS no_link, CASE WHEN r IS NULL THEN false "
        f"ELSE any(x IN stating WHERE NOT ({lvl} IN $public AND x IN {_cy_as_list('r.source_refs')}) "
        f"AND none(e IN {_cy_as_list('r.restricted_refs')} WHERE {_closed_at_least('e', 'x')})) END AS missing "
        "RETURN count(*) AS pairs, sum(CASE WHEN no_link THEN 1 ELSE 0 END) AS pairs_without_link, "
        "sum(CASE WHEN partner THEN 1 ELSE 0 END) AS pairs_with_partner_link, "
        "sum(CASE WHEN missing THEN 1 ELSE 0 END) AS links_missing_a_stating_record, "
        'collect(CASE WHEN no_link OR missing THEN coalesce(n.uuid, "?") + " -> " + coalesce(t.mitre_id, "?") END)'
        "[..5] AS examples, "
        'collect(CASE WHEN no_link THEN coalesce(n.uuid, "?") + " -> " + coalesce(t.mitre_id, "?") END)'
        "[..5] AS unlinked_examples } "
        "RETURN report_nodes, pairs, pairs_without_link, pairs_with_partner_link, links_missing_a_stating_record, "
        "examples, unlinked_examples"
    )


def otx_technique_supported_query(label: str) -> str:
    """Check 19b ``otx_technique_links_supported`` (links -> reports) for the start label *label*: every EdgeGuard
    link of the kind with an OTX part or labelled ``otx_pulse`` (``judged``). What states a pair: the OTX reports
    (``_otx_stated_pairs``) and the facts of the node's own attributes (``_fact_statements``). A link fails when nothing
    states the pair (``unsupported``), when it cites an ``alienvault_otx:`` ref that does not state it or is not open,
    or holds a restricted ``alienvault_otx:`` entry of a ref that does not state it or at a level more open than the
    ref's (``cites_a_non_stating_record``), or when ``alienvault_otx`` is in ``sources`` without an open ref of it or
    the other way round (``sources_disagree``; not judged when a fact without a ref states the pair). 2026-12-23: every
    link is judged (a node with a deleted or pending report was held apart before the link compiler wrote the links)."""
    kind = OTX_TECHNIQUE_KINDS[label]
    lvl = _REF_LEVEL.format(x="x")
    defect_ex = 'coalesce(n.uuid, "?") + " -> " + coalesce(t.mitre_id, "?")'
    return (
        f"MATCH (n:{label})-[r:{kind[0]}]->(t:Technique) WHERE r.edgeguard_managed = true "
        f'AND ({otx_part("r")} OR r.match_type = "otx_pulse") '
        "WITH n, collect([r, t]) AS links "
        f"WITH n, links, {_otx_stated_pairs(kind, 'n', '_sb')} AS pairs, {_fact_statements('n', kind, '_sf')} AS facts "
        "UNWIND links AS l WITH n, pairs, facts, l[0] AS r, l[1] AS t "
        "WITH n, r, t, [p IN pairs WHERE p[0] = elementId(t) | p[1]] "
        "+ reduce(a = [], f IN facts | a + CASE WHEN f.k = t.mitre_id THEN f.r ELSE [] END) AS stating "
        f'WITH n, r, t, [x IN stating WHERE x = "{OTX_FEED}" OR x STARTS WITH "{OTX_REF_PREFIX}"] AS stating, '
        f'[x IN {_cy_as_list("r.source_refs")} WHERE toString(x) STARTS WITH "{OTX_REF_PREFIX}"] AS open_cited, '
        f"[e IN {_cy_as_list('r.restricted_refs')} WHERE {_cy_entry_key('e')} STARTS WITH "
        f'"{OTX_REF_PREFIX}"] AS closed_cited '
        "WITH n, t, size(stating) = 0 AS unsupported, "
        f"(any(x IN open_cited WHERE NOT (x IN stating AND {lvl} IN $public)) "
        f"OR any(e IN closed_cited WHERE none(x IN stating WHERE {_closed_at_least('e', 'x')}))) AS cites, "
        f'(NOT "{OTX_FEED}" IN stating AND ("{OTX_FEED}" IN {_cy_as_list("r.sources")}) <> (size(open_cited) > 0)) '
        "AS disagree "
        f"WITH unsupported, cites, disagree, unsupported OR cites OR disagree AS defect, {defect_ex} AS ex "
        "RETURN count(*) AS judged, "
        "sum(CASE WHEN defect THEN 1 ELSE 0 END) AS defects, "
        "sum(CASE WHEN unsupported THEN 1 ELSE 0 END) AS unsupported, "
        "sum(CASE WHEN cites THEN 1 ELSE 0 END) AS cites_a_non_stating_record, "
        "sum(CASE WHEN disagree THEN 1 ELSE 0 END) AS sources_disagree, "
        "collect(CASE WHEN defect THEN ex END)[..5] AS examples"
    )


# --------------------------------------------------------------------------- #
# The OTX node lists (build spec L4): step 1c
# --------------------------------------------------------------------------- #
# A Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` come from the report links (2026-11-30): the
# open ``alienvault_otx`` reports with an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR`` to the node, open by the
# levels map as every other build step reads a report's level (``$link_levels``: a ref not in it is white). A report
# that is not open adds nothing: a node never names a restricted pulse or the techniques it states; that association
# stays in the report layer. ``build_relationships`` step 1c writes the lists of every node it judges. The recompute
# reads only the reports that exist and link the node, so a pulse without a report, or one that no longer names the node,
# leaves the lists (it fails closed). While the ``alienvault_otx`` feed has
# no report node (``OTX_NODE_LISTS_JUDGED``, build spec 0.1 and O-7: its refs keep their write level, a missing report
# node means no deleted record), step 1c writes no list and check 19c judges none: every node keeps the lists it has
# and is counted as ``kept`` (fix review, 2026-11-30). Ids only, double quotes only.

# The labels whose nodes carry the lists (one statement each), and the most ids a node list holds (the cap the sync
# used when it wrote these lists).
OTX_NODE_LIST_LABELS: Tuple[str, ...] = ("ThreatActor", "Malware")
OTX_NODE_LIST_MAX = 512
# Cypher: whether step 1c judges and writes the node lists at all: the ``alienvault_otx`` feed has a report node (the
# rule of ``FEEDS_WITH_NODES_QUERY``). Without one the recompute would read no report and set every list to none, while
# the feed's refs keep their write level (build spec 0.1, O-7, M5.1).
OTX_NODE_LISTS_JUDGED = f"EXISTS {{ MATCH (:{REPORT_LABELS[OTX_FEED]}) }}"
# A technique id (``T`` and four digits, optionally ``.`` and three), the form ``report_links`` links: a tactic id
# (``TA`` and four digits) and an invalid value never reach a node list (the report node keeps them, in
# ``cited_tactic_ids`` and ``invalid_attack_ids``).
TECHNIQUE_ID_PATTERN = "T[0-9]{4}([.][0-9]{3})?"
_OPEN_LEVELS = _cy_list(sorted(PUBLIC_TLP))


def node_open(node_var: str) -> str:
    """Cypher predicate: whether the node *node_var* may be served by its level (2026-12-24, S5, build spec NV-5): its
    ``tlp``, the open-view level the node compile writes (``node_view``), is white, clear or green. A node without one
    reads at ``EDGEGUARD_DEFAULT_TLP`` (a partner's node), and an unknown level is not open. A sector is a word of
    EdgeGuard's vocabulary and a source its registry entry, and neither has a level; a campaign has none when every link it rests on is white or clear
    (``campaign_evidence.open_tlp``)."""
    from config import EDGEGUARD_DEFAULT_TLP  # read when the statement is built

    default = level_of(EDGEGUARD_DEFAULT_TLP)
    no_level = f"{node_var}:Sector OR {node_var}:Source OR ({node_var}:Campaign AND {node_var}.tlp IS NULL)"
    return f'({no_level} OR coalesce(toLower(trim(toString({node_var}.tlp))), "{default}") IN {_OPEN_LEVELS})'


def node_open_to_all(node_var: str) -> str:
    """``node_open``, for a read that lists nodes of other systems too (``node_served`` without its ownership half): not one
    whose ``edgeguard_enriched`` is false (2026-12-27). EdgeGuard wrote on that node and has no open record of it, so a
    value of a restricted or a deleted record may be on it (``node_view.unjudged_item``)."""
    return f"({node_open(node_var)} AND coalesce({node_var}.edgeguard_enriched, true) = true)"


def node_served(node_var: str) -> str:
    """Cypher predicate: whether the surfaces serve the node *node_var* (S5, build spec S5-10): EdgeGuard created or
    enriched it, and it is open (``node_open``). The one node gate of the REST, GraphQL, STIX and alert reads, on both
    ends of every link they serve."""
    return f"({node_servable(node_var)} AND {node_open(node_var)})"


def node_servable(node_var: str) -> str:
    """Cypher predicate (2026-12-27): EdgeGuard created the node *node_var*, or another system did and EdgeGuard may serve
    it (``edgeguard_enriched``). One of another system's without it can still hold a value a restricted or removed
    record gave, so nothing of it is copied elsewhere either."""
    return f"({node_var}.edgeguard_managed = true OR {node_var}.edgeguard_enriched = true)"


def otx_node_open_reports(node_var: str, var: str = "_nl", types: str = _OTX_NODE_REPORT_TYPES) -> str:
    """Cypher list: the open ``alienvault_otx`` ``ThreatReport`` nodes with an EdgeGuard ``REPORTS_MALWARE`` or
    ``REPORTS_ACTOR`` (*types*; the node compile reads ``REPORTS_INDICATOR``) to the node *node_var*. Open: white,
    clear or green by the levels map (``$link_levels``; a ref not in it is white). Reads ``$link_levels``."""
    level = _REF_LEVEL.format(x=f"{var}_rp.record_ref")
    return (
        f"apoc.coll.toSet([({node_var})<-[{var}_l:{types}]-({var}_rp:{STATING_REPORT_LABEL}) "
        f'WHERE {var}_l.edgeguard_managed = true AND toString({var}_rp.record_ref) STARTS WITH "{OTX_REF_PREFIX}" '
        f"AND {level} IN {_OPEN_LEVELS} | {var}_rp])"
    )


def _capped_sorted_or_null(values: str, var: str) -> str:
    """Cypher: the sorted distinct strings of the list *values* (evaluated once), at most ``OTX_NODE_LIST_MAX``; null
    when empty."""
    return (
        f"head([{var} IN [apoc.coll.sort(apoc.coll.toSet([{var}_v IN {values} | toString({var}_v)]))] "
        f"| CASE WHEN size({var}) = 0 THEN null ELSE {var}[0..{OTX_NODE_LIST_MAX}] END])"
    )


def otx_node_pulse_ids(reports: str, var: str = "_np") -> str:
    """Cypher: a node's ``pulse_ids`` from the reports of *reports* (``otx_node_open_reports``): the sorted distinct
    pulse ids (the record ref without ``alienvault_otx:``), at most ``OTX_NODE_LIST_MAX``; null when there is none."""
    ids = f'[{var}_r IN {reports} | substring({var}_r.record_ref, size("{OTX_REF_PREFIX}"))]'
    return _capped_sorted_or_null(ids, f"{var}_x")


def otx_node_report_techniques(reports: str, var: str = "_nr") -> str:
    """Cypher list, one map per report of *reports* (``otx_node_open_reports``): ``links``, its EdgeGuard
    ``REPORTS_TECHNIQUE`` links as ``{id: <technique id>, cited: <cited_ids>}``, and ``ids``, its ``technique_ids``.
    Each report's links are read once (``otx_node_reported_techniques`` reads the maps)."""
    r = f"{var}_r"
    return (
        f"[{r} IN {reports} | {{links: [({r})-[{var}_l:REPORTS_TECHNIQUE]->({var}_t:Technique) "
        f"WHERE {var}_l.edgeguard_managed = true | {{id: toString({var}_t.mitre_id), "
        f"cited: {_cy_as_list(var + '_l.cited_ids')}}}], ids: {_cy_as_list(r + '.technique_ids')}}}]"
    )


def otx_node_reported_techniques(per_report: str, var: str = "_nt") -> str:
    """Cypher: a node's ``reported_techniques`` from *per_report* (``otx_node_report_techniques``): the sorted distinct
    ids its reports state. Per EdgeGuard ``REPORTS_TECHNIQUE``, ``coalesce(cited_ids, [<technique id>])`` (the stated
    spelling: a revoked id the report link translated keeps its own id); plus each report's ``technique_ids`` that no
    such link reaches (an id no ``Technique`` node stands for). Only technique ids (``TECHNIQUE_ID_PATTERN``); at most
    ``OTX_NODE_LIST_MAX``; null when there is none."""
    p, x = f"{var}_p", f"{var}_x"
    stated = (
        f"reduce({var}_a = [], {p} IN {per_report} | {var}_a + "
        f"reduce({var}_b = [], {x} IN {p}.links | {var}_b + CASE WHEN size({x}.cited) = 0 THEN [{x}.id] "
        f"ELSE [{var}_c IN {x}.cited | toString({var}_c)] END) + "
        f"[{var}_i IN {p}.ids WHERE NOT toString({var}_i) IN [{var}_k IN {p}.links | {var}_k.id] | toString({var}_i)])"
    )
    return _capped_sorted_or_null(f'[{var}_y IN {stated} WHERE {var}_y =~ "{TECHNIQUE_ID_PATTERN}"]', f"{var}_s")


def otx_node_list_candidate(node_var: str) -> str:
    """Cypher predicate: whether step 1c judges the node *node_var*: a node the sync wrote (``edgeguard_managed``) or
    enriched (``edgeguard_enriched``, true or false: a partner's node the sync merged into; the sync wrote these lists on
    it until 2026-11-30) with an ``alienvault_otx`` ``SOURCED_FROM`` edge, an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR``
    from an ``alienvault_otx`` report, or a stored ``pulse_ids`` or ``reported_techniques``. Any other node has no list
    and none to take; a partner's node EdgeGuard never wrote is never written."""
    n = node_var
    return (
        f"(({n}.edgeguard_managed = true OR {n}.edgeguard_enriched IS NOT NULL) AND ("
        f'EXISTS {{ MATCH ({n})-[:SOURCED_FROM]->(_lc_s:Source) WHERE _lc_s.source_id = "{OTX_FEED}" }} '
        f"OR EXISTS {{ MATCH ({n})<-[_lc_l:{_OTX_NODE_REPORT_TYPES}]-(_lc_rp:{STATING_REPORT_LABEL}) "
        f'WHERE _lc_l.edgeguard_managed = true AND toString(_lc_rp.record_ref) STARTS WITH "{OTX_REF_PREFIX}" }} '
        f"OR {n}.pulse_ids IS NOT NULL OR {n}.reported_techniques IS NOT NULL))"
    )


def otx_node_list_values(node_var: str, carry: str = "") -> str:
    """Cypher ``WITH`` clauses on the node *node_var* (and *carry*): its recomputed lists ``_nl_pids`` and
    ``_nl_tids`` (step 1c's rule: ``otx_node_open_reports``, ``otx_node_pulse_ids``, ``otx_node_reported_techniques``)
    and ``_nl_same``, whether the stored lists equal them exactly (order included; a list stored as a plain string
    differs). Step 1c writes a node when ``_nl_same`` is false; check 19c reads the same clauses
    (``otx_node_lists_query``). Reads ``$link_levels``."""
    n = node_var
    keep = f"{n}, {carry}" if carry else n
    return (
        f"WITH {keep}, {otx_node_open_reports(n)} AS _nl_reports "
        f"WITH {keep}, _nl_reports, {otx_node_report_techniques('_nl_reports')} AS _nl_per "
        f"WITH {keep}, {otx_node_pulse_ids('_nl_reports')} AS _nl_pids, "
        f"{otx_node_reported_techniques('_nl_per')} AS _nl_tids "
        f"WITH {keep}, _nl_pids, _nl_tids, "
        f"coalesce({n}.pulse_ids = _nl_pids, {n}.pulse_ids IS NULL AND _nl_pids IS NULL) "
        f"AND coalesce({n}.reported_techniques = _nl_tids, {n}.reported_techniques IS NULL AND _nl_tids IS NULL) "
        "AS _nl_same "
    )


def _same_ids(stored: str, recomputed: str, var: str) -> str:
    """Cypher boolean: whether the stored list *stored* names the same ids as *recomputed* (a list from
    ``otx_node_list_values``, sorted and distinct, or null), whatever their order and repeats. Null or ``[]`` names
    none; a plain string is one id."""
    return (
        f"coalesce(apoc.coll.sort(apoc.coll.toSet([{var} IN {_cy_as_list(stored)} | toString({var})])) "
        f"= coalesce({recomputed}, []), false)"
    )


def otx_node_lists_query(label: str) -> str:
    """The node lists of *label* against step 1c's recompute, one row (build spec L4). Step 1c reads it as its count
    (``nodes``, ``kept``, ``stale``) and writes only when ``stale`` is above 0; check 19c ``otx_node_report_lists`` reads
    the same row, so the check and the writer judge the same nodes with the same lists.

    - ``nodes``: the nodes step 1c judges (``otx_node_list_candidate``).
    - ``kept``: nodes whose lists step 1c keeps because the ``alienvault_otx`` feed has no report node
      (``OTX_NODE_LISTS_JUDGED``; all of them or none), ``kept_examples`` up to 5 of their uuids. The counts below
      leave them out.
    - ``stale``: nodes whose stored lists are not exactly the recompute (order included): step 1c writes them.
    - ``pulse_ids_differ``, ``reported_techniques_differ``: nodes whose stored list names other ids than the recompute
      (whatever the order); ``differ`` either of the two (19c's defects), ``examples`` up to 5 of their uuids.

    Counts and uuids only. Reads ``$link_levels``. Double quotes only."""
    p_same = _same_ids("n.pulse_ids", "_nl_pids", "_nl_sp")
    t_same = _same_ids("n.reported_techniques", "_nl_tids", "_nl_st")
    differ = "_nl_judged AND NOT (_nl_set_p AND _nl_set_t)"
    return (
        f"MATCH (n:{label}) WHERE {otx_node_list_candidate('n')} "
        f"WITH n, {OTX_NODE_LISTS_JUDGED} AS _nl_judged "
        + otx_node_list_values("n", "_nl_judged")
        + f"WITH n, _nl_judged, _nl_same, {p_same} AS _nl_set_p, {t_same} AS _nl_set_t "
        "RETURN count(n) AS nodes, "
        "sum(CASE WHEN _nl_judged THEN 0 ELSE 1 END) AS kept, "
        "sum(CASE WHEN _nl_judged AND NOT _nl_same THEN 1 ELSE 0 END) AS stale, "
        "sum(CASE WHEN _nl_judged AND NOT _nl_set_p THEN 1 ELSE 0 END) AS pulse_ids_differ, "
        "sum(CASE WHEN _nl_judged AND NOT _nl_set_t THEN 1 ELSE 0 END) AS reported_techniques_differ, "
        f"sum(CASE WHEN {differ} THEN 1 ELSE 0 END) AS differ, "
        f"collect(CASE WHEN {differ} THEN n.uuid END)[..5] AS examples, "
        "collect(CASE WHEN NOT _nl_judged THEN n.uuid END)[..5] AS kept_examples"
    )


def feed_link_level_rows_query(label: str) -> str:
    """Check 18c ``feed_link_levels_follow_records`` for the technique kind of the start label *label*: one row per EdgeGuard link of the kind that is judged or carries a ``tlp``. Judged: a
    link that cites a report ref of the levels map in either list, or carries ``restricted_refs``, ``claim_tlps`` or
    an ``attribute_tlp`` above white. A row holds the link's lists, its stored ``tlp`` and, for a link whose cited
    report levels include one above white (an open ref at its map level, a restricted one at its entry's level:
    ``r_join_applies``, the derive's condition), the cited refs whose report states the pair (``joined``, the join of
    ``link_tlp_expr``); the expected level is ``expected_level`` in Python. Refs, levels and ids only. (2026-12-11,
    build spec S1-1, O-D27: ``joined`` was read only for a link that cites a ref of the map.)"""
    kind = OTX_TECHNIQUE_KINDS[label]
    refs = _cy_as_list("r.source_refs")
    entries = _cy_as_list("r.restricted_refs")
    keys = f"[_fe IN {entries} | {_cy_entry_key('_fe')}]"
    cited = f"([_fx IN {refs} WHERE {_IS_R.format(x='_fx')}] + [_fk IN {keys} WHERE {_IS_R.format(x='_fk')}])"
    joined = f"[_fj IN {_otx_stated_refs(kind, 'n', 't', '_fs', ref_prefix=None)} WHERE _fj IN {cited}]"
    entry_level = f'toLower(trim(split(toString(_fg), "{ENTRY_SEPARATOR}")[0]))'
    join_applies = (
        f'(any(_fy IN {refs} WHERE {_IS_R.format(x="_fy")} AND NOT coalesce($link_levels[_fy], "white") '
        f"IN {_WHITE_LEVELS}) OR any(_fg IN {entries} WHERE {_IS_R.format(x=_cy_entry_key('_fg'))} "
        f"AND NOT {entry_level} IN {_WHITE_LEVELS}))"
    )
    return (
        f"MATCH (n:{label})-[r:{kind[0]}]->(t:Technique) WHERE r.edgeguard_managed = true "
        f"WITH n, r, t, {cited} AS cited "
        "WITH n, r, t, cited, (any(_fc IN cited WHERE $link_levels[_fc] IS NOT NULL) "
        "OR r.restricted_refs IS NOT NULL OR r.claim_tlps IS NOT NULL "
        f"OR (r.attribute_tlp IS NOT NULL AND NOT toLower(toString(r.attribute_tlp)) IN {_WHITE_LEVELS})) AS judged "
        "WHERE judged OR r.tlp IS NOT NULL "
        "RETURN judged, r.source_refs AS source_refs, r.restricted_refs AS restricted_refs, "
        "r.claim_tlps AS claim_tlps, r.attribute_tlp AS attribute_tlp, r.tlp AS tlp, "
        f"CASE WHEN judged AND {join_applies} THEN {joined} ELSE [] END "
        'AS joined, coalesce(n.uuid, "?") + " -> " + coalesce(t.mitre_id, "?") AS ex'
    )


def otx_technique_check_params(levels: LinkLevels) -> Dict[str, Any]:
    """The parameters of the 19a, 19b and 18c statements: the levels map (``LinkLevels.as_param``), the report ref
    prefixes, the open levels, the ranks of the levels and the entry forms (19b reads the facts)."""
    return {
        "link_levels": levels.as_param(),
        "report_prefixes": list(REPORT_REF_PREFIXES),
        "public": sorted(PUBLIC_TLP),
        "rank": dict(TLP_RANK),
        **ENTRY_PARAMS,
    }


def check_link_levels_params(levels: LinkLevels, skip_types: Sequence[str]) -> Dict[str, Any]:
    """The parameters of ``CHECK_LINK_LEVELS_QUERY``: the levels map (``LinkLevels.as_param``), the refs it holds
    at a level that is not open (the missing refs included, at amber, and the forced refs at red), the report feeds
    that have report nodes, the link types, the curated sources, the levels and their ranks (``$rank``, ``TLP_RANK``:
    18a's level_mismatch, 2026-12-19, S2c, owner decision, fails an R entry more open than its map level only)."""
    param = levels.as_param()
    return {
        "skip_types": list(skip_types),
        "link_levels": param,
        "restricted_keys": sorted(ref for ref, level in param.items() if level not in PUBLIC_TLP),
        "settle_feeds": [feed for feed in REPORT_FEEDS if feed not in levels.feeds_without_nodes],
        "report_prefixes": list(REPORT_REF_PREFIXES),
        "link_types": list(FEED_LINK_TYPES + CAMPAIGN_LINK_TYPES),
        "campaign_types": list(CAMPAIGN_LINK_TYPES),
        "curated": list(CURATED_SOURCES),
        "public": sorted(PUBLIC_TLP),
        "restricted_levels": sorted(level for level in TLP_LEVELS if level not in PUBLIC_TLP),
        "known_levels": sorted(TLP_LEVELS),
        "max_events": MAX_RESTRICTED_EVENT_IDS,
        "rank": dict(TLP_RANK),
    }


# --------------------------------------------------------------------------- #
# Check 18f ``link_inputs_well_formed`` (build spec S1-10, 2026-12-11)
# --------------------------------------------------------------------------- #
# The record inputs of the links (``SOURCED_FROM.record_tlps`` and ``SOURCED_FROM.link_facts``, build spec 0.2) are
# judged entry by entry in Python by ``link_records``' rules, so the check and the writers share one encoder and one
# parser. The statements read the edges that carry either list, one page of nodes at a time (all edges of a node in one
# row, for the rule "one record on one item edge of a node"), and a count to check the pages against. Each edge is
# placed: ``report`` (the edge of a report node: it carries no entry), ``curated`` (an edge to a curated ``Source``:
# facts only) or ``item``. Rows hold node ids, places and the lists; the verdict prints counts and node uuids only.

_REPORT_NODE_TEST = " OR ".join(f"n:{label}" for label in sorted(set(REPORT_LABELS.values())))
_LINK_INPUT_EDGES = "sf.record_tlps IS NOT NULL OR sf.link_facts IS NOT NULL"
LINK_INPUTS_PAGE_SIZE = 5000

LINK_INPUTS_COUNT_QUERY = (
    f"MATCH (n)-[sf:SOURCED_FROM]->(:Source) WHERE {_LINK_INPUT_EDGES} "
    "RETURN count(sf) AS edges, count(DISTINCT n) AS nodes, "
    "sum(CASE WHEN sf.record_tlps IS NOT NULL THEN 1 ELSE 0 END) AS edges_with_record_tlps, "
    "sum(CASE WHEN sf.link_facts IS NOT NULL THEN 1 ELSE 0 END) AS edges_with_link_facts"
)

LINK_INPUTS_PAGE_QUERY = (
    f"MATCH (n)-[sf:SOURCED_FROM]->(:Source) WHERE ({_LINK_INPUT_EDGES}) AND elementId(n) > $after "
    "WITH DISTINCT n, elementId(n) AS node ORDER BY node LIMIT $page "
    f"MATCH (n)-[sf:SOURCED_FROM]->(s:Source) WHERE {_LINK_INPUT_EDGES} "
    f'WITH n, node, collect({{place: CASE WHEN {_REPORT_NODE_TEST} THEN "report" '
    'WHEN s.source_id IN $curated THEN "curated" ELSE "item" END, '
    "record_tlps: sf.record_tlps, link_facts: sf.link_facts}) AS edges "
    'RETURN node, coalesce(n.uuid, "?") AS ex, edges ORDER BY node'
)


def link_inputs_params(after: str = "", page: int = LINK_INPUTS_PAGE_SIZE) -> Dict[str, Any]:
    """The parameters of ``LINK_INPUTS_PAGE_QUERY``: the page after node id *after* (``""`` for the first), its size
    and the curated sources (their ``SOURCED_FROM`` edges are curated claim edges, build spec S1-4.3)."""
    return {"after": after, "page": int(page), "curated": sorted(curated_source_ids())}
