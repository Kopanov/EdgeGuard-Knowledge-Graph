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

Standard library only (``report_records`` and ``source_registry`` import the standard library only), so the
acceptance script imports it without the driver.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from report_records import PUBLIC_TLP, REPORT_LABELS, TLP_LEVELS, TLP_RANK, UNKNOWN_TLP_GATES_AS, tlp_level
from source_registry import CURATED_OTHER_LABEL, curated_source_ids

__all__ = [
    "CAMPAIGN_LINK_TYPES",
    "CURATED_SOURCES",
    "ENTRY_SEPARATOR",
    "FEED_LINK_TYPES",
    "PUBLIC_TLP",
    "REPORT_FEEDS",
    "REPORT_LABELS",
    "REPORT_REF_PREFIXES",
    "STATING_JOIN",
    "TLP_LEVELS",
    "TLP_RANK",
    "UNKNOWN_TLP_GATES_AS",
    "LinkLevels",
    "entry",
    "expected_level",
    "is_open",
    "is_report_ref",
    "least_level",
    "least_of",
    "level_of",
    "load_link_levels",
    "most_restrictive",
    "parse_entry",
    "rank",
    "ref_feed",
    "row_kind",
    "stated_pair_match",
]

# The feeds whose records have report nodes, and the ref prefix of each (``"<feed>:"``).
REPORT_FEEDS: Tuple[str, ...] = tuple(sorted(REPORT_LABELS))
REPORT_REF_PREFIXES: Tuple[str, ...] = tuple(f"{feed}:" for feed in REPORT_FEEDS)

# The names under which the sync records a curated claim in ``r.sources``: the registered curated sources and
# ``CURATED_OTHER_LABEL`` (a claim from a source that is not registered). ``campaign_evidence`` re-exports it.
CURATED_SOURCES: Tuple[str, ...] = tuple(sorted(set(curated_source_ids()) | {CURATED_OTHER_LABEL}))

# The separator of a ``"<level>|<key>"`` entry; an entry is split on its first one.
ENTRY_SEPARATOR = "|"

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

# The levels map: the report refs whose level is not white, with that level (``load_link_levels``).
_TLP_BY_RANK: Dict[int, str] = {1: "white", 2: "green", 3: "amber", 4: "amber+strict", 5: "red"}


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


def expected_level(
    row: Mapping[str, Any], levels: Mapping[str, str], joined: Optional[Sequence[str]] = None
) -> Optional[str]:
    """The ``tlp`` a link must carry by the model (build spec 0.3, 0.4), from its stored lists.

    *row*: the link's ``source_refs``, ``restricted_refs``, ``claim_tlps`` and ``attribute_tlp``. *levels*: the
    levels map (``LinkLevels.as_param``): a report ref not in it is white. *joined*: for a ``STATING_JOIN`` kind,
    the refs among the cited report refs whose report states the link through its report links; None for any other
    kind. The R part is the cited report refs' levels (an open ref at its map level, a restricted one at its entry's
    level); for a ``STATING_JOIN`` kind that cites a ref in the map it is the joined reports' levels, or, when no
    joined report remains, the most restrictive cited level (fail closed, counted as unjoined). ``tlp`` is the least
    of the R part, the restricted entries of other kinds, the claim levels and ``attribute_tlp``."""
    open_r = [ref for ref in row.get("source_refs") or [] if is_report_ref(ref)]
    entries = [p for p in (parse_entry(e) for e in row.get("restricted_refs") or []) if p is not None]
    r_levels = [levels.get(ref, "white") for ref in open_r] + [lvl for lvl, key in entries if is_report_ref(key)]
    cited = open_r + [key for _lvl, key in entries if is_report_ref(key)]
    if joined is not None and any(ref in levels for ref in cited):
        stating = [ref for ref in joined if ref in cited]
        if stating:
            r_levels = [levels.get(ref, "white") for ref in stating]
        else:
            worst = most_restrictive(r_levels)
            r_levels = [worst] if worst is not None else []
    other = [lvl for lvl, key in entries if not is_report_ref(key)]
    claims = [p[0] for p in (parse_entry(e) for e in row.get("claim_tlps") or []) if p is not None]
    attribute = [row["attribute_tlp"]] if row.get("attribute_tlp") else []
    return least_level(r_levels + other + claims + attribute)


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
    limits it to one feed's records (``"alienvault_otx:"``). Double quotes only."""
    if kind not in STATING_JOIN:
        raise ValueError(f"stated_pair_match: no report join for {kind!r}")
    start_type, end_type = STATING_JOIN[kind]
    predicates = [f"{start_link}.edgeguard_managed = true", f"{end_link}.edgeguard_managed = true"]
    if ref_prefix is not None:
        if '"' in ref_prefix or "\\" in ref_prefix:
            raise ValueError("stated_pair_match: ref_prefix holds a quote or backslash")
        predicates.append(f'{report}.record_ref STARTS WITH "{ref_prefix}"')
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


def missing_refs_query(feed: str) -> str:
    """The distinct refs of *feed* on the ``SOURCED_FROM`` edges of the graph's items (report nodes left out) that
    have no report node: what the levels map counts as amber. One statement per feed."""
    if feed not in REPORT_LABELS:
        raise ValueError(f"missing_refs_query: {feed!r} is not a report feed")
    label = REPORT_LABELS[feed]
    return (
        f'MATCH (:Source {{source_id: "{feed}"}})<-[sf:SOURCED_FROM]-(n) '
        "WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory "
        "UNWIND coalesce(sf.source_refs, []) AS ref "
        f'WITH DISTINCT ref WHERE ref STARTS WITH "{feed}:" '
        f"AND NOT EXISTS {{ MATCH (:{label} {{record_ref: ref}}) }} "
        "RETURN collect(ref) AS refs"
    )


MISSING_REFS_QUERIES: Dict[str, str] = {feed: missing_refs_query(feed) for feed in REPORT_FEEDS}

# The report nodes whose level the settler has not yet carried to their links: the stamp ``link_tlp_settled``
# differs from ``tlp``; a node without a stamp counts only when its level is not white.
CHANGED_QUERY = "\nUNION ALL\n".join(
    f"MATCH (n:{label}) WHERE n.record_ref IS NOT NULL AND ("
    f'(n.link_tlp_settled IS NULL AND NOT coalesce(toLower(toString(n.tlp)), "") IN {_WHITE_LEVELS}) '
    'OR (n.link_tlp_settled IS NOT NULL AND n.link_tlp_settled <> coalesce(n.tlp, ""))) '
    "RETURN n.record_ref AS record_ref"
    for label in sorted(set(REPORT_LABELS.values()))
)


class LinkLevels(NamedTuple):
    """The levels map of one run (``load_link_levels``).

    ``levels``: report ref -> level, for every report node whose level is not white (an unknown level as amber).
    ``missing``: per report feed that has report nodes, the refs on ``SOURCED_FROM`` edges without a node.
    ``feeds_without_nodes``: the report feeds with no report node; their refs keep their write level."""

    levels: Dict[str, str]
    missing: Dict[str, List[str]]
    feeds_without_nodes: Tuple[str, ...]

    def as_param(self) -> Dict[str, str]:
        """The ``$link_levels`` parameter: ``levels`` plus ``"amber"`` for every missing ref. A ref not in it is
        white."""
        out = dict(self.levels)
        for refs in self.missing.values():
            for ref in refs:
                out.setdefault(ref, UNKNOWN_TLP_GATES_AS)
        return out


EMPTY_LINK_LEVELS = LinkLevels({}, {}, ())

Run = Callable[[str, Dict[str, Any]], Sequence[Mapping[str, Any]]]


def load_link_levels(run: Run) -> LinkLevels:
    """Read the levels map: the report nodes above white, and, for each report feed that has report nodes, the refs
    without a node. *run* executes one statement with its parameters and returns its records (``Neo4jClient.run``).
    Raises what *run* raises: the caller decides what a failed read means."""
    counts = {str(r.get("feed")): int(r.get("nodes") or 0) for r in run(FEEDS_WITH_NODES_QUERY, {})}
    with_nodes = [feed for feed in REPORT_FEEDS if counts.get(feed, 0) > 0]
    missing: Dict[str, List[str]] = {}
    for feed in with_nodes:
        refs: List[str] = []
        for record in run(MISSING_REFS_QUERIES[feed], {}):
            refs.extend(str(x) for x in (record.get("refs") or []) if x)
        missing[feed] = sorted(set(refs))
    levels: Dict[str, str] = {}
    for record in run(LEVELS_QUERY, {}):
        ref = record.get("record_ref")
        if isinstance(ref, str) and ref:
            levels[ref] = level_of(record.get("tlp"))
    return LinkLevels(levels, missing, tuple(feed for feed in REPORT_FEEDS if feed not in with_nodes))
