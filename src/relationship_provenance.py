"""Relationship provenance: who asserts a link, which record, which MISP event (2026-10).

Every relationship EdgeGuard builds from threat-intelligence sources carries three
accumulating lists:

* ``r.sources`` — the feeds that assert it, as canonical ``source_registry`` ids
  (``mitre_attck``, ``alienvault_otx``, ``threatfox``, ``nvd``, …);
* ``r.source_refs`` — those feeds' own record ids, ``"<feed>:<id>"``
  (``alienvault_otx:<pulse id>``, ``threatfox:<IOC id>``, ``mitre_attck:G0016``);
* ``r.misp_event_ids`` — the MISP events that carried it.

A link to a ``Sector`` names only the feeds that gave that sector (2026-10-16, ``zone_prov_with``):
the node's zones are a union over its sources, and each source's own zones are kept on its
``SOURCED_FROM`` edge; of a feed that records which of its records stated which sector
(``stated_refs``), the link cites only the records that gave its sector.

Each write adds to the lists and never replaces them, so no feed can erase another's
claim, and a link can be traced from Neo4j back to the MISP event and the feed record.
The kind of evidence stays in ``r.match_type``. The MISP→Neo4j sync writes the lists on
the links it creates directly (``Neo4jClient.create_misp_relationships_batch``) and on
each node's per-source ``SOURCED_FROM`` edge. The fragments below let the post-sync
builders (``build_relationships``, ``enrichment_jobs``) copy them onto the links they
derive: from the subject node's ``SOURCED_FROM`` edges, or from the links a derived link
is built on.

2026-11-29 (feed-link levels, ``link_tlp``): the three lists name the open assertions only (white, clear or
green). A record that is not open goes to ``r.restricted_refs`` (``"<level>|<ref>"``) with its events in
``r.restricted_event_ids``; a curated claim's level is kept in ``r.claim_tlps``, the least open level of the other
feeds in ``r.attribute_tlp``, and ``r.tlp`` is the least level of all assertions. A writer splits its assertions
with ``split_with`` and writes ``split_prov_set``, ``attribute_tlp_set``, ``open_view_set`` and ``link_tlp_set``
(section "Feed-link levels" below). ``prov_set`` is the older accumulating form, kept for the build steps until
they take the split.

All fragments use double quotes only: they run inside single-quoted
``apoc.periodic.iterate('outer', 'inner', ...)`` statements.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterable, Optional, Sequence, Tuple, Union

from link_tlp import (
    ASSERTION_KINDS,
    CAMPAIGN_LINK_TYPES,
    COMPILED_KINDS,
    CURATED_SOURCES,
    ENTRY_SEPARATOR,
    MAX_NUMERIC_EVENT_ID_DIGITS,
    PRECEDENCE,
    PUBLIC_TLP,
    REPORT_FEEDS,
    REPORT_REF_PREFIXES,
    STATING_JOIN,
    TLP_LEVELS,
    TLP_RANK,
    UNKNOWN_TLP_GATES_AS,
    Kind,
    stated_pair_match,
)
from sector_evidence import STATED_REF_SEPARATOR

# Cap on ``r.misp_event_ids`` per edge; same value as
# ``build_relationships.CRITICAL_MAX_EVENT_IDS_PER_EDGE`` (pinned by a test).
MAX_EVENT_IDS_PER_EDGE = 200

MITRE_FEEDS = '["mitre_attck"]'
OTX_FEEDS = '["alienvault_otx"]'
# Feeds whose records set ``Indicator.malware_family`` (what Q9 matches): ThreatFox
# (``malware_printable``), MalwareBazaar (``signature``) and Feodo Tracker (``malware``). URLhaus,
# SSL Blacklist and VirusTotal set none (VirusTotal's sandbox family and popular threat label feed
# zone detection and ``threat_label`` only), and neither does OTX (2026-10): its collector puts no
# ``malware_family`` on an indicator, so ``OTX_META.malware_family`` is always empty, and crediting
# OTX on a Q9 link named a feed that did not state the family. The families an OTX pulse names reach
# the indicator as ``pulse_malware_families``; the link compiler links those whose report has no
# report node, with OTX's provenance, to the ``Malware`` node whose name is the family name, that name without an ATT&CK
# software id, or the node the twin merge folded a node of either name into (``merged_from``). Q9
# also matches ``m.aliases`` and, when neither the name nor an alias matches, the node name without
# separators (``family_resolution``): a pulse that names the family only by such another name of the
# node gives that link no OTX credit.
FAMILY_LABEL_FEEDS = '["threatfox", "malwarebazaar", "feodo_tracker"]'
# Variables bound by ``prov_with``; a later ``WITH`` must carry them through to the ``SET``. ``_prov_cands``
# (2026-11-29) are the same feeds as assertions for ``split_with``: one per feed edge, with its level.
PROV_VARS = "_feeds, _prov_refs, _prov_events, _prov_cands"


def as_list(expr: str) -> str:
    """``expr`` as a list: ``[]`` for null, ``[x]`` for a scalar (defensive against legacy scalars)."""
    return f'CASE WHEN {expr} IS NULL THEN [] WHEN apoc.meta.cypher.type({expr}) STARTS WITH "LIST" THEN {expr} ELSE [{expr}] END'


def node_feeds(node_var: str) -> str:
    """Every feed the subject node came from (``<node>.source``)."""
    return as_list(f"{node_var}.source")


def family_feeds(node_var: str) -> str:
    """The subject's feeds that carry family labels; all of its feeds when none of them does."""
    feeds = node_feeds(node_var)
    return (
        f"CASE WHEN size([s IN {feeds} WHERE s IN {FAMILY_LABEL_FEEDS}]) > 0 "
        f"THEN [s IN {feeds} WHERE s IN {FAMILY_LABEL_FEEDS}] ELSE {feeds} END"
    )


def prov_with(node_var: str, feeds_expr: str, max_events: int = MAX_EVENT_IDS_PER_EDGE, carry: str = "") -> str:
    """``WITH`` clauses binding ``_feeds``, ``_prov_refs`` and ``_prov_events`` for ``node_var``.

    ``feeds_expr`` is a Cypher list of canonical source ids. ``_prov_refs`` /
    ``_prov_events`` are the record ids and MISP event ids on the node's ``SOURCED_FROM``
    edges to those feeds; events are capped like every other ``r.misp_event_ids`` write (2026-12-19, S1b: by the fixed
    rule of ``capped_event_ids``, never the order the edges are read in). ``_prov_cands``
    (2026-11-29) are the same edges as assertions for ``split_with``, one per edge: a report feed's (R) refs take their
    own level from the levels map, any other feed (F) is at ``coalesce(_sf.tlp, <node>.tlp)``: the F level of its items
    (the most restrictive ``tlp:`` tag of each attribute and its event, ``link_tlp.F_TLP_KEY``). ``carry`` (2026-11-30)
    names further variables the clauses keep (a link already bound, its other end).
    """
    keep = f"{node_var}, {carry}" if carry else node_var
    return (
        f"WITH {keep}, {feeds_expr} AS _feeds "
        f"WITH {keep}, _feeds, "
        f"[({node_var})-[_sf:SOURCED_FROM]->(_src:Source) WHERE _src.source_id IN _feeds | _sf] AS _sfs, "
        f"[({node_var})-[_sfc:SOURCED_FROM]->(_srcc:Source) WHERE _srcc.source_id IN _feeds | "
        f"{_feed_candidate('_srcc.source_id', 'coalesce(_sfc.source_refs, [])', 'coalesce(_sfc.misp_event_ids, [])', f'coalesce(_sfc.tlp, {node_var}.tlp)')}] AS _prov_cands "
        f"WITH {keep}, _feeds, _prov_cands, "
        "reduce(_acc = [], _x IN _sfs | _acc + coalesce(_x.source_refs, [])) AS _prov_refs, "
        + capped_event_ids(
            '[_e IN reduce(_acc = [], _x IN _sfs | _acc + coalesce(_x.misp_event_ids, [])) WHERE toString(_e) <> ""]',
            max_events,
        )
        + " AS _prov_events "
    )


def _list_or_null(expr: str) -> str:
    """``expr`` as a list, null kept null (a missing list means "not recorded", not "empty")."""
    return f'CASE WHEN {expr} IS NULL THEN null WHEN apoc.meta.cypher.type({expr}) STARTS WITH "LIST" THEN {expr} ELSE [{expr}] END'


def _zone_refs_of(entry: str, zone: str) -> str:
    """Cypher of ``sector_evidence.zone_refs`` for one ``_sfs`` entry: the references its ``stated_refs``
    (``sr``) record for ``zone``, else all of its references (``refs``)."""
    sep = STATED_REF_SEPARATOR
    recorded = f'[_s IN {entry}.sr WHERE _s STARTS WITH {zone} + "{sep}"]'
    return (
        f"CASE WHEN size({recorded}) > 0 "
        f"THEN [_t IN {recorded} | substring(_t, size({zone}) + {len(sep)})] ELSE {entry}.refs END"
    )


def zone_prov_with(
    node_var: str,
    zone_in_list: str,
    max_events: int = MAX_EVENT_IDS_PER_EDGE,
    feeds_filter: str = "> 0",
) -> str:
    """``WITH`` / ``UNWIND`` clauses binding, per sector of ``node_var``, the provenance of that sector
    only (2026-10-16): ``zone_name``, ``_feeds``, ``_prov_refs``, ``_prov_events`` and ``_stated_by``, and (2026-11-29)
    ``_prov_cands``, the same feeds as assertions for ``split_with`` (each feed's refs for the sector, its events and
    its level: a report feed's refs take their own, any other feed is at ``coalesce(SOURCED_FROM.tlp, <node>.tlp)``).

    The node's ``zone`` is the union over its sources; the sector a link names may come from one of
    them only. A feed gave the sector when its ``SOURCED_FROM`` edge lists it in ``zones`` (the zones
    its records gave the node, ``Neo4jClient``); ``_stated_by`` are the feeds whose edge also lists it
    in ``stated_zones`` (a statement of the feed, ``sector_evidence``). ``_prov_refs`` /
    ``_prov_events`` are those feeds' record ids and MISP events, the events cut by the fixed sorted
    rule (``capped_event_ids``). Of an edge that records its references per sector (``stated_refs``,
    ``"<zone>|<ref>"``: the CISA ICS advisories that name each sector, the OTX pulses whose industries
    state it) only the references recorded for the sector are taken, so a sector link never cites an
    advisory that does not name its sector; an edge without one for the sector (a sector the feed
    inferred) gives all of its references (``sector_evidence.zone_refs``).

    Legacy rule, so a graph written before the per-source zones behaves as before: a ``SOURCED_FROM``
    edge without ``zones`` counts as giving every zone of the node, and so does a feed of the node
    without a ``SOURCED_FROM`` edge (the alert path). On a graph whose edges all carry ``zones`` the
    result is exact. A sector no feed gave (an inconsistent node) is kept out by
    ``WHERE size(_feeds) > 0``; ``feeds_filter="= 0"`` selects exactly those, for a count.

    ``zone_in_list`` is a Cypher list literal of the sectors a link may name (``global`` excluded here
    in any case). Double quotes only (``apoc.periodic.iterate``).
    """
    if feeds_filter not in ("> 0", "= 0"):
        raise ValueError(f"zone_prov_with: feeds_filter must be '> 0' or '= 0', not {feeds_filter!r}")
    n = node_var
    return (
        f"WITH {n}, {node_feeds(n)} AS _nf "
        f"WITH {n}, _nf, [({n})-[_sf:SOURCED_FROM]->(_src:Source) WHERE _src.source_id IN _nf | "
        f"{{f: _src.source_id, z: {_list_or_null('_sf.zones')}, sz: {as_list('_sf.stated_zones')}, "
        f"sr: {as_list('_sf.stated_refs')}, refs: {as_list('_sf.source_refs')}, "
        f"ev: {as_list('_sf.misp_event_ids')}, l: coalesce(_sf.tlp, {n}.tlp)}}] AS _sfs "
        f'UNWIND [_z IN {as_list(f"{n}.zone")} WHERE _z IS NOT NULL AND _z <> "" AND _z <> "global" '
        f"AND _z IN {zone_in_list}] AS zone_name "
        f"WITH {n}, zone_name, _nf, _sfs, [_x IN _sfs WHERE _x.z IS NULL OR zone_name IN _x.z] AS _st "
        f"WITH {n}, zone_name, "
        "apoc.coll.toSet([_x IN _st | _x.f] + [_f IN _nf WHERE NOT _f IN [_x IN _sfs | _x.f]]) AS _feeds, "
        f"reduce(_a = [], _x IN _st | _a + {_zone_refs_of('_x', 'zone_name')}) AS _prov_refs, "
        f"{capped_event_ids('reduce(_a = [], _x IN _st | _a + _x.ev)', max_events)} AS _prov_events, "
        "[_x IN _st WHERE zone_name IN _x.sz | _x.f] AS _stated_by, "
        f"[_x IN _st | {_feed_candidate('_x.f', _zone_refs_of('_x', 'zone_name'), '_x.ev', '_x.l')}] + "
        f"[_f IN _nf WHERE NOT _f IN [_x IN _sfs | _x.f] | {_feed_candidate('_f', '[]', '[]', f'{n}.tlp')}] "
        "AS _prov_cands "
        f"WHERE size(_feeds) {feeds_filter} "
    )


def prov_set(rel_var: str = "r") -> str:
    """``SET`` items accumulating the provenance bound by ``prov_with`` (the lists only grow)."""
    return (
        f"{rel_var}.sources = apoc.coll.toSet(coalesce({rel_var}.sources, []) + _feeds), "
        f"{rel_var}.source_refs = apoc.coll.toSet(coalesce({rel_var}.source_refs, []) + _prov_refs), "
        f"{rel_var}.misp_event_ids = apoc.coll.toSet(coalesce({rel_var}.misp_event_ids, []) + _prov_events)"
    )


def sorted_set(values: str) -> str:
    """Cypher: the values of the list ``values``, each once, null dropped, as sorted strings
    (2026-10-16), so a derived link's ``sources`` / ``source_refs`` do not depend on the order in
    which the links it rests on were created or read."""
    return f"apoc.coll.sort(apoc.coll.toSet([_sv IN {values} WHERE _sv IS NOT NULL | toString(_sv)]))"


def capped_event_ids(ids: str, max_events: int = MAX_EVENT_IDS_PER_EDGE) -> str:
    """Cypher: the MISP event ids of the list ``ids``, each once, at most ``max_events``, chosen and
    ordered by a fixed rule (2026-10-16): the numeric ids from the highest down (MISP numbers its
    events in creation order, so the newest are kept), then any id that is not a number, sorted.

    The cut of ``apoc.coll.toSet(...)[0..N]`` kept the first ids in the order the links were read,
    which is their creation order: two graphs built from the same MISP data in a different order (a
    full and an incremental sync) kept different ids once the union held more than ``N``. The top
    ``N`` by a fixed order is the same however the union is assembled, and an accumulating write
    that keeps the top ``N`` of its stored list and the incoming ids keeps the top ``N`` of all of
    them. Ids are compared as strings (an id stored as a number is read as its string).

    2026-12-19 (S1b, build spec 0.4.6): an id is numeric only when it is 1 to 18 ASCII digits
    (``link_tlp.MAX_NUMERIC_EVENT_ID_DIGITS``), tested before ``toInteger`` (which also reads ``"1.5"``, ``"-3"`` and
    ``" 7"``); a numeric id is normalised to its integer form, then deduped (``"0362"`` and ``"362"`` are one id). So
    the list equals ``link_tlp.cap_event_ids``'s. The test holds no quote (the fragment also runs inside the quoted
    inner statement of ``apoc.periodic.iterate``): each character, read back through ``toInteger``, is itself only
    for an ASCII digit, and the length bound keeps ``toInteger`` of the whole id within its 64-bit range.

    2026-12-19 (S2a): the test reads one character at a time. Read whole, ``toInteger`` also parses scientific
    notation and raised on an id such as ``"1e19"`` (``"11e19"`` is above 64 bits), which failed every statement
    that caps such a list (the compile and the closed form included); such an id is text, as in Python."""
    numeric = (
        f"(CASE WHEN size(_ei) >= 1 AND size(_ei) <= {MAX_NUMERIC_EVENT_ID_DIGITS} "
        "THEN all(_eic IN range(0, size(_ei) - 1) WHERE "
        "coalesce(toString(toInteger(substring(_ei, _eic, 1))) = substring(_ei, _eic, 1), false)) ELSE false END)"
    )
    return (
        f"[_ids IN [apoc.coll.toSet([_ei IN {ids} WHERE _ei IS NOT NULL | toString(_ei)])] | "
        "([_en IN reverse(apoc.coll.sort(apoc.coll.toSet("
        f"[_ei IN _ids WHERE {numeric} | toInteger(_ei)]))) | toString(_en)] "
        f"+ apoc.coll.sort([_ei IN _ids WHERE NOT {numeric}]))[0..{max_events}]][0]"
    )


def _restricted_union_items(rel_var: str, union: Callable[[str], str], max_events: int) -> str:
    """``SET`` items of a link derived from other links that keep their open and restricted assertions apart
    (2026-11-29, ``restricted=True``): ``union(field)`` is the Cypher list of that field over what the link inherits.
    The restricted entries are united (one per key, the most restrictive), and a ref restricted on one of the links
    leaves the open refs (fail closed); a feed whose every inherited ref became restricted leaves ``sources``; a link
    left with no open source keeps all of its events in the restricted list."""
    r = rel_var
    entries = _dedupe_entries(
        f"[_ru_e IN {union('restricted_refs')} WHERE _ru_e IS NOT NULL | toString(_ru_e)]", "_ru_d"
    )
    keys = f"[_ru_k IN {entries} | {entry_key('_ru_k')}]"
    all_refs = sorted_set(union("source_refs"))
    refs = f"[_ru_x IN {all_refs} WHERE NOT _ru_x IN {keys}]"
    moved = (
        f"(_ru_s IN [_ru_m IN {keys} | {ref_feed('_ru_m')}] "
        f"AND NOT any(_ru_y IN {refs} WHERE _ru_y STARTS WITH _ru_s + {_COLON}) "
        f"AND any(_ru_z IN {all_refs} WHERE _ru_z STARTS WITH _ru_s + {_COLON}))"
    )
    sources = f"[_ru_s IN {sorted_set(union('sources'))} WHERE NOT {moved}]"
    events = capped_event_ids(union("misp_event_ids"), max_events)
    r_events = capped_event_ids(union("restricted_event_ids"), max_events)
    all_events = capped_event_ids(f"{union('misp_event_ids')} + {union('restricted_event_ids')}", max_events)
    return (
        f"{r}.sources = {sources}, "
        f"{r}.source_refs = {refs}, "
        f"{r}.misp_event_ids = CASE WHEN size({sources}) = 0 THEN [] ELSE {events} END, "
        f"{r}.restricted_refs = CASE WHEN size({entries}) = 0 THEN null ELSE {entries} END, "
        f"{r}.restricted_event_ids = CASE WHEN size({entries}) = 0 THEN null "
        f"WHEN size({sources}) = 0 THEN {all_events} ELSE {r_events} END"
    )


def inherited_prov_set(
    rel_var: str,
    edge_exprs: Sequence[str],
    max_events: int = MAX_EVENT_IDS_PER_EDGE,
    replace: bool = False,
    restricted: bool = False,
) -> str:
    """``SET`` items for a link derived from other links: it inherits their provenance.

    ``edge_exprs`` are Cypher expressions yielding the source links (e.g. ``"_at"``), whose
    ``sources`` / ``source_refs`` / ``misp_event_ids`` are added to ``rel_var``'s. With
    ``replace`` (2026-10) they become ``rel_var``'s: a link that rests on exactly those links
    then names no evidence a later run removed or trimmed from them. The lists are sorted and the
    events capped by a fixed rule (``sorted_set``, ``capped_event_ids``; 2026-10-16), so the result
    does not depend on the order in which the links were created or read.

    With ``restricted`` (2026-11-29, ``link_tlp``) the links' restricted lists are united too, by the same replace
    rule, and the open and restricted parts are kept apart (``_restricted_union_items``).
    """

    def union(field: str) -> str:
        parts = " + ".join(f"coalesce({e}.{field}, [])" for e in edge_exprs)
        # ``[] +`` keeps a list when a source link holds one of the lists as a plain string
        # (``sorted_set`` / ``capped_event_ids`` iterate over it and raise on a string; the
        # accumulating form is a list concatenation).
        own = "[] + " if replace else f"coalesce({rel_var}.{field}, []) + "
        return f"{own}{parts}"

    if restricted:
        return _restricted_union_items(rel_var, union, max_events)
    return (
        f"{rel_var}.sources = {sorted_set(union('sources'))}, "
        f"{rel_var}.source_refs = {sorted_set(union('source_refs'))}, "
        f"{rel_var}.misp_event_ids = {capped_event_ids(union('misp_event_ids'), max_events)}"
    )


def aggregated_prov_set(
    rel_var: str,
    pattern: str,
    edge_var: Union[str, Sequence[str]],
    max_events: int = MAX_EVENT_IDS_PER_EDGE,
    replace: bool = False,
    restricted: bool = False,
) -> str:
    """``SET`` items for a link derived from every link matching ``pattern`` (e.g. a campaign).

    ``pattern`` is a Cypher path pattern binding ``edge_var``, read as a pattern
    comprehension, e.g. ``"(a)<-[_at:ATTRIBUTED_TO]-(:Malware)"`` with ``edge_var="_at"``; a
    pattern of several links names each of them (``["_xi", "_xa"]``). It may also be the head of
    a list comprehension over links already collected (2026-10-16), e.g. ``"_e IN links"`` with
    ``edge_var="_e"``, or ``"_p IN paths"`` with ``["_p[0]", "_p[1]"]``. With ``replace``
    (2026-10) the provenance of the matching links becomes ``rel_var``'s instead of being added
    to it, so a derived link follows the removal and trimming of the links it rests on. The lists
    are sorted and the events capped by a fixed rule (``sorted_set``, ``capped_event_ids``;
    2026-10-16): the pattern comprehension reads the links in the order they were created, so a
    cut of the unsorted union kept a different set of events on two graphs built from the same
    MISP data in a different order. With ``restricted`` (2026-11-29) the restricted lists are united too and the
    open and restricted parts kept apart, as in ``inherited_prov_set``.
    """
    edge_vars = [edge_var] if isinstance(edge_var, str) else list(edge_var)

    def union(field: str) -> str:
        per_match = " + ".join(f"coalesce({e}.{field}, [])" for e in edge_vars)
        if len(edge_vars) > 1:
            # A list stored as a plain string (APOC ``combine``) must not meet another one: two
            # strings would concatenate into one value. ``[] +`` makes every operand a list element.
            per_match = "[] + " + per_match
        own = "" if replace else f"coalesce({rel_var}.{field}, []) + "
        return f"{own}reduce(_acc = [], _x IN [{pattern} | {per_match}] | _acc + _x)"

    if restricted:
        return _restricted_union_items(rel_var, union, max_events)
    return (
        f"{rel_var}.sources = {sorted_set(union('sources'))}, "
        f"{rel_var}.source_refs = {sorted_set(union('source_refs'))}, "
        f"{rel_var}.misp_event_ids = {capped_event_ids(union('misp_event_ids'), max_events)}"
    )


# ---------------------------------------------------------------------------
# Feed-link levels (2026-11-29, ``link_tlp``)
# ---------------------------------------------------------------------------
# A link built from records keeps its open and its restricted assertions apart (the model is in ``link_tlp``):
# ``sources``, ``source_refs`` and ``misp_event_ids`` name the open ones only; ``restricted_refs`` holds a
# ``"<level>|<key>"`` entry per assertion that is not open and ``restricted_event_ids`` their events; ``claim_tlps``
# holds the level of each curated claim; ``attribute_tlp`` the least level of the open assertions of other feeds;
# ``tlp`` the least level of them all (null for white or clear). A writer of such a link goes through ``split_with``
# (``WITH`` clauses that split the write's assertions and compute the new lists), ``SET``s ``open_view_set``,
# ``split_prov_set`` and ``attribute_tlp_set``, then ``link_tlp_set`` in a ``SET`` clause of its own, which reads
# the lists just written. The levels map ``$link_levels`` (``link_tlp.load_link_levels``) gives each report ref its
# level; a ref not in it is white. Double quotes only.


def _cy_list(values: Iterable[str]) -> str:
    """A Cypher list literal of strings, double-quoted."""
    return "[" + ", ".join(f'"{v}"' for v in values) + "]"


def _cy_str(value: str) -> str:
    """A Cypher string literal, double-quoted (the value holds no quote or backslash)."""
    if '"' in value or "\\" in value:
        raise ValueError(f"not a plain Cypher string: {value!r}")
    return f'"{value}"'


_KNOWN_LEVELS = _cy_list(TLP_LEVELS)
_OPEN_LEVELS = _cy_list(sorted(PUBLIC_TLP))
_REPORT_FEEDS = _cy_list(REPORT_FEEDS)
_REPORT_PREFIXES = _cy_list(REPORT_REF_PREFIXES)
_CURATED = _cy_list(CURATED_SOURCES)
_SEP = _cy_str(ENTRY_SEPARATOR)
_COLON = _cy_str(":")
# The rank an unknown level counts at (amber), and a rank above every level (no level at all).
_UNKNOWN_RANK = TLP_RANK[UNKNOWN_TLP_GATES_AS]
_NO_RANK = max(TLP_RANK.values()) + 1
# The level each rank names (white for rank 1).
_LEVEL_BY_RANK: Dict[int, str] = {}
for _lvl in TLP_LEVELS:
    _LEVEL_BY_RANK.setdefault(TLP_RANK[_lvl], _lvl)


def _check_identifier(name: str) -> None:
    """A relationship type or label put into a statement: letters, digits and underscores only."""
    if not name or not name.replace("_", "").isalnum() or not name[0].isalpha():
        raise ValueError(f"not a plain identifier: {name!r}")


def _norm(expr: str) -> str:
    return f"toLower(trim(toString({expr})))"


def level_of(expr: str) -> str:
    """Cypher: the level ``expr`` names, in lower case; null and an unknown value count as amber."""
    return f"CASE WHEN {_norm(expr)} IN {_KNOWN_LEVELS} THEN {_norm(expr)} ELSE {_cy_str(UNKNOWN_TLP_GATES_AS)} END"


def level_rank(expr: str) -> str:
    """Cypher: the rank of the level ``expr`` names (``link_tlp.TLP_RANK``); null and an unknown value give 3."""
    whens = " ".join(f"WHEN {_cy_str(lvl)} THEN {TLP_RANK[lvl]}" for lvl in TLP_LEVELS)
    return f"CASE {_norm(expr)} {whens} ELSE {_UNKNOWN_RANK} END"


def _level_of_rank(expr: str) -> str:
    """Cypher: the level a rank names (white for 1); null for any other value."""
    whens = " ".join(f"WHEN {rank} THEN {_cy_str(lvl)}" for rank, lvl in sorted(_LEVEL_BY_RANK.items()))
    return f"CASE {expr} {whens} ELSE null END"


def ref_level(ref: str) -> str:
    """Cypher: the level of the report ref ``ref`` in the levels map; white when it is not in it."""
    return f'coalesce($link_levels[{ref}], "white")'


def entry_level(entry: str) -> str:
    """Cypher: the level of a ``"<level>|<key>"`` entry (the part before its first ``|``), in lower case."""
    return f"toLower(split({entry}, {_SEP})[0])"


def entry_key(entry: str) -> str:
    """Cypher: the key of a ``"<level>|<key>"`` entry (everything after its first ``|``)."""
    return f"substring({entry}, size(split({entry}, {_SEP})[0]) + 1)"


def is_report_ref(expr: str, var: str = "_rr_p") -> str:
    """Cypher: whether ``expr`` is the ref of a report record (``link_tlp.REPORT_REF_PREFIXES``)."""
    return f"any({var} IN {_REPORT_PREFIXES} WHERE {expr} STARTS WITH {var})"


def ref_feed(expr: str) -> str:
    """Cypher: the feed of an entry key, the part before its first ``:`` (a key without one is the feed)."""
    return f"split({expr}, {_COLON})[0]"


def _min_rank(levels: str, var: str) -> str:
    """Cypher: the least rank among the levels of the list ``levels``; ``_NO_RANK`` for an empty list."""
    acc = f"{var}_m"
    return f"reduce({acc} = {_NO_RANK}, {var} IN {levels} | CASE WHEN {level_rank(var)} < {acc} THEN {level_rank(var)} ELSE {acc} END)"


def _max_rank(levels: str, var: str) -> str:
    """Cypher: the greatest rank among the levels of the list ``levels``; 0 for an empty list."""
    acc = f"{var}_m"
    return f"reduce({acc} = 0, {var} IN {levels} | CASE WHEN {level_rank(var)} > {acc} THEN {level_rank(var)} ELSE {acc} END)"


def _stricter(a: str, b: str) -> str:
    """Cypher: the more restrictive of the levels ``a`` and ``b`` (``b`` may be null)."""
    return f"CASE WHEN {b} IS NULL OR {level_rank(a)} >= {level_rank(b)} THEN {a} ELSE {b} END"


def _feed_candidate(feed: str, refs: str, events: str, level: str) -> str:
    """Cypher map: one feed's assertion for ``split_with``. A report feed is R (each ref takes its level from the
    levels map, so the candidate's own level is white); any other feed is F at ``level``."""
    is_report = f"{feed} IN {_REPORT_FEEDS}"
    return (
        f"{{feed: {feed}, refs: {refs}, events: {events}, "
        f'kind: CASE WHEN {is_report} THEN "R" ELSE "F" END, '
        f'level: CASE WHEN {is_report} THEN "white" ELSE {level} END}}'
    )


def was_open(rel_var: str = "r") -> str:
    """Cypher: whether the link has an open assertion (``size(sources) > 0``), read before a write."""
    return f"size({as_list(rel_var + '.sources')}) > 0"


def _dedupe_entries(entries: str, var: str) -> str:
    """Cypher: the entries of the list ``entries``, one per key at the most restrictive level among the key's,
    sorted."""
    k, e, b, x, y = (f"{var}_{c}" for c in "kebxy")
    stricter = f"{level_rank(entry_level(x))} > {level_rank(entry_level(b))}"
    return (
        f"apoc.coll.sort([{k} IN apoc.coll.toSet([{e} IN {entries} | {entry_key(e)}]) | "
        f"reduce({b} = null, {x} IN [{y} IN {entries} WHERE {entry_key(y)} = {k}] | "
        f"CASE WHEN {b} IS NULL OR {stricter} THEN {x} ELSE {b} END)])"
    )


def _bare_report_feeds_kept(attribute_tlp: str, kept: str, dropped: str, var: str) -> str:
    """Cypher list: the report feeds a write would drop from ``sources`` (*dropped*: their last open ref moved out) that
    stay because an open F assertion of the feed without a ref still states the link (a report-feed row without a ref,
    build spec L1-4). Such an assertion leaves no ref: it shows only as its feed in ``sources`` and in ``attribute_tlp``.
    So a dropped report feed stays when the link has an open F assertion (*attribute_tlp* is not null) and no other
    source left (*kept*) can be it: every source left is a curated source (a curated claim is never F). When another
    feed is left, the dropped feed goes (fail closed): its open assertion without a ref is then not named."""
    return (
        f"CASE WHEN {attribute_tlp} IS NOT NULL AND NOT any({var} IN {kept} WHERE NOT {var} IN {_CURATED}) "
        f"THEN {dropped} ELSE [] END"
    )


# The variables ``split_with`` binds for the ``SET`` items after it.
SPLIT_VARS: Tuple[str, ...] = (
    "_was_open",
    "_write_open",
    "_old_confidence",
    "_old_match_type",
    "_open_refs",
    "_restricted_entries",
    "_open_feeds",
    "_open_f_level",
    "_n_refs",
    "_n_entries",
    "_n_sources",
    "_n_events",
    "_n_revents",
    "_n_claims",
)


def split_with(
    candidates: str,
    rel_var: str = "r",
    carry: str = "",
    *,
    replace_feeds: Sequence[str] = (),
    drop_events: Optional[str] = None,
    restricted_events_follow_entries: bool = False,
    max_events: int = MAX_EVENT_IDS_PER_EDGE,
) -> str:
    """``WITH`` clauses that split one write's assertions by level and compute the link's new lists.

    ``candidates`` is a Cypher list of maps ``{feed, refs, events, kind, level}``: ``kind`` "R" (a report record:
    each ref is at the more restrictive of ``level`` and its level in ``$link_levels``), "F" (another feed or a
    partner's attribute, at ``level``) or "C" (a curated claim, at ``level``; a claim without a ref is keyed by its
    source, at the most restrictive level among such claims of the link). An assertion without a ref is keyed by its
    feed. A level that is null or unknown counts as amber. ``carry`` names the variables the statement keeps (the
    row, the end nodes); ``rel_var`` is carried too. ``replace_feeds`` first drops the stored R part of those feeds:
    their refs and the restricted entries keyed by one of their refs (``<feed>:...``; the write recomputes that part).
    An entry keyed by the feed alone (an F assertion of the feed without a ref) stays. ``drop_events`` (a Cypher list
    of strings) drops the stored events it names. With ``restricted_events_follow_entries`` a write that leaves no
    restricted entry drops the stored restricted events instead of moving them to the open list: they belonged to the
    entries the write dropped (a write that replaces a feed's part, whose re-asserted records bring their own events).

    Binds ``SPLIT_VARS``: ``_was_open`` (the link had an open assertion), ``_write_open`` (this write has one), the
    link's old label and confidence, this write's split (``_open_refs``, ``_restricted_entries``, ``_open_feeds``,
    ``_open_f_level``) and the new lists:

    * ``_n_refs``: the stored open refs, less those this write restricts, plus this write's open refs;
    * ``_n_entries``: the stored entries whose key this write does not name, plus this write's (one per key, the
      most restrictive);
    * ``_n_sources``: the stored sources plus this write's open feeds, less a feed whose ref this write moved out of
      the open refs (or whose curated claim without a ref it restricted) when no open ref of that feed is left; a
      report feed stays when an open F assertion of it without a ref is the only one left to state the link
      (``_bare_report_feeds_kept``);
    * ``_n_events`` / ``_n_revents``: the stored events plus those of this write's open and restricted assertions,
      capped (``capped_event_ids``); a link left with no open assertion keeps all of its events in the restricted
      list, a link left with no restricted entry all of them in the open list (its stored restricted events only
      without ``restricted_events_follow_entries``); one event may be in both lists;
    * ``_n_claims``: ``claim_tlps`` with this write's curated claims, each replacing the entry of its key.
    """
    r = rel_var
    keep = ", ".join(x for x in (carry, r) if x)
    old_refs = as_list(f"{r}.source_refs")
    old_entries = as_list(f"{r}.restricted_refs")
    old_claims = as_list(f"{r}.claim_tlps")
    old_sources = as_list(f"{r}.sources")
    replaced = _cy_list(replace_feeds)
    drop = drop_events if drop_events is not None else "[]"
    open_ = _OPEN_LEVELS

    def kept_key(key: str) -> str:
        # Only a key that is a ref of a replaced feed goes: the bare key of an F assertion without a ref has no ":".
        return f"NOT ({key} CONTAINS {_COLON} AND {ref_feed(key)} IN {replaced})" if replace_feeds else "true"

    # One assertion per ref (per feed for an assertion without a ref): feed, key, level, ref or not, events, kind.
    cand_level = level_of("_sw_c.level")
    stored_claim = f"head([_sw_o IN {old_claims} WHERE {entry_key('_sw_o')} = _sw_c.feed | {entry_level('_sw_o')}])"
    bare_level = f'CASE WHEN _sw_c.kind = "C" THEN {_stricter(cand_level, stored_claim)} ELSE {cand_level} END'
    ref_lvl = f'CASE WHEN _sw_c.kind = "R" THEN {_stricter(cand_level, ref_level("_sw_x"))} ELSE {cand_level} END'
    events = "coalesce(_sw_c.events, [])"
    assertions = (
        f"reduce(_sw_acc = [], _sw_c IN {candidates} | _sw_acc + CASE WHEN size(coalesce(_sw_c.refs, [])) = 0 "
        f"THEN [{{f: _sw_c.feed, k: _sw_c.feed, l: {bare_level}, ref: false, ev: {events}, c: _sw_c.kind}}] "
        f"ELSE [_sw_x IN _sw_c.refs | {{f: _sw_c.feed, k: toString(_sw_x), l: {ref_lvl}, ref: true, "
        f"ev: {events}, c: _sw_c.kind}}] END)"
    )
    entry_of = f"_sw_a.l + {_SEP} + _sw_a.k"
    open_as = f"[_sw_ao IN _sw_as WHERE _sw_ao.l IN {open_} AND NOT _sw_ao.k IN _sw_rk]"
    restricted_as = f"[_sw_ar IN _sw_as WHERE NOT _sw_ar.l IN {open_}]"
    clauses = []
    bound = [keep]

    def with_(*items: str) -> None:
        clauses.append("WITH " + ", ".join(bound + list(items)) + " ")
        bound.extend(item.rsplit(" AS ", 1)[-1] for item in items)

    with_(
        f"{was_open(r)} AS _was_open",
        f"{r}.confidence_score AS _old_confidence",
        f"{r}.match_type AS _old_match_type",
        f"{assertions} AS _sw_as",
    )
    with_(f"[_sw_a IN _sw_as WHERE NOT _sw_a.l IN {open_} | _sw_a.k] AS _sw_rk")
    with_(
        f"apoc.coll.toSet([_sw_a IN {open_as} WHERE _sw_a.ref | _sw_a.k]) AS _open_refs",
        f"{_dedupe_entries(f'[_sw_a IN {restricted_as} | {entry_of}]', '_sw_d')} AS _restricted_entries",
        f"apoc.coll.toSet([_sw_a IN {open_as} | _sw_a.f]) AS _open_feeds",
        f"reduce(_sw_e = [], _sw_a IN {open_as} | _sw_e + _sw_a.ev) AS _sw_open_ev",
        f"reduce(_sw_e = [], _sw_a IN {restricted_as} | _sw_e + _sw_a.ev) AS _sw_restricted_ev",
        f"{_dedupe_entries(f'[_sw_a IN _sw_as WHERE _sw_a.c = {_cy_str("C")} | {entry_of}]', '_sw_q')} AS _sw_claims",
        f'[_sw_a IN _sw_as WHERE _sw_a.c = "C" AND NOT _sw_a.ref AND NOT _sw_a.l IN {open_} | _sw_a.f] AS _sw_bare',
        f'[_sw_a IN {open_as} WHERE _sw_a.c = "F" | _sw_a.l] AS _sw_f_levels',
    )
    with_(
        "size(_open_feeds) > 0 AS _write_open",
        f"CASE WHEN size(_sw_f_levels) = 0 THEN null ELSE {_level_of_rank(_min_rank('_sw_f_levels', '_sw_fl'))} END "
        "AS _open_f_level",
        f"[_sw_e IN _restricted_entries | {entry_key('_sw_e')}] AS _sw_rkeys",
    )
    stored_claims_kept = (
        f"[_sw_o IN {old_claims} WHERE NOT {entry_key('_sw_o')} IN [_sw_n IN _sw_claims | {entry_key('_sw_n')}]]"
    )
    with_(
        f"{sorted_set(f'[_sw_x IN {old_refs} WHERE NOT _sw_x IN _sw_rkeys AND {kept_key("_sw_x")}] + _open_refs')} AS _n_refs",
        f"[_sw_e IN {old_entries} WHERE NOT {entry_key('_sw_e')} IN (_open_refs + _sw_rkeys) "
        f"AND {kept_key(entry_key('_sw_e'))}] + _restricted_entries AS _sw_entries",
        f"[_sw_x IN {old_refs} WHERE _sw_x IN _sw_rkeys | {ref_feed('_sw_x')}] + _sw_bare + {replaced} AS _sw_moved",
        f"[_sw_v IN {as_list(f'{r}.misp_event_ids')} WHERE NOT toString(_sw_v) IN {drop}] AS _sw_ev_old",
        f"[_sw_v IN {as_list(f'{r}.restricted_event_ids')} WHERE NOT toString(_sw_v) IN {drop}] AS _sw_rev_old",
        f"CASE WHEN size(_sw_claims) = 0 THEN {r}.claim_tlps ELSE {sorted_set(f'{stored_claims_kept} + _sw_claims')} END "
        "AS _n_claims",
    )
    dropped = f"(_sw_s IN _sw_moved AND NOT any(_sw_y IN _n_refs WHERE _sw_y STARTS WITH _sw_s + {_COLON}))"
    with_(
        "apoc.coll.sort(apoc.coll.toSet(_sw_entries)) AS _n_entries",
        f"[_sw_s IN {old_sources} WHERE NOT {dropped}] + _open_feeds AS _sw_kept",
        f"[_sw_s IN {old_sources} WHERE {dropped} AND _sw_s IN {_REPORT_FEEDS}] AS _sw_dropped_r",
    )
    with_(
        f"{sorted_set(f'_sw_kept + {_bare_report_feeds_kept(f"coalesce({r}.attribute_tlp, _open_f_level)", "_sw_kept", "_sw_dropped_r", "_sw_q")}')} "
        "AS _n_sources",
    )
    all_events = "_sw_ev_old + _sw_open_ev + _sw_rev_old + _sw_restricted_ev"
    # A link left with no restricted entry: its stored restricted events move to the open list, or (with
    # ``restricted_events_follow_entries``) go with the entries the write dropped.
    open_when_none_restricted = (
        "_sw_ev_old + _sw_open_ev + _sw_restricted_ev" if restricted_events_follow_entries else all_events
    )
    with_(
        f"CASE WHEN size(_n_sources) = 0 THEN [] "
        f"WHEN size(_n_entries) = 0 THEN {capped_event_ids(open_when_none_restricted, max_events)} "
        f"ELSE {capped_event_ids('_sw_ev_old + _sw_open_ev', max_events)} END AS _n_events",
        f"CASE WHEN size(_n_entries) = 0 THEN null WHEN size(_n_sources) = 0 THEN {capped_event_ids(all_events, max_events)} "
        f"ELSE {capped_event_ids('_sw_rev_old + _sw_restricted_ev', max_events)} END AS _n_revents",
    )
    return "".join(clauses)


def per_row(carry: str, body: str, returns: Optional[str] = None) -> str:
    """A ``CALL`` subquery that runs ``body`` (a ``MERGE`` of the link, ``split_with`` and its ``SET`` clauses) once
    per incoming row, importing ``carry``. A statement that reads a link's lists in a ``WITH`` and writes them in a
    ``SET`` gets an ``Eager`` from the planner: over several rows of one link (two records of one link in a batch)
    every row would read the lists before any row wrote them. Each run of the subquery sees what the runs before it
    wrote. ``returns`` names what the subquery returns (one row per incoming row); without it the subquery is a unit
    subquery and the statement may end with it."""
    tail = f"\n        RETURN {returns}" if returns else ""
    return f"CALL ({carry}) {{\n        {body}{tail}\n        }}"


def split_prov_set(rel_var: str = "r") -> str:
    """``SET`` items writing the lists ``split_with`` computed: the open lists always as lists, the restricted
    lists and ``claim_tlps`` null when empty."""
    r = rel_var
    return (
        f"{r}.source_refs = _n_refs, "
        f"{r}.restricted_refs = CASE WHEN size(_n_entries) = 0 THEN null ELSE _n_entries END, "
        f"{r}.sources = _n_sources, "
        f"{r}.misp_event_ids = _n_events, "
        f"{r}.restricted_event_ids = CASE WHEN _n_revents IS NULL OR size(_n_revents) = 0 THEN null ELSE _n_revents END, "
        f"{r}.claim_tlps = CASE WHEN _n_claims IS NULL OR size(_n_claims) = 0 THEN null ELSE _n_claims END"
    )


def attribute_tlp_set(rel_var: str = "r") -> str:
    """``SET`` item: ``attribute_tlp`` becomes the least of its stored level and this write's open F level (it only
    falls); unchanged when this write has no open F assertion."""
    r = rel_var
    return (
        f"{r}.attribute_tlp = CASE WHEN _open_f_level IS NULL THEN {r}.attribute_tlp "
        f"WHEN {r}.attribute_tlp IS NULL OR {level_rank('_open_f_level')} < {level_rank(f'{r}.attribute_tlp')} "
        f"THEN _open_f_level ELSE {r}.attribute_tlp END"
    )


OPEN_VIEW_MODES: Tuple[str, ...] = ("create", "max", "explicit")


def open_view_set(
    rel_var: str,
    label: str,
    confidence: str,
    mode: str,
    *,
    label_mode: Optional[str] = None,
    cited: Optional[str] = None,
    times: Sequence[str] = (),
) -> str:
    """``SET`` items of the open-view rule (build spec 0.5): on a link that has an open assertion, the label, the
    confidence, ``cited_ids`` and the times come from open assertions only.

    A write may set them when it is open or when the link has no open assertion; the first open assertion on a link
    that had none sets them as if it had created the link (a reset). ``mode`` (``label_mode`` for the label, default
    ``mode``): ``create`` sets them on a link without a label, and on a reset; ``max`` keeps the stronger evidence
    (the label of a confidence at least the stored one, the greater confidence), and a reset replaces them;
    ``explicit`` sets them on every write that may. ``cited`` (a Cypher list) adds to ``cited_ids``, a reset
    replaces them; each of ``times`` is set to ``datetime()`` when absent and on a reset. Reads ``_was_open``,
    ``_write_open``, ``_old_confidence`` and ``_old_match_type`` (``split_with``), never the link's own values, so
    the order of the ``SET`` items does not matter."""
    lmode = label_mode or mode
    for m in (mode, lmode):
        if m not in OPEN_VIEW_MODES:
            raise ValueError(f"open_view_set: mode must be one of {OPEN_VIEW_MODES}, not {m!r}")
    r = rel_var
    reset = "(_write_open AND NOT _was_open)"
    view = "(_write_open OR NOT _was_open)"
    fresh = "(NOT _was_open AND _old_match_type IS NULL)"

    def item(prop: str, value: str, old: str, m: str, stronger: str) -> str:
        if m == "create":
            return f"{r}.{prop} = CASE WHEN {reset} OR {fresh} THEN {value} ELSE {old} END"
        if m == "explicit":
            return f"{r}.{prop} = CASE WHEN {view} THEN {value} ELSE {old} END"
        return f"{r}.{prop} = CASE WHEN {reset} THEN {value} WHEN {view} AND ({stronger}) THEN {value} ELSE {old} END"

    items = [
        item(
            "match_type",
            f"coalesce({label}, _old_match_type)",
            "_old_match_type",
            lmode,
            f"_old_confidence IS NULL OR {confidence} >= _old_confidence",
        ),
        item(
            "confidence_score",
            f"coalesce({confidence}, _old_confidence)",
            "_old_confidence",
            mode,
            f"_old_confidence IS NULL OR {confidence} > _old_confidence",
        ),
    ]
    if cited is not None:
        cited_list = f"coalesce({cited}, [])"
        items.append(
            f"{r}.cited_ids = CASE WHEN {reset} THEN CASE WHEN size({cited_list}) = 0 THEN null "
            f"ELSE {sorted_set(cited_list)} END "
            f"WHEN {view} AND size({cited_list}) > 0 THEN {sorted_set(f'{as_list(r + ".cited_ids")} + {cited_list}')} "
            f"ELSE {r}.cited_ids END"
        )
    for t in times:
        items.append(f"{r}.{t} = CASE WHEN {reset} OR {r}.{t} IS NULL THEN datetime() ELSE {r}.{t} END")
    return ", ".join(items)


def link_tlp_expr(rel_var: str = "r", kind: Optional[Kind] = None, src: str = "", trg: str = "") -> str:
    """Cypher: the link's ``tlp`` from its stored lists (build spec 0.3, 0.4; ``link_tlp.expected_level`` is the
    same rule in Python): the least level among the R part, the restricted entries of other kinds, the claim levels
    and ``attribute_tlp``; null when that is white or clear, or when there is no level.

    The R part is the levels of the cited report refs: an open ref at its level in ``$link_levels``, a restricted
    one at its entry's level. For a ``STATING_JOIN`` ``kind`` (``src`` and ``trg`` name the end nodes) that cites a
    ref in the levels map, it is the levels of the cited refs whose report states the link through its report links
    (``link_tlp.stated_pair_match``) or, when none does, the most restrictive cited level. The join runs only in that
    ``CASE`` branch."""
    r = rel_var
    refs = as_list(f"{r}.source_refs")
    entries = as_list(f"{r}.restricted_refs")
    open_r = f"[_lt_x IN {refs} WHERE {is_report_ref('_lt_x', '_lt_p1')}]"
    r_entries = f"[_lt_f IN {entries} WHERE {is_report_ref(entry_key('_lt_f'), '_lt_p2')}]"
    r_levels = f"([_lt_y IN {open_r} | {ref_level('_lt_y')}] + [_lt_g IN {r_entries} | {entry_level('_lt_g')}])"
    r_part = r_levels
    if kind is not None and kind in STATING_JOIN:
        if not src or not trg:
            raise ValueError("link_tlp_expr: a STATING_JOIN kind needs the end node variables")
        cited = f"({open_r} + [_lt_h IN {r_entries} | {entry_key('_lt_h')}])"
        pattern = stated_pair_match(kind, src, trg, report="_lt_rp", start_link="_lt_ja", end_link="_lt_jb")
        joined = f"[{pattern} AND _lt_rp.record_ref IN {cited} | _lt_rp.record_ref]"
        r_part = (
            f"CASE WHEN any(_lt_c IN {cited} WHERE $link_levels[_lt_c] IS NOT NULL) THEN "
            f"CASE WHEN size({joined}) > 0 THEN [_lt_j IN {joined} | {ref_level('_lt_j')}] "
            f"ELSE [{_level_of_rank(_max_rank(r_levels, '_lt_w'))}] END "
            f"ELSE {r_levels} END"
        )
    others = (
        f"[_lt_e IN {entries} WHERE NOT {is_report_ref(entry_key('_lt_e'), '_lt_p3')} | {entry_level('_lt_e')}] + "
        f"[_lt_e IN {as_list(f'{r}.claim_tlps')} | {entry_level('_lt_e')}] + "
        f"CASE WHEN {r}.attribute_tlp IS NULL THEN [] ELSE [{r}.attribute_tlp] END"
    )
    least = _min_rank(f"([_lt_l IN {r_part} WHERE _lt_l IS NOT NULL] + {others})", "_lt_v")
    by_rank = " ".join(
        f"WHEN {rank} THEN {_cy_str(lvl)}" for rank, lvl in sorted(_LEVEL_BY_RANK.items()) if rank > TLP_RANK["white"]
    )
    return f"CASE {least} {by_rank} ELSE null END"


def link_tlp_set(rel_var: str = "r", kind: Optional[Kind] = None, src: str = "", trg: str = "") -> str:
    """``SET`` item: ``tlp`` from the stored lists (``link_tlp_expr``). It goes in a ``SET`` clause after the one
    that writes the lists, so it reads them as written."""
    return f"{rel_var}.tlp = {link_tlp_expr(rel_var, kind, src, trg)}"


def link_tlp_unjoined_expr(rel_var: str, kind: Kind, src: str, trg: str) -> str:
    """Cypher: 1 when a link of the ``STATING_JOIN`` ``kind`` cites a ref in the levels map and no report among its
    cited refs states it through its report links (its R level then fails closed to the most restrictive cited level,
    counted as unjoined), else 0."""
    r = rel_var
    refs = as_list(f"{r}.source_refs")
    entries = as_list(f"{r}.restricted_refs")
    cited = (
        f"([_uj_x IN {refs} WHERE {is_report_ref('_uj_x', '_uj_p1')}] + "
        f"[_uj_f IN {entries} WHERE {is_report_ref(entry_key('_uj_f'), '_uj_p2')} | {entry_key('_uj_f')}])"
    )
    pattern = stated_pair_match(kind, src, trg, report="_uj_rp", start_link="_uj_ja", end_link="_uj_jb")
    return (
        f"CASE WHEN any(_uj_c IN {cited} WHERE $link_levels[_uj_c] IS NOT NULL) "
        f"AND size([{pattern} AND _uj_rp.record_ref IN {cited} | 1]) = 0 THEN 1 ELSE 0 END"
    )


# ---------------------------------------------------------------------------
# The settler (2026-11-29, build spec L1-6)
# ---------------------------------------------------------------------------
# After the sync's report phase, the settler carries each report record's current level to the feed and campaign
# links that cite it: every R ref of a feed that has report nodes (``$settle_feeds``) is re-levelled with the levels
# map (``ref_level``) and moved between ``source_refs`` and ``restricted_refs``; ``sources`` and the event lists follow
# the split rule; ``tlp`` is recomputed (``link_tlp_set``; a campaign link's only tightens, its builder recomputes it).
# F and C entries are never re-levelled. A restricted entry opens only when its report node exists (2026-12-22): a ref
# in no map entry reads white, and a report deleted in MISP is in none once no input of the map names its ref; such an
# entry keeps its level (``$kept_refs``). ``settle_visit_query`` reads the links to visit and the counts,
# ``settle_write_statement`` is the write for one batch of them (``apoc.periodic.iterate`` over their element ids).
SETTLE_BATCH_SIZE = 5000


def _settle_r_refs(rel_var: str, var: str) -> str:
    """Cypher: the R refs of a settled feed in ``source_refs``."""
    return (
        f"[{var} IN {as_list(rel_var + '.source_refs')} WHERE {is_report_ref(var, var + '_p')} "
        f"AND {ref_feed(var)} IN $settle_feeds]"
    )


def _settle_r_entries(rel_var: str, var: str) -> str:
    """Cypher: the entries of ``restricted_refs`` whose key is an R ref of a settled feed."""
    return (
        f"[{var} IN {as_list(rel_var + '.restricted_refs')} WHERE {is_report_ref(entry_key(var), var + '_p')} "
        f"AND {ref_feed(entry_key(var))} IN $settle_feeds]"
    )


def native_as_list(expr: str) -> str:
    """``as_list`` with Cypher's own ``valueType`` (Neo4j 5.13 and later): the visit scan reads every link of a type,
    and the native function costs less per link than ``apoc.meta.cypher.type``."""
    return f'CASE WHEN {expr} IS NULL THEN [] WHEN valueType({expr}) STARTS WITH "LIST" THEN {expr} ELSE [{expr}] END'


def settle_visit_predicate(rel_var: str = "r") -> str:
    """Cypher: whether the settler visits the link: an EdgeGuard link with a restricted R entry of a settled feed (it
    may open), or one that cites a ref of ``$visit_refs`` in ``source_refs`` (the refs of the report nodes whose level
    changed, and the refs without a node). A link whose restricted entries are all F or C entries is not visited:
    the settler never re-levels them."""
    r = rel_var
    return (
        f"{r}.edgeguard_managed = true AND (({r}.restricted_refs IS NOT NULL AND size({_settle_r_entries(r, '_sv_e')}) > 0) "
        f"OR (size($visit_refs) > 0 AND any(_sv_x IN {native_as_list(r + '.source_refs')} WHERE _sv_x IN $visit_refs)))"
    )


def _settle_kinds(rel_type: str) -> Sequence[Kind]:
    return [kind for kind in STATING_JOIN if kind[0] == rel_type and kind not in COMPILED_KINDS]


def settle_skips_compiled(rel_type: str, src: str = "s", trg: str = "t") -> str:
    """Cypher: true for a link of ``rel_type`` that the settler visits by its kind: not one of the kinds the link
    compiler writes (``link_tlp.COMPILED_KINDS``, pinned by the start and end labels; 2026-12-19, S2c, build spec
    S2-8): the sync's settle compiles those instead (``link_compiler.settle_kinds``)."""
    kinds = [kind for kind in COMPILED_KINDS if kind[0] == rel_type]
    if not kinds:
        return "true"
    return "NOT (" + " OR ".join(f"({_kind_match(kind, src, trg)})" for kind in kinds) + ")"


def _kind_match(kind: Kind, src: str, trg: str) -> str:
    return f"{src}:{kind[1]} AND {trg}:{kind[2]}"


def settle_visit_query(rel_type: str) -> str:
    """The settler's read for one link type: the element ids of the links it visits (``settle_visit_predicate``), and
    the refs it will move to the restricted list and back to the open list, and the links of a ``STATING_JOIN`` kind
    whose R level fails closed (unjoined). ``opening`` (2026-12-22): the distinct refs it would move back to the open
    list; the caller looks which of them have no report node and reads again with those in the map. Never a link of a
    kind the link compiler writes (2026-12-19, S2c, ``settle_skips_compiled``). Projects ids, refs and counts only.
    Double quotes only."""
    _check_identifier(rel_type)
    open_ = _OPEN_LEVELS
    kinds = _settle_kinds(rel_type)
    unjoined = (
        "CASE "
        + " ".join(
            f"WHEN {_kind_match(kind, 's', 't')} THEN {link_tlp_unjoined_expr('r', kind, 's', 't')}" for kind in kinds
        )
        + " ELSE 0 END"
        if kinds
        else "0"
    )
    return (
        f"MATCH (s)-[r:{rel_type}]->(t) WHERE {settle_visit_predicate('r')} AND {settle_skips_compiled(rel_type)} "
        f"WITH s, r, t, {_settle_r_refs('r', '_sq_x')} AS _sq_open, "
        f"[_sq_e IN {_settle_r_entries('r', '_sq_f')} | {entry_key('_sq_e')}] AS _sq_closed "
        f"WITH s, r, t, _sq_open, [_sq_k IN _sq_closed WHERE {ref_level('_sq_k')} IN {open_}] AS _sq_opening "
        "RETURN collect(elementId(r)) AS ids, "
        f"sum(size([_sq_y IN _sq_open WHERE NOT {ref_level('_sq_y')} IN {open_}])) AS refs_restricted, "
        f"sum(size(_sq_opening)) AS refs_opened, sum({unjoined}) AS unjoined, "
        "apoc.coll.toSet(apoc.coll.flatten(collect(_sq_opening))) AS opening"
    )


def _settle_tlp_expr(rel_type: str, rel_var: str, src: str, trg: str) -> str:
    """Cypher: the ``tlp`` the settler computes for a link of ``rel_type`` from its lists: by the kind of its end
    labels for a ``STATING_JOIN`` type (the join needs them), ``link_tlp_expr`` without the join for any other."""
    plain = link_tlp_expr(rel_var)
    kinds = _settle_kinds(rel_type)
    if not kinds:
        return plain
    whens = " ".join(
        f"WHEN {_kind_match(kind, src, trg)} THEN {link_tlp_expr(rel_var, kind, src, trg)}" for kind in kinds
    )
    return f"CASE {whens} ELSE {plain} END"


def settle_write_statement(rel_type: str, max_events: int = MAX_EVENT_IDS_PER_EDGE) -> str:
    """The settler's write of one link, the inner statement of ``apoc.periodic.iterate`` over ``_id`` (an element id
    from ``settle_visit_query``). Every R ref of a settled feed, open or restricted, takes its level in the levels map:
    an open level puts it in ``source_refs``, any other in ``restricted_refs`` as ``"<level>|<ref>"`` (one entry per
    key). An entry whose ref is in ``$kept_refs`` (2026-12-22: no report node and in no map entry; the caller puts it in
    the map as amber) keeps its stored level when that is stricter. ``sources`` loses a feed whose ref moved out when no
    open ref of it is left (unless an open F assertion of that report feed without a ref is the only one left to state
    the link, ``_bare_report_feeds_kept``), and gains the feed of every open ref. Events are not keyed by record: a
    link left with no open assertion keeps all of its events in ``restricted_event_ids``, a link left with no restricted entry all of them in ``misp_event_ids``; when a ref moved
    to the restricted list and the link keeps an open assertion, ``restricted_event_ids`` takes all of its events too
    (the moved record's events are among them) and ``misp_event_ids`` stays; otherwise they stay. ``tlp`` is
    recomputed from the lists (``_settle_tlp_expr``); a campaign link's (``link_tlp.CAMPAIGN_LINK_TYPES``) only
    tightens, and while an open source states it a kept entry does not count: the deleted report is no evidence, and
    the builder, which sets the level, would open the link again in every run. F and C entries are kept as they are.
    Double quotes only."""
    _check_identifier(rel_type)
    open_ = _OPEN_LEVELS
    keep = "s, r, t"
    entries = as_list("r.restricted_refs")
    view = ""
    tlp = _settle_tlp_expr(rel_type, "r", "s", "t")
    if rel_type in CAMPAIGN_LINK_TYPES:
        view = (
            f"WITH {keep}, r {{.source_refs, .claim_tlps, .attribute_tlp, restricted_refs: [_st_e IN {entries} "
            f"WHERE size(r.sources) = 0 OR NOT {entry_key('_st_e')} IN $kept_refs]}} AS _st_view "
        )
        tlp = link_tlp_expr("_st_view")
        tlp_set = (
            "r.tlp = CASE WHEN _st_tlp IS NULL THEN r.tlp WHEN r.tlp IS NULL THEN _st_tlp "
            f"WHEN {level_rank('_st_tlp')} > {level_rank('r.tlp')} THEN _st_tlp ELSE r.tlp END"
        )
    else:
        tlp_set = "r.tlp = _st_tlp"
    dropped = f"(_st_s IN _st_moved AND NOT any(_st_y IN _st_n_refs WHERE _st_y STARTS WITH _st_s + {_COLON}))"
    all_events = "_st_ev + _st_rev"
    return (
        # The type in the pattern gives the planner the seek by element id (without it: a scan of every link).
        f"MATCH (s)-[r:{rel_type}]->(t) WHERE elementId(r) = _id "
        f"WITH {keep}, {_settle_r_refs('r', '_st_x')} AS _st_ro, {_settle_r_entries('r', '_st_f')} AS _st_re "
        f"WITH {keep}, _st_ro, _st_re, apoc.coll.toSet(_st_ro + [_st_e IN _st_re | {entry_key('_st_e')}]) AS _st_keys "
        f"WITH {keep}, _st_ro, _st_re, "
        f"[_st_k IN _st_keys WHERE {ref_level('_st_k')} IN {open_}] AS _st_open, "
        f"[_st_k IN _st_keys WHERE NOT {ref_level('_st_k')} IN {open_} | {ref_level('_st_k')} + {_SEP} + _st_k] "
        # One entry per key at the strictest level (``_dedupe_entries`` below): amber at least.
        f"+ [_st_e IN _st_re WHERE {entry_key('_st_e')} IN $kept_refs "
        f"| {entry_level('_st_e')} + {_SEP} + {entry_key('_st_e')}] AS _st_closed "
        f"WITH {keep}, _st_open, "
        f"{sorted_set(f'[_st_x IN {as_list("r.source_refs")} WHERE NOT _st_x IN _st_ro] + _st_open')} AS _st_n_refs, "
        f"{_dedupe_entries(f'[_st_e IN {entries} WHERE NOT _st_e IN _st_re] + _st_closed', '_st_d')} AS _st_n_entries, "
        f"[_st_x IN _st_ro WHERE NOT _st_x IN _st_open | {ref_feed('_st_x')}] AS _st_moved, "
        f"[_st_v IN {as_list('r.misp_event_ids')} WHERE _st_v IS NOT NULL] AS _st_ev, "
        f"[_st_v IN {as_list('r.restricted_event_ids')} WHERE _st_v IS NOT NULL] AS _st_rev "
        f"WITH {keep}, _st_n_refs, _st_n_entries, _st_ev, _st_rev, _st_moved, "
        f"[_st_s IN {as_list('r.sources')} WHERE NOT {dropped}] + [_st_k IN _st_open | {ref_feed('_st_k')}] AS _st_kept, "
        f"[_st_s IN {as_list('r.sources')} WHERE {dropped} AND _st_s IN {_REPORT_FEEDS}] AS _st_dropped "
        f"WITH {keep}, _st_n_refs, _st_n_entries, _st_ev, _st_rev, _st_moved, "
        f"{sorted_set(f'_st_kept + {_bare_report_feeds_kept("r.attribute_tlp", "_st_kept", "_st_dropped", "_st_q")}')} "
        "AS _st_n_sources "
        "SET r.source_refs = _st_n_refs, "
        "r.restricted_refs = CASE WHEN size(_st_n_entries) = 0 THEN null ELSE _st_n_entries END, "
        "r.sources = _st_n_sources, "
        "r.misp_event_ids = CASE WHEN size(_st_n_sources) = 0 THEN [] "
        f"WHEN size(_st_n_entries) = 0 THEN {capped_event_ids(all_events, max_events)} "
        f"ELSE {capped_event_ids('_st_ev', max_events)} END, "
        "r.restricted_event_ids = CASE WHEN size(_st_n_entries) = 0 THEN null "
        f"WHEN size(_st_n_sources) = 0 OR size(_st_moved) > 0 THEN {capped_event_ids(all_events, max_events)} "
        f"WHEN size(_st_rev) = 0 THEN null ELSE {capped_event_ids('_st_rev', max_events)} END "
        f"{view}WITH {keep}, {tlp} AS _st_tlp "
        f"SET {tlp_set}"
    )


# ---------------------------------------------------------------------------
# The derive in Cypher (2026-12-19, slice S2a, build spec 0.4, S2-1)
# ---------------------------------------------------------------------------
# ``derive_with`` is the Cypher form of ``link_tlp.derive``: the compiler (``link_compiler``) groups a kind's
# assertions per pair and derives the link's public fields from them. A level is its position in ``TLP_LEVELS``, which
# is the total order of 0.4.1 (rank, then position: white before clear) because the ranks never fall along that tuple
# (checked here). Text sorts with ``apoc.coll.sort`` and compares with ``<``, both in Neo4j's order (UTF-16 code
# units), as ``link_tlp.text_order`` sorts the Python side. Double quotes only.
if any(TLP_RANK[a] > TLP_RANK[b] for a, b in zip(TLP_LEVELS, TLP_LEVELS[1:], strict=False)):  # pragma: no cover
    raise RuntimeError("TLP_LEVELS is no longer in rank order: derive_with needs another level order")
_DW_LEVELS = _cy_list(TLP_LEVELS)
_DW_RANKS = "[" + ", ".join(str(TLP_RANK[lvl]) for lvl in TLP_LEVELS) + "]"
_DW_OPEN = "[" + ", ".join(str(i) for i in sorted(TLP_LEVELS.index(lvl) for lvl in PUBLIC_TLP)) + "]"
_DW_UNKNOWN = TLP_LEVELS.index(UNKNOWN_TLP_GATES_AS)
_DW_WHITE_RANK = TLP_RANK["white"]
_DW_PRECEDENCE = "{" + ", ".join(f"{label}: {i}" for i, label in enumerate(PRECEDENCE)) + "}"
_DW_NO_PRECEDENCE = len(PRECEDENCE)
_DW_KINDS = _cy_list(ASSERTION_KINDS)
_DW_FAILED = "derive_with: an assertion list that is empty, malformed or outside the input domain"
# The variables the fragment binds; the assertion list may not use the prefix.
_DW_PREFIX = "_dw_"


def _dw_level_ord(expr: str, var: str) -> str:
    """Cypher: the position in ``TLP_LEVELS`` of the level ``expr`` names (``link_tlp.level_of``: trimmed, lower case,
    a ``tlp:`` prefix dropped); anything else, null and a value that is not a string included, is amber's."""
    s, t = f"{var}_s", f"{var}_t"
    whens = " ".join(f"WHEN {_cy_str(lvl)} THEN {i}" for i, lvl in enumerate(TLP_LEVELS))
    return (
        f'CASE WHEN valueType({expr}) STARTS WITH "STRING" THEN '
        f"[{s} IN [toLower(trim({expr}))] | [{t} IN "
        f'[CASE WHEN {s} STARTS WITH "tlp:" THEN trim(substring({s}, 4)) ELSE {s} END] | '
        f"CASE {t} {whens} ELSE {_DW_UNKNOWN} END][0]][0] "
        f"ELSE {_DW_UNKNOWN} END"
    )


def level_ord(expr: str, var: str) -> str:
    """Cypher: the position in ``TLP_LEVELS`` of the level ``expr`` names, as the derive reads a level (white 0 up to
    red 5; unknown, null and a value that is not a string at amber's 3). The positions are the total order of 0.4.1,
    so ``apoc.coll.max`` of them is ``link_tlp.strictest_total``. ``var`` prefixes the fragment's own variables
    (2026-12-19, S2b: the generators of the compiled kinds)."""
    if not var or not var.replace("_", "").isalnum() or var.startswith(_DW_PREFIX):
        raise ValueError(f"level_ord: not a plain variable prefix: {var!r}")
    return _dw_level_ord(expr, var)


def _dw_least(ords: str) -> str:
    """Cypher: the least open of a list of level positions (0.4.1); null for an empty list."""
    return f"apoc.coll.min({ords})"


def _dw_strictest(ords: str) -> str:
    """Cypher: the most restrictive of a list of level positions (0.4.1); null for an empty list."""
    return f"apoc.coll.max({ords})"


def _dw_well_formed(x: str) -> str:
    """Cypher: whether the assertion map ``x`` is one ``link_tlp.Assertion.of`` reads and ``link_tlp.derive`` accepts:
    ``kind`` R, F or C; ``feed`` and ``key`` text; ``stated`` null or a bool; ``events`` and ``cited`` null or lists;
    ``label`` null or text; ``conf`` null or a number; an R key a report ref and an F key none (0.5.3, D4)."""

    def typed(expr: str, kind: str) -> str:
        return f'valueType({expr}) STARTS WITH "{kind}"'

    return (
        "coalesce("
        f"{typed(x + '.kind', 'STRING')} AND {x}.kind IN {_DW_KINDS} "
        f"AND {typed(x + '.feed', 'STRING')} AND {typed(x + '.key', 'STRING')} "
        f"AND ({x}.stated IS NULL OR {typed(x + '.stated', 'BOOLEAN')}) "
        f"AND ({x}.events IS NULL OR {typed(x + '.events', 'LIST')}) "
        f"AND ({x}.cited IS NULL OR {typed(x + '.cited', 'LIST')}) "
        f"AND ({x}.label IS NULL OR {typed(x + '.label', 'STRING')}) "
        f"AND ({x}.conf IS NULL OR {typed(x + '.conf', 'INTEGER')} OR {typed(x + '.conf', 'FLOAT')}) "
        f'AND ({x}.kind = "C" OR ({x}.kind = "R") = {is_report_ref(x + ".key", "_dw_rp")}), false)'
    )


def _dw_source_refs(keys: str) -> str:
    """Cypher: ``source_refs`` (0.4.3.1), the sorted open ref keys of the key table ``keys``."""
    return f'apoc.coll.sort([_dw_y IN {keys} WHERE _dw_y.o IN {_DW_OPEN} AND _dw_y.key CONTAINS ":" | _dw_y.key])'


def _dw_or_null(expr: str, var: str) -> str:
    """Cypher: the list ``expr``, null when it is empty."""
    return f"[{var} IN [{expr}] | CASE WHEN size({var}) = 0 THEN null ELSE {var} END][0]"


def _dw_better(x: str, b: str) -> str:
    """Cypher: whether assertion ``x`` comes before ``b`` by the label rule (0.4.5): confidence descending (none as
    -1), then ``PRECEDENCE``, then label (none last)."""
    cx, cb = f"coalesce({x}.conf, -1.0)", f"coalesce({b}.conf, -1.0)"
    px = f"coalesce({_DW_PRECEDENCE}[{x}.label], {_DW_NO_PRECEDENCE})"
    pb = f"coalesce({_DW_PRECEDENCE}[{b}.label], {_DW_NO_PRECEDENCE})"
    label = f"({x}.label IS NOT NULL AND ({b}.label IS NULL OR {x}.label < {b}.label))"
    return f"({cx} > {cb} OR ({cx} = {cb} AND ({px} < {pb} OR ({px} = {pb} AND {label}))))"


def derive_with(var: str) -> str:
    """Cypher of the derive (build spec 0.4; 2026-12-19, S2a, S2-1): a ``CALL ({var}) {{ ... }}`` subquery that reads
    the assertion list ``var`` (maps with the fields of ``link_tlp.Assertion``: ``kind``, ``feed``, ``key``, ``level``,
    ``events``, ``label``, ``conf``, ``cited``, ``stated``; ``g``, ``rec`` and ``ref`` are not read) and the parameter
    ``$stating_join`` (true for a kind in ``link_tlp.STATING_JOIN``), and binds ``_v``, a map of the derived fields
    (``link_tlp.DERIVED_FIELDS``), and ``_unjoined``. Every field equals ``link_tlp.derive``'s, nulls and value types
    included (a confidence as a float; a list empty or null as the derive gives it); a differential test ties them.

    Event lists take ``capped_event_ids`` (0.4.6). It fails (``apoc.util.validatePredicate``) where the derive raises:
    no assertion, a malformed assertion, an R assertion whose key is no report ref or an F assertion on one (0.5.3,
    D4); the compile treats that as a failed batch (0.8). One difference stays: a level padded with a space that
    Cypher's ``trim`` keeps (a no-break space) reads as amber here and as its level in Python, only more closed."""
    if not var or not var.replace("_", "").isalnum() or not var.isascii() or var[0].isdigit():
        raise ValueError(f"derive_with: not a plain variable name: {var!r}")
    if var.startswith(_DW_PREFIX):
        raise ValueError(f"derive_with: the list variable may not start with {_DW_PREFIX!r}")
    a, x = "_dw_a", "_dw_x"
    norm = (
        f"[{x} IN {var} | {{kind: {x}.kind, feed: {x}.feed, key: {x}.key, o: {_dw_level_ord(x + '.level', '_dw_l')}, "
        f"ev: [_dw_e IN coalesce({x}.events, []) WHERE _dw_e IS NOT NULL | toString(_dw_e)], "
        f"label: {x}.label, conf: toFloat({x}.conf), "
        f"ci: [_dw_e IN coalesce({x}.cited, []) WHERE _dw_e IS NOT NULL | toString(_dw_e)], "
        f"st: coalesce({x}.stated = true, false)}}]"
    )
    key_level = (
        f'CASE WHEN _dw_k.key CONTAINS ":" THEN {_dw_strictest("_dw_k.os")} '
        f"WHEN any(_dw_o IN _dw_k.os WHERE _dw_o IN {_DW_OPEN}) "
        f"THEN {_dw_least(f'[_dw_o IN _dw_k.os WHERE _dw_o IN {_DW_OPEN}]')} "
        f"ELSE {_dw_strictest('_dw_k.os')} END"
    )
    entry = f"{_DW_LEVELS}[_dw_y.o] + {_SEP} + _dw_y.key"
    best = f"reduce(_dw_b = null, {x} IN _dw_p | CASE WHEN _dw_b IS NULL OR {_dw_better(x, '_dw_b')} THEN {x} ELSE _dw_b END)"
    r_part = (
        "CASE WHEN size(_dw_rk) = 0 THEN null "
        f"WHEN _dw_join AND any(_dw_y IN _dw_rk WHERE _dw_y.st) THEN {_dw_least('[_dw_y IN _dw_rk WHERE _dw_y.st | _dw_y.o]')} "
        f"WHEN _dw_join THEN {_dw_strictest('[_dw_y IN _dw_rk | _dw_y.o]')} "
        f"ELSE {_dw_least('[_dw_y IN _dw_rk | _dw_y.o]')} END"
    )
    restricted_events = capped_event_ids(
        f"reduce(_dw_acc = [], {x} IN [_dw_z IN {a} WHERE NOT _dw_z.key IN _dw_ok] | _dw_acc + {x}.ev)"
    )
    claims = f'apoc.coll.sort([_dw_y IN _dw_kt WHERE "C" IN _dw_y.kinds | {entry}])'
    f_open = f'[_dw_y IN _dw_kt WHERE _dw_y.o IN {_DW_OPEN} AND "F" IN _dw_y.kinds | _dw_y.o]'
    return (
        f"CALL ({var}) {{ "
        f"WITH {var} WHERE apoc.util.validatePredicate("
        f"size({var}) = 0 OR any({x} IN {var} WHERE NOT {_dw_well_formed(x)}), {_cy_str(_DW_FAILED)}, []) "
        f"WITH {norm} AS {a} "
        f"WITH {a}, [_dw_kk IN apoc.coll.toSet([{x} IN {a} | {x}.key]) | {{key: _dw_kk, "
        f"os: [{x} IN {a} WHERE {x}.key = _dw_kk | {x}.o], kinds: [{x} IN {a} WHERE {x}.key = _dw_kk | {x}.kind], "
        f'st: any({x} IN {a} WHERE {x}.key = _dw_kk AND {x}.kind = "R" AND {x}.st)}}] AS _dw_k0 '
        f"WITH {a}, [_dw_k IN _dw_k0 | {{key: _dw_k.key, kinds: _dw_k.kinds, st: _dw_k.st, o: {key_level}}}] AS _dw_kt "
        f"WITH {a}, _dw_kt, [_dw_y IN _dw_kt WHERE _dw_y.o IN {_DW_OPEN} | _dw_y.key] AS _dw_ok "
        f"WITH {a}, _dw_kt, _dw_ok, [{x} IN {a} WHERE {x}.key IN _dw_ok AND {x}.o IN {_DW_OPEN}] AS _dw_c, "
        f'[_dw_y IN _dw_kt WHERE "R" IN _dw_y.kinds] AS _dw_rk '
        f"WITH {a}, _dw_kt, _dw_ok, _dw_c, _dw_rk, "
        f"apoc.coll.sort([_dw_y IN _dw_kt WHERE NOT _dw_y.o IN {_DW_OPEN} | {entry}]) AS _dw_rr, "
        f"CASE WHEN size(_dw_c) > 0 THEN _dw_c ELSE {a} END AS _dw_p, "
        f'[_dw_y IN _dw_kt WHERE NOT "R" IN _dw_y.kinds | _dw_y.o] AS _dw_parts, '
        f"($stating_join = true AND any(_dw_y IN _dw_rk WHERE {_DW_RANKS}[_dw_y.o] > {_DW_WHITE_RANK})) AS _dw_join "
        f"WITH {a}, _dw_kt, _dw_ok, _dw_c, _dw_rr, _dw_p, _dw_parts, {r_part} AS _dw_rp, "
        "(_dw_join AND NOT any(_dw_y IN _dw_rk WHERE _dw_y.st)) AS _dw_u "
        f"WITH {a}, _dw_kt, _dw_ok, _dw_c, _dw_rr, _dw_p, _dw_u, {best} AS _dw_best, "
        f"{_dw_least('_dw_parts + CASE WHEN _dw_rp IS NULL THEN [] ELSE [_dw_rp] END')} AS _dw_t "
        "RETURN {"
        f"sources: apoc.coll.sort(apoc.coll.toSet([{x} IN _dw_c | {x}.feed])), "
        f"source_refs: {_dw_source_refs('_dw_kt')}, "
        "restricted_refs: CASE WHEN size(_dw_rr) = 0 THEN null ELSE _dw_rr END, "
        f"misp_event_ids: {capped_event_ids(f'reduce(_dw_acc = [], {x} IN _dw_c | _dw_acc + {x}.ev)')}, "
        "restricted_event_ids: CASE WHEN size(_dw_rr) = 0 THEN null "
        f"ELSE {_dw_or_null(restricted_events, '_dw_re')} END, "
        f"claim_tlps: {_dw_or_null(claims, '_dw_cl')}, "
        f"attribute_tlp: {_DW_LEVELS}[{_dw_least(f_open)}], "
        f"tlp: CASE WHEN {_DW_RANKS}[_dw_t] <= {_DW_WHITE_RANK} THEN null ELSE {_DW_LEVELS}[_dw_t] END, "
        "match_type: _dw_best.label, confidence_score: _dw_best.conf, "
        f"cited_ids: {_dw_or_null(f'apoc.coll.sort(apoc.coll.toSet(reduce(_dw_acc = [], {x} IN _dw_p | _dw_acc + {x}.ci)))', '_dw_ci')}"
        "} AS _v, _dw_u AS _unjoined }"
    )


_CF_AMBER = TLP_LEVELS.index(UNKNOWN_TLP_GATES_AS)


def _cf_list(expr: str) -> str:
    """Cypher: the stored value ``expr`` as a list of text (``link_tlp._stored_list``): null as ``[]``, a scalar as a
    one-element list, null items dropped."""
    listed = f'CASE WHEN {expr} IS NULL THEN [] WHEN valueType({expr}) STARTS WITH "LIST" THEN {expr} ELSE [{expr}] END'
    return f"[_cf_x IN {listed} WHERE _cf_x IS NOT NULL | toString(_cf_x)]"


def _cf_entry(text: str) -> str:
    """Cypher map ``{k, o}`` of a stored entry (``link_tlp._stored_entry``): the key after the first ``|`` and the
    level position of the part before it; a text without ``|`` is a key at amber."""
    level = f"split({text}, {_SEP})[0]"
    return (
        f"CASE WHEN {text} CONTAINS {_SEP} THEN {{k: substring({text}, size({level}) + 1), "
        f"o: {_dw_level_ord(level, '_cf_l')}}} ELSE {{k: {text}, o: {_CF_AMBER}}} END"
    )


def closed_form(rel_var: str) -> str:
    """Cypher map: the closed form of the stored link ``rel_var`` (build spec 0.6.3, graft 3; 2026-12-19, S2a), the
    fields of ``link_tlp.CLOSED_FORM_FIELDS``: the stored values moved to the restricted side, nothing opened
    (``link_tlp.closed_form`` is its Python model; a differential test ties them). ``restricted_refs``: per key the
    strictest of its stored entry, ``amber|<ref>`` per stored ``source_refs`` entry and ``amber|<feed>`` per stored
    ``sources`` feed with no ref in ``source_refs``; ``restricted_event_ids``: the capped union of both stored event
    lists; the open lists ``[]``; ``claim_tlps`` raised to at least amber; ``attribute_tlp`` null; ``tlp`` at least
    amber. The link compiler adds ``updated_at``. It reads the stored link: it is not a generator. Double quotes
    only."""
    r = rel_var
    refs = _cf_list(f"{r}.source_refs")
    entries = (
        f"[_cf_s IN {_cf_list(f'{r}.restricted_refs')} | {_cf_entry('_cf_s')}] "
        f"+ [_cf_s IN {refs} | {{k: _cf_s, o: {_CF_AMBER}}}] "
        f"+ [_cf_f IN {_cf_list(f'{r}.sources')} WHERE NOT any(_cf_s IN {refs} WHERE split(_cf_s, {_COLON})[0] = _cf_f) "
        f"| {{k: _cf_f, o: {_CF_AMBER}}}]"
    )
    restricted = (
        f"[_cf_es IN [{entries}] | apoc.coll.sort([_cf_k IN apoc.coll.toSet([_cf_y IN _cf_es | _cf_y.k]) | "
        f"{_DW_LEVELS}[apoc.coll.max([_cf_y IN _cf_es WHERE _cf_y.k = _cf_k | _cf_y.o])] + {_SEP} + _cf_k])][0]"
    )
    events = capped_event_ids(f"{_cf_list(f'{r}.restricted_event_ids')} + {_cf_list(f'{r}.misp_event_ids')}")
    claims = (
        f"apoc.coll.sort(apoc.coll.toSet([_cf_s IN {_cf_list(f'{r}.claim_tlps')} | "
        f"[_cf_y IN [{_cf_entry('_cf_s')}] | "
        f"{_DW_LEVELS}[CASE WHEN _cf_y.o > {_CF_AMBER} THEN _cf_y.o ELSE {_CF_AMBER} END] + {_SEP} + _cf_y.k][0]]))"
    )
    tlp = f"[_cf_t IN [{_dw_level_ord(f'{r}.tlp', '_cf_tl')}] | CASE WHEN _cf_t > {_CF_AMBER} THEN _cf_t ELSE {_CF_AMBER} END][0]"
    return (
        "{sources: [], source_refs: [], misp_event_ids: [], "
        f"restricted_refs: {_dw_or_null(restricted, '_cf_rr')}, "
        f"restricted_event_ids: {_dw_or_null(events, '_cf_re')}, "
        f"claim_tlps: {_dw_or_null(claims, '_cf_cl')}, "
        f"attribute_tlp: null, tlp: {_DW_LEVELS}[{tlp}]}}"
    )


def row_candidates(row: str = "row") -> str:
    """Cypher: the one assertion of a sync row (``Neo4jClient.create_misp_relationships_batch``): its feed, refs,
    MISP event, kind and level."""
    return (
        f"[{{feed: {row}.source, refs: coalesce({row}.source_refs, []), "
        f'events: CASE WHEN {row}.misp_event_id IS NULL OR {row}.misp_event_id = "" THEN [] '
        f"ELSE [{row}.misp_event_id] END, kind: {row}.kind, level: {row}.tlp}}]"
    )


# ---------------------------------------------------------------------------
# Curated packages (2026-10)
# ---------------------------------------------------------------------------
# The claims a curated package may carry, by predicate and subject label:
# (relationship type, object label, object key). Shared by the MISP→Neo4j sync (which turns
# claims into relationships) and ``scripts/import_curated_package.py`` (which validates a
# package before it reaches MISP).
CURATED_PREDICATES: Dict[str, Dict[str, Tuple[str, str, str]]] = {
    "uses_technique": {"ThreatActor": ("EMPLOYS_TECHNIQUE", "Technique", "mitre_id")},
    "implements_technique": {"Malware": ("IMPLEMENTS_TECHNIQUE", "Technique", "mitre_id")},
    "uses_malware": {"ThreatActor": ("USES_MALWARE", "Malware", "name")},
    "uses_tool": {"ThreatActor": ("USES_TOOL", "Tool", "mitre_id")},
    "exploits": {"ThreatActor": ("EXPLOITS", "CVE", "cve_id"), "Malware": ("EXPLOITS", "CVE", "cve_id")},
}
CURATED_CLAIMS_PREFIX = "CURATED_CLAIMS:"
CURATED_CLAIM_CONFIDENCE = 0.85
