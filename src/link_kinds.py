"""The compiled link kinds and their generators (2026-12-19, slice S2b, build spec S2-3, S2-5, S2-16, 0.5).

Each kind is registered in ``link_compiler``'s registry when that module is imported; ``link_compiler.compile_kind``
compiles it and ``link_compiler.debug_kind`` returns its assertions. 2026-12-19 (S2c): the compiler is their only
writer: the sync's settle compiles them over the nodes its run touched (``link_compiler.settle_kinds``, with the
lookups ``k5_visit_lookup`` and ``k6_visit_lookup``), and the relationship build compiles every start node; the sync's
report and tag rows and build steps 2d, 9 and 9b are gone.

**K5** ``ATTRIBUTED_TO`` Malware -> ThreatActor (start node: the malware):

* ``report_join``: an OTX report (``ThreatReport``) that links the malware with ``REPORTS_MALWARE`` and the actor with
  ``REPORTS_ACTOR`` (``link_tlp.stated_pair_match``), unless its pulse names several actors (``$k5_several_refs``,
  0.5.5). One R assertion per report: its ref, the report node's events, ``stated``.
* ``g2d``: the pair table (0.5.5, ``$k5_pairs``): one row per ``pp`` entry of every Indicator OTX record entry, after
  today's name resolution of step 2d and the several-actor filter, read once per pass (``read_k5_params``). A pair
  with a pulse id gives R ``alienvault_otx:<pid>`` (the pid's report events, or the carrying record's event when the
  pid has no report node); a pair without one gives F ``alienvault_otx`` at the strictest of the carrying record's
  level (its ``l``, the map level of its report refs, amber when closed) and the two nodes' OTX record levels (each
  record's ``l``, amber at least when it is closed; red when the edge holds an entry the read skipped, 2026-12-19,
  S2c), with the events both nodes' OTX records share (GAP-8, GAP-9). An entry skipped on the carrying indicator's
  OTX edge adds one red row for each pair without a pulse id the edge's records of the entry form state (2026-12-20,
  owner decision). ``stated`` by the lazy join (0.5.6).
* ``facts``: the malware's ``link_facts`` with ``t`` = ``ATTRIBUTED_TO`` and ``to`` = ``ThreatActor``, the actor
  matched by name or alias as the sync's tag row matched it. One assertion per ref (R for a report ref), else one
  keyed by the fact's feed; the fact's level, event, label, confidence and cited ids. A ref of a pulse that names
  several actors (``$k5_several_refs``) asserts nothing (2026-12-19, S2c, owner decision: such a pulse gives no
  attribution from any source, a hand-added tag included; an analyst states one with a curated claim).

The settle visits the whole of K5 whenever its run touched an OTX input of the kind (an OTX indicator, actor or
malware, or an OTX report ref; ``k5_visit_lookup``; 2026-12-19, S2c, owner decision).

**K6** ``INDICATES`` Indicator -> Malware (start node: the indicator):

* ``report_join``: an OTX report that links the indicator with ``REPORTS_INDICATOR`` and the malware with
  ``REPORTS_MALWARE``. One R assertion per report, as for K5.
* ``g9``: per record entry of any feed with a family label ``mf``: the malware the label resolves to (step 9's name
  resolution, ``$family_targets``, read once per pass by ``read_k6_params``), one R assertion per report ref the
  record carries (``stated`` by the lazy join), one F assertion keyed by the record's feed when it carries none
  (``malware_family``, 0.8). No fallback to the feed families of the node (O-D10). An entry a read skips asserts
  one red F keyed by its edge's feed for each family label of the edge's records of the entry form that carry no ref
  (on a feed that is not a report feed, of every record of the form; 2026-12-20, owner decision; ``_records``
  *lost*).
* ``g9b``: per OTX record entry with pulse families ``pf`` (the record's own list, never the node's): the malware named
  by any name variant of a family (``cypher_family_name_variants``, placeholders skipped), one R assertion per report
  ref of that record, F ``alienvault_otx`` when it has none (GAP-7) (``otx_pulse``, 0.6). A broad R ref takes the
  report node's events (``$k6_report_events``), else the record's event (GAP-10). An entry a read skips on the OTX
  edge asserts one red F ``alienvault_otx`` for each malware a pulse family of the edge's records of the entry form
  that carry no ref names (2026-12-20, owner decision).
* ``facts``: the indicator's ``link_facts`` with ``t`` = ``INDICATES`` and ``to`` = ``Malware``, the malware matched by
  name or alias as the sync's tag row matched it.

**K7** ``INDICATES`` Indicator -> CVE (start node: the indicator): ``report_join`` over ``REPORTS_INDICATOR`` and
``REPORTS_CVE``. No several-actor rule and no cap (the sync's report caps go, Q5).

Levels (0.5.3): an R ref takes its map level (``$link_levels``; white for a report node at white; the record's level
for a feed without report nodes, ``$link_bare_feeds``). A record or fact raises a ref it carries to its own level
when that is stricter than the map level of every report ref it carries, and to at least amber when it is closed (an
``x`` present and not ``false``, ``link_records.is_closed_entry``; 2026-12-20); for a report join the records on either
end that carry the joined ref raise it (O-C10). Records are the ``record_tlps`` entries of the node's item edges; an
item edge without entries and without facts (a graph written before S1) is read as one record per ref at the edge's
level, a null level as amber (0.2.4, GAP-17). A record entry a read skips (not of the entry form,
``link_records.has_entry_form``) reads as a closed record at ``link_tlp.MALFORMED_REF_LEVEL`` (red) that carries its
edge's refs and states no pair, no pulse family and no report ref (2026-12-19, S2c): a pair without a pulse id whose
malware or actor holds one on its OTX edge, and a report join whose end holds one on an edge that carries the joined
ref, read red. It also adds one red assertion for every key without a ref that a record of the entry form on its edge
states (2026-12-20, owner decision; ``_LOST_KEYS``): g9's and g9b's family keys of the feed and K5's pairs without a
pulse id; a key of a report ref reads red through D3.

Start nodes by identity (S2-16): every generator reads the start node the compiler binds by element id, its own item
edges and its own report links; no generator, fact match or lookup finds an Indicator by its value.

Every fragment uses double quotes only. Logs print counts only.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import link_compiler as lc
import link_tlp
from attack_software_names import (
    CYPHER_FOLDED_FAMILIES_READ,
    CYPHER_SOFTWARE_ID_SUFFIX,
    cypher_family_name_variants,
    folded_family_names,
)
from canonical_threat_actors import (
    INDICATOR_MARKED_RECORDS_QUERY,
    OTX_REPORT_REF_PREFIX,
    REPORT_ACTORS_QUERY,
    CanonicalReference,
    canonical_actor_names,
    load_canonical_reference,
    several_actor_reports,
)
from family_resolution import CYPHER_MALWARE_NAMES_READ, resolve_feed_families
from link_records import ENTRY_PARAMS, cypher_entries_of_form, cypher_entry_closed, cypher_entry_of_form
from node_identity import _REJECTED_PLACEHOLDER_NAMES
from relationship_provenance import is_report_ref, level_ord, native_as_list
from report_records import TLP_LEVELS, TLP_RANK, UNKNOWN_TLP_GATES_AS

logger = logging.getLogger(__name__)

__all__ = [
    "K5",
    "K6",
    "K7",
    "K5_SPEC",
    "K6_SPEC",
    "K7_SPEC",
    "K5_PARAMS",
    "K6_PARAMS",
    "FAMILY_LABELS_QUERY",
    "PAIR_TABLE_QUERY",
    "REPORT_EVENTS_QUERY",
    "k5_visit_lookup",
    "k6_visit_lookup",
    "read_k5_params",
    "read_k6_params",
]

K5: link_tlp.Kind = ("ATTRIBUTED_TO", "Malware", "ThreatActor")
K6: link_tlp.Kind = ("INDICATES", "Indicator", "Malware")
K7: link_tlp.Kind = ("INDICATES", "Indicator", "CVE")
OTX = link_tlp.OTX_FEED
# The labels and confidences of the generators (build spec 0.5.7, golden D10).
OTX_PULSE_LABEL = "otx_pulse"
OTX_PULSE_CONF = 0.6
_MITRE_SOURCE_ID = "mitre_attck"

_LEVELS = "[" + ", ".join(f'"{lvl}"' for lvl in TLP_LEVELS) + "]"
_RANKS = "[" + ", ".join(str(TLP_RANK[lvl]) for lvl in TLP_LEVELS) + "]"
_AMBER = TLP_LEVELS.index(UNKNOWN_TLP_GATES_AS)
_WHITE_RANK = TLP_RANK["white"]


# --------------------------------------------------------------------------- #
# Shared fragments
# --------------------------------------------------------------------------- #


# 2026-12-19 (S2c, follow-up b): the filter of a generator's ``record_tlps`` and ``link_facts`` entries: the entries of
# ``link_records.ENTRY_FORM`` (``cypher_entries_of_form``; the statements take ``link_records.ENTRY_PARAMS``, set by
# ``link_compiler._cypher_params``). An entry is corrupt exactly when it is not of that form, in every read and every
# pass, so a result never depends on which other entries a batch holds (an entry APOC parses but the form leaves out,
# such as a nested object, is skipped as one it cannot parse). A record entry a read skips reads as a closed record at
# ``link_tlp.MALFORMED_REF_LEVEL`` (red) that carries its edge's refs (``_records``) and states no pair, no pulse family
# and no report ref of its own. It raises to red the levels read from the records that carry a ref it carries (a
# report join's carriers, on either end) and from a node's own OTX records (a pair without a pulse id: the malware's
# and the actor's). A key of a report ref reads red through D3 as well: the levels map forces the edge's refs red.
#
# 2026-12-20 (owner decision, fail closed): a key without a ref (0.4.2.3: open when one of its assertions is open, else
# at the strictest) has no ref for D3 to force, so it would fall to the other records' level when the lost record was
# the strictest. Wherever a link's level is read from a node's own records, the skipped entry therefore adds one red
# assertion, with no event, for every key without a ref that a record of the entry form on the same edge states:
#
# * g9 (any feed): one red F keyed by the edge's feed per family label (``mf``) of such a record (``_records``
#   *lost* ``"mf"``, the skipped record's ``smf``);
# * g9b (OTX): one red F ``alienvault_otx`` per malware a pulse family (``pf``) of such a record names (*lost*
#   ``"pf"``, ``spf``);
# * K5's pair table (``read_k5_params``): one red row per pair without a pulse id (malware, actor) a record of the
#   entry form on an Indicator's OTX edge holding the skipped entry states (F ``alienvault_otx``).
#
# On a report feed g9 and g9b count a record that carries no ref (a key of a report ref stays covered by D3 and is not
# doubled); a pair without a pulse id is the feed's key whatever refs its record carries. On a feed that is not a
# report feed (ThreatFox, MalwareBazaar, Feodo Tracker) g9 counts every record of the form, those with a ref too (the
# owner's accepted reading: such a record asserts under its ref, and a red key of the feed beside it changes no
# level). A key a red assertion keeps red still opens when a record of the form asserts it open (0.4.2.3, unchanged).
# The report joins and every R key read from records are report refs, covered by D3. Not covered: a key no record of
# the form on the skipped entry's edge states gets nothing, as a ref only the skipped entry names is not forced; it
# reads at the level of its other statements (a pair without a pulse id another indicator's OTX record states, the F
# ``misp`` key of a tag fact on the same edge), amber where the lost record was red, and has no link only when nothing
# else states it; a key of a ref that is not a report ref (a ThreatFox id), which D3 does not force and which reads at
# the strictest of the records of the form and the facts that carry it; and the keys of a skipped fact entry
# (``link_facts``: no record; D3 forces its edge's report refs only).
_LOST_KEYS = ("mf", "pf")


def _records(
    node: str, p: str, feed: Optional[str] = None, contains: Optional[str] = None, lost: Optional[str] = None
) -> str:
    """Cypher list: the records of *node*'s item edges (to *feed*'s ``Source`` only, when given) as maps ``{a, f, l,
    r, x, es, mf, pf}``: per ``record_tlps`` entry its key, the edge's feed, its level, refs, whether it is closed
    (an ``x`` present and not ``false``, ``link_records.cypher_entry_closed``; 2026-12-20), its event as a list, its
    family label (``mf``, or null) and its pulse families (``pf``, a list); an item edge with neither list (a graph
    written before S1, 0.2.4) as one record per ref, or one with no ref, at the edge's level (null as amber) with the
    edge's events and no family. A curated edge (facts only) gives none. *p*
    prefixes the variables. *contains* (2026-12-19, S2c, follow-up h): a Cypher text; only the entries whose text
    holds it are parsed (a filter before the parse: the caller still tests the parsed refs). S2c, follow-up b: only
    the entries of ``link_records.ENTRY_FORM`` are parsed (``cypher_entries_of_form``, matched once per edge), and an
    edge with an entry of another form gives one more record (2026-12-19, S2c): closed, at
    ``link_tlp.MALFORMED_REF_LEVEL``, with the edge's refs, no event, no family and no pulse families. It raises every
    level the node's records raise (a pair without a pulse id, a report join's carriers); *contains* does not filter
    it. *lost* (2026-12-20, owner decision; ``_LOST_KEYS``): ``"mf"`` (g9's read) or ``"pf"`` (g9b's): the skipped
    record also holds ``smf`` or ``spf``, the distinct family labels (``mf``, as text) or pulse families (``pf``) of
    the edge's records of the entry form that assert a key without a ref of the edge's feed: on a report feed
    (``link_tlp.REPORT_FEEDS``) the records that carry no ref (a key of a report ref reads red through D3), on
    another feed every record (the owner's accepted reading: a record with a ref of such a feed asserts under its ref,
    and a red key of the feed beside it changes no level). The generator asserts them red, keyed by the feed."""
    where = f' WHERE {p}s.source_id = "{feed}"' if feed else ""
    kept = f"{p}k"
    entries = f"[{p}y IN {kept} WHERE {p}y CONTAINS {contains}]" if contains else kept
    entry = (
        f"[{p}m IN [apoc.convert.fromJsonMap({p}t)] | {{a: {p}m.a, f: {p}e.f, l: {p}m.l, "
        f"r: {native_as_list(f'{p}m.r')}, x: {cypher_entry_closed(p + 'm')}, "
        f"es: CASE WHEN {p}m.e IS NULL THEN [] ELSE [toString({p}m.e)] END, "
        f"mf: {p}m.mf, pf: {native_as_list(f'{p}m.pf')}}}][0]"
    )
    level = f'coalesce({p}e.sf.tlp, "{UNKNOWN_TLP_GATES_AS}")'
    events = f"[{p}v IN {native_as_list(f'{p}e.sf.misp_event_ids')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    refs = f"[{p}v IN {native_as_list(f'{p}e.sf.source_refs')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    bare = f"f: {p}e.f, l: {level}, x: false, es: {events}, mf: null, pf: []"
    fallback = (
        f"CASE WHEN size({refs}) = 0 THEN [{{a: null, {bare}, r: []}}] "
        f"ELSE [{p}f IN {refs} | {{a: null, {bare}, r: [{p}f]}}] END"
    )
    parsed = f"[{p}t IN {entries} | {entry}]"
    named = ""
    if lost is not None:
        w, c, v, acc = f"{p}w", f"{p}c", f"{p}rv", f"{p}la"
        report_feeds = "[" + ", ".join(f'"{f}"' for f in link_tlp.REPORT_FEEDS) + "]"
        # The records counted: on a feed that is not a report feed every one; on a report feed those that assert the
        # feed's key, an r that is empty or holds a null (_per_record_body keys a null ref by the feed).
        keyed = f"(NOT {p}e.f IN {report_feeds} OR size({c}.r) = 0 OR any({v} IN {c}.r WHERE {v} IS NULL))"
        if lost == "mf":
            values = (
                f'[{c} IN {w} WHERE {c}.mf IS NOT NULL AND trim(toString({c}.mf)) <> "" AND {keyed} | toString({c}.mf)]'
            )
        elif lost == "pf":
            values = f"reduce({acc} = [], {c} IN {w} | {acc} + CASE WHEN {keyed} THEN {c}.pf ELSE [] END)"
        else:
            raise ValueError(f"_records: lost is one of {_LOST_KEYS}, not {lost!r}")
        named = f", s{lost}: apoc.coll.toSet({values})"
    skipped = (
        f"CASE WHEN size({kept}) < size({p}e.sf.record_tlps) "
        f'THEN [{{a: null, f: {p}e.f, l: "{link_tlp.MALFORMED_REF_LEVEL}", r: {refs}, x: true, es: [], '
        f"mf: null, pf: []{named}}}] ELSE [] END"
    )
    form = cypher_entries_of_form(p + "e.sf.record_tlps", p + "q")
    if lost is not None:
        records = f"[{kept} IN [{form}] | [{p}w IN [{parsed}] | {p}w + {skipped}][0]][0]"
    else:
        records = f"[{kept} IN [{form}] | {parsed} + {skipped}][0]"
    return (
        f"reduce({p}acc = [], {p}e IN [({node})-[{p}r:SOURCED_FROM]->({p}s:Source){where} "
        f"| {{sf: {p}r, f: {p}s.source_id}}] | "
        f"{p}acc + CASE WHEN {p}e.sf.record_tlps IS NOT NULL THEN {records} "
        f"WHEN {p}e.sf.link_facts IS NULL THEN {fallback} ELSE [] END)"
    )


def _map_ord(ref: str, record_ord: str, p: str, unforced: bool = False) -> str:
    """Cypher: the map level (0.5.3) of the report ref *ref*, as a level position: its level in ``$link_levels``;
    else the record's (*record_ord*) when its feed has no report node; else white. *unforced* (2026-12-19, S2c): a ref
    forced red by a corrupt entry (D3) reads at its level without the forcing (``$link_unforced``,
    ``link_tlp.LinkLevels.unforced_param``; ``""`` as no level)."""
    if not unforced:
        return (
            f"CASE WHEN $link_levels[{ref}] IS NOT NULL THEN {level_ord(f'$link_levels[{ref}]', p + 'm')} "
            f'WHEN split({ref}, ":")[0] IN $link_bare_feeds THEN {record_ord} ELSE 0 END'
        )
    u = f"{p}u"
    level = (
        f"CASE WHEN $link_unforced[{ref}] IS NULL THEN $link_levels[{ref}] "
        f'WHEN $link_unforced[{ref}] = "" THEN null ELSE $link_unforced[{ref}] END'
    )
    return (
        f"[{u} IN [{level}] | CASE WHEN {u} IS NOT NULL THEN {level_ord(u, p + 'm')} "
        f'WHEN split({ref}, ":")[0] IN $link_bare_feeds THEN {record_ord} ELSE 0 END][0]'
    )


def _raised(record: str, key: str, m_ord: str, p: str) -> str:
    """Cypher: the level position of the R ref *key* (map level *m_ord*) as the record (or fact) *record* that carries
    it raises it (0.5.3, O-C10): at least amber and at least the record's level when the record is closed; the
    record's level when it is stricter than the map level of every report ref the record carries (*key* at
    *m_ord*); else *m_ord*. 2026-12-19 (S2c): the other refs are read at their level without D3's forcing
    (``_map_ord`` *unforced*): a ref forced red by a corrupt entry on another edge says nothing of this record's
    level, so it never explains it away (the forced ref itself still reads red through its own map level)."""
    lo = f"{p}lo"
    others = (
        f"[{p}s IN {record}.r WHERE {p}s <> {key} AND {is_report_ref(p + 's', p + 'q')} "
        f"| {_map_ord(p + 's', lo, p + 'o', unforced=True)}]"
    )
    return (
        f"[{lo} IN [{level_ord(record + '.l', p + 'l')}] | "
        f"CASE WHEN {record}.x THEN apoc.coll.max([{m_ord}, {lo}, {_AMBER}]) "
        f"WHEN {lo} > apoc.coll.max([{m_ord}] + {others}) THEN {lo} ELSE {m_ord} END][0]"
    )


def _events(expr: str, p: str) -> str:
    """Cypher: the stored event list *expr* as text, nulls dropped."""
    return f"[{p}v IN {native_as_list(expr)} WHERE {p}v IS NOT NULL | toString({p}v)]"


def _assertion(g: str, kind: str, key: str, level_pos: str, events: str, stated: str, rec: str) -> str:
    """Cypher map: one OTX-pulse assertion (0.3) at the level position *level_pos*."""
    return (
        f'{{g: "{g}", kind: {kind}, feed: "{OTX}", key: {key}, level: {_LEVELS}[{level_pos}], events: {events}, '
        f'label: "{OTX_PULSE_LABEL}", conf: {OTX_PULSE_CONF}, cited: [], stated: {stated}, rec: {rec}}}'
    )


def _report_join(kind: link_tlp.Kind, p: str, exclude: Optional[str] = None) -> str:
    """The report join of *kind* (0.5.3, 0.5.4): one R assertion per OTX report that links both ends through
    EdgeGuard's report links, expanded from the bound start node (no ``record_ref`` seek, 0.6.2.4). Its level is the
    ref's map level raised by the records on either end that carry the ref; its events are the report node's.
    *exclude*: a parameter list of refs left out (the several-actor set of K5).

    2026-12-19 (S2c, follow-up h): the start node's records that carry a ref are read once per start node that has a
    joined report (not once per joined row), and the end node's are parsed only for the entries whose text holds the
    joined ref (the parsed refs decide)."""
    rp, ref, ns = f"{p}rp", f"{p}ref", f"{p}ns"
    match = link_tlp.stated_pair_match(
        kind, "n", f"e:{kind[2]}", report=rp, start_link=f"{p}a", end_link=f"{p}b", ref_prefix=link_tlp.OTX_REF_PREFIX
    )
    skip = f"WHERE NOT {ref} IN {exclude} " if exclude else ""
    m_ord = f"{p}m"
    carriers = f"[{p}c IN {ns} + {_records('e', p + 'e', contains=ref)} WHERE {ref} IN {p}c.r]"
    level = f"apoc.coll.max([{m_ord}] + [{p}x IN {p}cs | {_raised(p + 'x', ref, m_ord, p + 'r')}])"
    map_level = level_ord(f'coalesce($link_levels[{ref}], "white")', p + "k")
    rows = f"{p}rows"
    return (
        f"MATCH {match} "
        f"WITH n, collect({{e: e, rp: {rp}}}) AS {rows} "
        f"WITH n, {rows}, [{p}c IN {_records('n', p + 'n')} WHERE size({p}c.r) > 0] AS {ns} "
        f"UNWIND {rows} AS {p}row "
        f"WITH n, {p}row.e AS e, {p}row.rp AS {rp}, {ns} "
        f"WITH n, e, {ns}, {rp}, toString({rp}.record_ref) AS {ref} {skip}"
        f"WITH n, e, {rp}, {ref}, {map_level} AS {m_ord}, {carriers} AS {p}cs "
        f"RETURN e, "
        + _assertion("report_join", '"R"', ref, level, _events(f"{rp}.misp_event_ids", p + "ev"), "true", ref)
        + " AS a"
    )


# --------------------------------------------------------------------------- #
# K5 ATTRIBUTED_TO Malware -> ThreatActor
# --------------------------------------------------------------------------- #

K5_PARAMS = ("k5_pairs", "k5_several_refs")


def _g2d_body() -> str:
    """g2d (0.5.5): the pair table's rows of the start malware, each the actor's element id, the pid or null, and the
    carrying record (``l``, ``r``, ``x``, ``e``, ``rec``), with whether the pid has a report node and its events."""
    row, key, lo = "_k5p_row", "_k5p_key", "_k5p_lo"
    m_ord = (
        f"CASE WHEN $link_levels[{key}] IS NOT NULL THEN {level_ord(f'$link_levels[{key}]', '_k5p_ml')} "
        f'WHEN "{OTX}" IN $link_bare_feeds THEN {lo} WHEN {row}.has_report THEN 0 ELSE {_AMBER} END'
    )
    pid_level = _raised(row, key, "_k5p_m", "_k5p_r")
    stated_refs = (
        "["
        + link_tlp.stated_pair_match(K5, "n", "e", report="_k5p_rp", start_link="_k5p_ja", end_link="_k5p_jb")
        + " | toString(_k5p_rp.record_ref)]"
    )
    bare_level = (
        f"apoc.coll.max([{lo}] + [_k5p_s IN {row}.r WHERE {is_report_ref('_k5p_s', '_k5p_q')} "
        f"| {_map_ord('_k5p_s', lo, '_k5p_bo')}] "
        f"+ CASE WHEN {row}.x THEN [{_AMBER}] ELSE [] END "
        f"+ [_k5p_c IN _k5p_mr + _k5p_ar | CASE WHEN _k5p_c.x "
        f"THEN apoc.coll.max([{level_ord('_k5p_c.l', '_k5p_nl')}, {_AMBER}]) "
        f"ELSE {level_ord('_k5p_c.l', '_k5p_nk')} END])"
    )
    shared = (
        "[_k5p_v IN apoc.coll.toSet(reduce(_k5p_x = [], _k5p_c IN _k5p_mr | _k5p_x + _k5p_c.es)) "
        "WHERE _k5p_v IN reduce(_k5p_y = [], _k5p_c IN _k5p_ar | _k5p_y + _k5p_c.es)]"
    )
    events = f"CASE WHEN {row}.has_report THEN {row}.report_events ELSE [{row}.e] END"
    stated = f"({_RANKS}[_k5p_pos] > {_WHITE_RANK} AND {key} IN {stated_refs})"
    return (
        f"UNWIND coalesce($k5_pairs[elementId(n)], []) AS {row} "
        f"MATCH (e:ThreatActor) WHERE elementId(e) = {row}.a "
        f"WITH n, e, {row}, {level_ord(row + '.l', '_k5p_ll')} AS {lo}, "
        f'CASE WHEN {row}.pid IS NULL THEN null ELSE "{OTX_REPORT_REF_PREFIX}" + {row}.pid END AS {key} '
        f"WITH n, e, {row}, {lo}, {key}, CASE WHEN {key} IS NULL THEN null ELSE {m_ord} END AS _k5p_m "
        f"WITH n, e, {row}, {lo}, {key}, CASE WHEN {key} IS NULL THEN null ELSE {pid_level} END AS _k5p_pos "
        f"WITH n, e, {row}, {lo}, {key}, _k5p_pos, "
        f"CASE WHEN {key} IS NULL THEN {_records('n', '_k5p_n', OTX)} ELSE [] END AS _k5p_mr, "
        f"CASE WHEN {key} IS NULL THEN {_records('e', '_k5p_e', OTX)} ELSE [] END AS _k5p_ar "
        "RETURN e, CASE WHEN "
        + key
        + " IS NULL THEN "
        + _assertion("g2d", '"F"', f'"{OTX}"', bare_level, shared, "false", f"{row}.rec")
        + " ELSE "
        + _assertion("g2d", '"R"', key, "_k5p_pos", events, stated, f"{row}.rec")
        + " END AS a"
    )


def _facts_body(p: str, end_label: str, end_match: str, exclude: Optional[str] = None) -> str:
    """The tag facts of the start node (0.5.3): its ``link_facts`` entries on every ``SOURCED_FROM`` edge whose
    ``t`` is the kind's type (``$link_type``) and ``to`` is *end_label*, the end node matched by *end_match* (the
    fact as ``{p}f``). One assertion per ref (R for a report ref, at the R level of 0.5.3 with the fact's level as
    the record's; C for a curated claim), else one keyed by the fact's feed, at the fact's level; the fact's event,
    label, confidence and cited ids; never ``stated``. *exclude* (a list parameter, K5's ``$k5_several_refs``;
    2026-12-19, S2c, owner decision): a ref in it asserts nothing (a fact whose every ref is in it asserts nothing)."""
    f, ref, fr = f"{p}f", f"{p}k", f"{p}fr"
    drop = f"WITH * WHERE {ref} IS NULL OR NOT {ref} IN {exclude} " if exclude else ""
    is_r = f'({ref} IS NOT NULL AND {f}.q <> "C" AND {is_report_ref(ref, p + "q")})'
    r_level = _raised(fr, ref, _map_ord(ref, level_ord(f + ".l", p + "fo"), p + "mo"), p + "r")
    return (
        f"MATCH (n)-[{p}sf:SOURCED_FROM]->(:Source) WHERE {p}sf.link_facts IS NOT NULL "
        f"UNWIND {cypher_entries_of_form(p + 'sf.link_facts', p + 'u')} AS {p}t "
        f"WITH n, apoc.convert.fromJsonMap({p}t) AS {f} "
        f'WHERE {f}.t = $link_type AND {f}.to = "{end_label}" '
        f"MATCH {end_match} "
        f"UNWIND CASE WHEN size({native_as_list(f + '.r')}) = 0 THEN [null] ELSE {native_as_list(f + '.r')} END "
        f"AS {ref} {drop}"
        f"WITH n, e, {f}, {ref}, {is_r} AS {p}isr, {{l: {f}.l, r: {native_as_list(f + '.r')}, x: false}} AS {fr} "
        'RETURN e, {g: "facts", '
        f'kind: CASE WHEN {f}.q = "C" THEN "C" WHEN {p}isr THEN "R" ELSE "F" END, feed: {f}.f, '
        f"key: coalesce({ref}, {f}.f), "
        f"level: {_LEVELS}[CASE WHEN {p}isr THEN {r_level} ELSE {level_ord(f + '.l', p + 'fl')} END], "
        f"events: CASE WHEN {f}.e IS NULL THEN [] ELSE [toString({f}.e)] END, label: {f}.m, conf: {f}.c, "
        f"cited: [{p}c IN {native_as_list(f + '.ci')} WHERE {p}c IS NOT NULL | toString({p}c)], stated: false, "
        f"rec: {f}.a}} AS a"
    )


K5_REPORT_JOIN = lc.Generator(
    gid="report_join",
    body=_report_join(K5, "_k5j_", exclude="$k5_several_refs"),
    starts=(
        "MATCH (n:Malware)<-[_k5js:REPORTS_MALWARE]-(:ThreatReport) WHERE _k5js.edgeguard_managed = true "
        "RETURN DISTINCT n"
    ),
    reads=(
        lc.Reads(
            "ThreatReport",
            "REPORTS_MALWARE and REPORTS_ACTOR links of the OTX reports that name one actor",
            "(t)-[:REPORTS_MALWARE]->(n)",
        ),
        lc.Reads("Malware", "item-edge records that carry the report ref (the raise of 0.5.3)"),
        lc.Reads(
            "ThreatActor",
            "item-edge records that carry the report ref (the raise of 0.5.3)",
            "(t)<-[:REPORTS_ACTOR]-(:ThreatReport)-[:REPORTS_MALWARE]->(n)",
        ),
        lc.Reads(
            "Indicator",
            "the sa marks of its OTX records (the several-actor set, 0.5.5)",
            lookup="several-actor set: the REPORTS_MALWARE ends of the reports of the affected pids",
        ),
    ),
    report_feeds=(OTX,),
    report_join=True,
)

K5_G2D = lc.Generator(
    gid="g2d",
    body=_g2d_body(),
    starts="UNWIND keys(coalesce($k5_pairs, {})) AS _k5ps MATCH (n:Malware) WHERE elementId(n) = _k5ps RETURN n",
    reads=(
        lc.Reads(
            "Indicator",
            "the pp and sa of its OTX records (the pair table, 0.5.5), and whether its OTX edge holds an entry a read "
            "skips (a red row per pair without a pulse id beside it)",
            lookup="pair table: the malware of the indicator's rows",
        ),
        lc.Reads(
            "Malware",
            "its OTX records (the level and events of a pair without a pulse id, and the refs they cite: the "
            "several-actor filter of such a pair)",
        ),
        lc.Reads(
            "ThreatActor",
            "its OTX records (the level and events of a pair without a pulse id, and the refs they cite: the "
            "several-actor filter of such a pair)",
            "(t)<-[:ATTRIBUTED_TO {edgeguard_managed: true}]-(n)",
            created=True,
            lookup="pair table: the malware of the rows that name the actor",
        ),
        lc.Reads(
            "ThreatReport",
            "REPORTS_MALWARE and REPORTS_ACTOR links (the lazy join of 0.5.6)",
            "(t)-[:REPORTS_MALWARE]->(n)",
        ),
    ),
    report_feeds=(OTX,),
)

K5_FACTS = lc.Generator(
    gid="facts",
    body=_facts_body(
        "_k5f_",
        "ThreatActor",
        "(e:ThreatActor) WHERE e.name = _k5f_f.k OR _k5f_f.k IN coalesce(e.aliases, [])",
        exclude="$k5_several_refs",
    ),
    starts=("MATCH (n:Malware)-[_k5fs:SOURCED_FROM]->(:Source) WHERE _k5fs.link_facts IS NOT NULL RETURN DISTINCT n"),
    reads=(
        lc.Reads("Malware", "link_facts with t = ATTRIBUTED_TO and to = ThreatActor"),
        lc.Reads(
            "ThreatActor",
            "name and aliases (the fact's end)",
            created=True,
            lookup="the malware whose facts name the actor (one scan of Malware edges with link_facts)",
        ),
        lc.Reads(
            "Indicator",
            "the sa marks of its OTX records (the several-actor set, 0.5.5: a ref of such a pulse asserts nothing)",
            lookup="several-actor set: the whole kind when the run touched an OTX input",
        ),
    ),
    report_feeds=link_tlp.REPORT_FEEDS,
)


# --------------------------------------------------------------------------- #
# K5's per-run values (0.5.5): the several-actor set and the pair table
# --------------------------------------------------------------------------- #


# The pair table of g2d (0.5.5): one row per ``pp`` entry of every Indicator OTX record entry, after today's name
# resolution of step 2d (the family by its name and without an ATT&CK software id, each through the names the twin
# merge folded; the adversary as named or, when the alias merge folded that name away, its canonical actor;
# placeholder names dropped) and the several-actor filter: a pair whose pulse names several actors is dropped, and a
# pair without a pulse id only when every pulse both nodes' OTX records cite names several actors. 2026-12-19 (S2c,
# the owner's accepted follow-up e): the pulses both nodes cite are the refs of their OTX records (each OTX item edge's
# ``source_refs``, the sync's fold of its entries' ``r``; the refs of an edge written before S1), no longer the node
# lists ``pulse_ids`` the build's step 1c writes from the open reports, so the settle and the build read one input.
# Per row: the malware's, the actor's and the carrying indicator's element ids, the pid, the carrying record, and
# whether the pid has a report node with its events. Read once per pass (a read with a ``record_ref`` lookup per pid
# row: it is not a batch statement).
def _otx_refs(node: str, p: str) -> str:
    """Cypher list: the OTX pulse ids the OTX item edges of *node* cite (their ``source_refs``)."""
    return (
        f"reduce({p}a = [], {p}r IN [({node})-[{p}s:SOURCED_FROM]->(:Source {{source_id: $otx}}) | {p}s] | {p}a + "
        f"[{p}x IN {native_as_list(p + 'r.source_refs')} WHERE {p}x IS NOT NULL "
        f"AND toString({p}x) STARTS WITH $prefix | substring(toString({p}x), size($prefix))])"
    )


def pair_table_query() -> str:
    """``PAIR_TABLE_QUERY``: the entries of ``link_records.ENTRY_FORM`` only (``$entry_re``; 2026-12-19, S2c), and per
    row ``skipped``: whether the carrying indicator's OTX edge holds an entry of another form (2026-12-20, owner
    decision; ``read_k5_params`` adds a red row for each pair without a pulse id such an edge's records state)."""
    return (
        "MATCH (i:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) WHERE sf.record_tlps IS NOT NULL "
        f"WITH i, sf, {cypher_entries_of_form('sf.record_tlps', '_pe')} AS kept "
        "UNWIND kept AS t "
        "WITH i, size(kept) < size(sf.record_tlps) AS skipped, apoc.convert.fromJsonMap(t) AS rec "
        "UNWIND " + native_as_list("rec.pp") + " AS pair "
        'WITH i, skipped, rec, split(toString(pair), "::") AS parts WHERE size(parts) IN [2, 3] '
        "WITH i, skipped, rec, toLower(trim(parts[0])) AS family, toLower(trim(parts[1])) AS aname, "
        'CASE WHEN size(parts) = 3 AND trim(parts[2]) <> "" THEN trim(parts[2]) END AS pid '
        "UNWIND " + cypher_family_name_variants("family") + " AS fname WITH i, skipped, rec, fname, aname, pid "
        'WHERE fname <> "" AND aname <> "" AND NOT fname IN $placeholders AND NOT aname IN $placeholders '
        "AND (pid IS NULL OR NOT pid IN $several) "
        "MATCH (m:Malware {name: fname}) "
        "OPTIONAL MATCH (named:ThreatActor {name: aname}) "
        "OPTIONAL MATCH (canonical:ThreatActor {name: coalesce($canonical_actor_names[aname], aname)}) "
        "WITH i, skipped, rec, m, pid, coalesce(named, canonical) AS a WHERE a IS NOT NULL "
        "WITH i, skipped, rec, m, a, pid, CASE WHEN pid IS NULL THEN [p IN "
        + _otx_refs("m", "_ptm")
        + " WHERE p IN "
        + _otx_refs("a", "_pta")
        + "] ELSE [] END AS shared "
        "WHERE pid IS NOT NULL OR size(shared) = 0 OR any(p IN shared WHERE NOT p IN $several) "
        "OPTIONAL MATCH (rp:ThreatReport {record_ref: $prefix + pid}) "
        "RETURN elementId(m) AS malware, elementId(a) AS actor, elementId(i) AS indicator, pid, toString(rec.a) AS rec, "
        "toString(rec.e) AS e, "
        "rec.l AS l, [x IN " + native_as_list("rec.r") + " WHERE x IS NOT NULL | toString(x)] AS r, "
        f"{cypher_entry_closed('rec')} AS x, rp IS NOT NULL AS has_report, "
        "CASE WHEN rp IS NULL THEN [] ELSE [v IN "
        + native_as_list("rp.misp_event_ids")
        + " WHERE v IS NOT NULL | toString(v)] END AS report_events, skipped"
    )


PAIR_TABLE_QUERY = pair_table_query()


def _actor_reference() -> CanonicalReference:
    """The canonical threat-actor reference (``$canonical_actor_names`` and the several-actor set, 0.5.5). It raises
    ``ReferenceUnavailable`` when the reference cannot be read: a per-run parameter that cannot be read is a plan-pass
    failure of the kind (0.8), so the kind compiles nothing and removes nothing (without the reference the aliases of
    one actor would count as several, and a name the alias merge folded away would find no actor)."""
    return load_canonical_reference()


def _one_row(client: Any, query: str, params: Dict[str, Any], what: str) -> Dict[str, Any]:
    rows = lc._run(client, query, params)
    if len(rows) != 1:
        raise RuntimeError(f"{what}: no row")
    return dict(rows[0])


def malformed_count_query(label: str, lists: Tuple[str, ...], feed: Optional[str] = None) -> str:
    """The entries of *lists* (``record_tlps``, ``link_facts``) on the item edges of *label* (to *feed*'s ``Source``
    only, when given) that are not of ``link_records.ENTRY_FORM`` (``$entry_re``): one row, ``malformed``."""
    source = f'(:Source {{source_id: "{feed}"}})' if feed else "(:Source)"
    entries = " + ".join(f"{native_as_list('sf.' + name)}" for name in lists)
    present = " OR ".join(f"sf.{name} IS NOT NULL" for name in lists)
    return (
        f"MATCH (:{label})-[sf:SOURCED_FROM]->{source} WHERE {present} "
        f"WITH {entries} AS x RETURN sum(size(x) - size({cypher_entries_of_form('x', '_mc')})) AS malformed"
    )


def entry_rows(client: Any, read: str, query: str, params: Dict[str, Any], count: str) -> List[Dict[str, Any]]:
    """The rows of a whole-graph read of a kind's inputs (2026-12-19, S2c, follow-up b): *query* over the entries of
    ``link_records.ENTRY_FORM`` only (``$entry_re``), and *count*, the entries of another form it skipped (when there
    are any, a WARNING ``[LINK-ENTRIES-MALFORMED] <read>`` and the metric, ``link_tlp.note_malformed_entries``). An
    entry is corrupt exactly when it is not of that form, whether or not APOC could parse it, so the read never
    depends on which entries are corrupt elsewhere. Any error is raised: the plan pass fails (0.8). The refs of the
    skipped entries' edges read red (``link_tlp.MALFORMED_REF_LEVEL``, owner decision 2026-12-19) through the levels
    map, which skips them the same way."""
    entry_params = {**params, **ENTRY_PARAMS}
    rows = lc._run(client, query, entry_params)
    skipped = int(_one_row(client, count, entry_params, f"{read}: malformed entries").get("malformed") or 0)
    if skipped:
        link_tlp.note_malformed_entries(read, skipped)
    return rows


def read_k5_params(client: Any) -> Dict[str, Any]:
    """K5's per-run values (0.5.5), read once per pass: ``k5_several_refs``, the refs of the OTX pulses that name
    several actors (the actors the reports and the actors' OTX edges name, judged with the canonical reference,
    ``REPORT_ACTORS_QUERY``, and the ``sa`` marks of every Indicator OTX record entry at any level,
    ``INDICATOR_MARKED_RECORDS_QUERY``; the pulses of an Indicator OTX edge that holds an entry not of the entry form
    (``link_records.has_entry_form``, whether or not it parses) count as marked, 2026-12-19, S2c, owner decision),
    and ``k5_pairs``, the pair table (``PAIR_TABLE_QUERY``) as a
    map from the malware's element id to its rows. 2026-12-20 (owner decision): a pair without a pulse id that a record
    of the entry form on an indicator's OTX edge holding a skipped entry states gets one more row, red and closed (once
    per malware, actor and indicator). Raises when a read fails, the canonical reference's included (a plan-pass
    failure, 0.8)."""
    reference = _actor_reference()
    reports = _one_row(client, REPORT_ACTORS_QUERY, {}, "the actors' pulses")
    otx_entries = malformed_count_query("Indicator", ("record_tlps",), OTX)
    # The marks read parses the edges' link_facts too (2026-12-19, S2c, owner decision: an Indicator OTX edge with an
    # entry not of the entry form counts its pulses as naming several actors).
    marked_rows = entry_rows(
        client,
        K5[0],
        INDICATOR_MARKED_RECORDS_QUERY,
        {},
        malformed_count_query("Indicator", ("record_tlps", "link_facts"), OTX),
    )
    if len(marked_rows) != 1:
        raise RuntimeError("the several-actor marks: no row")
    marked = dict(marked_rows[0])
    several = several_actor_reports(reports.get("reports") or [], marked.get("pulses") or [], reference)
    folded = folded_family_names(
        dict(r) for r in lc._run(client, CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": _MITRE_SOURCE_ID})
    )
    rows = entry_rows(
        client,
        K5[0],
        PAIR_TABLE_QUERY,
        {
            "otx": OTX,
            "prefix": OTX_REPORT_REF_PREFIX,
            "several": several,
            "placeholders": sorted(_REJECTED_PLACEHOLDER_NAMES),
            "canonical_actor_names": canonical_actor_names(reference),
            "software_id_suffix": CYPHER_SOFTWARE_ID_SUFFIX,
            "folded_families": folded,
        },
        otx_entries,
    )
    pairs: Dict[str, List[Dict[str, Any]]] = {}
    lost: set = set()
    for row in rows:
        malware, actor = row.get("malware"), row.get("actor")
        if not malware or not actor:
            continue
        indicator = str(row.get("indicator") or "")
        pairs.setdefault(str(malware), []).append(
            {
                "a": str(actor),
                "i": indicator,
                "pid": row.get("pid"),
                "rec": row.get("rec"),
                "e": row.get("e"),
                "l": row.get("l"),
                "r": list(row.get("r") or []),
                "x": row.get("x") is True,
                "has_report": row.get("has_report") is True,
                "report_events": list(row.get("report_events") or []),
            }
        )
        if row.get("pid") is None and row.get("skipped") is True:
            lost.add((str(malware), str(actor), indicator))
    # 2026-12-20 (owner decision, fail closed): a pair without a pulse id is a key without a ref (F alienvault_otx), so
    # D3 forces nothing for it, and an entry skipped on the carrying indicator's OTX edge may have stated it at a
    # stricter level. Each such pair a record of the entry form on that edge states gets one more row: the skipped
    # entry as a closed record at MALFORMED_REF_LEVEL with no ref and no event (one red F assertion, the pair's shared
    # events, as every row of the pair). A pair no record of the form on that edge states gets none: it reads at the
    # level of the rows of other indicators that state it (an accepted residual), and has no link when there are none.
    for malware, actor, indicator in sorted(lost):
        pairs[malware].append(
            {
                "a": actor,
                "i": indicator,
                "pid": None,
                "rec": None,
                "e": None,
                "l": link_tlp.MALFORMED_REF_LEVEL,
                "r": [],
                "x": True,
                "has_report": False,
                "report_events": [],
            }
        )
    logger.info(
        "[LINK-COMPILE] ATTRIBUTED_TO: %d pulse(s) name several actors (%d marked on %d indicator(s)); "
        "pair table %d row(s) over %d malware",
        len(several),
        len(marked.get("pulses") or []),
        int(marked.get("indicators") or 0),
        sum(len(v) for v in pairs.values()),
        len(pairs),
    )
    return {"k5_pairs": pairs, "k5_several_refs": [OTX_REPORT_REF_PREFIX + pid for pid in several]}


# The settle's lookups of K5 (0.5.10, 0.7.2; 2026-12-19, S2c). The pulse ids the touched actors' and the touched
# indicators' OTX edges cite, and the several-actor marks (``sa``) of the touched indicators' OTX records: with the OTX
# reports the run relinked, the pids whose pairs and several-actor judgement may have changed. The touched indicators'
# own pulse ids are affected too (2026-12-19, S2c review): a record that drops a pair (``pp``) or a mark (``sa``) of
# one of its pulses names no row of the pair table any more, and the links that pair stated cite that pulse.
def _otx_pids_query(label: str) -> str:
    """The OTX pulse ids the OTX item edges of the *label* nodes ``$lc_ids`` cite (their ``source_refs``)."""
    return (
        f"UNWIND $lc_ids AS _id MATCH (t:{label}) WHERE elementId(t) = _id "
        "MATCH (t)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) "
        "UNWIND " + native_as_list("sf.source_refs") + " AS ref WITH toString(ref) AS ref "
        "WHERE ref STARTS WITH $prefix RETURN collect(DISTINCT substring(ref, size($prefix))) AS pids"
    )


K5_ACTOR_PIDS_QUERY = _otx_pids_query("ThreatActor")
K5_INDICATOR_PIDS_QUERY = _otx_pids_query("Indicator")
K5_MARKED_PIDS_QUERY = (
    "UNWIND $lc_ids AS _id MATCH (t:Indicator) WHERE elementId(t) = _id "
    "MATCH (t)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) WHERE sf.record_tlps IS NOT NULL "
    'UNWIND [x IN sf.record_tlps WHERE x CONTAINS "sa" AND ' + cypher_entry_of_form("x", "_mp") + "] AS x "
    "UNWIND " + native_as_list("apoc.convert.fromJsonMap(x).sa") + " AS pid "
    "RETURN collect(DISTINCT toString(pid)) AS pids"
)
# The malware an affected pid may change: the ends of its report's ``REPORTS_MALWARE`` links, and the malware whose
# OTX records cite it (a pair without a pulse id is judged by the pulses both nodes' OTX records cite; 2026-12-19,
# S2c, follow-up e: the records, no longer the node list ``pulse_ids``).
K5_PID_MALWARE_QUERY = (
    "CALL () { UNWIND $refs AS ref MATCH (:ThreatReport {record_ref: ref})-[:REPORTS_MALWARE]->(n:Malware) RETURN n "
    "UNION MATCH (n:Malware)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) "
    "WHERE any(x IN " + native_as_list("sf.source_refs") + " WHERE toString(x) IN $refs) RETURN n } "
    "RETURN DISTINCT elementId(n) AS id"
)
# Whether a batch of touched nodes holds one with an OTX item edge (2026-12-19, S2c, owner decision: such a node is an
# OTX input of K5, and the settle then visits the whole kind).
K5_OTX_TOUCHED_QUERY = (
    "UNWIND $lc_ids AS _id MATCH (t) WHERE elementId(t) = _id "
    "AND EXISTS { MATCH (t)-[:SOURCED_FROM]->(:Source {source_id: $otx}) } RETURN count(t) AS n"
)
# The names a created end node goes by (a fact names it by its name or an alias).
END_NAMES_QUERY = (
    "UNWIND $lc_ids AS _id MATCH (t) WHERE elementId(t) = _id "
    "RETURN t.name AS name, " + native_as_list("t.aliases") + " AS aliases"
)
# The malware whose ``link_facts`` name a created actor (K5 facts: one scan of Malware edges with facts).
K5_FACT_MALWARE_QUERY = (
    "MATCH (n:Malware)-[sf:SOURCED_FROM]->(:Source) WHERE sf.link_facts IS NOT NULL "
    "AND any(x IN sf.link_facts WHERE "
    + cypher_entry_of_form("x", "_mf")
    + " AND any(f IN [apoc.convert.fromJsonMap(x)] "
    'WHERE f.t = $link_type AND f.to = "ThreatActor" AND toString(f.k) IN $names)) '
    "RETURN DISTINCT elementId(n) AS id"
)


def _ids(client: Any, query: str, params: Dict[str, Any]) -> List[str]:
    return [str(r["id"]) for r in lc._run(client, query, params) if r.get("id")]


def _pids(client: Any, query: str, ids: List[str]) -> List[str]:
    if not ids:
        return []
    rows = lc._run(client, query, {"lc_ids": ids, "otx": OTX, "prefix": OTX_REPORT_REF_PREFIX, **ENTRY_PARAMS})
    return [str(p) for row in rows for p in (row.get("pids") or []) if p]


def _names(client: Any, ids: List[str]) -> List[str]:
    """The names and aliases of the nodes *ids* (the keys a fact may name them by)."""
    if not ids:
        return []
    names: set = set()
    for row in lc._run(client, END_NAMES_QUERY, {"lc_ids": ids}):
        names.update(str(x) for x in [row.get("name"), *(row.get("aliases") or [])] if x)
    return sorted(names)


def k5_otx_inputs_touched(client: Any, touched: lc.Touched) -> bool:
    """Whether the run touched an OTX input of K5 (2026-12-19, S2c, owner decision): an OTX report ref
    (``touched.report_refs``: a ref whose report changed or whose links the run wrote or deleted, and every OTX ref
    without a report node, which the sync passes on every run), an indicator, actor or malware whose
    ``SOURCED_FROM`` edge a write deleted in the run (``touched.removed``: the deleted edge's feed is not kept, so it
    may have been the OTX edge a ``source:`` tag edit emptied), or an indicator, actor or malware (created ones
    included) with an OTX item edge. Raises on a failed read."""
    if any(ref.startswith(OTX_REPORT_REF_PREFIX) for ref in touched.report_refs):
        return True
    if any(touched.removed.get(label) for label in ("Indicator", "ThreatActor", "Malware")):
        return True
    ids = sorted(
        touched.of("Indicator", created=True)
        | touched.of("ThreatActor", created=True)
        | touched.of("Malware", created=True)
    )
    for batch in lc._chunks(ids, lc.VISIT_BATCH_SIZE):
        rows = lc._run(client, K5_OTX_TOUCHED_QUERY, {"lc_ids": batch, "otx": OTX})
        if rows and int(rows[0].get("n") or 0) > 0:
            return True
    return False


def k5_visit_lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
    """K5's start nodes the settle reaches through lookups (0.5.10, 0.7.2).

    2026-12-19 (S2c, owner decision): in the sync's settle (``touched.sync_run``), when the run touched an OTX input
    of the kind (``k5_otx_inputs_touched``) and the per-run values were read, every start node of the kind
    (``link_compiler.outer_statement``, as the build reads them): the pair table and the several-actor set are
    whole-graph values that one record, one actor or one pulse can change for any malware, so the settle compiles the
    whole kind and its plan pass counts the lost links over it (a refused removal fails the settle, 0.8). The visit
    set is also what a failing kind closes (``fail_kind``, a failed plan pass), so such a failure closes every own
    link of the kind. This is a recorded deviation from "a daily settle never reads a whole kind" (0.6.1.4, 0.7.4).
    The compile after a merge (``link_compiler.compile_after_merge``, ``sync_run`` false) and every run that touched
    no OTX input keep the narrow lookups below: the malware of the pair-table rows that name
    a touched indicator, a touched or created actor, or an affected pid; for each affected pid, the ends of its report's
    ``REPORTS_MALWARE`` links, the malware whose OTX records cite it and the start nodes of own links that cite its
    ref; the malware whose facts name a created actor. The affected pids: those of the OTX reports the run relinked or
    whose level changed, those the touched actors' and the touched indicators' OTX edges cite and the ``sa`` marks of
    the touched indicators.

    *values* None (the per-run values could not be read, 0.8; 2026-12-19, S2c review): no pair table. In its place,
    when the run touched an indicator or an actor, the start nodes of every own link that carries an OTX assertion
    (``link_compiler.visit_feed_statement``): every pair-table row is an OTX assertion, so the kind closes every link
    a touched record could have stated, a pair without a pulse id included. Raises on a failed read."""
    if touched.sync_run and values is not None and k5_otx_inputs_touched(client, touched):
        return _ids(client, lc.outer_statement(lc.get_kind(K5)), {"k5_pairs": values.get("k5_pairs") or {}})
    indicators = sorted(touched.of("Indicator"))
    actors = touched.of("ThreatActor", created=True)
    created = sorted(touched.created.get("ThreatActor", frozenset()))
    pids = {ref[len(OTX_REPORT_REF_PREFIX) :] for ref in touched.report_refs if ref.startswith(OTX_REPORT_REF_PREFIX)}
    pids.update(_pids(client, K5_ACTOR_PIDS_QUERY, sorted(touched.of("ThreatActor"))))
    pids.update(_pids(client, K5_INDICATOR_PIDS_QUERY, indicators))
    pids.update(_pids(client, K5_MARKED_PIDS_QUERY, indicators))
    indicator_set = set(indicators)
    out: set = set()
    if values is None:
        if indicators or actors:
            out.update(_ids(client, lc.visit_feed_statement(lc.get_kind(K5)), {"lc_feed": OTX}))
    else:
        for malware, rows in (values.get("k5_pairs") or {}).items():
            if any(r.get("i") in indicator_set or r.get("a") in actors or r.get("pid") in pids for r in rows):
                out.add(str(malware))
    if pids:
        refs = sorted(OTX_REPORT_REF_PREFIX + p for p in pids)
        out.update(_ids(client, K5_PID_MALWARE_QUERY, {"refs": refs, "otx": OTX}))
        out.update(_ids(client, lc.visit_cited_statement(lc.get_kind(K5)), {"lc_refs": refs}))
    names = _names(client, created)
    if names:
        out.update(_ids(client, K5_FACT_MALWARE_QUERY, {"names": names, "link_type": K5[0], **ENTRY_PARAMS}))
    return sorted(out)


K5_SPEC = lc.LinkKind(
    rel_type=K5[0],
    start=K5[1],
    end=K5[2],
    generators=(K5_REPORT_JOIN, K5_G2D, K5_FACTS),
    params=K5_PARAMS,
    read_params=read_k5_params,
    visit_lookup=k5_visit_lookup,
)


# --------------------------------------------------------------------------- #
# K6 INDICATES Indicator -> Malware
# --------------------------------------------------------------------------- #

K6_PARAMS = ("family_targets", "folded_families", "software_id_suffix", "placeholders", "k6_report_events")
MALWARE_FAMILY_LABEL = "malware_family"
MALWARE_FAMILY_CONF = 0.8


def _per_record_body(g: str, p: str, records: str, ends: str, label: str, conf: float) -> str:
    """A per-record generator of K6 (g9, g9b; 0.5.3, 0.5.4, 0.5.6). *records*: a Cypher list of the start node's
    records that name a family; *ends*: clauses that, with the record bound as ``{p}rec``, bind each end node ``e``
    the record's family names. Per end node, the record asserts each of its refs, or, with none, its feed: a report
    ref (R, broad) at the R level of 0.5.3 (its map level raised by the record), with the report node's events
    (``$k6_report_events``; the record's event when the ref has no report node, GAP-10), ``stated`` by the lazy
    join (only above white: a report links both ends with the ref, 0.5.6); another ref, or the feed, F at the
    record's level (at least amber when it is closed) with the record's event."""
    rec, ref, lo, isr, pos = f"{p}rec", f"{p}ref", f"{p}lo", f"{p}isr", f"{p}pos"
    f_level = f"CASE WHEN {rec}.x THEN apoc.coll.max([{lo}, {_AMBER}]) ELSE {lo} END"
    r_level = _raised(rec, ref, _map_ord(ref, lo, p + "mo"), p + "r")
    stated_refs = (
        "["
        + link_tlp.stated_pair_match(K6, "n", "e", report=f"{p}rp", start_link=f"{p}ja", end_link=f"{p}jb")
        + f" | toString({p}rp.record_ref)]"
    )
    events = (
        f"CASE WHEN {isr} AND $k6_report_events[{ref}] IS NOT NULL "
        f"THEN [{p}v IN $k6_report_events[{ref}] | toString({p}v)] ELSE {rec}.es END"
    )
    stated = f"CASE WHEN {isr} AND {_RANKS}[{pos}] > {_WHITE_RANK} THEN {ref} IN {stated_refs} ELSE false END"
    return (
        f"UNWIND {records} AS {rec} "
        f"{ends}"
        f"UNWIND CASE WHEN size({rec}.r) = 0 THEN [null] ELSE {rec}.r END AS {ref} "
        f"WITH n, e, {rec}, {ref}, {level_ord(rec + '.l', p + 'll')} AS {lo}, "
        f"({ref} IS NOT NULL AND {is_report_ref(ref, p + 'q')}) AS {isr} "
        f"WITH n, e, {rec}, {ref}, {isr}, CASE WHEN {isr} THEN {r_level} ELSE {f_level} END AS {pos} "
        f'RETURN e, {{g: "{g}", kind: CASE WHEN {isr} THEN "R" ELSE "F" END, feed: {rec}.f, '
        f"key: coalesce({ref}, {rec}.f), level: {_LEVELS}[{pos}], events: {events}, "
        f'label: "{label}", conf: {conf}, cited: [], stated: {stated}, rec: {rec}.a}} AS a'
    )


def _g9_body() -> str:
    """g9 (S2-4.2, O-D10): every record of the indicator with a family label (``mf``, any feed) asserts its refs, or
    its feed, to the Malware nodes the label names (``$family_targets``, keyed by the label as stored: the
    resolution of ``family_resolution.resolve_feed_families``, read once per pass). ``malware_family`` 0.8.

    2026-12-20 (owner decision): an entry a read skips reads, for each family label of the edge's records of the entry
    form that assert a key without a ref (``smf``, ``_records`` *lost*: on a report feed those without a ref, on
    another feed every one), as one more record: red, closed, no ref (one F assertion keyed by the feed), no event. So
    a family whose red record was lost keeps the feed's key red; a record that asserts the key open still opens it
    (0.4.2.3)."""
    p = "_k6g_"
    c, fm = f"{p}c", f"{p}fm"
    named = f'{c}.mf IS NOT NULL AND trim(toString({c}.mf)) <> ""'
    lost = (
        f"[{fm} IN coalesce({c}.smf, []) | "
        f"{{a: {c}.a, f: {c}.f, l: {c}.l, r: [], x: {c}.x, es: {c}.es, mf: {fm}, pf: []}}]"
    )
    records = (
        f"reduce({p}acc = [], {c} IN {_records('n', p + 'n', lost='mf')} | "
        f"{p}acc + CASE WHEN {named} THEN [{c}] ELSE [] END + {lost})"
    )
    ends = f"UNWIND coalesce($family_targets[toString({p}rec.mf)], []) AS {p}name MATCH (e:Malware {{name: {p}name}}) "
    return _per_record_body("g9", p, records, ends, MALWARE_FAMILY_LABEL, MALWARE_FAMILY_CONF)


def _g9b_body() -> str:
    """g9b (S2-4.3, GAP-7): every OTX record of the indicator with pulse families (``pf``) asserts its refs to each
    family's Malware node, found by its name as step 9b finds it (lower-case and trimmed; as given and without an
    ATT&CK software id, each through the names the twin merge folded; placeholders never); a record without a ref
    asserts F ``alienvault_otx``. It reads the record's ``pf``, so a family is asserted with that record's refs only.
    ``otx_pulse`` 0.6.

    2026-12-20 (owner decision): an entry a read skips on the indicator's OTX edge reads, with the pulse families of
    the edge's records of the entry form that carry no ref (``spf``, ``_records`` *lost*), as one more record: red,
    closed, no ref (one F ``alienvault_otx`` per malware they name), no event. A record with a report ref asserts
    under its ref, which D3 reads red."""
    p = "_k6b_"
    c = f"{p}c"
    lost = (
        f"CASE WHEN size(coalesce({c}.spf, [])) > 0 "
        f"THEN [{{a: {c}.a, f: {c}.f, l: {c}.l, r: [], x: {c}.x, es: {c}.es, mf: null, pf: {c}.spf}}] ELSE [] END"
    )
    records = (
        f"reduce({p}ra = [], {c} IN {_records('n', p + 'n', OTX, lost='pf')} | "
        f"{p}ra + CASE WHEN size({c}.pf) > 0 THEN [{c}] ELSE [] END + {lost})"
    )
    fam = f"{p}fam"
    names = (
        f"apoc.coll.toSet(reduce({p}acc = [], {fam} IN {p}rec.pf | {p}acc + "
        + cypher_family_name_variants(f"toLower(trim(toString({fam})))")
        + "))"
    )
    ends = (
        f"UNWIND {names} AS {p}name WITH n, {p}rec, {p}name "
        f'WHERE {p}name <> "" AND NOT {p}name IN $placeholders '
        f"MATCH (e:Malware {{name: {p}name}}) "
        f"WITH DISTINCT n, e, {p}rec "
    )
    return _per_record_body("g9b", p, records, ends, OTX_PULSE_LABEL, OTX_PULSE_CONF)


_K6_STATED_READ = lc.Reads(
    "ThreatReport",
    "REPORTS_INDICATOR and REPORTS_MALWARE links (the lazy join of 0.5.6)",
    "(t)-[:REPORTS_INDICATOR]->(n)",
)

K6_REPORT_JOIN = lc.Generator(
    gid="report_join",
    body=_report_join(K6, "_k6j_"),
    starts=(
        "MATCH (n:Indicator)<-[_k6js:REPORTS_INDICATOR]-(_k6jr:ThreatReport) WHERE _k6js.edgeguard_managed = true "
        "AND EXISTS { MATCH (_k6jr)-[_k6jm:REPORTS_MALWARE]->(:Malware) WHERE _k6jm.edgeguard_managed = true } "
        "RETURN DISTINCT n"
    ),
    reads=(
        lc.Reads(
            "ThreatReport",
            "REPORTS_INDICATOR and REPORTS_MALWARE links of the OTX reports",
            "(t)-[:REPORTS_INDICATOR]->(n)",
        ),
        lc.Reads("Indicator", "item-edge records that carry the report ref (the raise of 0.5.3)"),
        lc.Reads(
            "Malware",
            "item-edge records that carry the report ref (the raise of 0.5.3)",
            "(t)<-[:REPORTS_MALWARE]-(:ThreatReport)-[:REPORTS_INDICATOR]->(n)",
        ),
    ),
    report_feeds=(OTX,),
    report_join=True,
)

K6_G9 = lc.Generator(
    gid="g9",
    body=_g9_body(),
    starts=(
        "MATCH (n:Indicator)-[_k6gs:SOURCED_FROM]->(:Source) WHERE _k6gs.record_tlps IS NOT NULL "
        'AND any(_k6gt IN _k6gs.record_tlps WHERE _k6gt CONTAINS "mf") RETURN DISTINCT n'
    ),
    reads=(
        lc.Reads(
            "Indicator",
            "item-edge records with a family label (mf), and the entries a read skips beside them (a red F per "
            "family of the feed's key)",
        ),
        lc.Reads(
            "Malware",
            "name and aliases (the family targets, read once per pass)",
            created=True,
            lookup="the element ids of the indicators with a record whose mf resolves to the malware "
            "(one scan of Indicator item edges with record_tlps)",
        ),
        _K6_STATED_READ,
    ),
    report_feeds=link_tlp.REPORT_FEEDS,
)

K6_G9B = lc.Generator(
    gid="g9b",
    body=_g9b_body(),
    starts=(
        f'MATCH (n:Indicator)-[_k6bs:SOURCED_FROM]->(:Source {{source_id: "{OTX}"}}) '
        "WHERE _k6bs.record_tlps IS NOT NULL "
        'AND any(_k6bt IN _k6bs.record_tlps WHERE _k6bt CONTAINS "pf") RETURN DISTINCT n'
    ),
    reads=(
        lc.Reads(
            "Indicator",
            "OTX item-edge records with pulse families (pf), and the entries a read skips beside them (a red F "
            "alienvault_otx per family of a record without a ref)",
        ),
        lc.Reads(
            "Malware",
            "name (the family's node)",
            created=True,
            lookup="the element ids of the indicators with an OTX record whose pf names the malware "
            "(one scan of Indicator item edges with record_tlps)",
        ),
        _K6_STATED_READ,
    ),
    report_feeds=(OTX,),
)

K6_FACTS = lc.Generator(
    gid="facts",
    body=_facts_body("_k6f_", "Malware", "(e:Malware) WHERE e.name = _k6f_f.k OR _k6f_f.k IN coalesce(e.aliases, [])"),
    starts="MATCH (n:Indicator)-[_k6fs:SOURCED_FROM]->(:Source) WHERE _k6fs.link_facts IS NOT NULL RETURN DISTINCT n",
    reads=(
        lc.Reads("Indicator", "link_facts with t = INDICATES and to = Malware"),
        lc.Reads(
            "Malware",
            "name and aliases (the fact's end)",
            created=True,
            lookup="the element ids of the indicators whose facts name the malware "
            "(one scan of Indicator edges with link_facts)",
        ),
    ),
    report_feeds=link_tlp.REPORT_FEEDS,
)


# K6's per-run values (0.5.5, S2-4): the family labels of the records (``mf``), resolved to Malware names as step 9
# resolves ``Indicator.malware_family`` (``family_resolution.resolve_feed_families``); the report nodes' events (a
# broad R ref's events, 0.5.4). The labels are read from the entries that hold an ``mf`` key (a coarse text filter
# first, then the parse).
def family_labels_query() -> str:
    """``FAMILY_LABELS_QUERY``: the entries of ``link_records.ENTRY_FORM`` only (``$entry_re``; 2026-12-19, S2c)."""
    return (
        "MATCH (:Indicator)-[sf:SOURCED_FROM]->(:Source) WHERE sf.record_tlps IS NOT NULL "
        f'UNWIND [t IN sf.record_tlps WHERE t CONTAINS "mf" AND {cypher_entry_of_form("t", "_fl")}] AS t '
        "WITH apoc.convert.fromJsonMap(t).mf AS family WHERE family IS NOT NULL "
        "RETURN toString(family) AS family, count(*) AS records"
    )


FAMILY_LABELS_QUERY = family_labels_query()
REPORT_EVENTS_QUERY = (
    "MATCH (r) WHERE ("
    + " OR ".join(f"r:{label}" for label in sorted(set(link_tlp.REPORT_LABELS.values())))
    + ") AND r.record_ref IS NOT NULL "
    "RETURN toString(r.record_ref) AS ref, [v IN "
    + native_as_list("r.misp_event_ids")
    + " WHERE v IS NOT NULL | toString(v)] AS events"
)


def read_k6_params(client: Any) -> Dict[str, Any]:
    """K6's per-run values, read once per pass: ``family_targets`` (each record family label, as stored, to the
    Malware names it names), ``folded_families`` and ``software_id_suffix`` (g9b's name lookup, as step 9b's),
    ``placeholders`` and ``k6_report_events`` (report ref -> the report node's events). Raises when a read fails (a
    plan-pass failure, 0.8)."""
    rows = entry_rows(
        client,
        K6[0],
        FAMILY_LABELS_QUERY,
        {},
        malformed_count_query("Indicator", ("record_tlps",)),
    )
    labels = {str(r.get("family")): r.get("records") for r in rows}
    nodes = [dict(r) for r in lc._run(client, CYPHER_MALWARE_NAMES_READ, {})]
    resolution = resolve_feed_families(list(labels), nodes)
    folded = folded_family_names(
        dict(r) for r in lc._run(client, CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": _MITRE_SOURCE_ID})
    )
    events: Dict[str, List[str]] = {}
    for row in lc._run(client, REPORT_EVENTS_QUERY, {}):
        ref = row.get("ref")
        if isinstance(ref, str) and link_tlp.is_report_ref(ref):
            events[ref] = sorted(set(events.get(ref, [])) | {str(v) for v in row.get("events") or []})
    logger.info(
        "[LINK-COMPILE] INDICATES Indicator->Malware: %d record family label(s), %d name a Malware node "
        "(%d ambiguous, %d placeholder(s)); %d report node(s)",
        len(labels),
        len(resolution.targets),
        len(resolution.ambiguous),
        len(resolution.placeholders),
        len(events),
    )
    return {
        "family_targets": resolution.targets,
        "folded_families": folded,
        "software_id_suffix": CYPHER_SOFTWARE_ID_SUFFIX,
        "placeholders": sorted(_REJECTED_PLACEHOLDER_NAMES),
        "k6_report_events": events,
    }


# The settle's lookup of K6 for a Malware node created in the run (0.5.10; 2026-12-19, S2c): one scan of the Indicator
# item edges with records or facts, for every created malware at once: a record whose family label (``mf``) resolves
# to one of their names (``$labels``, from ``$family_targets``), a record whose pulse families (``pf``) name one by a
# name variant, a fact that names one by its name or an alias.
def k6_created_malware_query() -> str:
    """``K6_CREATED_MALWARE_QUERY``: the entries of ``link_records.ENTRY_FORM`` only (``$entry_re``; 2026-12-19,
    S2c)."""
    guard = " AND " + cypher_entry_of_form("x", "_cm")
    return (
        "MATCH (n:Indicator)-[sf:SOURCED_FROM]->(:Source) WHERE sf.record_tlps IS NOT NULL OR sf.link_facts IS NOT NULL "
        "WITH n, [x IN coalesce(sf.record_tlps, []) WHERE (x CONTAINS "
        + f'"mf" OR x CONTAINS "pf"){guard} | apoc.convert.fromJsonMap(x)] AS recs, '
        f"[x IN coalesce(sf.link_facts, []) WHERE true{guard} | apoc.convert.fromJsonMap(x)] AS facts "
        "WHERE any(r IN recs WHERE (r.mf IS NOT NULL AND toString(r.mf) IN $labels) "
        "OR any(fam IN "
        + native_as_list("r.pf")
        + " WHERE any(v IN "
        + cypher_family_name_variants("toLower(trim(toString(fam)))")
        + " WHERE v IN $names))) "
        'OR any(f IN facts WHERE f.t = $link_type AND f.to = "Malware" AND toString(f.k) IN $fact_names) '
        "RETURN DISTINCT elementId(n) AS id"
    )


K6_CREATED_MALWARE_QUERY = k6_created_malware_query()


# The start nodes of the own K6 links that end at the created malware ``$lc_ids`` (the lookup's superset without the
# per-run values).
K6_CREATED_MALWARE_LINKS_VISIT = (
    "UNWIND $lc_ids AS _id MATCH (m:Malware) WHERE elementId(m) = _id "
    "MATCH (n:Indicator)-[:INDICATES {edgeguard_managed: true}]->(m) RETURN DISTINCT elementId(n) AS id"
)


def k6_visit_lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
    """K6's start nodes for the Malware nodes created in the run (0.5.10): ``K6_CREATED_MALWARE_QUERY``, run only when
    the run created one. *values* None (the per-run values could not be read, 0.8): the start nodes of the own links
    that end at a created malware (no link the run's records could have stated is older than its end node). Raises on
    a failed read."""
    created = sorted(touched.created.get("Malware", frozenset()))
    if not created:
        return []
    if values is None:
        return _ids(client, K6_CREATED_MALWARE_LINKS_VISIT, {"lc_ids": created})
    rows = lc._run(client, END_NAMES_QUERY, {"lc_ids": created})
    names = sorted({str(r["name"]) for r in rows if r.get("name")})
    fact_names = sorted({str(x) for r in rows for x in [r.get("name"), *(r.get("aliases") or [])] if x})
    targets = values.get("family_targets") or {}
    labels = sorted(str(label) for label, ends in targets.items() if set(ends or []) & set(names))
    rows = entry_rows(
        client,
        K6[0],
        K6_CREATED_MALWARE_QUERY,
        {
            "labels": labels,
            "names": names,
            "fact_names": fact_names,
            "link_type": K6[0],
            "software_id_suffix": values.get("software_id_suffix", CYPHER_SOFTWARE_ID_SUFFIX),
            "folded_families": values.get("folded_families") or {},
        },
        malformed_count_query("Indicator", ("record_tlps", "link_facts")),
    )
    return [str(r["id"]) for r in rows if r.get("id")]


# The report refs a batch of K6 start nodes can assert broadly (2026-12-19, S2c, the owner's accepted follow-up g): the
# refs of their item edges (``source_refs``, the sync's fold of the entries' ``r``; the refs of an edge written before
# S1), a superset of the refs g9 and g9b read from their records. One read per batch, before the batch's statement.
K6_BATCH_REFS_QUERY = (
    "UNWIND $lc_ids AS _id MATCH (n:Indicator) WHERE elementId(n) = _id "
    "MATCH (n)-[sf:SOURCED_FROM]->(:Source) WHERE sf.source_refs IS NOT NULL "
    "UNWIND " + native_as_list("sf.source_refs") + " AS ref "
    "RETURN collect(DISTINCT toString(ref)) AS refs"
)


def k6_batch_params(client: Any, ids: Sequence[str], params: Mapping[str, Any]) -> Dict[str, Any]:
    """K6's per-batch value (``LinkKind.batch_params``): ``k6_report_events`` narrowed to the refs the batch's start
    nodes cite (``K6_BATCH_REFS_QUERY``), instead of every report's events with every batch. Raises on a failed read."""
    events = params.get("k6_report_events") or {}
    if not ids or not events:
        return {"k6_report_events": {}}
    rows = lc._run(client, K6_BATCH_REFS_QUERY, {"lc_ids": list(ids)})
    refs = {str(x) for row in rows for x in (row.get("refs") or []) if x}
    return {"k6_report_events": {ref: events[ref] for ref in sorted(refs) if ref in events}}


K6_SPEC = lc.LinkKind(
    rel_type=K6[0],
    start=K6[1],
    end=K6[2],
    generators=(K6_REPORT_JOIN, K6_G9, K6_G9B, K6_FACTS),
    params=K6_PARAMS,
    read_params=read_k6_params,
    visit_lookup=k6_visit_lookup,
    batch_params=k6_batch_params,
)


# --------------------------------------------------------------------------- #
# K7 INDICATES Indicator -> CVE
# --------------------------------------------------------------------------- #

K7_REPORT_JOIN = lc.Generator(
    gid="report_join",
    body=_report_join(K7, "_k7j_"),
    starts=(
        "MATCH (n:Indicator)<-[_k7js:REPORTS_INDICATOR]-(:ThreatReport) WHERE _k7js.edgeguard_managed = true "
        "RETURN DISTINCT n"
    ),
    reads=(
        lc.Reads(
            "ThreatReport",
            "REPORTS_INDICATOR and REPORTS_CVE links of the OTX reports",
            "(t)-[:REPORTS_INDICATOR]->(n)",
        ),
        lc.Reads("Indicator", "item-edge records that carry the report ref (the raise of 0.5.3)"),
        lc.Reads(
            "CVE",
            "item-edge records that carry the report ref (the raise of 0.5.3)",
            "(t)<-[:REPORTS_CVE]-(:ThreatReport)-[:REPORTS_INDICATOR]->(n)",
        ),
    ),
    report_feeds=(OTX,),
    report_join=True,
)

K7_SPEC = lc.LinkKind(rel_type=K7[0], start=K7[1], end=K7[2], generators=(K7_REPORT_JOIN,))

# The compiled kinds, in build order (``link_tlp.COMPILED_KINDS``: the sync, L1's settler and the build leave them to
# the compiler).
assert (K5, K6, K7) == link_tlp.COMPILED_KINDS, "the kinds link_kinds registers are link_tlp.COMPILED_KINDS"
for _spec in (K5_SPEC, K6_SPEC, K7_SPEC):
    if _spec.kind not in [k.kind for k in lc.registered_kinds()]:
        lc.register(_spec)
