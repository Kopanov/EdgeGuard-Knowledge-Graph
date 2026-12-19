"""The compiled link kinds and their generators (2026-12-19, slice S2b, build spec S2-3, S2-5, S2-16, 0.5).

Each kind is registered in ``link_compiler``'s registry when that module is imported; ``link_compiler.compile_kind``
compiles it and ``link_compiler.debug_kind`` returns its assertions. Until slice S2c wires the settle and the build,
nothing calls them outside the tests: what a real graph holds is still written by the sync's report and tag rows and
by build step 2d.

**K5** ``ATTRIBUTED_TO`` Malware -> ThreatActor (start node: the malware):

* ``report_join``: an OTX report (``ThreatReport``) that links the malware with ``REPORTS_MALWARE`` and the actor with
  ``REPORTS_ACTOR`` (``link_tlp.stated_pair_match``), unless its pulse names several actors (``$k5_several_refs``,
  0.5.5). One R assertion per report: its ref, the report node's events, ``stated``.
* ``g2d``: the pair table (0.5.5, ``$k5_pairs``): one row per ``pp`` entry of every Indicator OTX record entry, after
  today's name resolution of step 2d and the several-actor filter, read once per pass (``read_k5_params``). A pair
  with a pulse id gives R ``alienvault_otx:<pid>`` (the pid's report events, or the carrying record's event when the
  pid has no report node); a pair without one gives F ``alienvault_otx`` at the strictest of the carrying record's
  level (its ``l``, the map level of its report refs, amber when closed) and the two nodes' OTX record levels, with
  the events both nodes' OTX records share (GAP-8, GAP-9). ``stated`` by the lazy join (0.5.6).
* ``facts``: the malware's ``link_facts`` with ``t`` = ``ATTRIBUTED_TO`` and ``to`` = ``ThreatActor``, the actor
  matched by name or alias as the sync's tag row matched it. One assertion per ref (R for a report ref), else one
  keyed by the fact's feed; the fact's level, event, label, confidence and cited ids.

**K7** ``INDICATES`` Indicator -> CVE (start node: the indicator): ``report_join`` over ``REPORTS_INDICATOR`` and
``REPORTS_CVE``. No several-actor rule and no cap (the sync's report caps go, Q5).

Levels (0.5.3): an R ref takes its map level (``$link_levels``; white for a report node at white; the record's level
for a feed without report nodes, ``$link_bare_feeds``). A record or fact raises a ref it carries to its own level
when that is stricter than the map level of every report ref it carries, and to at least amber when it is closed
(``x``); for a report join the records on either end that carry the joined ref raise it (O-C10). Records are the
``record_tlps`` entries of the node's item edges; an item edge without entries and without facts (a graph written
before S1) is read as one record per ref at the edge's level, a null level as amber (0.2.4, GAP-17).

Start nodes by identity (S2-16): every generator reads the start node the compiler binds by element id, its own item
edges and its own report links; no generator, fact match or lookup finds an Indicator by its value.

Every fragment uses double quotes only. Logs print counts only.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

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
    ReferenceUnavailable,
    canonical_actor_names,
    load_canonical_reference,
    several_actor_reports,
)
from node_identity import _REJECTED_PLACEHOLDER_NAMES
from relationship_provenance import is_report_ref, level_ord, native_as_list
from report_records import TLP_LEVELS, TLP_RANK, UNKNOWN_TLP_GATES_AS

logger = logging.getLogger(__name__)

__all__ = [
    "K5",
    "K7",
    "K5_SPEC",
    "K7_SPEC",
    "K5_PARAMS",
    "PAIR_TABLE_QUERY",
    "read_k5_params",
]

K5: link_tlp.Kind = ("ATTRIBUTED_TO", "Malware", "ThreatActor")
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


def _records(node: str, p: str, feed: Optional[str] = None) -> str:
    """Cypher list: the records of *node*'s item edges (to *feed*'s ``Source`` only, when given) as maps ``{a, l, r,
    x, es}``: per ``record_tlps`` entry its key, level, refs, whether it is closed and its event as a list; an item
    edge with neither list (a graph written before S1, 0.2.4) as one record per ref, or one with no ref, at the edge's
    level (null as amber) with the edge's events. A curated edge (facts only) gives none. *p* prefixes the
    variables."""
    where = f' WHERE {p}s.source_id = "{feed}"' if feed else ""
    entry = (
        f"[{p}m IN [apoc.convert.fromJsonMap({p}t)] | {{a: {p}m.a, l: {p}m.l, r: {native_as_list(f'{p}m.r')}, "
        f"x: coalesce({p}m.x = true, false), "
        f"es: CASE WHEN {p}m.e IS NULL THEN [] ELSE [toString({p}m.e)] END}}][0]"
    )
    level = f'coalesce({p}e.sf.tlp, "{UNKNOWN_TLP_GATES_AS}")'
    events = f"[{p}v IN {native_as_list(f'{p}e.sf.misp_event_ids')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    refs = f"[{p}v IN {native_as_list(f'{p}e.sf.source_refs')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    fallback = (
        f"CASE WHEN size({refs}) = 0 THEN [{{a: null, l: {level}, r: [], x: false, es: {events}}}] "
        f"ELSE [{p}f IN {refs} | {{a: null, l: {level}, r: [{p}f], x: false, es: {events}}}] END"
    )
    return (
        f"reduce({p}acc = [], {p}e IN [({node})-[{p}r:SOURCED_FROM]->({p}s:Source){where} | {{sf: {p}r}}] | "
        f"{p}acc + CASE WHEN {p}e.sf.record_tlps IS NOT NULL THEN [{p}t IN {p}e.sf.record_tlps | {entry}] "
        f"WHEN {p}e.sf.link_facts IS NULL THEN {fallback} ELSE [] END)"
    )


def _map_ord(ref: str, record_ord: str, p: str) -> str:
    """Cypher: the map level (0.5.3) of the report ref *ref*, as a level position: its level in ``$link_levels``;
    else the record's (*record_ord*) when its feed has no report node; else white."""
    return (
        f"CASE WHEN $link_levels[{ref}] IS NOT NULL THEN {level_ord(f'$link_levels[{ref}]', p + 'm')} "
        f'WHEN split({ref}, ":")[0] IN $link_bare_feeds THEN {record_ord} ELSE 0 END'
    )


def _raised(record: str, key: str, m_ord: str, p: str) -> str:
    """Cypher: the level position of the R ref *key* (map level *m_ord*) as the record (or fact) *record* that carries
    it raises it (0.5.3, O-C10): at least amber and at least the record's level when the record is closed; the
    record's level when it is stricter than the map level of every report ref the record carries (*key* at
    *m_ord*); else *m_ord*."""
    lo = f"{p}lo"
    others = (
        f"[{p}s IN {record}.r WHERE {p}s <> {key} AND {is_report_ref(p + 's', p + 'q')} "
        f"| {_map_ord(p + 's', lo, p + 'o')}]"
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
    *exclude*: a parameter list of refs left out (the several-actor set of K5)."""
    rp, ref = f"{p}rp", f"{p}ref"
    match = link_tlp.stated_pair_match(
        kind, "n", f"e:{kind[2]}", report=rp, start_link=f"{p}a", end_link=f"{p}b", ref_prefix=link_tlp.OTX_REF_PREFIX
    )
    skip = f"WHERE NOT {ref} IN {exclude} " if exclude else ""
    m_ord = f"{p}m"
    carriers = f"[{p}c IN {_records('n', p + 'n')} + {_records('e', p + 'e')} WHERE {ref} IN {p}c.r]"
    level = f"apoc.coll.max([{m_ord}] + [{p}x IN {p}cs | {_raised(p + 'x', ref, m_ord, p + 'r')}])"
    map_level = level_ord(f'coalesce($link_levels[{ref}], "white")', p + "k")
    return (
        f"MATCH {match} "
        f"WITH n, e, {rp}, toString({rp}.record_ref) AS {ref} {skip}"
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
        f"+ [_k5p_c IN _k5p_mr + _k5p_ar | {level_ord('_k5p_c.l', '_k5p_nl')}])"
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


def _facts_body(p: str, end_label: str, end_match: str) -> str:
    """The tag facts of the start node (0.5.3): its ``link_facts`` entries on every ``SOURCED_FROM`` edge whose
    ``t`` is the kind's type (``$link_type``) and ``to`` is *end_label*, the end node matched by *end_match* (the
    fact as ``{p}f``). One assertion per ref (R for a report ref, at the R level of 0.5.3 with the fact's level as
    the record's; C for a curated claim), else one keyed by the fact's feed, at the fact's level; the fact's event,
    label, confidence and cited ids; never ``stated``."""
    f, ref, fr = f"{p}f", f"{p}k", f"{p}fr"
    is_r = f'({ref} IS NOT NULL AND {f}.q <> "C" AND {is_report_ref(ref, p + "q")})'
    r_level = _raised(fr, ref, _map_ord(ref, level_ord(f + ".l", p + "fo"), p + "mo"), p + "r")
    return (
        f"MATCH (n)-[{p}sf:SOURCED_FROM]->(:Source) WHERE {p}sf.link_facts IS NOT NULL "
        f"UNWIND {p}sf.link_facts AS {p}t "
        f"WITH n, apoc.convert.fromJsonMap({p}t) AS {f} "
        f'WHERE {f}.t = $link_type AND {f}.to = "{end_label}" '
        f"MATCH {end_match} "
        f"UNWIND CASE WHEN size({native_as_list(f + '.r')}) = 0 THEN [null] ELSE {native_as_list(f + '.r')} END "
        f"AS {ref} "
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
            "the pp and sa of its OTX records (the pair table, 0.5.5)",
            lookup="pair table: the malware of the indicator's rows",
        ),
        lc.Reads("Malware", "its OTX records (the level and events of a pair without a pulse id)"),
        lc.Reads(
            "ThreatActor",
            "its OTX records (the level and events of a pair without a pulse id)",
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
        "_k5f_", "ThreatActor", "(e:ThreatActor) WHERE e.name = _k5f_f.k OR _k5f_f.k IN coalesce(e.aliases, [])"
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
# pair without a pulse id only when every pulse both nodes name (``pulse_ids``) names several actors (today's rule).
# Per row: the malware's and the actor's element ids, the pid, the carrying record, and whether the pid has a report
# node with its events. Read once per pass (a read with a ``record_ref`` lookup per pid row: it is not a batch
# statement).
PAIR_TABLE_QUERY = (
    "MATCH (i:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) WHERE sf.record_tlps IS NOT NULL "
    "UNWIND sf.record_tlps AS t WITH apoc.convert.fromJsonMap(t) AS rec "
    "UNWIND " + native_as_list("rec.pp") + " AS pair "
    'WITH rec, split(toString(pair), "::") AS parts WHERE size(parts) IN [2, 3] '
    "WITH rec, toLower(trim(parts[0])) AS family, toLower(trim(parts[1])) AS aname, "
    'CASE WHEN size(parts) = 3 AND trim(parts[2]) <> "" THEN trim(parts[2]) END AS pid '
    "UNWIND " + cypher_family_name_variants("family") + " AS fname WITH rec, fname, aname, pid "
    'WHERE fname <> "" AND aname <> "" AND NOT fname IN $placeholders AND NOT aname IN $placeholders '
    "AND (pid IS NULL OR NOT pid IN $several) "
    "MATCH (m:Malware {name: fname}) "
    "OPTIONAL MATCH (named:ThreatActor {name: aname}) "
    "OPTIONAL MATCH (canonical:ThreatActor {name: coalesce($canonical_actor_names[aname], aname)}) "
    "WITH rec, m, pid, coalesce(named, canonical) AS a WHERE a IS NOT NULL "
    "WITH rec, m, a, pid, [p IN "
    + native_as_list("m.pulse_ids")
    + " WHERE p IN "
    + native_as_list("a.pulse_ids")
    + "] AS shared "
    "WHERE pid IS NOT NULL OR size(shared) = 0 OR any(p IN shared WHERE NOT p IN $several) "
    "OPTIONAL MATCH (rp:ThreatReport {record_ref: $prefix + pid}) "
    "RETURN elementId(m) AS malware, elementId(a) AS actor, pid, toString(rec.a) AS rec, toString(rec.e) AS e, "
    "rec.l AS l, [x IN " + native_as_list("rec.r") + " WHERE x IS NOT NULL | toString(x)] AS r, "
    "coalesce(rec.x = true, false) AS x, rp IS NOT NULL AS has_report, "
    "CASE WHEN rp IS NULL THEN [] ELSE [v IN "
    + native_as_list("rp.misp_event_ids")
    + " WHERE v IS NOT NULL | toString(v)] END AS report_events"
)


def _actor_reference() -> Optional[CanonicalReference]:
    """The canonical threat-actor reference, or None (a warning) when it is unavailable: a pulse's actors are then
    told apart by name, as step 2d does today."""
    try:
        return load_canonical_reference()
    except ReferenceUnavailable as exc:
        logger.warning("[LINK-COMPILE] ATTRIBUTED_TO: canonical reference unavailable (%s)", type(exc).__name__)
        return None


def _one_row(client: Any, query: str, params: Dict[str, Any], what: str) -> Dict[str, Any]:
    rows = lc._run(client, query, params)
    if len(rows) != 1:
        raise RuntimeError(f"{what}: no row")
    return dict(rows[0])


def read_k5_params(client: Any) -> Dict[str, Any]:
    """K5's per-run values (0.5.5), read once per pass: ``k5_several_refs``, the refs of the OTX pulses that name
    several actors (the actors the reports and the actors' OTX edges name, judged with the canonical reference,
    ``REPORT_ACTORS_QUERY``, and the ``sa`` marks of every Indicator OTX record entry at any level,
    ``INDICATOR_MARKED_RECORDS_QUERY``), and ``k5_pairs``, the pair table (``PAIR_TABLE_QUERY``) as a map from the
    malware's element id to its rows. Raises when a read fails (a plan-pass failure, 0.8)."""
    reference = _actor_reference()
    reports = _one_row(client, REPORT_ACTORS_QUERY, {}, "the actors' pulses")
    marked = _one_row(client, INDICATOR_MARKED_RECORDS_QUERY, {}, "the several-actor marks")
    several = several_actor_reports(reports.get("reports") or [], marked.get("pulses") or [], reference)
    folded = folded_family_names(
        dict(r) for r in lc._run(client, CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": _MITRE_SOURCE_ID})
    )
    rows = lc._run(
        client,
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
    )
    pairs: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        malware, actor = row.get("malware"), row.get("actor")
        if not malware or not actor:
            continue
        pairs.setdefault(str(malware), []).append(
            {
                "a": str(actor),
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


K5_SPEC = lc.LinkKind(
    rel_type=K5[0],
    start=K5[1],
    end=K5[2],
    generators=(K5_REPORT_JOIN, K5_G2D, K5_FACTS),
    params=K5_PARAMS,
    read_params=read_k5_params,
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

for _spec in (K5_SPEC, K7_SPEC):
    if _spec.kind not in [k.kind for k in lc.registered_kinds()]:
        lc.register(_spec)
