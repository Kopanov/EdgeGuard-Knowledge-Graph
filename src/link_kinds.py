"""The compiled link kinds and their generators (2026-12-19, slice S2b, build spec S2-3, S2-5, S2-16, 0.5).

Each kind is registered in ``link_compiler``'s registry when that module is imported; ``link_compiler.compile_kind``
compiles it and ``link_compiler.debug_kind`` returns its assertions. 2026-12-19 (S2c): the compiler is their only
writer: the sync's settle compiles them over the nodes its run touched (``link_compiler.settle_kinds``, with each
kind's visit lookup), and the relationship build compiles every start node; the sync's report and tag rows of them and
build steps 1, 1b, 9, 9b and 10 and the former step 2d are gone.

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
  S2c), with the events both nodes' OTX records share (GAP-8, GAP-9). ``stated`` by the lazy join (0.5.6).
* ``facts``: the malware's ``link_facts`` with ``t`` = ``ATTRIBUTED_TO`` and ``to`` = ``ThreatActor``, the actor
  matched by name or alias as the sync's tag row matched it. One assertion per ref (R for a report ref), else one
  keyed by the fact's feed; the fact's level, event, label, confidence and cited ids. A ref of a pulse that names
  several actors (``$k5_several_refs``) asserts nothing (2026-12-19, S2c, owner decision: such a pulse gives no
  attribution from any source, a hand-added tag included; an analyst states one with a curated claim).

A pulse that may name several actors (``$k5_doubtful_refs``: an indicator's OTX edge citing it holds a corrupt entry,
which may hide a mark, and nothing readable marks it; 2026-12-21, owner decision) makes its assertion, in each of the
three generators, ``doubtful`` (``link_compiler.Generator``): red, and no attribution of its own. So a corrupt entry
gives no attribution, and an attribution another pulse states never opens because a doubtful pulse stated it too.

The settle visits the whole of K5 whenever its run touched an OTX input of the kind (an OTX indicator or
malware, an actor, or an OTX report ref; ``k5_visit_lookup``; 2026-12-19, S2c, owner decision).

**K6** ``INDICATES`` Indicator -> Malware (start node: the indicator):

* ``report_join``: an OTX report that links the indicator with ``REPORTS_INDICATOR`` and the malware with
  ``REPORTS_MALWARE``. One R assertion per report, as for K5.
* ``cited_report`` (2026-12-23): as K7's, over ``REPORTS_MALWARE``.
* ``g9``: per record entry of any feed with a family label ``mf``: the malware the label resolves to (step 9's name
  resolution, ``$family_targets``, read once per pass by ``read_k6_params``), one R assertion per report ref the
  record carries (``stated`` by the lazy join), one F assertion keyed by the record's feed when it carries none
  (``malware_family``, 0.8). No fallback to the feed families of the node (O-D10).
* ``g9b``: per OTX record entry with pulse families ``pf`` (the record's own list, never the node's): the malware named
  by any name variant of a family (``cypher_family_name_variants``, placeholders skipped), one R assertion per ref of
  that record that has no EdgeGuard report node (2026-12-23; ``$k6_report_events`` holds those that have one: such a
  report says itself which malware it names), with the record's event, F ``alienvault_otx`` when the record has no ref
  (GAP-7) (``otx_pulse``, 0.6).
* ``facts``: the indicator's ``link_facts`` with ``t`` = ``INDICATES`` and ``to`` = ``Malware``, the malware matched by
  name or alias as the sync's tag row matched it.

**K7** ``INDICATES`` Indicator -> CVE (start node: the indicator). No several-actor rule and no cap (the sync's report
caps go, Q5):

* ``report_join`` over ``REPORTS_INDICATOR`` and ``REPORTS_CVE``. One R assertion per report, as for K5.
* ``cited_report`` (2026-12-22, owner decision): an OTX report that names the CVE and does not list the indicator,
  while an OTX record of the indicator cites it. In the collected reports an IPv4 address goes off the list about 30 days after
  publication; the indicator's MISP record still says the report named it. One R assertion per report, at the level the
  report join would give it (the records of both ends that carry the ref raise it), with the report node's events,
  ``stated`` false (no report links both ends, 0.5.6). A pair any OTX report joins gets nothing here. The reports each
  indicator cites so are read once per pass (``$cited_reports``, ``read_cited_reports``).

**K12** ``USES_TECHNIQUE`` Indicator -> Technique (start node: the indicator; 2026-12-23): ``report_join`` over
``REPORTS_INDICATOR`` and ``REPORTS_TECHNIQUE``, and ``cited_report``, both as K7's, with the ids the report stated when it
named the technique by another one (``cited_ids``). No other input: the node's ``attack_ids`` state no link.

**K3** ``USES_MALWARE`` ThreatActor -> Malware, **K4** ``USES_TOOL`` ThreatActor -> Tool (2026-12-23, slice S3): the
ATT&CK list of the actor (``uses_malware`` by name, ``uses_tools`` by id; ``mitre_explicit``, 0.95), read as K13's, and
``facts`` (a package's curated claims). **K10** ``EXPLOITS`` ThreatActor -> CVE, **K11** ``EXPLOITS`` Malware -> CVE:
``facts`` alone. A malware is matched by its canonical name, or by a name the twin merge folded into it, never by an
alias.

**K8** ``EXPLOITS`` Indicator -> Vulnerability, **K9** ``EXPLOITS`` Indicator -> CVE (2026-12-23, slice S3): ``facts``
alone, the CVE the indicator's own attribute names in a tag (``cve_tag``, the attribute's confidence, at least 0.7). One
fact states both links: it says ``Vulnerability``, and each kind matches its own end node by the CVE id.

**K17** ``TARGETS`` Indicator -> Sector, **K18** ThreatActor -> Sector, **K19** Malware -> Sector, **K22** ``AFFECTS``
CVE -> Sector, **K21** ``AFFECTS`` Vulnerability -> Sector (2026-12-23, slice S3): ``zones``, the sectors of the start
node's records, one assertion per ref (of the refs that stated the sector, when the record says which), with the source's
label when it stated the sector and ``zone_classification`` when it was guessed from the text (``_sector_body``); and, but
for K18 and K19, ``facts``, a sector tag on the item's own attribute. K21 reads the records and facts of the finding's CVE.

**K23** ``REFERS_TO`` Vulnerability -> CVE, **K24** ``REFERS_TO`` CVE -> Vulnerability (2026-12-23, slice S3): ``cve_id``,
the CVE id both nodes hold. The one kind of link EdgeGuard states itself: one F assertion, always white, that names
``link_tlp.EDGEGUARD_MATCH`` as its source, with no label, confidence or event.

**K1** ``IN_TACTIC`` Technique -> Tactic, **K2** ``SUBTECHNIQUE_OF`` Technique -> Technique, **K16**
``IMPLEMENTS_TECHNIQUE`` Tool -> Technique (2026-12-23, slice S3). One generator each: the pair comes from what ATT&CK
says of the start node (its kill-chain phases, its dotted id, its ``uses_techniques``), and every record entry of the
node's ``mitre_attck`` edge states it, one F assertion per ref the record carries, or one keyed by the feed. No report
join and no facts: OTX reports state no such link and the sync writes no fact for them. A node without a ``mitre_attck``
edge states nothing. K16 needs the revoked-id map (``_revoked_reader``: without it the kind fails, none is deleted).

**K13** ``EMPLOYS_TECHNIQUE`` ThreatActor -> Technique (who uses the technique), **K15** ``IMPLEMENTS_TECHNIQUE`` Malware
-> Technique (what the code can do) (2026-12-23, slice S3, S3-2). Three generators each:

* the ATT&CK list, as K16's (``mitre_explicit``, 0.95), an id ATT&CK revoked read as its successor (``cited_ids``);
* ``report_join``: an OTX report that links the node with ``REPORTS_ACTOR`` or ``REPORTS_MALWARE`` and the technique with
  ``REPORTS_TECHNIQUE`` (``otx_pulse``, 0.6), one R assertion per report, with the ids the report stated when it named
  the technique by another one (the report link's ``cited_ids``). The several-actor rule is about attributions only;
* ``facts``: the node's ``link_facts`` of the kind (a technique tag on an actor's own attribute, at the attribute's
  confidence: 0.8, 0.5 or 0.3; a curated claim, 0.85), the technique matched by its id.

They need the revoked-id map as K16 does.

Levels (0.5.3): an R ref takes its map level (``$link_levels``; white for a report node at white; the record's level
for a feed without report nodes, ``$link_bare_feeds``). A record or fact raises a ref it carries to its own level
when that is stricter than the map level of every report ref it carries, and to at least amber when it is closed (an
``x`` present and not ``false``, ``link_records.is_closed_entry``; 2026-12-20); for a report join the records on either
end that carry the joined ref raise it (O-C10). Records are the ``record_tlps`` entries of the node's item edges; an
item edge without entries and without facts (a graph written before S1) is read as one record per ref at the edge's
level, a null level as amber (0.2.4, GAP-17).

An edge with an entry a read skips (a record or a fact not of the entry form, ``link_records.has_entry_form``;
2026-12-19, S2c, one rule for both lists since 2026-12-21, owner decision): it gives one more record, closed, at
``link_tlp.MALFORMED_REF_LEVEL`` (red), that carries the edge's refs and states no pair and no family, so a pair
without a pulse id whose malware or actor holds such an OTX edge, and a report join whose end holds such an edge with
the joined ref, read red; and every key a record or a fact of the form on the edge states is asserted once more, red
and closed, but a report ref of the edge's feed while that feed has no report node (``_asserted``, ``_covered``).

Start nodes by identity (S2-16): every generator reads the start node the compiler binds by element id, its own item
edges and its own report links; no generator, fact match or lookup finds an Indicator by its value.

Every fragment uses double quotes only. Logs print counts only.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import link_compiler as lc
import link_tlp
from attack_revoked import load_revoked_ids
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
    counted_actors,
    load_canonical_reference,
    several_actor_reports,
)
from family_resolution import CYPHER_MALWARE_NAMES_READ, resolve_feed_families
from graph_shape_checks import SECTOR_ZONES
from link_records import (
    ENTRY_PARAMS,
    LINK_FACTS,
    LIST_NAMES,
    RECORD_TLPS,
    cypher_entries_of_form,
    cypher_entry_closed,
    cypher_entry_of_form,
    cypher_folded_names,
    cypher_skipped_entries,
    cypher_skipped_of,
)
from node_identity import _REJECTED_PLACEHOLDER_NAMES
from relationship_provenance import CURATED_PREDICATES, is_report_ref, level_ord, native_as_list
from report_links import CYPHER_LINK_ACTORS_READ, merged_actor_names
from report_records import TLP_LEVELS, TLP_RANK, UNKNOWN_TLP_GATES_AS
from sector_evidence import LABEL_CONFIDENCE, STATED_REF_SEPARATOR, STATEMENT_LABELS, ZONE_CLASSIFICATION
from source_registry import curated_source_ids

logger = logging.getLogger(__name__)

__all__ = [
    "K1",
    "K2",
    "K5",
    "K6",
    "K7",
    "K12",
    "K13",
    "K15",
    "K16",
    "K1_SPEC",
    "K2_SPEC",
    "K5_SPEC",
    "K6_SPEC",
    "K7_SPEC",
    "K12_SPEC",
    "K13_SPEC",
    "K15_SPEC",
    "K16_SPEC",
    "K5_PARAMS",
    "K6_PARAMS",
    "TECHNIQUE_PARAMS",
    "CITED_REPORTS_PARAM",
    "FAMILY_LABELS_QUERY",
    "PAIR_TABLE_QUERY",
    "REPORT_EVENTS_QUERY",
    "cited_batch_params",
    "cited_reports_query",
    "cited_visit_lookup",
    "k5_visit_lookup",
    "k6_visit_lookup",
    "read_k5_params",
    "read_k6_params",
    "read_cited_reports",
    "read_k7_params",
    "read_k12_params",
    "read_k3_params",
    "read_curated_claims",
]

K1: link_tlp.Kind = ("IN_TACTIC", "Technique", "Tactic")
K2: link_tlp.Kind = ("SUBTECHNIQUE_OF", "Technique", "Technique")
K16: link_tlp.Kind = ("IMPLEMENTS_TECHNIQUE", "Tool", "Technique")
K13: link_tlp.Kind = ("EMPLOYS_TECHNIQUE", "ThreatActor", "Technique")
K15: link_tlp.Kind = ("IMPLEMENTS_TECHNIQUE", "Malware", "Technique")
K5: link_tlp.Kind = ("ATTRIBUTED_TO", "Malware", "ThreatActor")
K6: link_tlp.Kind = ("INDICATES", "Indicator", "Malware")
K7: link_tlp.Kind = ("INDICATES", "Indicator", "CVE")
K12: link_tlp.Kind = ("USES_TECHNIQUE", "Indicator", "Technique")
K17: link_tlp.Kind = ("TARGETS", "Indicator", "Sector")
K18: link_tlp.Kind = ("TARGETS", "ThreatActor", "Sector")
K19: link_tlp.Kind = ("TARGETS", "Malware", "Sector")
K21: link_tlp.Kind = ("AFFECTS", "Vulnerability", "Sector")
K22: link_tlp.Kind = ("AFFECTS", "CVE", "Sector")
K3: link_tlp.Kind = ("USES_MALWARE", "ThreatActor", "Malware")
K4: link_tlp.Kind = ("USES_TOOL", "ThreatActor", "Tool")
K8: link_tlp.Kind = ("EXPLOITS", "Indicator", "Vulnerability")
K9: link_tlp.Kind = ("EXPLOITS", "Indicator", "CVE")
K10: link_tlp.Kind = ("EXPLOITS", "ThreatActor", "CVE")
K11: link_tlp.Kind = ("EXPLOITS", "Malware", "CVE")
K23: link_tlp.Kind = ("REFERS_TO", "Vulnerability", "CVE")
K24: link_tlp.Kind = ("REFERS_TO", "CVE", "Vulnerability")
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
# the entry form (``link_records.has_entry_form``, ``cypher_entries_of_form``; the statements take ``ENTRY_PARAMS``, set
# by ``link_compiler._cypher_params``). An entry is corrupt exactly when it is not of that form, in every read and every
# pass, so a result never depends on which other entries a batch holds (an entry APOC parses but the form leaves out,
# such as a nested object, is skipped as one it cannot parse).
#
# What a skipped entry stated is unknown, so the compiled links read its edge red (fail closed). 2026-12-21 (owner
# decision): one rule, whichever list holds the entry:
#
# * the levels read from the edge's records are red: the edge gives one more record, closed, at
#   ``link_tlp.MALFORMED_REF_LEVEL``, with the edge's refs (``_records``). It raises a report join's carriers, on either
#   end, and a pair without a pulse id (the malware's and the actor's own OTX records);
# * every key a record or a fact of the entry form on the edge states is asserted once more, red and closed
#   (``_asserted``: g9 and g9b per record, the pair table per row, the facts per fact). A ref reads at the strictest of its
#   assertions (0.4.2.3), so it reads red: a ref that is not a report ref (a ThreatFox id), a curated claim's, the pulse of
#   a pair (``pp``) that is not among the edge's refs (the writer keeps a pair whose pulse it cuts from the ids). A report
#   ref of the edge's own feed among them reads red graph-wide already (D3; ``link_tlp.missing_refs_query``), so the
#   assertion adds nothing there. The key of a feed reads red unless an entry of the form asserts it open, as before the
#   entry became corrupt. Left out (``_covered``): a report ref of the edge's own feed while that feed has no report node,
#   which the levels map leaves at the record's level (owner decision 2026-12-20).
#
# Not covered: a key that no entry of the form on that edge states, since only the skipped entry held it. It reads at the
# level of its other statements (a pair without a pulse id another indicator's OTX record states), and has no link when
# there are none.
def _skips(rel: str, kept: str, name: str, var: str) -> str:
    """Cypher boolean: whether the ``SOURCED_FROM`` edge *rel* holds an entry a read skips, in either list. *kept*: the
    entries of its list *name* of the entry form (``cypher_entries_of_form``; null when it has no such list). *var*
    prefixes the variables."""
    others = tuple(x for x in LIST_NAMES if x != name)
    return f"(coalesce(size({kept}) < size({rel}.{name}), false) OR {cypher_skipped_entries(rel, var, others)} > 0)"


def _asserted(entry: str, lost: str) -> str:
    """Cypher list: the record, fact or pair row *entry*, and the same once more, red and closed, when *lost* (Cypher:
    its edge holds an entry a read skips, and the key is ``_covered``; 2026-12-21, owner decision). The repeated one
    keeps the entry's event, label and confidence, so it changes the level of the key only."""
    return f'CASE WHEN {lost} THEN [{entry}, {entry} {{.*, l: "{link_tlp.MALFORMED_REF_LEVEL}", x: true}}] ELSE [{entry}] END'


def _covered(isr: str, ref: str, feed: str) -> str:
    """Cypher boolean: whether the key *ref* (null: the feed's key) of an edge to *feed*'s ``Source`` is asserted once
    more, red, when the edge holds an entry a read skips: every key but a report ref (*isr*) of that feed while it has no
    report node (``$link_bare_feeds``; owner decision 2026-12-20)."""
    return f'NOT ({isr} AND split({ref}, ":")[0] = {feed} AND {feed} IN $link_bare_feeds)'


def _records(
    node: str,
    p: str,
    feed: Optional[str] = None,
    contains: Optional[str] = None,
    zones: bool = False,
    view: bool = False,
) -> str:
    """Cypher list: the records of *node*'s item edges (to *feed*'s ``Source`` only, when given) as maps ``{a, f, l,
    r, x, es, mf, pf, b}``: per ``record_tlps`` entry its key, the edge's feed, its level, refs, whether it is closed
    (an ``x`` present and not ``false``, ``link_records.cypher_entry_closed``; 2026-12-20), its event as a list, its
    family label (``mf``, or null), its pulse families (``pf``, a list) and whether its edge holds an entry the read
    skips (``b``, ``_skips``; 2026-12-21); an item edge with neither list (a graph
    written before S1, 0.2.4) as one record per ref, or one with no ref, at the edge's level (null as amber) with the
    edge's events and no family. A curated edge (facts only) gives none. *p*
    prefixes the variables. *contains* (2026-12-19, S2c, follow-up h): a Cypher text; only the entries whose text
    holds it are parsed (a filter before the parse: the caller still tests the parsed refs). S2c, follow-up b: only
    the entries of the entry form are parsed (``cypher_entries_of_form``, matched once per edge), and an
    edge with an entry of another form, in either list, gives one more record (2026-12-19, S2c): closed, at
    ``link_tlp.MALFORMED_REF_LEVEL``, with the edge's refs, no event, no family and no pulse families. It raises every
    level the node's records raise (a pair without a pulse id, a report join's carriers); *contains* does not filter
    it. *zones* (2026-12-23, the sector kinds): also ``z``, ``sz`` and ``sr``, the record's zones, those its source
    stated and ``"<zone>|<ref>"`` per ref that stated one (an edge without entries: its ``zones``, ``stated_zones`` and
    ``stated_refs``), and only the entries whose text names a sector are parsed. *view* (2026-12-24, the node compile,
    ``node_view``): also ``z``, ``pp`` and ``sa`` of every entry (an edge without entries: its ``zones``), and ``ours``,
    whether EdgeGuard wrote it: false for an edge without entries that another system created (2026-12-26)."""
    where = f' WHERE {p}s.source_id = "{feed}"' if feed else ""
    kept, lost = f"{p}k", f"{p}b"
    entries = f"[{p}y IN {kept} WHERE {p}y CONTAINS {contains}]" if contains else kept
    of_entry = of_edge = of_skipped = ""
    if zones:
        named = " OR ".join(f'{p}y CONTAINS "{z}"' for z in SECTOR_ZONES)
        entries = f"[{p}y IN {kept} WHERE {named}]"
        of_entry = f", z: coalesce({p}m.z, []), sz: coalesce({p}m.sz, []), sr: coalesce({p}m.sr, [])"
        of_edge = "".join(
            f", {key}: [{p}v IN {native_as_list(f'{p}e.sf.{prop}')} WHERE {p}v IS NOT NULL | toString({p}v)]"
            for key, prop in (("z", "zones"), ("sz", "stated_zones"), ("sr", "stated_refs"))
        )
        of_skipped = ", z: [], sz: [], sr: []"
    if view:
        of_entry = f", z: coalesce({p}m.z, []), pp: coalesce({p}m.pp, []), sa: coalesce({p}m.sa, []), ours: true"
        of_edge = (
            f", z: [{p}v IN {native_as_list(f'{p}e.sf.zones')} WHERE {p}v IS NOT NULL | toString({p}v)], pp: [], sa: [], "
            f"ours: coalesce({p}e.sf.edgeguard_managed, false) = true"
        )
        of_skipped = ", z: [], pp: [], sa: [], ours: true"
    entry = (
        f"[{p}m IN [apoc.convert.fromJsonMap({p}t)] | {{a: {p}m.a, f: {p}e.f, l: {p}m.l, r: {p}m.r, "
        f"x: {cypher_entry_closed(p + 'm')}, es: [{p}m.e], mf: {p}m.mf, pf: coalesce({p}m.pf, []), b: {lost}{of_entry}}}][0]"
    )
    level = f'coalesce({p}e.sf.tlp, "{UNKNOWN_TLP_GATES_AS}")'
    events = f"[{p}v IN {native_as_list(f'{p}e.sf.misp_event_ids')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    refs = f"[{p}v IN {native_as_list(f'{p}e.sf.source_refs')} WHERE {p}v IS NOT NULL | toString({p}v)]"
    bare = f"f: {p}e.f, l: {level}, x: false, es: {events}, mf: null, pf: [], b: false{of_edge}"
    # One record per ref, or one without a ref; the refs and the record are each written once in the statement.
    fallback = (
        f"[{p}f IN CASE WHEN size({p}w) = 0 THEN [null] ELSE {p}w END | "
        f"{{a: null, {bare}, r: [{p}v IN [{p}f] WHERE {p}v IS NOT NULL]}}]"
    )
    skipped = (
        f'CASE WHEN {lost} THEN [{{a: null, f: {p}e.f, l: "{link_tlp.MALFORMED_REF_LEVEL}", r: {p}w, x: true, '
        f"es: [], mf: null, pf: [], b: true{of_skipped}}}] ELSE [] END"
    )
    records = (
        f"CASE WHEN {p}e.sf.record_tlps IS NOT NULL THEN [{p}t IN {entries} | {entry}] "
        f"WHEN {p}e.sf.link_facts IS NULL THEN {fallback} ELSE [] END"
    )
    form = cypher_entries_of_form(p + "e.sf.record_tlps", p + "q", RECORD_TLPS)
    # An edge whose entries are all read needs no refs of its own.
    own_refs = f"CASE WHEN {p}e.sf.record_tlps IS NOT NULL AND NOT {lost} THEN [] ELSE {refs} END"
    return (
        f"reduce({p}acc = [], {p}e IN [({node})-[{p}r:SOURCED_FROM]->({p}s:Source){where} "
        f"| {{sf: {p}r, f: {p}s.source_id}}] | {p}acc + [{kept} IN [{form}] | "
        f"[{lost} IN [{_skips(p + 'e.sf', kept, RECORD_TLPS, p + 'g')}] | "
        f"[{p}w IN [{own_refs}] | {records} + {skipped}][0]][0]][0])"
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
    lo, at = f"{p}lo", f"{p}at"
    others = (
        f"[{p}s IN {record}.r WHERE {p}s <> {key} AND {is_report_ref(p + 's', p + 'q')} "
        f"| {_map_ord(p + 's', lo, p + 'o', unforced=True)}]"
    )
    return (
        f"[{lo} IN [{level_ord(record + '.l', p + 'l')}] | [{at} IN [{m_ord}] | "
        f"CASE WHEN {record}.x THEN apoc.coll.max([{at}, {lo}, {_AMBER}]) "
        f"WHEN {lo} > apoc.coll.max([{at}] + {others}) THEN {lo} ELSE {at} END][0]][0]"
    )


def _events(expr: str, p: str) -> str:
    """Cypher: the stored event list *expr* as text, nulls dropped."""
    return f"[{p}v IN {native_as_list(expr)} WHERE {p}v IS NOT NULL | toString({p}v)]"


def _assertion(
    g: str,
    kind: str,
    key: str,
    level_pos: str,
    events: str,
    stated: str,
    rec: str,
    doubtful: Optional[str] = None,
    cited: str = "[]",
    label: str = OTX_PULSE_LABEL,
) -> str:
    """Cypher map: one OTX-pulse assertion (0.3) at the level position *level_pos*; *doubtful*: a Cypher boolean
    (``link_compiler.Generator``); *cited*: a Cypher list, the ids the report named the end by; *label*: the evidence
    label (0.6 whichever it is: one report's association)."""
    doubt = f", doubtful: {doubtful}" if doubtful else ""
    return (
        f'{{g: "{g}", kind: {kind}, feed: "{OTX}", key: {key}, level: {_LEVELS}[{level_pos}], events: {events}, '
        f'label: "{label}", conf: {OTX_PULSE_CONF}, cited: {cited}, stated: {stated}, rec: {rec}{doubt}}}'
    )


def _report_ord(ref: str, p: str) -> str:
    """Cypher: the map level (0.5.3) of *ref*, the ref of a report that has a node, as a level position."""
    return level_ord(f'coalesce($link_levels[{ref}], "white")', p + "k")


def _carried_level(ref: str, m_ord: str, carriers: str, p: str) -> str:
    """Cypher: the level position of a report's ref *ref* (map level *m_ord*) raised by the records *carriers* of both
    ends that carry it (0.5.3, O-C10)."""
    return f"apoc.coll.max([{m_ord}] + [{p}x IN {carriers} | {_raised(p + 'x', ref, m_ord, p + 'r')}])"


def _cited_by_link(link: str, end_key: str, p: str) -> str:
    """Cypher list: the ids the report named the end ``e`` by, from its report link *link* (``cited_ids``: the revoked
    ids), without the end's own id (the property *end_key*), which the link holds too when the report states both a
    revoked id and its successor."""
    return f"[{p}y IN {native_as_list(f'{link}.cited_ids')} WHERE toString({p}y) <> e.{end_key} | toString({p}y)]"


def _report_join(
    kind: link_tlp.Kind,
    p: str,
    exclude: Optional[str] = None,
    doubtful: Optional[str] = None,
    cited_key: Optional[str] = None,
    label: str = OTX_PULSE_LABEL,
    end_records: bool = True,
) -> str:
    """The report join of *kind* (0.5.3, 0.5.4): one R assertion per OTX report that links both ends through
    EdgeGuard's report links, expanded from the bound start node (no ``record_ref`` seek, 0.6.2.4). Its level is the
    ref's map level raised by the records on either end that carry the ref; its events are the report node's.
    *exclude*: a parameter list of refs left out (the several-actor set of K5); *doubtful*: one of refs whose assertion
    is doubtful (2026-12-21). *cited_key* (2026-12-23, the technique kinds): the end node's id property; the assertion's
    ``cited`` are the ids the report named the end by (``_cited_by_link``). *label*: the assertion's evidence label.
    *end_records* False: the end node's records do not raise the level, so none are parsed (K12: a technique's records
    are ATT&CK's and carry no report ref).

    2026-12-19 (S2c, follow-up h): the start node's records that carry a ref are read once per start node that has a
    joined report (not once per joined row), and the end node's are parsed only for the entries whose text holds the
    joined ref (the parsed refs decide)."""
    rp, ref, ns = f"{p}rp", f"{p}ref", f"{p}ns"
    match = link_tlp.stated_pair_match(
        kind, "n", f"e:{kind[2]}", report=rp, start_link=f"{p}a", end_link=f"{p}b", ref_prefix=link_tlp.OTX_REF_PREFIX
    )
    skip = f"WHERE NOT {ref} IN {exclude} " if exclude else ""
    m_ord = f"{p}m"
    of_end = f" + {_records('e', p + 'e', contains=ref)}" if end_records else ""
    carriers = f"[{p}c IN {ns}{of_end} WHERE {ref} IN {p}c.r]"
    level = _carried_level(ref, m_ord, f"{p}cs", p)
    map_level = _report_ord(ref, p)
    rows = f"{p}rows"
    cited = kept = item = bound = ""
    if cited_key is not None:
        cited = f"{p}ci"
        kept, item = f"{cited}, ", f", ci: {_cited_by_link(f'{p}b', cited_key, p)}"
        bound = f", {p}row.ci AS {cited}"
    return (
        f"MATCH {match} "
        f"WITH n, collect({{e: e, rp: {rp}{item}}}) AS {rows} "
        f"WITH n, {rows}, [{p}c IN {_records('n', p + 'n')} WHERE size({p}c.r) > 0] AS {ns} "
        f"UNWIND {rows} AS {p}row "
        f"WITH n, {p}row.e AS e, {p}row.rp AS {rp}{bound}, {ns} "
        f"WITH n, e, {kept}{ns}, {rp}, toString({rp}.record_ref) AS {ref} {skip}"
        f"WITH n, e, {kept}{rp}, {ref}, {map_level} AS {m_ord}, {carriers} AS {p}cs "
        f"RETURN e, "
        + _assertion(
            "report_join",
            '"R"',
            ref,
            level,
            _events(f"{rp}.misp_event_ids", p + "ev"),
            "true",
            ref,
            f"{ref} IN {doubtful}" if doubtful else None,
            cited or "[]",
            label,
        )
        + " AS a"
    )


# --------------------------------------------------------------------------- #
# cited_report: the pairs of a report that no longer lists the indicator (K6, K7, K12)
# --------------------------------------------------------------------------- #
# 2026-12-22 (owner decision; 2026-12-23 for K6 and K12 too): a source drops an indicator from its report when the
# indicator expires, while the indicator's own OTX record in MISP still cites the report. Such a record keeps stating what
# the report names. One read per pass and kind gives the reports each indicator cites and is not listed by.
CITED_REPORTS_PARAM = "cited_reports"


def cited_reports_query(kind: link_tlp.Kind) -> str:
    """The per-run read of ``$cited_reports`` for *kind* (an Indicator kind of ``link_tlp.STATING_JOIN``): EdgeGuard's
    OTX report nodes that name an end of the kind (as a map from the ref to the node), then the Indicator item edges to
    the OTX source whose ``source_refs`` (the sync's fold of their entries' ``r``) name one of them that has no
    ``REPORTS_INDICATOR`` link of EdgeGuard's to the indicator. No entry is parsed: the generator reads the records of
    the indicators found here. One row per indicator and report."""
    named = link_tlp.STATING_JOIN[kind][1]
    return (
        "MATCH (rp:ThreatReport) WHERE rp.edgeguard_managed = true AND toString(rp.record_ref) STARTS WITH $prefix "
        f"AND EXISTS {{ MATCH (rp)-[named:{named}]->(:{kind[2]}) WHERE named.edgeguard_managed = true }} "
        "WITH apoc.map.fromPairs(collect([toString(rp.record_ref), elementId(rp)])) AS reports "
        "WHERE size(keys(reports)) > 0 "
        "MATCH (n:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) WHERE sf.source_refs IS NOT NULL "
        "UNWIND [x IN "
        + native_as_list("sf.source_refs")
        + " WHERE x IS NOT NULL AND reports[toString(x)] IS NOT NULL | toString(x)] AS ref "
        "WITH DISTINCT n, ref, reports[ref] AS report "
        "MATCH (rp:ThreatReport) WHERE elementId(rp) = report "
        "AND NOT EXISTS { MATCH (rp)-[lists:REPORTS_INDICATOR]->(n) WHERE lists.edgeguard_managed = true } "
        "RETURN elementId(n) AS indicator, ref, report"
    )


def read_cited_reports(client: Any, kind: link_tlp.Kind) -> Dict[str, List[Dict[str, str]]]:
    """The value of ``$cited_reports`` for *kind* (``cited_reports_query``): the element id of each indicator that cites
    an OTX report which names an end of the kind and does not list it, to those reports (``ref`` and ``report``, the
    node's element id). Raises when the read fails (a plan-pass failure, 0.8)."""
    cited: Dict[str, List[Dict[str, str]]] = {}
    for row in lc._run(client, cited_reports_query(kind), {"otx": OTX, "prefix": OTX_REPORT_REF_PREFIX}):
        cited.setdefault(str(row["indicator"]), []).append({"ref": str(row["ref"]), "report": str(row["report"])})
    logger.info(
        "[LINK-COMPILE] %s: %d indicator(s) cite %d OTX report(s) that name a %s and do not list them",
        link_tlp.kind_label(kind),
        len(cited),
        len({row["report"] for rows in cited.values() for row in rows}),
        kind[2],
    )
    return {i: sorted(rows, key=lambda r: r["ref"]) for i, rows in sorted(cited.items())}


def cited_visit_lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
    """The start nodes the settle reaches through no report link (0.5.10): the indicators that cite a report of
    ``touched.report_refs`` which does not list them, found by the ref their OTX edge carries (``$cited_reports``, read
    after the report phase). The refs are those of the reports whose level changed or whose links the run wrote or
    deleted, so a report that appears, names another end (one created in the run included) or lets go of an indicator
    is among them. What such a report no longer states has a link that cites its ref, which ``visit_set`` visits itself
    (``visit_cited_statement``), as it does the touched indicators and, over their own links, the touched ends.

    *values* None (the per-run value could not be read, 0.8): nothing more. Every link this generator stated cites its
    report, so the links of a changed report, of a touched indicator and of a touched end are in the visit set without
    the lookup, and the kind closes them. Reads nothing."""
    refs = touched.report_refs
    if values is None or not refs:
        return []
    cited = values.get(CITED_REPORTS_PARAM) or {}
    return sorted(str(i) for i, rows in cited.items() if any(row.get("ref") in refs for row in rows))


def cited_batch_params(client: Any, ids: Sequence[str], params: Mapping[str, Any]) -> Dict[str, Any]:
    """The per-batch value (``LinkKind.batch_params``): ``$cited_reports`` narrowed to the batch's start nodes. Reads
    nothing."""
    cited = params.get(CITED_REPORTS_PARAM) or {}
    return {CITED_REPORTS_PARAM: {i: cited[i] for i in ids if i in cited}}


def _cited_report_body(
    kind: link_tlp.Kind,
    p: str,
    cited_key: Optional[str] = None,
    label: str = OTX_PULSE_LABEL,
    end_records: bool = True,
) -> str:
    """cited_report of *kind*: the ends named by an OTX report that no longer lists the start indicator while its own
    OTX record cites the report. ``$cited_reports`` gives the reports by element id (no ``record_ref`` seek, 0.6.2.4);
    the records decide: a record of the indicator's OTX edge that carries the ref states the pair, the closed red record
    of an edge with an entry a read skips (``_records``: no key, ``b``) states none and only raises. A pair any OTX
    report joins (``link_tlp.stated_pair_match``) is left to ``report_join``. The level and the events are the report
    join's (``_carried_level``). A skipped entry beside the stating record is in that level: its edge's red record
    carries every ref of the edge. The start node's records that carry a ref are read once per start node, not once per
    report, as in ``_report_join``. *cited_key*, *label*, *end_records*: as the report join's."""
    rp, ref, ns, c, m_ord, ln = f"{p}rp", f"{p}ref", f"{p}ns", f"{p}c", f"{p}m", f"{p}l"
    named = link_tlp.STATING_JOIN[kind][1]
    joined = link_tlp.stated_pair_match(
        kind, "n", "e", report=f"{p}jr", start_link=f"{p}ja", end_link=f"{p}jb", ref_prefix=link_tlp.OTX_REF_PREFIX
    )
    of_end = f" + [{c} IN {_records('e', p + 'e', contains=ref)} WHERE {ref} IN {c}.r]" if end_records else ""
    bound = kept = ""
    if cited_key is not None:
        kept, bound = f", {p}ci", f", {_cited_by_link(ln, cited_key, p)} AS {p}ci"
    return (
        f"WITH n, coalesce(${CITED_REPORTS_PARAM}[elementId(n)], []) AS {p}rows WHERE size({p}rows) > 0 "
        f"WITH n, {p}rows, [{c} IN {_records('n', p + 'n')} WHERE size({c}.r) > 0] AS {p}all "
        f"UNWIND {p}rows AS {p}row "
        f"MATCH ({rp}:ThreatReport) WHERE elementId({rp}) = {p}row.report "
        f"WITH n, {rp}, {p}all, toString({rp}.record_ref) AS {ref} "
        f"WITH n, {rp}, {ref}, [{c} IN {p}all WHERE {ref} IN {c}.r] AS {ns} "
        f'WHERE any({c} IN {ns} WHERE {c}.f = "{OTX}" AND ({c}.a IS NOT NULL OR NOT {c}.b)) '
        f"MATCH ({rp})-[{ln}:{named}]->(e:{kind[2]}) "
        f"WHERE {ln}.edgeguard_managed = true AND NOT EXISTS {{ MATCH {joined} }} "
        f"WITH DISTINCT n, e, {rp}, {ref}, {ns}{bound} "
        f"WITH n, e, {rp}, {ref}{kept}, {_report_ord(ref, p)} AS {m_ord}, {ns}{of_end} AS {p}cs "
        "RETURN e, "
        + _assertion(
            "cited_report",
            '"R"',
            ref,
            _carried_level(ref, m_ord, f"{p}cs", p),
            _events(f"{rp}.misp_event_ids", p + "ev"),
            "false",
            ref,
            cited=f"{p}ci" if cited_key is not None else "[]",
            label=label,
        )
        + " AS a"
    )


def _cited_report(
    kind: link_tlp.Kind,
    p: str,
    cited_key: Optional[str] = None,
    label: str = OTX_PULSE_LABEL,
    end_records: bool = True,
) -> lc.Generator:
    """The ``cited_report`` generator of *kind* (``_cited_report_body``)."""
    named, end = link_tlp.STATING_JOIN[kind][1], kind[2]
    reads = [
        lc.Reads(
            "Indicator",
            "its OTX records that cite a report which does not list it, and every item-edge record that carries the "
            "ref (the raise of 0.5.3)",
        ),
        lc.Reads(
            "ThreatReport",
            f"{named} links, and REPORTS_INDICATOR links (a report that lists the indicator is left to the report join)",
            "(t)-[:REPORTS_INDICATOR]->(n)",
            lookup="cited reports: the indicators whose OTX edge cites the report while it does not list them",
        ),
    ]
    if end_records:
        reads.append(
            lc.Reads(
                end,
                "item-edge records that carry the report ref (the raise of 0.5.3)",
                f"(t)<-[:{kind[0]} {{edgeguard_managed: true}}]-(n)",
            )
        )
    return lc.Generator(
        gid="cited_report",
        body=_cited_report_body(kind, p, cited_key, label, end_records),
        starts=(
            f"UNWIND keys(coalesce(${CITED_REPORTS_PARAM}, {{}})) AS {p}s "
            f"MATCH (n:Indicator) WHERE elementId(n) = {p}s RETURN n"
        ),
        reads=tuple(reads),
        report_feeds=(OTX,),
    )


# --------------------------------------------------------------------------- #
# K5 ATTRIBUTED_TO Malware -> ThreatActor
# --------------------------------------------------------------------------- #

K5_PARAMS = ("k5_pairs", "k5_several_refs", "k5_doubtful_refs")


def _g2d_body() -> str:
    """g2d (0.5.5): the pair table's rows of the start malware, each the actor's element id, the pid or null, and the
    carrying record (``l``, ``r``, ``x``, ``e``, ``rec``), with whether the pid has a report node and its events. A row
    whose indicator's OTX edge holds an entry the read skips (``skipped``) is asserted once more, red (``_asserted``,
    ``_covered``). A row of pulses that may name several actors (``doubtful``) makes its assertion doubtful."""
    each, row, key, lo = "_k5p_each", "_k5p_row", "_k5p_key", "_k5p_lo"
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
    covered = f'{each}.skipped AND ({each}.pid IS NULL OR NOT "{OTX}" IN $link_bare_feeds)'
    return (
        f"UNWIND coalesce($k5_pairs[elementId(n)], []) AS {each} "
        f"UNWIND {_asserted(each, covered)} AS {row} "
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
        + _assertion("g2d", '"F"', f'"{OTX}"', bare_level, shared, "false", f"{row}.rec", f"{row}.doubtful")
        + " ELSE "
        + _assertion("g2d", '"R"', key, "_k5p_pos", events, stated, f"{row}.rec", f"{row}.doubtful")
        + " END AS a"
    )


def _named_end(label: str, name: str) -> str:
    """The pattern of the node ``e`` of *label* that *name* names: its name, an alias, or (2026-12-24) a name a merge
    folded into it. A name only restricted records give is no alias, but an open record may state it too. Such a name
    leads to the node it was folded into while no node has it and no second node holds it as a folded name
    (``merged_actor_names``). The name of an open record is an alias as well, so until the next merge it
    leads to every node that has it, as in a fresh build before its merge."""
    return (
        f"(e:{label}) WHERE e.name = {name} OR {name} IN coalesce(e.aliases, []) "
        f"OR ({name} IN {cypher_folded_names('e')} AND NOT EXISTS {{ (:{label} {{name: {name}}}) }} "
        f"AND COUNT {{ MATCH (_ne:{label}) WHERE {name} IN {cypher_folded_names('_ne')} }} = 1)"
    )


def _facts_body(
    p: str,
    end_label: str,
    end_match: str,
    exclude: Optional[str] = None,
    doubtful: Optional[str] = None,
    node: str = "n",
) -> str:
    """The tag facts of the start node (0.5.3): its ``link_facts`` entries on every ``SOURCED_FROM`` edge whose
    ``t`` is the kind's type (``$link_type``) and ``to`` is *end_label*, the end node matched by *end_match* (the
    fact as ``{p}f``). One assertion per ref (R for a report ref, at the R level of 0.5.3 with the fact's level as
    the record's; C for a curated claim), else one keyed by the fact's feed, at the fact's level; the fact's event,
    label, confidence and cited ids; never ``stated``. *exclude* (a list parameter, K5's ``$k5_several_refs``;
    2026-12-19, S2c, owner decision): a ref in it asserts nothing (a fact whose every ref is in it asserts nothing).
    *doubtful* (K5's ``$k5_doubtful_refs``; 2026-12-21): the assertion of a ref in it is doubtful.
    A key of a fact whose edge holds an entry the read skips, in either list, is asserted once more, red (``_asserted``,
    ``_covered``). *end_label* ``Sector`` (2026-12-23): ``e`` is the sector's name, which the fact holds, and *end_match*
    is not read. *node*: the node whose facts are read, when it is not the start node (K21: the finding's CVE)."""
    f, ref, isr, feed, lost, each = f"{p}f", f"{p}k", f"{p}isr", f"{p}fd", f"{p}b", f"{p}each"
    drop = f"WITH * WHERE {ref} IS NULL OR NOT {ref} IN {exclude} " if exclude else ""
    end = f"WITH n, {feed}, {lost}, {f}, {f}.k AS e" if end_label == "Sector" else f"MATCH {end_match}"
    doubt = f", doubtful: {ref} IN {doubtful}" if doubtful else ""
    is_r = f'({ref} IS NOT NULL AND {f}.q <> "C" AND {is_report_ref(ref, p + "q")})'
    r_level = _raised(f, ref, _map_ord(ref, level_ord(f + ".l", p + "fo"), p + "mo"), p + "r")
    return (
        f"MATCH ({node})-[{p}sf:SOURCED_FROM]->({p}s:Source) WHERE {p}sf.link_facts IS NOT NULL "
        f"WITH n, {p}sf, {p}s.source_id AS {feed}, {cypher_entries_of_form(p + 'sf.link_facts', p + 'u', LINK_FACTS)} "
        f"AS {p}kept "
        f"WITH n, {feed}, {p}kept, {_skips(p + 'sf', p + 'kept', LINK_FACTS, p + 'v')} AS {lost} "
        f"UNWIND {p}kept AS {p}t "
        f"WITH n, {feed}, {lost}, apoc.convert.fromJsonMap({p}t) AS {f} "
        f'WHERE {f}.t = $link_type AND {f}.to = "{end_label}" '
        f"{end} "
        f"UNWIND CASE WHEN size({f}.r) = 0 THEN [null] ELSE {f}.r END AS {ref} {drop}"
        f"WITH n, e, {feed}, {lost}, {f}, {ref}, {is_r} AS {isr} "
        f"UNWIND {_asserted(f, f'{lost} AND {_covered(isr, ref, feed)}')} AS {each} "
        f"WITH n, e, {each} AS {f}, {ref}, {isr} "
        'RETURN e, {g: "facts", '
        f'kind: CASE WHEN {f}.q = "C" THEN "C" WHEN {isr} THEN "R" ELSE "F" END, feed: {f}.f, '
        f"key: coalesce({ref}, {f}.f), "
        f"level: {_LEVELS}[CASE WHEN {isr} THEN {r_level} ELSE {level_ord(f + '.l', p + 'fl')} END], "
        f"events: [{f}.e], label: {f}.m, conf: {f}.c, cited: coalesce({f}.ci, []), stated: false, rec: {f}.a{doubt}}} "
        "AS a"
    )


K5_REPORT_JOIN = lc.Generator(
    gid="report_join",
    body=_report_join(K5, "_k5j_", exclude="$k5_several_refs", doubtful="$k5_doubtful_refs"),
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
            "the sa marks of its OTX records (the several-actor set, 0.5.5), and the pulses of its OTX edge when the "
            "edge holds an entry a read skips (the doubtful set)",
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
            "skips (its pairs are then asserted red too, and the edge's pulses are doubtful)",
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
        _named_end("ThreatActor", "_k5f_f.k"),
        exclude="$k5_several_refs",
        doubtful="$k5_doubtful_refs",
    ),
    starts=("MATCH (n:Malware)-[_k5fs:SOURCED_FROM]->(:Source) WHERE _k5fs.link_facts IS NOT NULL RETURN DISTINCT n"),
    reads=(
        lc.Reads("Malware", "link_facts with t = ATTRIBUTED_TO and to = ThreatActor"),
        lc.Reads(
            "ThreatActor",
            "name, aliases and folded names (the fact's end)",
            created=True,
            lookup="the malware whose facts name the actor (one scan of Malware edges with link_facts)",
        ),
        lc.Reads(
            "Indicator",
            "the sa marks of its OTX records (the several-actor set, 0.5.5: a ref of such a pulse asserts nothing), and "
            "the pulses of its OTX edge when the edge holds an entry a read skips (a ref of one is doubtful)",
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
# 2026-12-21 (owner decision): a pair whose pulses all name several actors or may (``$doubtful``), and do not all name
# several, is kept as a ``doubtful`` row: its assertion reads red and states no attribution alone.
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
    """``PAIR_TABLE_QUERY``: the entries of the entry form only (``cypher_entries_of_form``; 2026-12-19, S2c), and per
    row ``skipped``: whether the carrying indicator's OTX edge holds an entry of another form, in either list (``_skips``;
    owner decision: g2d asserts the pairs of such an edge once more, red) and ``doubtful`` (every pulse
    of the pair names several actors or is in ``$doubtful``; 2026-12-21). 2026-12-21: every row carries ``malformed``,
    the ``record_tlps`` entries of another form the read skipped; one row without a pair when there is none."""
    return (
        "MATCH (i:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: $otx}) WHERE sf.record_tlps IS NOT NULL "
        f"WITH i, sf, {cypher_entries_of_form('sf.record_tlps', '_pe', RECORD_TLPS)} AS kept "
        f"WITH {cypher_skipped_of('sf.record_tlps', 'kept')} AS bad, "
        'CASE WHEN any(t IN kept WHERE t CONTAINS "pp") THEN {i: elementId(i), '
        f"skipped: {_skips('sf', 'kept', RECORD_TLPS, '_ps')}, "
        'recs: [t IN kept WHERE t CONTAINS "pp"]} END AS edge '
        "WITH sum(bad) AS malformed, collect(edge) AS edges "
        "OPTIONAL CALL (edges) { UNWIND edges AS edge UNWIND edge.recs AS t "
        "WITH edge.i AS i, edge.skipped AS skipped, apoc.convert.fromJsonMap(t) AS rec "
        "UNWIND coalesce(rec.pp, []) AS pair "
        'WITH i, skipped, rec, split(pair, "::") AS parts WHERE size(parts) IN [2, 3] '
        "WITH i, skipped, rec, toLower(trim(parts[0])) AS family, toLower(trim(parts[1])) AS aname, "
        'CASE WHEN size(parts) = 3 AND trim(parts[2]) <> "" THEN trim(parts[2]) END AS pid '
        "UNWIND " + cypher_family_name_variants("family") + " AS fname WITH i, skipped, rec, fname, aname, pid "
        'WHERE fname <> "" AND aname <> "" AND NOT fname IN $placeholders AND NOT aname IN $placeholders '
        "MATCH (m:Malware {name: fname}) "
        "OPTIONAL MATCH (named:ThreatActor {name: aname}) "
        "OPTIONAL MATCH (canonical:ThreatActor {name: coalesce($canonical_actor_names[aname], aname)}) "
        "WITH i, skipped, rec, m, pid, coalesce(named, canonical) AS a WHERE a IS NOT NULL "
        "WITH i, skipped, rec, m, a, pid, CASE WHEN pid IS NULL THEN [p IN "
        + _otx_refs("m", "_ptm")
        + " WHERE p IN "
        + _otx_refs("a", "_pta")
        + "] ELSE [pid] END AS pulses WHERE size(pulses) = 0 OR any(p IN pulses WHERE NOT p IN $several) "
        "OPTIONAL MATCH (rp:ThreatReport {record_ref: $prefix + pid}) "
        "RETURN elementId(m) AS malware, elementId(a) AS actor, i AS indicator, pid, rec.a AS rec, "
        "rec.e AS e, rec.l AS l, rec.r AS r, "
        f"{cypher_entry_closed('rec')} AS x, rp IS NOT NULL AS has_report, "
        "CASE WHEN rp IS NULL THEN [] ELSE [v IN "
        + native_as_list("rp.misp_event_ids")
        + " WHERE v IS NOT NULL | toString(v)] END AS report_events, skipped, "
        "size(pulses) > 0 AND all(p IN pulses WHERE p IN $several OR p IN $doubtful) AS doubtful } "
        "RETURN malware, actor, indicator, pid, rec, e, l, r, x, has_report, report_events, skipped, doubtful, malformed"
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


def entry_rows(client: Any, kind: link_tlp.Kind, query: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The rows of a whole-graph read of *kind*'s inputs (2026-12-19, S2c, follow-up b): *query* over the entries of
    the entry form only (``cypher_entries_of_form``). Every row's ``malformed`` is the entries of another form the read
    skipped (2026-12-21: counted by the read itself, no longer by a second scan of the graph); when there are any, a
    WARNING ``[LINK-ENTRIES-MALFORMED] <kind>`` and the metric (``link_tlp.note_malformed_entries``). An
    entry is corrupt exactly when it is not of that form, whether or not APOC could parse it, so the read never
    depends on which entries are corrupt elsewhere. Any error is raised, an answer without a row included (a read that
    finds nothing gives one row with its count): the plan pass fails (0.8). The refs of the
    skipped entries' edges read red (``link_tlp.MALFORMED_REF_LEVEL``, owner decision 2026-12-19) through the levels
    map, which skips them the same way."""
    rows = lc._run(client, query, {**params, **ENTRY_PARAMS})
    if not rows:
        raise RuntimeError(f"{link_tlp.kind_label(kind)}: no row")
    skipped = int(rows[0].get("malformed") or 0)
    if skipped:
        link_tlp.note_malformed_entries(link_tlp.kind_label(kind), skipped)
    return rows


def _canonical_or_folded_actors(client: Any, reference: Any) -> Dict[str, str]:
    """``$canonical_actor_names``: for a name, the node to look for when none has it: its canonical actor in the
    reference, else (2026-12-24) the node the alias merge folded it into, as a report's names resolve
    (``report_links.build_link_context``). ATT&CK's aliases fold names the reference does not list."""
    actors, merged_into, _several = merged_actor_names(lc._run(client, CYPHER_LINK_ACTORS_READ, {}))
    canonical = canonical_actor_names(reference)
    return {**canonical, **{name: node for name, node in merged_into.items() if canonical.get(name) not in actors}}


def read_k5_params(client: Any) -> Dict[str, Any]:
    """K5's per-run values (0.5.5), read once per pass: ``k5_several_refs``, the refs of the OTX pulses that name
    several actors (the actors the reports and the actors' OTX edges name, judged with the canonical reference,
    ``REPORT_ACTORS_QUERY``, and the ``sa`` marks of every Indicator OTX record entry at any level,
    ``INDICATOR_MARKED_RECORDS_QUERY``), ``k5_doubtful_refs``, the refs of the other pulses of the Indicator OTX edges
    that hold an entry not of the entry form (``link_records.has_entry_form``, whether or not it parses), which may hide
    a mark (owner decision 2026-12-21: a doubtful pulse gives no attribution of its own and reads red in one another
    pulse states), and ``k5_pairs``, the pair table (``PAIR_TABLE_QUERY``) as a map from the malware's element id to its
    rows. Raises when a read fails, the canonical reference's included (a plan-pass failure, 0.8)."""
    reference = _actor_reference()
    reports = _one_row(client, REPORT_ACTORS_QUERY, {}, "the actors' pulses")
    marked = dict(entry_rows(client, K5, INDICATOR_MARKED_RECORDS_QUERY, {})[0])
    several = several_actor_reports(counted_actors(reports, reference), marked.get("pulses") or [], reference)
    doubtful = sorted(set(marked.get("doubtful") or []) - set(several))
    folded = folded_family_names(
        dict(r) for r in lc._run(client, CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": _MITRE_SOURCE_ID})
    )
    rows = entry_rows(
        client,
        K5,
        PAIR_TABLE_QUERY,
        {
            "otx": OTX,
            "prefix": OTX_REPORT_REF_PREFIX,
            "several": several,
            "doubtful": doubtful,
            "placeholders": sorted(_REJECTED_PLACEHOLDER_NAMES),
            "canonical_actor_names": _canonical_or_folded_actors(client, reference),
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
                "i": str(row.get("indicator") or ""),
                "pid": row.get("pid"),
                "rec": row.get("rec"),
                "e": row.get("e"),
                "l": row.get("l"),
                "r": list(row.get("r") or []),
                "x": row.get("x") is True,
                "has_report": row.get("has_report") is True,
                "report_events": list(row.get("report_events") or []),
                "skipped": row.get("skipped") is True,
                "doubtful": row.get("doubtful") is True,
            }
        )
    logger.info(
        "[LINK-COMPILE] ATTRIBUTED_TO: %d pulse(s) name several actors (%d marked on %d indicator(s)), %d may "
        "(a corrupt entry); pair table %d row(s) over %d malware",
        len(several),
        len(marked.get("pulses") or []),
        int(marked.get("indicators") or 0),
        len(doubtful),
        sum(len(v) for v in pairs.values()),
        len(pairs),
    )
    return {
        "k5_pairs": pairs,
        "k5_several_refs": [OTX_REPORT_REF_PREFIX + pid for pid in several],
        "k5_doubtful_refs": [OTX_REPORT_REF_PREFIX + pid for pid in doubtful],
    }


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
    'UNWIND [x IN sf.record_tlps WHERE x CONTAINS "sa" AND ' + cypher_entry_of_form("x", "_mp", RECORD_TLPS) + "] AS x "
    "UNWIND coalesce(apoc.convert.fromJsonMap(x).sa, []) AS pid RETURN collect(DISTINCT pid) AS pids"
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
    "RETURN t.name AS name, " + native_as_list("t.aliases") + " + " + cypher_folded_names("t") + " AS aliases"
)


def _fact_starts_query(start: str, end: str) -> str:
    """The *start* nodes whose ``link_facts`` of the type ``$link_type`` name an *end* node by one of ``$names`` (one
    scan of the item edges with facts)."""
    return (
        f"MATCH (n:{start})-[sf:SOURCED_FROM]->(:Source) WHERE sf.link_facts IS NOT NULL "
        "AND any(x IN sf.link_facts WHERE "
        + cypher_entry_of_form("x", "_mf", LINK_FACTS)
        + " AND any(f IN [apoc.convert.fromJsonMap(x)] "
        f'WHERE f.t = $link_type AND f.to = "{end}" AND f.k IN $names)) '
        "RETURN DISTINCT elementId(n) AS id"
    )


# The malware whose ``link_facts`` name a created actor (K5 facts).
K5_FACT_MALWARE_QUERY = _fact_starts_query("Malware", "ThreatActor")


def _ids(client: Any, query: str, params: Dict[str, Any]) -> List[str]:
    return [str(r["id"]) for r in lc._run(client, query, params) if r.get("id")]


def _pids(client: Any, query: str, ids: List[str]) -> List[str]:
    if not ids:
        return []
    rows = lc._run(client, query, {"lc_ids": ids, "otx": OTX, "prefix": OTX_REPORT_REF_PREFIX, **ENTRY_PARAMS})
    return [str(p) for row in rows for p in (row.get("pids") or []) if p]


def _names(client: Any, ids: List[str]) -> List[str]:
    """The names, aliases and folded names of the nodes *ids* (the keys a fact may name them by)."""
    if not ids:
        return []
    names: set = set()
    for row in lc._run(client, END_NAMES_QUERY, {"lc_ids": ids}):
        names.update(str(x) for x in [row.get("name"), *(row.get("aliases") or [])] if x)
    return sorted(names)


def k5_otx_inputs_touched(client: Any, touched: lc.Touched) -> bool:
    """Whether the run touched an OTX input of K5 (2026-12-19, S2c, owner decision): an OTX report ref
    (``touched.report_refs``: a ref whose report changed or whose links the run wrote or deleted, every OTX ref
    without a report node, which the sync passes on every run, and every OTX ref an own link holds red above its
    report, ``link_compiler.read_unforced_refs``), an indicator, actor or malware whose
    ``SOURCED_FROM`` edge a write deleted in the run (``touched.removed``: the deleted edge's feed is not kept, so it
    may have been the OTX edge a ``source:`` tag edit emptied), any actor a run wrote or created, from any feed
    (2026-12-25: with a record it counts, and a name of an actor left without a source may lead to it, so any OTX pulse
    may name another number of actors, ``canonical_threat_actors.counted_actors``), or an indicator or malware
    (created ones included) with an OTX item edge. Raises on a failed read."""
    if any(ref.startswith(OTX_REPORT_REF_PREFIX) for ref in touched.report_refs):
        return True
    if any(touched.removed.get(label) for label in ("Indicator", "ThreatActor", "Malware")):
        return True
    if touched.of("ThreatActor", created=True):
        return True
    ids = sorted(touched.of("Indicator", created=True) | touched.of("Malware", created=True))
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


def k5_batch_params(client: Any, ids: Sequence[str], params: Mapping[str, Any]) -> Dict[str, Any]:
    """K5's per-batch value (``LinkKind.batch_params``; 2026-12-21): ``k5_pairs`` narrowed to the rows of the batch's
    start malware, instead of the whole table with every batch. The table itself stays one whole-graph read per pass: a
    pair is found in the indicators' records, which no path or index reaches from a malware, and the outer rows and the
    settle's visit set (the whole kind when the run touched an OTX input, else the malware of the rows that name a
    touched node or pulse, ``k5_visit_lookup``) need the pairs of every malware."""
    pairs = params.get("k5_pairs") or {}
    return {"k5_pairs": {i: pairs[i] for i in ids if i in pairs}}


K5_SPEC = lc.LinkKind(
    rel_type=K5[0],
    start=K5[1],
    end=K5[2],
    generators=(K5_REPORT_JOIN, K5_G2D, K5_FACTS),
    params=K5_PARAMS,
    read_params=read_k5_params,
    visit_lookup=k5_visit_lookup,
    batch_params=k5_batch_params,
)


# --------------------------------------------------------------------------- #
# K6 INDICATES Indicator -> Malware
# --------------------------------------------------------------------------- #

K6_PARAMS = (
    "family_targets",
    "folded_families",
    "software_id_suffix",
    "placeholders",
    "k6_report_events",
    CITED_REPORTS_PARAM,
)
MALWARE_FAMILY_LABEL = "malware_family"
MALWARE_FAMILY_CONF = 0.8


def _per_record_body(
    g: str,
    p: str,
    records: str,
    ends: str,
    label: str,
    conf: float,
    joined: Optional[link_tlp.Kind] = K6,
    cited: Optional[str] = None,
    without_node: bool = False,
) -> str:
    """A per-record generator (K6's g9 and g9b, the ATT&CK kinds; 0.5.3, 0.5.4, 0.5.6). *joined*: the kind whose report
    join says whether a ref is ``stated``, with the report events in ``$k6_report_events`` (g9; None for the ATT&CK
    kinds, which have no report join, and for g9b, whose report refs have no report node: never ``stated``, the
    record's own event). *without_node*: a report ref asserts only while it has no report node
    (``$k6_report_events``; g9b). *cited*: a variable *ends* binds, the assertion's
    ``cited`` (the ids a record named the end by; ``[]`` when None). *records*: a Cypher list of the start node's
    records that name a family; *ends*: clauses that, with the record bound as ``{p}rec``, bind each end node ``e``
    the record's family names. Per end node, the record asserts each of its refs, or, with none, its feed: a report
    ref (R, broad) at the R level of 0.5.3 (its map level raised by the record), with the report node's events
    (``$k6_report_events``; the record's event when the ref has no report node, GAP-10), ``stated`` by the lazy
    join (only above white: a report links both ends with the ref, 0.5.6); another ref, or the feed, F at the
    record's level (at least amber when it is closed) with the record's event. A key of a record whose edge holds an
    entry the read skips is asserted once more, red (``_asserted``, ``_covered``)."""
    rec, ref, lo, isr, pos, each = f"{p}rec", f"{p}ref", f"{p}lo", f"{p}isr", f"{p}pos", f"{p}each"
    f_level = f"CASE WHEN {rec}.x THEN apoc.coll.max([{lo}, {_AMBER}]) ELSE {lo} END"
    r_level = _raised(rec, ref, _map_ord(ref, lo, p + "mo"), p + "r")
    events, stated = f"{rec}.es", "false"
    if joined is not None:
        stated_refs = (
            "["
            + link_tlp.stated_pair_match(joined, "n", "e", report=f"{p}rp", start_link=f"{p}ja", end_link=f"{p}jb")
            + f" | toString({p}rp.record_ref)]"
        )
        events = (
            f"CASE WHEN {isr} AND $k6_report_events[{ref}] IS NOT NULL "
            f"THEN [{p}v IN $k6_report_events[{ref}] | toString({p}v)] ELSE {rec}.es END"
        )
        stated = f"CASE WHEN {isr} AND {_RANKS}[{pos}] > {_WHITE_RANK} THEN {ref} IN {stated_refs} ELSE false END"
    kept = f"{cited}, " if cited else ""
    left = f"WHERE NOT ({isr} AND $k6_report_events[{ref}] IS NOT NULL) " if without_node else ""
    return (
        f"UNWIND {records} AS {rec} "
        f"{ends}"
        f"UNWIND CASE WHEN size({rec}.r) = 0 THEN [null] ELSE {rec}.r END AS {ref} "
        f"WITH n, e, {rec}, {kept}{ref}, ({ref} IS NOT NULL AND {is_report_ref(ref, p + 'q')}) AS {isr} {left}"
        f"UNWIND {_asserted(rec, f'{rec}.b AND {_covered(isr, ref, rec + ".f")}')} AS {each} "
        f"WITH n, e, {each} AS {rec}, {kept}{ref}, {isr}, {level_ord(each + '.l', p + 'll')} AS {lo} "
        f"WITH n, e, {rec}, {kept}{ref}, {isr}, CASE WHEN {isr} THEN {r_level} ELSE {f_level} END AS {pos} "
        f'RETURN e, {{g: "{g}", kind: CASE WHEN {isr} THEN "R" ELSE "F" END, feed: {rec}.f, '
        f"key: coalesce({ref}, {rec}.f), level: {_LEVELS}[{pos}], events: {events}, "
        f'label: "{label}", conf: {conf}, cited: {cited or "[]"}, stated: {stated}, rec: {rec}.a}} AS a'
    )


def _g9_body() -> str:
    """g9 (S2-4.2, O-D10): every record of the indicator with a family label (``mf``, any feed) asserts its refs, or
    its feed, to the Malware nodes the label names (``$family_targets``, keyed by the label as stored: the
    resolution of ``family_resolution.resolve_feed_families``, read once per pass). ``malware_family`` 0.8."""
    p = "g6"
    c = f"{p}c"
    records = f'[{c} IN {_records("n", p + "n")} WHERE {c}.mf IS NOT NULL AND trim({c}.mf) <> ""]'
    ends = f"UNWIND coalesce($family_targets[{p}rec.mf], []) AS {p}name MATCH (e:Malware {{name: {p}name}}) "
    return _per_record_body("g9", p, records, ends, MALWARE_FAMILY_LABEL, MALWARE_FAMILY_CONF)


def _g9b_body() -> str:
    """g9b (S2-4.3, GAP-7): every OTX record of the indicator with pulse families (``pf``) asserts its refs that have no
    report node to each family's Malware node (2026-12-23: a report that has a node says itself which malware it names,
    ``report_join`` and ``cited_report``; the record's families are those of all its reports together), found by its name as step 9b finds it (lower-case and trimmed; as given and without an
    ATT&CK software id, each through the names the twin merge folded; placeholders never); a record without a ref
    asserts F ``alienvault_otx``. It reads the record's ``pf``, so a family is asserted with that record's refs only.
    ``otx_pulse`` 0.6."""
    p = "b6"
    c = f"{p}c"
    records = f"[{c} IN {_records('n', p + 'n', OTX)} WHERE size({c}.pf) > 0]"
    fam = f"{p}fam"
    names = (
        f"apoc.coll.toSet(reduce({p}acc = [], {fam} IN {p}rec.pf | {p}acc + "
        + cypher_family_name_variants(f"toLower(trim({fam}))")
        + "))"
    )
    ends = (
        f"UNWIND {names} AS {p}name WITH n, {p}rec, {p}name "
        f'WHERE {p}name <> "" AND NOT {p}name IN $placeholders '
        f"MATCH (e:Malware {{name: {p}name}}) "
        f"WITH DISTINCT n, e, {p}rec "
    )
    return _per_record_body("g9b", p, records, ends, OTX_PULSE_LABEL, OTX_PULSE_CONF, joined=None, without_node=True)


_K6_STATED_READ = lc.Reads(
    "ThreatReport",
    "REPORTS_INDICATOR and REPORTS_MALWARE links (the lazy join of 0.5.6)",
    "(t)-[:REPORTS_INDICATOR]->(n)",
)

# K6 has the longest statement: its generators' variables have short prefixes (``j6``, ``c6``, ``g6``, ``b6``, ``f6``), so
# that Neo4j keeps its plan (``tests/test_link_kinds.py``, MAX_STATEMENT_CHARS).
K6_REPORT_JOIN = lc.Generator(
    gid="report_join",
    body=_report_join(K6, "j6"),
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

K6_CITED_REPORT = _cited_report(K6, "c6")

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
            "item-edge records with a family label (mf), and whether a read skips an entry of their edge",
        ),
        lc.Reads(
            "Malware",
            "name, aliases and folded names (the family targets, read once per pass)",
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
            "OTX item-edge records with pulse families (pf), and whether a read skips an entry of their edge",
        ),
        lc.Reads(
            "Malware",
            "name (the family's node)",
            created=True,
            lookup="the element ids of the indicators with an OTX record whose pf names the malware "
            "(one scan of Indicator item edges with record_tlps)",
        ),
        lc.Reads(
            "ThreatReport",
            "whether a ref of the record has a report node ($k6_report_events)",
            lookup="the indicators whose OTX edge cites a report whose node the run created or deleted (the touched "
            "refs)",
        ),
    ),
    report_feeds=(OTX,),
)

K6_FACTS = lc.Generator(
    gid="facts",
    body=_facts_body("f6", "Malware", _named_end("Malware", "f6f.k")),
    starts="MATCH (n:Indicator)-[_k6fs:SOURCED_FROM]->(:Source) WHERE _k6fs.link_facts IS NOT NULL RETURN DISTINCT n",
    reads=(
        lc.Reads("Indicator", "link_facts with t = INDICATES and to = Malware"),
        lc.Reads(
            "Malware",
            "name, aliases and folded names (the fact's end)",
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
    """``FAMILY_LABELS_QUERY``: the entries of the entry form only (``cypher_entries_of_form``; 2026-12-19, S2c).
    2026-12-21: every row carries ``malformed``, the entries of another form on the edges it read; one row without a
    label when there is none."""
    return (
        "MATCH (:Indicator)-[sf:SOURCED_FROM]->(:Source) WHERE sf.record_tlps IS NOT NULL "
        f"WITH sf, {cypher_entries_of_form('sf.record_tlps', '_fl', RECORD_TLPS)} AS kept "
        f"WITH {cypher_skipped_of('sf.record_tlps', 'kept')} AS bad, "
        '[t IN kept WHERE t CONTAINS "mf" | apoc.convert.fromJsonMap(t).mf] AS families '
        "WITH sum(bad) AS malformed, collect(CASE WHEN size(families) > 0 THEN families END) AS edges "
        "OPTIONAL CALL (edges) { UNWIND edges AS families UNWIND families AS family "
        "WITH family WHERE family IS NOT NULL RETURN family, count(*) AS records } "
        "RETURN family, records, malformed"
    )


FAMILY_LABELS_QUERY = family_labels_query()
# EdgeGuard's own report nodes only (2026-12-23), as the report links the joins read: a partner's node of a ref states
# nothing, so it must not take the ref from g9b either.
REPORT_EVENTS_QUERY = (
    "MATCH (r) WHERE ("
    + " OR ".join(f"r:{label}" for label in sorted(set(link_tlp.REPORT_LABELS.values())))
    + ") AND r.record_ref IS NOT NULL AND r.edgeguard_managed = true "
    "RETURN toString(r.record_ref) AS ref, [v IN "
    + native_as_list("r.misp_event_ids")
    + " WHERE v IS NOT NULL | toString(v)] AS events"
)


def _read_folded_families(client: Any) -> Dict[str, str]:
    """``$folded_families``: each name the malware twin merge folded, to the name of the node that took it in."""
    rows = lc._run(client, CYPHER_FOLDED_FAMILIES_READ, {"mitre_source": _MITRE_SOURCE_ID})
    return folded_family_names(dict(r) for r in rows)


def _read_report_events(client: Any) -> Dict[str, List[str]]:
    """The MISP events of each EdgeGuard report node, by its ref (``REPORT_EVENTS_QUERY``)."""
    events: Dict[str, List[str]] = {}
    for row in lc._run(client, REPORT_EVENTS_QUERY, {}):
        ref = row.get("ref")
        if isinstance(ref, str) and link_tlp.is_report_ref(ref):
            events[ref] = sorted(set(events.get(ref, [])) | {str(v) for v in row.get("events") or []})
    return events


def read_k6_params(client: Any) -> Dict[str, Any]:
    """K6's per-run values, read once per pass: ``family_targets`` (each record family label, as stored, to the
    Malware names it names), ``folded_families`` and ``software_id_suffix`` (g9b's name lookup, as step 9b's),
    ``placeholders``, ``k6_report_events`` (report ref -> the report node's events) and ``$cited_reports``
    (``read_cited_reports``). Raises when a read fails (a plan-pass failure, 0.8)."""
    rows = entry_rows(client, K6, FAMILY_LABELS_QUERY, {})
    labels = {str(r["family"]): r.get("records") for r in rows if r.get("family") is not None}
    nodes = [dict(r) for r in lc._run(client, CYPHER_MALWARE_NAMES_READ, {})]
    resolution = resolve_feed_families(list(labels), nodes)
    folded = _read_folded_families(client)
    events = _read_report_events(client)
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
        CITED_REPORTS_PARAM: read_cited_reports(client, K6),
    }


# The settle's lookup of K6 for a Malware node created in the run (0.5.10; 2026-12-19, S2c): one scan of the Indicator
# item edges with records or facts, for every created malware at once: a record whose family label (``mf``) resolves
# to one of their names (``$labels``, from ``$family_targets``), a record whose pulse families (``pf``) name one by a
# name variant, a fact that names one by its name or an alias.
def k6_created_malware_query() -> str:
    """``K6_CREATED_MALWARE_QUERY``: the entries of the entry form only (``cypher_entries_of_form``; 2026-12-19, S2c).
    2026-12-21: every row carries ``malformed``, the entries of another form on the edges it read, in both lists; one
    row without an id when there is none."""
    return (
        "MATCH (n:Indicator)-[sf:SOURCED_FROM]->(:Source) WHERE sf.record_tlps IS NOT NULL OR sf.link_facts IS NOT NULL "
        f"WITH n, sf, {cypher_entries_of_form('sf.record_tlps', '_cm', RECORD_TLPS)} AS kept_recs, "
        f"{cypher_entries_of_form('sf.link_facts', '_cf', LINK_FACTS)} AS kept_facts "
        f"WITH n, {cypher_skipped_of('sf.record_tlps', 'kept_recs')} + "
        f"{cypher_skipped_of('sf.link_facts', 'kept_facts')} AS bad, "
        '[x IN coalesce(kept_recs, []) WHERE x CONTAINS "mf" OR x CONTAINS "pf" | apoc.convert.fromJsonMap(x)] '
        "AS recs, [x IN coalesce(kept_facts, []) | apoc.convert.fromJsonMap(x)] AS facts "
        "WITH bad, CASE WHEN any(r IN recs WHERE r.mf IN $labels OR any(fam IN coalesce(r.pf, []) WHERE any(v IN "
        + cypher_family_name_variants("toLower(trim(fam))")
        + " WHERE v IN $names))) "
        'OR any(f IN facts WHERE f.t = $link_type AND f.to = "Malware" AND f.k IN $fact_names) '
        "THEN elementId(n) END AS id "
        "WITH sum(bad) AS malformed, collect(DISTINCT id) AS ids "
        "UNWIND CASE WHEN size(ids) = 0 THEN [null] ELSE ids END AS id RETURN id, malformed"
    )


K6_CREATED_MALWARE_QUERY = k6_created_malware_query()


# The start nodes of the own K6 links that end at the created malware ``$lc_ids`` (the lookup's superset without the
# per-run values).
K6_CREATED_MALWARE_LINKS_VISIT = (
    "UNWIND $lc_ids AS _id MATCH (m:Malware) WHERE elementId(m) = _id "
    "MATCH (n:Indicator)-[:INDICATES {edgeguard_managed: true}]->(m) RETURN DISTINCT elementId(n) AS id"
)


def k6_visit_lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
    """K6's start nodes the settle reaches through no path: those of the malware created in the run
    (``k6_created_lookup``) and of the reports that no longer list the indicator (``cited_visit_lookup``). Raises on a
    failed read."""
    return sorted({*k6_created_lookup(client, touched, values), *cited_visit_lookup(client, touched, values)})


def k6_created_lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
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
        K6,
        K6_CREATED_MALWARE_QUERY,
        {
            "labels": labels,
            "names": names,
            "fact_names": fact_names,
            "link_type": K6[0],
            "software_id_suffix": values.get("software_id_suffix", CYPHER_SOFTWARE_ID_SUFFIX),
            "folded_families": values.get("folded_families") or {},
        },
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
    """K6's per-batch values (``LinkKind.batch_params``): ``k6_report_events`` narrowed to the refs the batch's start
    nodes cite (``K6_BATCH_REFS_QUERY``), instead of every report's events with every batch, and ``$cited_reports``
    narrowed to the batch (``cited_batch_params``). Raises on a failed read."""
    cited = cited_batch_params(client, ids, params)
    events = params.get("k6_report_events") or {}
    if not ids or not events:
        return {"k6_report_events": {}, **cited}
    rows = lc._run(client, K6_BATCH_REFS_QUERY, {"lc_ids": list(ids)})
    refs = {str(x) for row in rows for x in (row.get("refs") or []) if x}
    return {"k6_report_events": {ref: events[ref] for ref in sorted(refs) if ref in events}, **cited}


K6_SPEC = lc.LinkKind(
    rel_type=K6[0],
    start=K6[1],
    end=K6[2],
    generators=(K6_REPORT_JOIN, K6_CITED_REPORT, K6_G9, K6_G9B, K6_FACTS),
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


def read_k7_params(client: Any) -> Dict[str, Any]:
    """K7's per-run value, read once per pass: ``$cited_reports`` (``read_cited_reports``)."""
    return {CITED_REPORTS_PARAM: read_cited_reports(client, K7)}


K7_SPEC = lc.LinkKind(
    rel_type=K7[0],
    start=K7[1],
    end=K7[2],
    generators=(K7_REPORT_JOIN, _cited_report(K7, "_k7c_")),
    params=(CITED_REPORTS_PARAM,),
    read_params=read_k7_params,
    visit_lookup=cited_visit_lookup,
    batch_params=cited_batch_params,
)

# --------------------------------------------------------------------------- #
# The kinds of MITRE ATT&CK's own records: K1 IN_TACTIC, K2 SUBTECHNIQUE_OF, K16 IMPLEMENTS_TECHNIQUE from a Tool
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3, the first kinds after K5 to K7). The pairs come from what ATT&CK says of the start node, kept
# on the node (``tactic_phases``, the id itself, ``uses_techniques``); who says so, from where and at which level comes
# from the node's own ``mitre_attck`` records, as for every compiled kind (``_records``, ``_per_record_body``): one
# assertion per ref of a record, keyed by the feed when it has none, at the record's level, at least amber when it is
# closed, red when its edge holds an entry a read skips. A node without a ``mitre_attck`` item edge states nothing.
# The end node is found by a property, not by a graph path, so each kind has a settle lookup (``Reads.lookup``).

MITRE_EXPLICIT_LABEL = "mitre_explicit"
TACTIC_LABEL = "kill_chain_phase"
TACTIC_CONF = 1.0
SUBTECHNIQUE_CONF = 1.0
USES_TECHNIQUE_CONF = 0.95
TECHNIQUE_PARAMS = ("revoked",)


def _same_domain(a: str, b: str) -> str:
    """Cypher boolean: *a* and *b* are of one ATT&CK domain (none reads as Enterprise). 9 of the 12 ICS tactic short
    names equal Enterprise ones, so a match that ignores the domain links ICS techniques to Enterprise tactics."""
    return f'coalesce({a}.attack_domain, "enterprise") = coalesce({b}.attack_domain, "enterprise")'


def _phase_match(technique: str, tactic: str, p: str) -> str:
    """Cypher boolean: *tactic* is one of the kill-chain phases of *technique*, by its short name in any case, in the
    same domain."""
    return (
        f"{tactic}.shortname IS NOT NULL AND {_same_domain(tactic, technique)} "
        f"AND any({p}ph IN {native_as_list(technique + '.tactic_phases')} "
        f"WHERE toLower(toString({p}ph)) = toLower({tactic}.shortname))"
    )


def _attack_body(g: str, p: str, ends: str, label: str, conf: float, cited: Optional[str] = None) -> str:
    """A generator over the start node's ``mitre_attck`` records (see the note above). *ends*: clauses that bind each
    end node ``e``, with the record as ``{p}rec``."""
    return _per_record_body(g, p, _records("n", p + "n", _MITRE_SOURCE_ID), ends, label, conf, joined=None, cited=cited)


def _mitre_read(label: str, claim: str) -> lc.Reads:
    return lc.Reads(label, f"its mitre_attck records (refs, level, event) and {claim}")


K1_IN_TACTIC = lc.Generator(
    gid="g1",
    body=_attack_body(
        "g1", "_k1_", f"MATCH (e:Tactic) WHERE {_phase_match('n', 'e', '_k1_')} ", TACTIC_LABEL, TACTIC_CONF
    ),
    starts="MATCH (n:Technique) WHERE n.tactic_phases IS NOT NULL RETURN n",
    reads=(
        _mitre_read("Technique", "its kill-chain phases (tactic_phases)"),
        lc.Reads(
            "Tactic",
            "its short name and domain",
            created=True,
            lookup="the techniques with that phase in that domain, and those linked to the tactic",
        ),
    ),
)

# The parent's id is the sub-technique's own up to the dot (T1021.006 under T1021), the same claim as ATT&CK's
# ``subtechnique-of``. It is not translated through the revoked-id map: ATT&CK never revokes the parent of a live
# sub-technique, and the successor of a revoked parent is not the parent of its revoked sub-technique.
K2_SUBTECHNIQUE = lc.Generator(
    gid="g1b",
    body=_attack_body(
        "g1b",
        "_k2_",
        'MATCH (e:Technique {mitre_id: split(n.mitre_id, ".")[0]}) '
        f'WHERE n.mitre_id CONTAINS "." AND {_same_domain("e", "n")} ',
        MITRE_EXPLICIT_LABEL,
        SUBTECHNIQUE_CONF,
    ),
    starts='MATCH (n:Technique) WHERE n.mitre_id CONTAINS "." RETURN n',
    reads=(
        _mitre_read("Technique", "its id, which holds the parent's"),
        lc.Reads(
            "Technique",
            "the parent's id and domain",
            created=True,
            lookup="the sub-techniques whose id starts with the parent's, and those linked to it",
        ),
    ),
)


# The kinds stated by a node's ``uses_techniques`` (ATT&CK's ``uses`` relationships): K13 from a ThreatActor, K15 from a
# Malware, K16 from a Tool. An id ATT&CK revoked is translated to its successor (``$revoked``, ``attack_revoked``); the
# ids the node names the technique by, when they are not its own, are the link's ``cited_ids``.
def _uses_techniques(gid: str, p: str, start: str) -> lc.Generator:
    """The generator over ATT&CK's technique list of the *start* node (``mitre_explicit`` 0.95)."""
    c, rec, tid, ids, cited = f"{p}c", f"{p}rec", f"{p}id", f"{p}ids", f"{p}cited"
    ends = (
        f"UNWIND {native_as_list('n.uses_techniques')} AS {c} "
        f"WITH n, {rec}, toString({c}) AS {c} WHERE {c} IS NOT NULL "
        f"WITH n, {rec}, coalesce($revoked[{c}], {c}) AS {tid}, collect(DISTINCT {c}) AS {ids} "
        f"MATCH (e:Technique {{mitre_id: {tid}}}) "
        f"WITH n, e, {rec}, [{c} IN {ids} WHERE {c} <> {tid}] AS {cited} "
    )
    return lc.Generator(
        gid=gid,
        body=_attack_body(gid, p, ends, MITRE_EXPLICIT_LABEL, USES_TECHNIQUE_CONF, cited=cited),
        starts=f"MATCH (n:{start}) WHERE n.uses_techniques IS NOT NULL RETURN n",
        reads=(
            _mitre_read(start, "the techniques ATT&CK says it uses (uses_techniques)"),
            lc.Reads(
                "Technique",
                "its id",
                created=True,
                lookup="the nodes whose uses_techniques hold its id or an id revoked in its favour, and those linked to it",
            ),
        ),
    )


K16_TOOL_TECHNIQUE = _uses_techniques("g10", "_k16_", "Tool")


def _revoked_reader(kind: link_tlp.Kind) -> Any:
    """The per-run value of a kind of ``uses_techniques`` (``LinkKind.read_params``): ``revoked``, the technique ids
    ATT&CK revoked, each with its successor. Raises when the map is missing or invalid (owner decision 2026-12-22):
    without it a link that rests on a revoked id has no statement, and the compile would delete it. The kind then fails
    and says so, and no link of it is deleted (0.8)."""

    def read(client: Any) -> Dict[str, Any]:
        revoked = load_revoked_ids()
        if not revoked.loaded:
            logger.error(
                "[ATTACK-REVOKED-MAP] %s cannot be read (%s): the %s -> Technique links are not compiled, none is deleted",
                revoked.path,
                revoked.problem,
                kind[1],
            )
            raise RuntimeError("the revoked ATT&CK id map cannot be read")
        return {"revoked": dict(revoked.techniques)}

    return read


def _linked_starts(kind: link_tlp.Kind) -> str:
    """The start nodes of the own links of *kind* that end at a node of ``$lc_ids``."""
    rel, start, end = kind
    return (
        f"UNWIND $lc_ids AS _id MATCH (e:{end}) WHERE elementId(e) = _id "
        f"MATCH (n:{start})-[:{rel} {{edgeguard_managed: true}}]->(e) RETURN DISTINCT elementId(n) AS id"
    )


K1_TACTIC_VISIT = (
    "UNWIND $lc_ids AS _id MATCH (e:Tactic) WHERE elementId(e) = _id "
    f"MATCH (n:Technique) WHERE {_phase_match('n', 'e', '_v_')} RETURN DISTINCT elementId(n) AS id"
)
K2_PARENT_VISIT = (
    'UNWIND $lc_ids AS _id MATCH (e:Technique) WHERE elementId(e) = _id AND NOT e.mitre_id CONTAINS "." '
    'MATCH (n:Technique) WHERE n.mitre_id STARTS WITH e.mitre_id + "." RETURN DISTINCT elementId(n) AS id'
)


def _technique_visit_query(start: str) -> str:
    """The *start* nodes whose ``uses_techniques`` name a technique of ``$lc_ids``, by its id or a revoked one."""
    return (
        "MATCH (e:Technique) WHERE elementId(e) IN $lc_ids WITH collect(e.mitre_id) AS ids "
        f"MATCH (n:{start}) WHERE any(c IN {native_as_list('n.uses_techniques')} "
        "WHERE coalesce($revoked[toString(c)], toString(c)) IN ids) RETURN DISTINCT elementId(n) AS id"
    )


def _end_keys_query(label: str, key: str) -> str:
    """The keys (*key*, by which a fact names its end) of the *label* nodes of ``$lc_ids``."""
    return f"UNWIND $lc_ids AS _id MATCH (e:{label}) WHERE elementId(e) = _id RETURN e.{key} AS id"


def _fact_starts(
    client: Any,
    kind: link_tlp.Kind,
    key: str,
    created: List[str],
    folded: Mapping[str, Any],
    named: Optional[str] = None,
) -> List[str]:
    """The start nodes of *kind* whose facts name one of the *created* end nodes by its *key*, or by a name the twin
    merge folded into it (*folded*: name -> the node's name). *named*: the end label the facts hold (``_facts``)."""
    names = set(_ids(client, _end_keys_query(kind[2], key), {"lc_ids": created})) if created else set()
    names |= {name for name, kept in folded.items() if kept in names}
    if not names:
        return []
    params = {"names": sorted(names), "link_type": kind[0], **ENTRY_PARAMS}
    return _ids(client, _fact_starts_query(kind[1], named or kind[2]), params)


def _ends_visit(kind: link_tlp.Kind, statement: str, params: Sequence[str] = (), fact_key: Optional[str] = None) -> Any:
    """The settle's lookup of an ATT&CK kind (``LinkKind.visit_lookup``, 0.5.10): the start nodes that name an end node
    the run touched or created (*statement*, over ``$lc_ids`` and the per-run values *params*) and those of the own
    links that end at one (its id, name or domain may have changed). *fact_key* (2026-12-23; the property a fact names
    the end by): also the start nodes whose facts name an end the run created. *values* None (the per-run values could
    not be read, 0.8): the linked ones alone (no link a record or a fact could have stated is older than its end
    node)."""

    def lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
        ends = sorted(touched.of(kind[2], created=True))
        if not ends:
            return []
        out = set(_ids(client, _linked_starts(kind), {"lc_ids": ends}))
        if values is not None:
            out.update(_ids(client, statement, {"lc_ids": ends, **{name: values[name] for name in params}}))
            if fact_key is not None:
                created = sorted(touched.created.get(kind[2], frozenset()))
                out.update(_fact_starts(client, kind, fact_key, created, values.get("folded_families") or {}))
        return sorted(out)

    return lookup


K1_SPEC = lc.LinkKind(*K1, generators=(K1_IN_TACTIC,), visit_lookup=_ends_visit(K1, K1_TACTIC_VISIT))
K2_SPEC = lc.LinkKind(*K2, generators=(K2_SUBTECHNIQUE,), visit_lookup=_ends_visit(K2, K2_PARENT_VISIT))
K16_SPEC = lc.LinkKind(
    *K16,
    generators=(K16_TOOL_TECHNIQUE,),
    params=TECHNIQUE_PARAMS,
    read_params=_revoked_reader(K16),
    visit_lookup=_ends_visit(K16, _technique_visit_query("Tool"), TECHNIQUE_PARAMS),
)

# --------------------------------------------------------------------------- #
# K13 EMPLOYS_TECHNIQUE ThreatActor -> Technique, K15 IMPLEMENTS_TECHNIQUE Malware -> Technique
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3, S3-2): what ATT&CK says the node uses (``_uses_techniques``, ``mitre_explicit`` 0.95), the OTX
# reports that link the node and the technique (the report join, exact per report, ``otx_pulse`` 0.6, with the revoked
# ids each report named) and the node's facts: the technique tags of an actor attribute (``misp_attribute_tag``, at the
# attribute's confidence) and the curated claims. A pair no input states any more has no link after the compile.


def _facts(kind: link_tlp.Kind, p: str, end_match: str, named: Optional[str] = None) -> lc.Generator:
    """The generator over the start node's facts of *kind* (``_facts_body``), the end matched by its key alone. *named*:
    the end label the facts hold (``to``), when it is not the kind's own (K9)."""
    rel_type, start, end = kind
    named = named or end
    return lc.Generator(
        gid="facts",
        body=_facts_body(p, named, end_match),
        starts=(
            f"MATCH (n:{start})-[{p}l:SOURCED_FROM]->(:Source) WHERE {p}l.link_facts IS NOT NULL RETURN DISTINCT n"
        ),
        reads=(
            lc.Reads(start, f"link_facts with t = {rel_type} and to = {named}"),
            lc.Reads(
                end,
                "its key (the fact's end)",
                created=True,
                lookup=f"the {start} nodes whose facts name the {end} (one scan of their edges with link_facts)",
            ),
        ),
        report_feeds=link_tlp.REPORT_FEEDS,
    )


def _technique_spec(kind: link_tlp.Kind, uses_gid: str, p: str) -> lc.LinkKind:
    """The spec of K13 or K15 (the two differ in the start label and the report link to it)."""
    rel_type, start, end = kind
    start_link = link_tlp.STATING_JOIN[kind][0]
    join, facts = f"{p}j_", f"{p}f_"
    return lc.LinkKind(
        *kind,
        generators=(
            _uses_techniques(uses_gid, f"{p}u_", start),
            lc.Generator(
                gid="report_join",
                body=_report_join(kind, join, cited_key="mitre_id"),
                starts=(
                    f"MATCH (n:{start})<-[{join}s:{start_link}]-(:ThreatReport) WHERE {join}s.edgeguard_managed = true "
                    "RETURN DISTINCT n"
                ),
                reads=(
                    lc.Reads(
                        "ThreatReport",
                        f"{start_link} and REPORTS_TECHNIQUE links of the OTX reports, the latter's cited_ids",
                        f"(t)-[:{start_link}]->(n)",
                    ),
                    lc.Reads(start, "item-edge records that carry the report ref (the raise of 0.5.3)"),
                    lc.Reads(
                        end,
                        "item-edge records that carry the report ref (the raise of 0.5.3)",
                        f"(t)<-[:REPORTS_TECHNIQUE]-(:ThreatReport)-[:{start_link}]->(n)",
                    ),
                ),
                report_feeds=(OTX,),
                report_join=True,
            ),
            _facts(kind, facts, f"(e:{end} {{mitre_id: {facts}f.k}})"),
        ),
        params=TECHNIQUE_PARAMS,
        read_params=_revoked_reader(kind),
        visit_lookup=_ends_visit(kind, _technique_visit_query(start), TECHNIQUE_PARAMS, fact_key="mitre_id"),
    )


K13_SPEC = _technique_spec(K13, "g5", "_k13")
K15_SPEC = _technique_spec(K15, "g6", "_k15")


# --------------------------------------------------------------------------- #
# K12 USES_TECHNIQUE Indicator -> Technique
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3, S3-3.1): the techniques of the OTX reports that list the indicator, exact per report (the report
# join), and of those its own OTX record still cites after they let go of it (``cited_report``). One report's association
# with each of its indicators, so 0.6, with the kind's own label ``otx_attack_ids``. The indicator's ``attack_ids`` list
# is not read. The technique's records do not raise the level and are not parsed (a deviation from 0.5.3): they are
# ATT&CK's and carry no report ref, and one parse per joined pair was half of the kind's read time.
OTX_ATTACK_IDS_LABEL = "otx_attack_ids"


def read_k12_params(client: Any) -> Dict[str, Any]:
    """K12's per-run value, read once per pass: ``$cited_reports`` (``read_cited_reports``)."""
    return {CITED_REPORTS_PARAM: read_cited_reports(client, K12)}


K12_SPEC = lc.LinkKind(
    *K12,
    generators=(
        lc.Generator(
            gid="report_join",
            body=_report_join(K12, "_k12j_", cited_key="mitre_id", label=OTX_ATTACK_IDS_LABEL, end_records=False),
            starts=(
                "MATCH (n:Indicator)<-[_k12js:REPORTS_INDICATOR]-(_k12jr:ThreatReport) "
                "WHERE _k12js.edgeguard_managed = true AND EXISTS { MATCH (_k12jr)-[_k12jt:REPORTS_TECHNIQUE]->(:Technique) "
                "WHERE _k12jt.edgeguard_managed = true } RETURN DISTINCT n"
            ),
            reads=(
                lc.Reads(
                    "ThreatReport",
                    "REPORTS_INDICATOR and REPORTS_TECHNIQUE links of the OTX reports, the latter's cited_ids",
                    "(t)-[:REPORTS_INDICATOR]->(n)",
                ),
                lc.Reads("Indicator", "item-edge records that carry the report ref (the raise of 0.5.3)"),
            ),
            report_feeds=(OTX,),
            report_join=True,
        ),
        _cited_report(K12, "_k12c_", "mitre_id", OTX_ATTACK_IDS_LABEL, end_records=False),
    ),
    params=(CITED_REPORTS_PARAM,),
    read_params=read_k12_params,
    visit_lookup=cited_visit_lookup,
    batch_params=cited_batch_params,
)


# --------------------------------------------------------------------------- #
# K3 USES_MALWARE ThreatActor -> Malware, K4 USES_TOOL ThreatActor -> Tool,
# K10 EXPLOITS ThreatActor -> CVE, K11 EXPLOITS Malware -> CVE
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3): what ATT&CK says the actor uses (``uses_malware``, ``uses_tools``; ``mitre_explicit`` 0.95) and
# the curated claims of a package (facts). OTX reports state none of the four: a report that names an actor and a
# malware or a CVE does not say that one uses or exploits the other. A malware is matched by its canonical name, never
# by an alias: aliases come from MISP tags anyone may write, and one would forge the link under ATT&CK's or a package's
# label. A claim also finds the malware the twin merge folded its name into (``$folded_families``: only the merge
# writes it), so a merge does not lose the link.
USES_SOFTWARE_CONF = 0.95


def _uses_software(gid: str, p: str, end: str, claims: str, key: str, value: str) -> lc.Generator:
    """The generator over ATT&CK's software list *claims* of a ThreatActor: each *end* node whose *key* is *value* (a
    Cypher expression over ``{c}``, one entry of the list)."""
    c, rec, name = f"{p}c", f"{p}rec", f"{p}name"
    ends = (
        f"UNWIND {native_as_list('n.' + claims)} AS {c} "
        f"WITH DISTINCT n, {rec}, {value.format(c=c)} AS {name} "
        f"MATCH (e:{end} {{{key}: {name}}}) "
    )
    return lc.Generator(
        gid=gid,
        body=_attack_body(gid, p, ends, MITRE_EXPLICIT_LABEL, USES_SOFTWARE_CONF),
        starts=f"MATCH (n:ThreatActor) WHERE n.{claims} IS NOT NULL RETURN n",
        reads=(
            _mitre_read("ThreatActor", f"the software ATT&CK says it uses ({claims})"),
            lc.Reads(
                end, f"its {key}", created=True, lookup=f"the actors whose {claims} name it, and those linked to it"
            ),
        ),
    )


def _software_visit_query(claims: str, key: str, value: str) -> str:
    """The actors whose *claims* name an end node of ``$lc_ids``."""
    return (
        f"UNWIND $lc_ids AS _id MATCH (e) WHERE elementId(e) = _id WITH collect(e.{key}) AS keys "
        f"MATCH (n:ThreatActor) WHERE any(c IN {native_as_list('n.' + claims)} WHERE {value.format(c='c')} IN keys) "
        "RETURN DISTINCT elementId(n) AS id"
    )


def _created_ends_visit(kind: link_tlp.Kind, key: str, named: Optional[str] = None) -> Any:
    """The settle's lookup of a kind that only facts state: the start nodes whose facts name an end node the run
    created by its *key* (*values* None: those of the own links that end at one). *named*: ``_facts``."""

    def lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
        created = sorted(touched.created.get(kind[2], frozenset()))
        if not created:
            return []
        if values is None:
            return _ids(client, _linked_starts(kind), {"lc_ids": created})
        return _fact_starts(client, kind, key, created, {}, named)

    return lookup


# Which of ``$names`` a Malware node of the graph has.
LIVE_MALWARE_NAMES_QUERY = "MATCH (m:Malware) WHERE m.name IN $names RETURN m.name AS name"


def _claimed_malware_names(client: Any) -> Dict[str, str]:
    """``$folded_families`` for a claimed malware: ``_read_folded_families`` without the names a node has (2026-12-24).
    A twin's base name can also be a node of its own (a feed's), and a claim links to the malware it names, not to both.
    K6 keeps the whole table: a family label names the folded node first."""
    folded = _read_folded_families(client)
    if not folded:
        return folded
    present = {row["name"] for row in lc._run(client, LIVE_MALWARE_NAMES_QUERY, {"names": sorted(folded)})}
    return {name: node for name, node in folded.items() if name not in present}


def read_k3_params(client: Any) -> Dict[str, Any]:
    """K3's per-run value, read once per pass: ``folded_families`` (``_claimed_malware_names``)."""
    return {"folded_families": _claimed_malware_names(client)}


def _curated_claims_query(predicate: Tuple[str, str, str, str]) -> str:
    """How many curated claims of one kind (*predicate*: type, start label, end label, the end's key) the graph holds,
    how many of them have their link, up to ``$sample`` ids of the ends of the others that an open claim names, and how
    many of the others are restricted (2026-12-27: their ends reach a log line, so they are counted, not named)."""
    rel_type, start, end, key = predicate
    folded = ", $folded_families[f.k]" if (rel_type, start, end) == K3 else ""
    return (
        f"MATCH (n:{start})-[sf:SOURCED_FROM]->(s:Source) WHERE s.source_id IN $curated AND sf.link_facts IS NOT NULL "
        f"WITH n, {cypher_entries_of_form('sf.link_facts', '_cc', LINK_FACTS)} AS kept UNWIND kept AS entry "
        "WITH n, apoc.convert.fromJsonMap(entry) AS f "
        f'WHERE f.q = "C" AND f.t = "{rel_type}" AND f.to = "{end}" '
        f"WITH f.k AS end, {level_ord('f.l', '_cc_l')} < {_AMBER} AS open, "
        f"EXISTS {{ MATCH (n)-[:{rel_type}]->(e:{end}) WHERE e.{key} IN [f.k{folded}] }} AS linked "
        "RETURN count(*) AS claims, sum(CASE WHEN linked THEN 1 ELSE 0 END) AS linked, "
        "collect(DISTINCT CASE WHEN linked OR NOT open THEN null ELSE end END)[..$sample] AS ends, "
        "sum(CASE WHEN linked OR open THEN 0 ELSE 1 END) AS withheld"
    )


def read_curated_claims(client: Any, sample: int) -> Dict[str, Any]:
    """The curated claims in the graph after the settle (2026-12-23): ``claims``, ``linked`` (those whose link is
    there), ``ends``, up to *sample* ends of the others that an open claim names, as ``(label, key value)``, and
    ``withheld``, how many of the others are restricted claims. A claim has no link when its end is not in the graph
    under its exact name or id. Read-only; raises on an error."""
    out: Dict[str, Any] = {"claims": 0, "linked": 0, "ends": [], "withheld": 0}
    params = {
        "curated": list(curated_source_ids()),
        "folded_families": _claimed_malware_names(client),
        "sample": sample,
        **ENTRY_PARAMS,
    }
    kinds = {(rel, start, end, key) for ends in CURATED_PREDICATES.values() for start, (rel, end, key) in ends.items()}
    for predicate in sorted(kinds):
        for row in lc._run(client, _curated_claims_query(predicate), params):
            out["claims"] += int(row.get("claims") or 0)
            out["linked"] += int(row.get("linked") or 0)
            out["withheld"] += int(row.get("withheld") or 0)
            out["ends"] += [(predicate[2], str(end)) for end in row.get("ends") or []]
    out["ends"] = out["ends"][:sample]
    return out


_NAME, _SOFTWARE_ID = "toLower(trim(toString({c})))", "toString({c})"

K3_SPEC = lc.LinkKind(
    *K3,
    generators=(
        _uses_software("g2b", "_k3u_", "Malware", "uses_malware", "name", _NAME),
        _facts(K3, "_k3f_", "(e:Malware) WHERE e.name IN [_k3f_f.k, $folded_families[_k3f_f.k]]"),
    ),
    params=("folded_families",),
    read_params=read_k3_params,
    visit_lookup=_ends_visit(K3, _software_visit_query("uses_malware", "name", _NAME), fact_key="name"),
)
K4_SPEC = lc.LinkKind(
    *K4,
    generators=(
        _uses_software("g2c", "_k4u_", "Tool", "uses_tools", "mitre_id", _SOFTWARE_ID),
        _facts(K4, "_k4f_", "(e:Tool {mitre_id: _k4f_f.k})"),
    ),
    visit_lookup=_ends_visit(K4, _software_visit_query("uses_tools", "mitre_id", _SOFTWARE_ID), fact_key="mitre_id"),
)
K10_SPEC = lc.LinkKind(
    *K10,
    generators=(_facts(K10, "_k10f_", "(e:CVE {cve_id: _k10f_f.k})"),),
    visit_lookup=_created_ends_visit(K10, "cve_id"),
)
K11_SPEC = lc.LinkKind(
    *K11,
    generators=(_facts(K11, "_k11f_", "(e:CVE {cve_id: _k11f_f.k})"),),
    visit_lookup=_created_ends_visit(K11, "cve_id"),
)

# --------------------------------------------------------------------------- #
# K8 EXPLOITS Indicator -> Vulnerability, K9 EXPLOITS Indicator -> CVE
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3): the CVE an indicator's own MISP attribute names in a tag. The sync stores one fact per tag, whose
# end is ``Vulnerability``; both kinds read it, each matching its own end node by the CVE id, so they are compiled
# together. A ``Vulnerability`` (a finding of a scanner) written after the sync gets its link at the next build: it has
# no time stamp of the sync's that would tell the settle.
_TAG_FACT_END = "Vulnerability"
# 2026-12-24: the start nodes of one batch of a kind that gives each start all findings of a CVE. Their number has no
# bound (a CVE found on thousands of hosts), and a batch is one transaction.
FINDINGS_BATCH_SIZE = 50
K8_SPEC = lc.LinkKind(
    *K8,
    generators=(_facts(K8, "_k8f_", "(e:Vulnerability {cve_id: _k8f_f.k})", _TAG_FACT_END),),
    batch_size=FINDINGS_BATCH_SIZE,
    visit_lookup=_created_ends_visit(K8, "cve_id", _TAG_FACT_END),
    share_guard=False,
)
K9_SPEC = lc.LinkKind(
    *K9,
    generators=(_facts(K9, "_k9f_", "(e:CVE {cve_id: _k9f_f.k})", _TAG_FACT_END),),
    visit_lookup=_created_ends_visit(K9, "cve_id", _TAG_FACT_END),
)


# --------------------------------------------------------------------------- #
# The sector kinds: K17 TARGETS Indicator -> Sector, K18 TARGETS ThreatActor -> Sector,
# K19 TARGETS Malware -> Sector, K22 AFFECTS CVE -> Sector, K21 AFFECTS Vulnerability -> Sector
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3): each record of the start node gives the sectors of its own zones. A sector its source stated
# has the source's label (``sector_evidence.STATEMENT_LABELS``) and rests on the refs that stated it; any other is a
# guess from the text (``zone_classification``) and rests on every ref of the record. K21's records are those of the
# finding's CVE: a finding is ResilMesh's and has none of its own.


def _sector_body(g: str, rel_type: str, p: str, node: str = "n") -> str:
    """The sectors of *node*'s records, each as ``e`` (the sector's name), one assertion per ref (R for a report ref),
    or one F keyed by the feed for a record without one. A record of an edge that holds an entry the read skips asserts
    each of its keys once more, red (``_asserted``, ``_covered``); the red record that stands for the skipped entry
    names no sector.

    Level: F the record's (at least amber when it is closed), R as 0.5.3 raises it, over all the record's refs. A
    guessed sector of a record with several report refs (2026-12-22, owner decision): OTX folds several pulses into one
    record, which does not say whose text gave the sector, so it reads at the strictest level among them: only another
    open record opens such a link. When that level is restricted, the sector rests on the refs of that level alone, so
    that another record can state it openly by one of the others (2026-12-24)."""
    rec, ref, lo, isr, pos, each, given, o = (p + x for x in ("rec", "ref", "lo", "isr", "pos", "each", "given", "o"))
    own = p + "own"
    labels = STATEMENT_LABELS.get(rel_type, {})
    stated = f"e IN {rec}.sz"
    label = f'"{ZONE_CLASSIFICATION}"'
    conf = str(LABEL_CONFIDENCE[ZONE_CLASSIFICATION])
    for feed, name in sorted(labels.items()):
        label = f'CASE WHEN {stated} AND {rec}.f = "{feed}" THEN "{name}" ELSE {label} END'
        conf = f'CASE WHEN {stated} AND {rec}.f = "{feed}" THEN {LABEL_CONFIDENCE[name]} ELSE {conf} END'
    f_level = f"CASE WHEN {rec}.x THEN apoc.coll.max([{lo}, {_AMBER}]) ELSE {lo} END"
    r_level = _raised(rec, ref, _map_ord(ref, lo, p + "mo"), p + "r")
    folded = f"[{o} IN {rec}.r WHERE {is_report_ref(o, p + 'oq')} | {_map_ord(o, lo, p + 'om')}]"
    level = f"CASE WHEN {isr} AND size({given}) = 0 THEN apoc.coll.max([{own}] + {folded}) ELSE {own} END"
    events = (
        f"CASE WHEN {isr} AND $sector_report_events[{ref}] IS NOT NULL "
        f"THEN [{p}v IN $sector_report_events[{ref}] | toString({p}v)] ELSE {rec}.es END"
    )
    zones = "[" + ", ".join(f'"{z}"' for z in SECTOR_ZONES) + "]"
    sep = STATED_REF_SEPARATOR
    return (
        f"UNWIND [{p}c IN {_records(node, p + 'n', zones=True)} WHERE {p}c.a IS NOT NULL OR NOT {p}c.b] AS {rec} "
        f"UNWIND [{p}z IN {zones} WHERE {p}z IN {rec}.z] AS e "
        f'WITH n, e, {rec}, [{p}s IN {rec}.sr WHERE {p}s STARTS WITH e + "{sep}" | substring({p}s, size(e) + 1)] '
        f"AS {given} "
        f"UNWIND CASE WHEN size({given}) > 0 THEN {given} WHEN size({rec}.r) = 0 THEN [null] ELSE {rec}.r END AS {ref} "
        f"WITH n, e, {rec}, {given}, {ref}, ({ref} IS NOT NULL AND {is_report_ref(ref, p + 'q')}) AS {isr} "
        f"UNWIND {_asserted(rec, f'{rec}.b AND {_covered(isr, ref, rec + ".f")}')} AS {each} "
        f"WITH n, e, {each} AS {rec}, {given}, {ref}, {isr}, {level_ord(each + '.l', p + 'll')} AS {lo} "
        f"WITH n, e, {rec}, {given}, {ref}, {isr}, {lo}, CASE WHEN {isr} THEN {r_level} ELSE {f_level} END AS {own} "
        f"WITH n, e, {rec}, {ref}, {isr}, {own}, {level} AS {pos} WHERE {own} = {pos} OR {pos} < {_AMBER} "
        f'RETURN e, {{g: "{g}", kind: CASE WHEN {isr} THEN "R" ELSE "F" END, feed: {rec}.f, '
        f"key: coalesce({ref}, {rec}.f), level: {_LEVELS}[{pos}], events: {events}, label: {label}, conf: {conf}, "
        f"cited: [], stated: false, rec: {rec}.a}} AS a"
    )


SECTOR_EVENTS_PARAM = "sector_report_events"


def read_sector_params(client: Any) -> Dict[str, Any]:
    """The sector kinds' per-run value, read once per pass: ``sector_report_events``, the MISP events of each report node
    by its ref (``REPORT_EVENTS_QUERY``)."""
    return {SECTOR_EVENTS_PARAM: _read_report_events(client)}


def _sector_batch_params(start: str, of_cve: bool) -> Any:
    """The per-batch value (``LinkKind.batch_params``) of a sector kind: ``sector_report_events`` narrowed to the refs the
    batch's start nodes cite (*of_cve*: their CVEs). Raises on a failed read."""
    node = "MATCH (c:CVE {cve_id: n.cve_id}) MATCH (c)" if of_cve else "MATCH (n)"
    query = (
        f"UNWIND $lc_ids AS _id MATCH (n:{start}) WHERE elementId(n) = _id "
        f"{node}-[sf:SOURCED_FROM]->(:Source) WHERE sf.source_refs IS NOT NULL "
        "UNWIND " + native_as_list("sf.source_refs") + " AS ref "
        "RETURN collect(DISTINCT toString(ref)) AS refs"
    )

    def narrowed(client: Any, ids: Sequence[str], params: Mapping[str, Any]) -> Dict[str, Any]:
        events = params.get(SECTOR_EVENTS_PARAM) or {}
        if not ids or not events:
            return {SECTOR_EVENTS_PARAM: {}}
        rows = lc._run(client, query, {"lc_ids": list(ids)})
        refs = {str(x) for row in rows for x in (row.get("refs") or []) if x}
        return {SECTOR_EVENTS_PARAM: {ref: events[ref] for ref in sorted(refs) if ref in events}}

    return narrowed


# From a touched CVE to a finding one of EdgeGuard's own links still joins to it that names another CVE now, or none.
_MOVED_FINDING = (
    "MATCH (c)-[r:REFERS_TO]-(v:Vulnerability) WHERE r.edgeguard_managed = true AND coalesce(v.cve_id, '') <> c.cve_id "
)


def _of_touched_cves(rest: str) -> Any:
    """A lookup (``LinkKind.visit_lookup``) from the CVEs the run touched or created, bound as ``c`` in *rest*. The kinds'
    per-run values are not read."""
    query = f"UNWIND $lc_ids AS _id MATCH (c:CVE) WHERE elementId(c) = _id {rest} RETURN DISTINCT id"

    def lookup(client: Any, touched: lc.Touched, values: Optional[Mapping[str, Any]]) -> List[str]:
        cves = sorted(touched.of("CVE", created=True))
        return _ids(client, query, {"lc_ids": cves}) if cves else []

    return lookup


# K21's and K23's lookup: the findings of a touched CVE, and (2026-12-24) those that left it. A finding has no record of
# its own, so the settle never sees one that ResilMesh adds: its links come with the next build.
_findings_visit = _of_touched_cves(
    "CALL (c) { MATCH (v:Vulnerability {cve_id: c.cve_id}) RETURN elementId(v) AS id "
    f"UNION {_MOVED_FINDING}RETURN elementId(v) AS id }}"
)
# K24's lookup (2026-12-24): the CVE such a finding names now, so both directions of a pair move in one settle.
_cves_of_moved_findings_visit = _of_touched_cves(
    f"{_MOVED_FINDING}MATCH (n:CVE {{cve_id: v.cve_id}}) WITH elementId(n) AS id"
)


def _sector_spec(kind: link_tlp.Kind, p: str, tagged: bool = False) -> lc.LinkKind:
    """The spec of a sector kind; *tagged*: a sector tag on the MISP attribute states the link too (a fact)."""
    rel_type, start, _ = kind
    of_cve = kind == K21
    source = "CVE" if of_cve else start
    node, bind = (f"{p}cve", f"MATCH ({p}cve:CVE {{cve_id: n.cve_id}}) ") if of_cve else ("n", "")
    has_input = f'any({p}z IN {native_as_list(p + "l.zones")} WHERE {p}z <> "global")'
    has_input += f" OR {p}l.link_facts IS NOT NULL" if tagged else ""
    starts = f"MATCH (n:{start})-[{p}l:SOURCED_FROM]->(:Source) WHERE {has_input} RETURN DISTINCT n"
    if of_cve:
        starts = "MATCH (n:Vulnerability) WHERE n.cve_id IS NOT NULL RETURN n"
    lookup = "the findings of the CVE, by its id" if of_cve else ""
    generators = [
        lc.Generator(
            gid="zones",
            body=bind + _sector_body("zones", rel_type, p, node),
            starts=starts,
            reads=(lc.Reads(source, "item-edge records with a sector (z, sz, sr)", created=of_cve, lookup=lookup),),
            report_feeds=link_tlp.REPORT_FEEDS,
        )
    ]
    if tagged:
        generators.append(
            lc.Generator(
                gid="facts",
                body=bind + _facts_body(p + "f_", "Sector", "", node=node),
                starts=starts,
                reads=(
                    lc.Reads(source, f"link_facts with t = {rel_type} and to = Sector", created=of_cve, lookup=lookup),
                ),
                report_feeds=link_tlp.REPORT_FEEDS,
            )
        )
    return lc.LinkKind(
        *kind,
        generators=tuple(generators),
        params=(SECTOR_EVENTS_PARAM,),
        read_params=read_sector_params,
        visit_lookup=_findings_visit if of_cve else None,
        batch_params=_sector_batch_params(start, of_cve),
        share_guard=not of_cve,
    )


K17_SPEC = _sector_spec(K17, "_k17_", tagged=True)
K18_SPEC = _sector_spec(K18, "_k18_")
K19_SPEC = _sector_spec(K19, "_k19_")
K22_SPEC = _sector_spec(K22, "_k22_", tagged=True)
K21_SPEC = _sector_spec(K21, "_k21_", tagged=True)


# --------------------------------------------------------------------------- #
# K23 REFERS_TO Vulnerability -> CVE, K24 REFERS_TO CVE -> Vulnerability
# --------------------------------------------------------------------------- #
# 2026-12-23 (slice S3, owner decision): a finding of ResilMesh's scanner and its CVE, joined by the CVE id both hold. A
# finding has no record of a feed, so EdgeGuard itself is the source (``link_tlp.EDGEGUARD_MATCH``) and the link is always
# open: it says no more than the finding does. No label, confidence or event. A link the scanner wrote stays the scanner's.


def _finding_spec(kind: link_tlp.Kind) -> lc.LinkKind:
    _, start, end = kind
    of_finding = start == "Vulnerability"
    name = f'"{link_tlp.EDGEGUARD_MATCH}"'
    return lc.LinkKind(
        *kind,
        generators=(
            lc.Generator(
                gid="cve_id",
                body=(
                    f"MATCH (e:{end} {{cve_id: n.cve_id}}) "
                    f'RETURN e, {{g: "cve_id", kind: "F", feed: {name}, key: {name}, level: "white", events: [], '
                    "label: null, conf: null, cited: [], stated: false, rec: null} AS a"
                ),
                starts=(
                    f"MATCH (n:{start}) WHERE n.cve_id IS NOT NULL "
                    + ("" if of_finding else "AND EXISTS { MATCH (:Vulnerability {cve_id: n.cve_id}) } ")
                    + "RETURN n"
                ),
                reads=(
                    lc.Reads(
                        "CVE",
                        "cve_id",
                        created=of_finding,
                        lookup="the findings of the CVE, by its id" if of_finding else "the CVE a moved finding names",
                    ),
                ),
            ),
        ),
        batch_size=None if of_finding else FINDINGS_BATCH_SIZE,
        visit_lookup=_findings_visit if of_finding else _cves_of_moved_findings_visit,
        share_guard=False,
        visit_first=True,
    )


K23_SPEC = _finding_spec(K23)
K24_SPEC = _finding_spec(K24)


# The compiled kinds, in build order (``link_tlp.COMPILED_KINDS``: the sync, L1's settler and the build leave them to
# the compiler). 2026-12-22: the kinds registered are the ones compared, so a kind in one list only stops the import:
# the sync would drop its rows and nothing would compile it, or the reverse.
_SPECS = (
    K5_SPEC,
    K6_SPEC,
    K7_SPEC,
    K1_SPEC,
    K2_SPEC,
    K16_SPEC,
    K13_SPEC,
    K15_SPEC,
    K12_SPEC,
    K3_SPEC,
    K4_SPEC,
    K10_SPEC,
    K11_SPEC,
    K8_SPEC,
    K9_SPEC,
    K17_SPEC,
    K18_SPEC,
    K19_SPEC,
    K22_SPEC,
    K21_SPEC,
    K23_SPEC,
    K24_SPEC,
)
if tuple(_spec.kind for _spec in _SPECS) != link_tlp.COMPILED_KINDS:
    raise RuntimeError("the kinds link_kinds registers are not link_tlp.COMPILED_KINDS")
for _spec in _SPECS:
    if _spec.kind not in [k.kind for k in lc.registered_kinds()]:
        lc.register(_spec)
