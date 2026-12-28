"""The node open view (slice S5, build spec NV; 2026-12-24): a node's public fields come from its open records only.

A node is a cache of its records, as a link is. Its records are the ``record_tlps`` entries of its item edges
(``SOURCED_FROM``). A record's level is the strictest of its own (``l``), the level of each report it cites (``r``, by
the levels map; a report without a node reads as amber) and amber when the record is closed (``x``). It is **open** at
white, clear or green. An entry not of the entry form reads as a closed red record, so it never opens a node; the
report it named reads red on every link (``LinkLevels.forced``) and at its own level here, since each record is judged
by itself.

Properties by class:

* **D, derived** (``derived_properties``): computed by the node compile from the open records, and by nothing else;
  the sync writes them when it creates the node, empty. ``tlp`` is the node's open-view level: the least of its open
  records' levels, else the strictest of all. A node without an open record is **restricted-only**: every list is
  empty, and no reader serves it (``link_tlp.node_served``).
* **R, from the report layer**: the OTX node lists of actors and malware, build step 1c
  (``link_tlp.otx_node_list_values``). An indicator's ``attack_ids`` too (the ids its open OTX reports state), which the
  node compile writes with class D; while the OTX feed has no report node it stays as it is.
* **G, gated** (``GATED_PROPERTIES``): facts of a record, written by the sync only from a record that is open at its
  own level. The node compile removes them from a node EdgeGuard created once no record of it is open at its own level
  (a record made stricter, or removed). A node kept from view only by its report, or by a record awaiting its removal,
  keeps them: no reader serves it, and it opens again without a new write of the record. ATT&CK's lists
  (``ATTACK_LISTS``), which only its attributes fill and the link compiler reads, go already when no ATT&CK record of the
  node is open at its own level: a link would state them although a fresh graph has no such list.
* **I, identity and local** (``LOCAL_PROPERTIES``): written as before. A property of no class fails the test.

The compile judges a node that has a record entry, and one whose last record was removed (``sourced_removed_at``, no
item edge left), which it closes. Any other node keeps its values: a node of a partner, one an alert created, one
written before the record entries. ``compile_nodes`` runs in the sync's settle over the nodes the run touched, in build
step 1c over every node, both before the link kinds, and after an alias or twin merge over the merged nodes. Double
quotes only in the fragments. Counts, labels and element ids only in the log.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import feed_facts
import indicator_aging
import link_tlp
import report_links
from description_ranking import RESILMESH_NATIVE_SOURCE
from link_records import (
    ENTRY_PARAMS,
    MERGED_FROM_RESTRICTED,
    REPORT_LINK_REMOVED_AT,
    SETTLE_DUE_SINCE,
    SETTLE_REFS_DUE,
    SOURCED_REMOVED_AT,
    VALUES_LEFT_OUT,
    VALUES_STALE,
    cypher_folded_names,
    cypher_left_without_source,
    cypher_no_seen_dates,
)
from neo4j_error_text import error_for_log
from relationship_provenance import capped_event_ids, level_ord, native_as_list
from report_records import PUBLIC_TLP
from sector_labels import SECTOR_LABELS

__all__ = [
    "ATTACK_LISTS",
    "INTERNAL_PROPERTIES",
    "GATED_PROPERTIES",
    "LOCAL_PROPERTIES",
    "NODE_LABELS",
    "NodeViewResult",
    "check_statement",
    "compile_nodes",
    "compile_statement",
    "create_tlp",
    "derived_properties",
    "judged",
    "left_out_statement",
    "mixed_statement",
    "open_links_statement",
    "own_confidence_statement",
    "rebuilt_statement",
    "reset_values_statement",
    "stale_statement",
    "values_open",
]

logger = logging.getLogger(__name__)

# The labels whose nodes hold records (the sync writes no finding: a ``Vulnerability`` has none).
NODE_LABELS: Tuple[str, ...] = ("Indicator", "CVE", "Malware", "ThreatActor", "Technique", "Tactic", "Tool")
# The nodes of one batch, and the labels in the order they are compiled.
NODE_VIEW_BATCH_SIZE = 1000

_AMBER = link_tlp.TLP_LEVELS.index(link_tlp.UNKNOWN_TLP_GATES_AS)
_OPEN = max(link_tlp.TLP_LEVELS.index(level) for level in PUBLIC_TLP)
_LISTS: Tuple[str, ...] = ("source", "misp_event_ids", "misp_attribute_ids", "zone", "tags")
_INDICATOR_LISTS: Dict[str, str] = {
    "pulse_malware_families": "pf",
    "pulse_malware_actor_pairs": "pp",
    "several_actor_pulses": "sa",
}

_OTX = link_tlp.OTX_FEED
_ATTACK = "mitre_attck"

_DESCRIPTION = ("description", "description_source", "description_truncated", "description_length")
_COMMON_GATED = ("confidence_score", "last_imported_from")
_ATTACK_FACTS = ("deprecated", "attack_url")
# Class G per label.
GATED_PROPERTIES: Dict[str, Tuple[str, ...]] = {
    "Indicator": (
        *_COMMON_GATED,
        "source_confidence",
        "indicator_role",
        "last_online",
        "yara_rules",
        "sigma_rules",
        "threat_label",
        "targeted_countries",
        "malware_family",
        "malware_malpedia",
        "reference",
        "reporter",
        "domain",
        "hostnames",
        *feed_facts.node_props(),
        *(p for p in feed_facts.NODE_FOLLOWS_EDGE if p not in feed_facts.node_props()),
        feed_facts.NODE_VALUES_AS_OF,
        "last_recorded_at",
        "last_reported_at",
        "last_reported_source",
        "last_reported_ref",
        "last_reported_basis",
        # Not ``retired_at`` / ``retired_by``: a decommission by hand is no fact of a record.
        *(p for p in indicator_aging.AGING_MAP_KEYS if p not in (*_COMMON_GATED, "retired_at", "retired_by")),
    ),
    "CVE": (
        *_COMMON_GATED,
        *_DESCRIPTION,
        "cisa_exploit_add",
        "cisa_action_due",
        "cisa_required_action",
        "cisa_vulnerability_name",
        "known_ransomware_use",
        "published",
        "last_modified",
        "cwe",
        "cwe_names",
        "ref_tags",
        "cpe_type",
        "result_impacts",
        "reference_urls",
        "affected_products",
        "status",
        "nvd_vuln_status",
        "exploit_urls",
        "patch_urls",
        "advisory_urls",
        "cna_vendors",
        "cna_products",
        "exploit_urls_truncated",
        "patch_urls_truncated",
        "advisory_urls_truncated",
        "reference_urls_truncated",
        "ssvc_exploitation",
        "ssvc_automatable",
        "ssvc_technical_impact",
        "ssvc_version",
        "ssvc_timestamp",
        "cisa_short_description",
        "cisa_short_description_truncated",
        "cisa_notes",
        "cisa_notes_truncated",
        "cisa_cwes",
        "cisa_forensic_triage",
        "cisa_vendor_project",
        "cisa_product",
        "cvss_score",
        "cvss_scored_by",
        "cvss_version",
        "severity",
        "attack_vector",
    ),
    "Malware": (
        *_COMMON_GATED,
        *_DESCRIPTION,
        *_ATTACK_FACTS,
        "aliases",
        "malware_types",
        "uses_techniques",
        "platforms",
        "attack_domains",
    ),
    "ThreatActor": (
        *_COMMON_GATED,
        *_DESCRIPTION,
        *_ATTACK_FACTS,
        "aliases",
        "uses_techniques",
        "uses_malware",
        "uses_tools",
        "attack_domains",
    ),
    "Technique": (
        *_COMMON_GATED,
        *_DESCRIPTION,
        *_ATTACK_FACTS,
        "tactic_phases",
        "platforms",
        "attack_domain",
    ),
    "Tactic": (*_COMMON_GATED, *_DESCRIPTION, *_ATTACK_FACTS, "shortname", "attack_domain"),
    "Tool": (
        *_COMMON_GATED,
        *_DESCRIPTION,
        *_ATTACK_FACTS,
        "aliases",
        "tool_types",
        "uses_techniques",
        "platforms",
        "attack_domains",
    ),
}
# Of class G, the lists only ATT&CK's attributes fill, by label: what the ATT&CK link kinds read (``link_kinds``).
ATTACK_LISTS: Dict[str, Tuple[str, ...]] = {
    "Malware": ("uses_techniques",),
    "ThreatActor": ("uses_techniques", "uses_malware", "uses_tools"),
    "Technique": ("tactic_phases",),
    "Tool": ("uses_techniques",),
}
_REPORT_LISTS = ("pulse_ids", "reported_techniques")  # class R
_FOLDED = ("merged_from", MERGED_FROM_RESTRICTED)  # the second one no surface shows (``INTERNAL_PROPERTIES``)
_FOLDED_LABELS = ("Malware", "ThreatActor")
# On a node EdgeGuard did not create, JSON ``{own, put}``: ``own`` the class D values its creator gave it, ``put`` what the
# compile last wrote. A value that is no longer ``put`` is the creator's change, and counts as its own.
PARTNER_VALUES = "partner_values"
_COMMON_LOCAL = (
    "uuid",
    "edgeguard_managed",
    "edgeguard_enriched",
    "first_imported_at",
    "last_updated",
    SOURCED_REMOVED_AT,
    VALUES_STALE,
    VALUES_LEFT_OUT,
    "retired_at",
    "retired_by",
    PARTNER_VALUES,
)
# Class I per label, and class R, which the compile does not touch either.
LOCAL_PROPERTIES: Dict[str, Tuple[str, ...]] = {
    "Indicator": (*_COMMON_LOCAL, "value", "indicator_type", REPORT_LINK_REMOVED_AT),
    "CVE": (
        *_COMMON_LOCAL,
        "cve_id",
        "active",
        "first_seen",
        "epss_score",
        "epss_percentile",
        "epss_score_date",
        "epss_model_version",
        "epss_updated_at",
    ),
    "Malware": (*_COMMON_LOCAL, "name", "mitre_id", "active", "revoked_ids", *_FOLDED, *_REPORT_LISTS),
    "ThreatActor": (*_COMMON_LOCAL, "name", "mitre_id", "active", "revoked_ids", *_FOLDED, *_REPORT_LISTS),
    "Technique": (*_COMMON_LOCAL, "name", "mitre_id", "active", "is_subtechnique", "revoked_ids"),
    "Tactic": (*_COMMON_LOCAL, "name", "mitre_id", "active"),
    "Tool": (*_COMMON_LOCAL, "name", "mitre_id", "active", "revoked_ids"),
}


# Properties no surface shows: an answer made of a node's raw properties leaves them out (``query_api._node_props``).
# The two ``shared_malware`` ones are the shared-malware rule a campaign was built with, whose names may be restricted spellings.
# The last three are the sync's own notes on ``Source`` nodes.
INTERNAL_PROPERTIES = frozenset(
    {MERGED_FROM_RESTRICTED, PARTNER_VALUES, VALUES_LEFT_OUT, VALUES_STALE, "shared_malware", "shared_malware_actors"}
    | {SETTLE_DUE_SINCE, SETTLE_REFS_DUE, "report_phase_failed_at"}
)


# On a record of a sync item (never in the graph): its values stay off the node, see ``values_open`` (2026-12-26).
VALUES_HELD = "values_held"


def derived_properties(label: str) -> Tuple[str, ...]:
    """The properties of *label* the node compile computes: class D, and an indicator's ``attack_ids``."""
    if label not in NODE_LABELS:
        raise ValueError(f"no node view of {label!r}")
    return (*_LISTS, "tlp", *((*_INDICATOR_LISTS, "attack_ids") if label == "Indicator" else ("tag",)))


# --------------------------------------------------------------------------- #
# The sync's side: what a write may put on the node
# --------------------------------------------------------------------------- #


def values_open(data: Mapping[str, Any]) -> bool:
    """Whether the values of a sync item (or write row) *data* may reach its node (class G): its own record, the first
    of ``records``, is open at its own level. The item holds the values of that record; a stricter copy of the value
    adds its record, never its values (``run_misp_to_neo4j._dedupe_parsed_items``). An item without a record is judged
    by its ``tlp``; one without either is open (a writer outside the sync, whose node the compile does not judge). A
    record marked ``VALUES_HELD`` gives none: its node lists it among those left out (``VALUES_LEFT_OUT``)."""
    records = list(data.get("records") or ())
    if records:
        return link_tlp.is_open(records[0].get("l")) and not records[0].get(VALUES_HELD)
    return data.get("tlp") in (None, "") or link_tlp.is_open(data.get("tlp"))


def create_tlp(data: Mapping[str, Any]) -> Optional[str]:
    """The ``tlp`` of a node the sync creates from the item *data*, until the settle's node compile: the strictest level
    of its records, amber at least when one cites a report, whose level the sync does not know yet. None without a
    record."""
    levels: List[Any] = []
    for record in data.get("records") or ():
        levels.append(record.get("l"))
        if any(link_tlp.is_report_ref(ref) for ref in record.get("r") or ()):
            levels.append(link_tlp.UNKNOWN_TLP_GATES_AS)
    return link_tlp.strictest_total(levels) if levels else None


def level_until_judged(node: str, tlp: str) -> str:
    """Cypher: the ``tlp`` of *node* after a write with records, until the settle's node compile: *tlp* (``create_tlp``) on
    a node EdgeGuard created that has none. A node another system created keeps what its creator gave it, none too: a
    level written here would count as the creator's (2026-12-27); ``unjudged_item`` keeps it from the readers."""
    return f"CASE WHEN {node}.edgeguard_managed = true THEN coalesce({node}.tlp, {tlp}) ELSE {node}.tlp END"


def unjudged_item(node: str, tlp: str) -> str:
    """The ``SET`` item of a write that puts a record (*tlp* is not null) on *node* (2026-12-27): on a node another system
    created whose records no compile has judged (no ``PARTNER_VALUES``), ``edgeguard_enriched`` is false until one has.
    No reader serves a node with false (``link_tlp.node_served``), whatever level its creator gives it. The compile
    alone lifts it: true while one of the node's records is open."""
    mark = f"{node}.edgeguard_enriched"
    unjudged = (
        f"{tlp} IS NOT NULL AND coalesce({node}.edgeguard_managed, false) <> true AND {node}.{PARTNER_VALUES} IS NULL"
    )
    return f"{mark} = CASE WHEN {unjudged} THEN false ELSE {mark} END"


# --------------------------------------------------------------------------- #
# The compile
# --------------------------------------------------------------------------- #


def judged(node: str) -> str:
    """Cypher boolean: whether the compile judges *node*: it has a record entry, or EdgeGuard wrote it and its last
    record was removed."""
    return (
        f"(EXISTS {{ MATCH ({node})-[_nv_e:SOURCED_FROM]->(:Source) WHERE _nv_e.record_tlps IS NOT NULL }} "
        f"OR {cypher_left_without_source(node, enriched=True)})"
    )


def _union(key: str) -> str:
    return f"reduce(_nv_u = [], _nv_x IN _nv_o | _nv_u + coalesce(_nv_x.{key}, []))"


def _partner_own(label: str, node: str, held: str) -> str:
    """Cypher map: the class D values the creator of *node* gave it, *held* being its parsed ``PARTNER_VALUES``."""
    own = [
        f"{prop}: CASE WHEN {held}.put IS NULL OR NOT coalesce({node}.{prop} = {held}.put.{prop}, "
        f"{node}.{prop} IS NULL AND {held}.put.{prop} IS NULL) THEN {node}.{prop} ELSE {held}.own.{prop} END"
        for prop in derived_properties(label)
    ]
    return "{" + ", ".join(own) + "}"


def _with_partner_own(label: str) -> str:
    """Cypher map: the compiled values ``_nv.d`` beside the creator's own (``_nv_own``): its lists first, the stricter
    ``tlp``, its ``tag``. A creator that gave no level gave the deployment's default, as every reader takes such a node
    (``link_tlp.node_open``)."""
    from config import EDGEGUARD_DEFAULT_TLP  # read when the statement is built

    default = link_tlp.level_of(EDGEGUARD_DEFAULT_TLP)
    out = []
    for prop in derived_properties(label):
        own, put = f"_nv_own.{prop}", f"_nv.d.{prop}"
        if prop == "tlp":
            if default != link_tlp.TLP_LEVELS[0]:  # beside the least strict one, a record's level stands
                own = f'coalesce({own}, "{default}")'
            stricter = f"{level_ord(own, '_nv_a')} >= {level_ord(put, '_nv_b')}"
            both = f"CASE WHEN {stricter} THEN {own} ELSE {put} END"
        elif prop == "tag":
            both = own
        else:
            both = f"{native_as_list(own)} + [_nv_x IN coalesce({put}, []) WHERE NOT _nv_x IN {native_as_list(own)}]"
        out.append(f"{prop}: CASE WHEN {own} IS NULL THEN {put} ELSE {both} END")
    return "{" + ", ".join(out) + "}"


def _left_out_wrong(node: str, records: str) -> str:
    """Cypher boolean (2026-12-26): the class G values of the open *node* are not those of its open records.
    ``VALUES_LEFT_OUT`` names each of *records* that is not open, and only those; so one is wrong that is open and listed
    (its values are not there), or closed and not listed (``_closed_not_listed``). An open record without an attribute (of
    an edge without entries, which no sync wrote) gives the node no value: it is never missing."""
    listed = f"coalesce({node}.{VALUES_LEFT_OUT}, [])"
    return (
        f"({_closed_not_listed(node, records)} "
        f"OR any(_nv_x IN {records} WHERE _nv_x.a IS NOT NULL AND _nv_x.o <= {_OPEN} AND _nv_x.a IN {listed}))"
    )


def _closed_not_listed(node: str, records: str) -> str:
    """Cypher boolean (2026-12-26): a record of the open *node* is closed and not in ``VALUES_LEFT_OUT``: its values may be
    on the node, from when it was open or from when no record kept the node open. The list names those without an
    attribute (an entry no read understands, an edge without entries) as ``""``."""
    listed = f"coalesce({node}.{VALUES_LEFT_OUT}, [])"
    closed = f"_nv_x.o > {_OPEN}"
    return f'any(_nv_x IN {records} WHERE {closed} AND NOT coalesce(_nv_x.a, "") IN {listed})'


def _view(label: str, node: str = "n", check: bool = False) -> str:
    """Cypher ``WITH`` clauses on *node*: ``_nv``, the map ``{d, r, c, m, e, p, own, put}``: ``d`` its class D values, ``r``
    whether no record is open, ``c`` whether none is open at its own level, ``m`` whether none of ATT&CK's is, ``e``
    whether it has no record, ``p`` whether EdgeGuard did not create it. The values such a node had, ``own``, stay
    beside the compiled ones, and alone when no record is left (at least amber until ``$nv_release``). ``u``: the node is
    open, EdgeGuard's, and ``_closed_not_listed``. *check* adds ``v``, ``_left_out_wrong``. Reads ``$link_levels``,
    ``$link_unforced`` and ``$link_bare_feeds``."""
    from link_kinds import _map_ord, _records  # local: link_kinds imports the compiler, whose settle runs this module

    own = level_ord("_nv_x.l", "_nv_a")
    refs = f"[_nv_f IN _nv_x.r | {_map_ord('_nv_f', '_nv_w', '_nv_m', unforced=True)}]"
    level = f"apoc.coll.max([_nv_w] + {refs} + CASE WHEN _nv_x.x THEN [{_AMBER}] ELSE [] END)"
    zones = f"apoc.coll.toSet({_union('z')})"
    sectors = '[_nv_z IN _nv_zs WHERE _nv_z <> "global"]'
    names = "[" + ", ".join(f'"{name}"' for name in link_tlp.TLP_LEVELS) + "]"
    stored = level_ord(f"{node}.tlp", "_nv_t")
    values = {
        "source": "_nv_feeds",
        "misp_event_ids": capped_event_ids(_union("es")),
        "misp_attribute_ids": "apoc.coll.sort(apoc.coll.toSet("
        '[_nv_x IN _nv_o WHERE _nv_x.a IS NOT NULL AND NOT _nv_x.a CONTAINS "/" | _nv_x.a]))',
        "zone": f"[_nv_zs IN [{zones}] | apoc.coll.sort(CASE WHEN size({sectors}) > 0 THEN {sectors} ELSE _nv_zs END)][0]",
        "tags": "_nv_feeds",
        "tlp": f"{names}[CASE WHEN size(_nv_o) > 0 THEN apoc.coll.min([_nv_x IN _nv_o | _nv_x.o]) "
        f"WHEN size(_nv_r) > 0 THEN apoc.coll.max([_nv_x IN _nv_r | _nv_x.o]) "
        # No record is left: at least amber, and as strict as it was.
        f"ELSE apoc.coll.max([{stored}, {_AMBER}]) END]",
    }
    if label == "Indicator":
        for prop, key in _INDICATOR_LISTS.items():
            values[prop] = link_tlp._capped_sorted_or_null(_union(key), "_nv_c")
        reports = link_tlp.otx_node_open_reports(node, types="REPORTS_INDICATOR")
        stated = link_tlp.otx_node_reported_techniques(link_tlp.otx_node_report_techniques(reports))
        values["attack_ids"] = f'CASE WHEN "{_OTX}" IN $link_bare_feeds THEN {node}.attack_ids ELSE {stated} END'
    else:
        # The feed the node was first taken from, while that feed has an open record of it.
        values["tag"] = f"CASE WHEN {node}.tag IN _nv_feeds THEN {node}.tag ELSE _nv_feeds[0] END"
    derived = ", ".join(f"{prop}: {value}" for prop, value in values.items())
    wrong = f", v: {_left_out_wrong(node, '_nv_r')}" if check else ""
    # 2026-12-26: closed until its links are compiled, whatever its creator's level.
    gone = "_nv_own" if check else "CASE WHEN $nv_release THEN _nv_own ELSE _nv_own {.*, tlp: _nv.d.tlp} END"
    return (
        f"WITH {node}, [_nv_x IN {_records(node, '_nv_', view=True)} | [_nv_w IN [{own}] | "
        f"_nv_x {{.a, .f, .es, .z, .pf, .pp, .sa, w: _nv_w, o: {level}}}][0]] AS _nv_r "
        f"WITH {node}, _nv_r, [_nv_x IN _nv_r WHERE _nv_x.o <= {_OPEN}] AS _nv_o "
        f"WITH {node}, _nv_r, _nv_o, apoc.coll.sort(apoc.coll.toSet([_nv_x IN _nv_o | _nv_x.f])) AS _nv_feeds "
        f"WITH {node}, {{d: {{{derived}}}, r: size(_nv_o) = 0, e: size(_nv_r) = 0, "
        f"p: coalesce({node}.edgeguard_managed, false) <> true, "
        f"c: none(_nv_x IN _nv_r WHERE _nv_x.w <= {_OPEN}), "
        f'm: none(_nv_x IN _nv_r WHERE _nv_x.f = "{_ATTACK}" AND _nv_x.w <= {_OPEN}), '
        f"u: size(_nv_o) > 0 AND coalesce({node}.edgeguard_managed, false) = true AND {_closed_not_listed(node, '_nv_r')}"
        f"{wrong}}} AS _nv "
        f"WITH {node}, _nv, CASE WHEN _nv.p THEN {_held(node)} END AS _nv_p "
        f"WITH {node}, _nv, CASE WHEN _nv.p THEN {_partner_own(label, node, '_nv_p')} END AS _nv_own, _nv_p.put AS _nv_t "
        f"WITH {node}, _nv {{.r, .c, .m, .e, .p, .u{', .v' if check else ''}, own: _nv_own, put: _nv_t, "
        f"d: CASE WHEN NOT _nv.p THEN _nv.d WHEN _nv.e THEN {gone} "
        f"ELSE {_with_partner_own(label)} END}} AS _nv "
    )


def _held(node: str) -> str:
    return f'apoc.convert.fromJsonMap(coalesce({node}.{PARTNER_VALUES}, "{{}}"))'


def _differs(stored: str = "n") -> str:
    """Cypher list: the class D properties (``$nv_derived``) whose value in *stored*, the node or a map, is not the
    computed one."""
    return (
        f"[_nv_k IN $nv_derived WHERE NOT coalesce({stored}[_nv_k] = _nv.d[_nv_k], "
        f"{stored}[_nv_k] IS NULL AND _nv.d[_nv_k] IS NULL)]"
    )


# Of a node another system created: ``edgeguard_enriched`` does not say whether one of its records is open.
_MARK_DIFFERS = "(_nv.p AND coalesce(n.edgeguard_enriched, _nv.r) = _nv.r)"


def _cleared(label: str, inactive: str) -> str:
    """The ``SET`` items that take the class G values off ``n``; ``active`` stays where *inactive* holds."""
    kept = {"active": f"CASE WHEN {inactive} THEN n.active ELSE null END"}
    return ", ".join(f"n.{prop} = {kept.get(prop, 'null')}" for prop in GATED_PROPERTIES[label])


# When ``active`` = false stays although the other class G values go: an indicator decommissioned by hand (no record says
# so), and one whose open records the sync has still to write again, which decides it anew: without the value a retired
# indicator would count as active until then (the Wazuh lists).
_BY_HAND = indicator_aging.manual_decommission_expr("n")


def _stays_inactive(stale: str) -> str:
    return f"({_BY_HAND} OR (n.active = false AND {stale}))"


# The class G properties that name the feed a value came from (``last_reported_ref`` names its record).
_NAMED_FEEDS = ("last_imported_from", "description_source", "last_reported_source")


def _not_of_open_records(node: str = "n") -> str:
    """Cypher list (2026-12-26): what an open node EdgeGuard created names although none of its open records gives it, a
    feed or a record, or a folded name (``merged_from``) that is a restricted one too; ``VALUES_LEFT_OUT`` when its values
    are not those of its open records (``_left_out_wrong``); and ``VALUES_STALE``, on any node: the sync has not rebuilt
    them. The sign that a value of a record that was closed or removed is served. A description a partner wrote
    (``RESILMESH_NATIVE_SOURCE``) is of no feed."""
    feeds = ", ".join(f'"{prop}"' for prop in _NAMED_FEEDS)
    ref = f"{node}.last_reported_ref"
    judged_here = "NOT _nv.r AND NOT _nv.p"
    return (
        f"([_nv_k IN [{feeds}] WHERE {judged_here} AND {node}[_nv_k] IS NOT NULL AND NOT {node}[_nv_k] IN _nv.d.source "
        f'AND {node}[_nv_k] <> "{RESILMESH_NATIVE_SOURCE}"] '
        f'+ CASE WHEN {judged_here} AND NOT {ref} CONTAINS "/" AND NOT {ref} IN _nv.d.misp_attribute_ids '
        'THEN ["last_reported_ref"] ELSE [] END '
        f"+ CASE WHEN any(_nv_f IN {node}.merged_from WHERE _nv_f IN {node}.{MERGED_FROM_RESTRICTED}) "
        'THEN ["merged_from"] ELSE [] END '
        f'+ CASE WHEN {judged_here} AND _nv.v THEN ["{VALUES_LEFT_OUT}"] ELSE [] END '
        f'+ CASE WHEN {node}.{VALUES_STALE} = true THEN ["{VALUES_STALE}"] ELSE [] END)'
    )


def _sector_labels(zones: str) -> str:
    """Cypher clauses: the sector labels of ``n`` (``sector_labels``) follow *zones*; a node EdgeGuard did not create keeps
    the labels it has."""
    out = []
    for sector in SECTOR_LABELS:
        named = f'"{sector.lower()}" IN {zones}'
        stray = f"NOT {named} AND n:{sector} AND coalesce(n.edgeguard_managed, false) = true"
        out.append(f"FOREACH (_nv_1 IN CASE WHEN {named} AND NOT n:{sector} THEN [1] ELSE [] END | SET n:{sector}) ")
        out.append(f"FOREACH (_nv_1 IN CASE WHEN {stray} THEN [1] ELSE [] END | REMOVE n:{sector}) ")
    return "".join(out)


def outer_statement(label: str) -> str:
    """Every node of *label* the compile judges."""
    return f"MATCH (n:{label}) WHERE {judged('n')} RETURN elementId(n) AS id"


def compile_statement(label: str) -> str:
    """The compile of the nodes ``$nv_ids`` of *label*: class D where a value differs, with the sector labels of its
    zones, and class G removed where no record is open at its own level, or where the sync could not rebuild it
    (``VALUES_STALE``: the names folded into an actor or malware then count as restricted too), or has not yet: an open
    node with a closed record its list does not name (``_closed_not_listed``: a run that ended before its settle, then a
    build) gets the mark here, and the next sync gives it its values back. A CVE's CVSS nodes go with class G
    (its score is read from them); ``ATTACK_LISTS`` where none of ATT&CK's is. A node EdgeGuard did not create keeps its
    class G values, those of a restricted or a deleted record too: ``edgeguard_enriched`` is true only while a record is
    open, so that no reader serves them, whatever level the creator sets (``unjudged_item``). When its last record is gone
    it is closed, and its creator's again once ``$nv_release`` says so (the settle, when its links are compiled). Returns
    ``nodes`` (judged), ``written`` and ``restricted``."""
    stale = f"(coalesce(n.{VALUES_STALE}, false) OR _nv.u)"
    inactive = _stays_inactive(stale)
    has_values = "n[_nv_g] IS NOT NULL" + (
        f' AND NOT (_nv_g = "active" AND coalesce({inactive}, false))' if label == "Indicator" else ""
    )
    lists = ATTACK_LISTS.get(label, ())
    left = " OR ".join(f"n.{prop} IS NOT NULL" for prop in lists) or "false"
    drop_lists = (
        f"FOREACH (_nv_1 IN CASE WHEN _nv_m THEN [1] ELSE [] END | SET {', '.join(f'n.{p} = null' for p in lists)}) "
    )
    scores = "(n)-[:HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2]->(_nv_s)"
    of_ours = "_nv_s.edgeguard_managed = true AND _nv_s.cve_id = n.cve_id"
    has_scores = f" OR EXISTS {{ MATCH {scores} WHERE {of_ours} }}" if label == "CVE" else ""
    named = label in _FOLDED_LABELS
    has_names = f" OR ({stale} AND n.merged_from IS NOT NULL)" if named else ""
    drop_names = (
        f", n.{MERGED_FROM_RESTRICTED} = CASE WHEN {stale} THEN {_all_folded_restricted()} "
        f"ELSE n.{MERGED_FROM_RESTRICTED} END, n.merged_from = CASE WHEN {stale} THEN null ELSE n.merged_from END"
        if named
        else ""
    )
    wrote = "_nv_d OR _nv_g OR _nv_m OR _nv_u"
    drop_scores = (
        "WITH n, _nv, _nv_d, _nv_g, _nv_m, _nv_u "
        f"CALL (n, _nv_g) {{ MATCH {scores} WHERE _nv_g AND {of_ours} DETACH DELETE _nv_s }} "
    )
    return (
        f"UNWIND $nv_ids AS _nv_id MATCH (n:{label}) WHERE elementId(n) = _nv_id AND {judged('n')} "
        f"{_view(label)}"
        # 2026-12-27: the note too, so that a level its creator sets counts as its own whatever the node showed before.
        f"WITH n, _nv, size({_differs()}) > 0 OR (_nv.p AND size({_differs('_nv.put')}) > 0) OR {_MARK_DIFFERS} AS _nv_d, "
        f"(_nv.c OR {stale}) AND NOT _nv.p "
        f"AND (any(_nv_g IN $nv_gated WHERE {has_values}){has_scores}{has_names}) AS _nv_g, "
        f"_nv.m AND NOT _nv.p AND ({left}) AS _nv_m, _nv.u AND n.{VALUES_STALE} IS NULL AS _nv_u "
        "FOREACH (_nv_1 IN CASE WHEN _nv_d THEN [1] ELSE [] END | SET n += _nv.d) "
        "FOREACH (_nv_1 IN CASE WHEN _nv_d AND _nv.p THEN [1] ELSE [] END | "
        f"SET n.{PARTNER_VALUES} = apoc.convert.toJson({{own: _nv.own, put: _nv.d}}), "
        "n.edgeguard_enriched = NOT _nv.r) "
        "FOREACH (_nv_1 IN CASE WHEN _nv.p AND _nv.e AND $nv_release THEN [1] ELSE [] END | "
        f"SET n.{PARTNER_VALUES} = null, n.{SOURCED_REMOVED_AT} = null) "
        f"FOREACH (_nv_1 IN CASE WHEN _nv_g THEN [1] ELSE [] END | SET {_cleared(label, inactive)}{drop_names}) "
        f"FOREACH (_nv_1 IN CASE WHEN _nv_u THEN [1] ELSE [] END | SET n.{VALUES_STALE} = true) "
        f"{drop_lists if lists else ''}"
        f"FOREACH (_nv_1 IN CASE WHEN {wrote} THEN [1] ELSE [] END | SET n.last_updated = datetime()) "
        f"{_sector_labels('_nv.d.zone')}"
        f"{drop_scores if label == 'CVE' else ''}"
        "RETURN count(n) AS nodes, sum(CASE WHEN " + wrote + " THEN 1 ELSE 0 END) AS written, "
        "sum(CASE WHEN _nv.r THEN 1 ELSE 0 END) AS restricted"
    )


def _judged_records(node: str, keep: str) -> str:
    """Cypher ``WITH`` clauses on *node* that carry *keep* on: ``_nv_r``, its records as maps ``{a, e, r, w, o}``: the
    attribute, its event, the reports it cites, its own level and its level with those reports (``_view``'s)."""
    from link_kinds import _map_ord, _records  # local, as in ``_view``

    refs = f"[_nv_f IN _nv_x.r | {_map_ord('_nv_f', '_nv_w', '_nv_m', unforced=True)}]"
    level = f"apoc.coll.max([_nv_w] + {refs} + CASE WHEN _nv_x.x THEN [{_AMBER}] ELSE [] END)"
    return (
        f"WITH {keep}, [_nv_x IN {_records(node, '_nv_', view=True)} | "
        f"[_nv_w IN [{level_ord('_nv_x.l', '_nv_a')}] | "
        f"{{a: _nv_x.a, e: _nv_x.es[0], r: _nv_x.r, w: _nv_w, o: {level}}}][0]] AS _nv_r "
    )


# A node with more than one record, cheap to tell before its entries are parsed.
_SEVERAL = (
    "(COUNT { (n)-[:SOURCED_FROM]->(:Source) } > 1 "
    "OR EXISTS { MATCH (n)-[_nv_e:SOURCED_FROM]->(:Source) WHERE size(_nv_e.record_tlps) > 1 })"
)


def stale_statement(label: str) -> str:
    """Every node of *label* whose values the sync may have to rebuild although no write of this run touched it: marked
    ``VALUES_STALE`` (also by a run that failed before the rebuild), or with a record left out (``VALUES_LEFT_OUT``), whose
    report may have opened in such a run."""
    where = f"n.{VALUES_STALE} = true OR n.{VALUES_LEFT_OUT} IS NOT NULL"
    return f"MATCH (n:{label}) WHERE {where} RETURN elementId(n) AS id"


def mixed_statement(label: str) -> str:
    """The nodes among ``$nv_ids`` of *label* whose class G values the sync rebuilds (2026-12-26), with the records to
    rebuild them from. ``compile_statement`` removes those values only when no record is open at its own level, so an
    open node could show what a closed record beside the open one says, or one MISP no longer holds. Rebuilt is a node
    EdgeGuard created

    * that is open and whose values are not those of its open records (``_left_out_wrong``: one of them closed, by its own
      level or its report, or one is open again);
    * that lost a record entry (``VALUES_STALE``).

    ``records``: the ``{a, e, r}`` of its open records; of a node without one (``open`` false), of those open at their own
    level, whose values stay until the report opens. ``left``: the attributes ``VALUES_LEFT_OUT`` lists afterwards, those
    of the records that are not open; of a closed actor or malware with folded names every record, so that the name an
    open record gives is found when one opens. ``uuid``, and of an actor or malware ``name`` and ``merged`` (the names
    folded into it)."""
    named = label in _FOLDED_LABELS
    merged = cypher_folded_names("n") if named else "[]"
    return (
        f"UNWIND $nv_ids AS _nv_id MATCH (n:{label}) WHERE elementId(n) = _nv_id "
        f"AND coalesce(n.edgeguard_managed, false) = true "
        f"AND (n.{VALUES_STALE} = true OR n.{VALUES_LEFT_OUT} IS NOT NULL OR {_SEVERAL}) "
        f"{_judged_records('n', 'n')}"
        f"WITH n, _nv_r, any(_nv_x IN _nv_r WHERE _nv_x.o <= {_OPEN}) AS _nv_s "
        f"WHERE n.{VALUES_STALE} = true OR (_nv_s AND {_left_out_wrong('n', '_nv_r')}) "
        f"WITH n, _nv_s, {merged} AS _nv_m, _nv_r "
        f"RETURN elementId(n) AS id, n.uuid AS uuid, _nv_s AS open, {'n.name' if named else 'null'} AS name, "
        f"_nv_m AS merged, [_nv_x IN _nv_r WHERE _nv_x.o <= {_OPEN} OR (NOT _nv_s AND _nv_x.w <= {_OPEN}) "
        "| {a: _nv_x.a, e: _nv_x.e, r: _nv_x.r}] AS records, "
        f"[_nv_x IN _nv_r WHERE CASE WHEN _nv_s THEN _nv_x.o > {_OPEN} ELSE size(_nv_m) > 0 END "
        '| coalesce(_nv_x.a, "")] AS left'
    )


def left_out_statement(label: str) -> str:
    """The records (``a``) whose values a write of the sync must not put on their node (``uuid``) before the settle judged
    them (``VALUES_HELD``): those the nodes of *label* leave out, and every record of a node whose values the settle
    rebuilds anyway (``VALUES_STALE``), which may have no list yet."""
    from link_kinds import _records  # local, as in ``_view``

    waits = f"(n.{VALUES_STALE} = true AND n.edgeguard_managed = true)"
    return (
        f"MATCH (n:{label}) WHERE n.{VALUES_LEFT_OUT} IS NOT NULL OR {waits} "
        f"WITH n, coalesce(n.{VALUES_LEFT_OUT}, []) + CASE WHEN {waits} "
        f"THEN [_nv_x IN {_records('n', '_nv_')} WHERE _nv_x.a IS NOT NULL | _nv_x.a] ELSE [] END AS _nv_l "
        "UNWIND _nv_l AS a RETURN DISTINCT a, n.uuid AS uuid"
    )


def _all_folded_restricted() -> str:
    """Cypher list or null: every name folded into ``n``, for ``MERGED_FROM_RESTRICTED``."""
    return _list_or_null(f"apoc.coll.toSet({cypher_folded_names('n')})")


def reset_values_statement(label: str) -> str:
    """Take the class G values off the nodes ``$nv_ids`` of *label*, before the sync writes their open records again, and
    mark them ``VALUES_STALE`` until it has. A CVE's CVSS nodes go too: its score is read from them. So do the first and
    last times its ``SOURCED_FROM`` edges hold of their sources' records. The names folded into an actor or malware count
    as restricted until ``rebuilt_statement`` names those an open record gives."""
    folded = (
        f", n.{MERGED_FROM_RESTRICTED} = {_all_folded_restricted()}, n.merged_from = null"
        if label in _FOLDED_LABELS
        else ""
    )
    scores = (
        "WITH n CALL (n) { MATCH (n)-[:HAS_CVSS_v40|HAS_CVSS_v31|HAS_CVSS_v30|HAS_CVSS_v2]->(_nv_s) "
        "WHERE _nv_s.edgeguard_managed = true AND _nv_s.cve_id = n.cve_id DETACH DELETE _nv_s } "
        if label == "CVE"
        else ""
    )
    return (
        f"UNWIND $nv_ids AS _nv_id MATCH (n:{label}) WHERE elementId(n) = _nv_id "
        f"AND coalesce(n.edgeguard_managed, false) = true "
        f"SET {_cleared(label, f'({_BY_HAND} OR n.active = false)')}{folded}, "
        f"n.{VALUES_STALE} = true, n.last_updated = datetime() "
        f"{scores}WITH n CALL (n) {{ MATCH (n)-[_nv_e:SOURCED_FROM {{edgeguard_managed: true}}]->(:Source) "
        f"SET {cypher_no_seen_dates('_nv_e')} }} RETURN count(n) AS nodes"
    )


def own_confidence_statement(label: str) -> str:
    """Take ``confidence_score`` off the nodes ``$nv_names`` of *label* between the write of the records of the names folded
    into them and that of their own, whose highest it then is: the merge keeps the canonical's, not the highest of both."""
    return f"UNWIND $nv_names AS _nv_n MATCH (n:{label} {{name: _nv_n}}) SET n.confidence_score = null"


def rebuilt_statement(label: str) -> str:
    """Take the mark ``VALUES_STALE`` off the nodes ``$nv_rows`` (``{id, names, left}``) of *label*: their open records are
    written again, without the records *left* (``VALUES_LEFT_OUT``: those that are not open, and an open one MISP did not
    give, so that the next settle asks for it again). Of the names folded into an actor or malware, *names*
    are those an open record gives."""
    held = f"n.{MERGED_FROM_RESTRICTED}"
    folded = (
        f", n.merged_from = {_list_or_null(f'[_nv_f IN {held} WHERE _nv_f IN _nv_row.names]')}, "
        f"{held} = {_list_or_null(f'[_nv_f IN {held} WHERE NOT _nv_f IN _nv_row.names]')}"
        if label in _FOLDED_LABELS
        else ""
    )
    return (
        f"UNWIND $nv_rows AS _nv_row MATCH (n:{label}) WHERE elementId(n) = _nv_row.id "
        f"SET n.{VALUES_STALE} = null, n.{VALUES_LEFT_OUT} = {_list_or_null('_nv_row.left')}{folded} "
        "RETURN count(n) AS nodes"
    )


def _list_or_null(value: str) -> str:
    return f"[_nv_l IN [{value}] WHERE size(_nv_l) > 0][0]"


def close_statement(label: str, *, stale: bool = False) -> str:
    """The closed form of the nodes ``$nv_ids`` of *label* whose batch failed twice: no derived value, amber at least.
    A node EdgeGuard did not create keeps its values and is raised to amber and marked as not served, which the next compile takes back.
    *stale*: the others are marked ``VALUES_STALE`` too, for the next sync to rebuild their values."""
    names = "[" + ", ".join(f'"{name}"' for name in link_tlp.TLP_LEVELS) + "]"
    empty = {prop: "[]" for prop in _LISTS}
    empty.update({prop: "null" for prop in derived_properties(label) if prop not in (*_LISTS, "tlp")})
    if stale:
        empty[VALUES_STALE] = "true"
    values = ", ".join(f"n.{prop} = {value}" for prop, value in empty.items())
    put = ", ".join(f"{prop}: {'_nv_c' if prop == 'tlp' else f'n.{prop}'}" for prop in derived_properties(label))
    return (
        f"UNWIND $nv_ids AS _nv_id MATCH (n:{label}) WHERE elementId(n) = _nv_id AND {judged('n')} "
        f"WITH n, {names}[apoc.coll.max([{level_ord('n.tlp', '_nv_t')}, {_AMBER}])] AS _nv_c, "
        f"coalesce(n.edgeguard_managed, false) <> true AS _nv_f, {_held('n')} AS _nv_p "
        f"WITH n, _nv_c, _nv_f, CASE WHEN _nv_f THEN apoc.convert.toJson({{own: {_partner_own(label, 'n', '_nv_p')}, "
        f"put: {{{put}}}}}) END AS _nv_j "
        f"FOREACH (_nv_1 IN CASE WHEN _nv_f THEN [] ELSE [1] END | SET {values}) "
        f"SET n.tlp = _nv_c, n.{PARTNER_VALUES} = _nv_j, "
        # 2026-12-27: its creator may write an open level before that compile.
        "n.edgeguard_enriched = CASE WHEN _nv_f THEN false ELSE n.edgeguard_enriched END, "
        f"n.last_updated = datetime() {_sector_labels('[]')}RETURN count(n) AS closed"
    )


def check_statement(label: str) -> str:
    """Acceptance check 18g's read of *label*: every judged node's class D values against the compile's, and what it
    names of a record that is not open (``_not_of_open_records``). Returns
    ``nodes``, ``restricted``, ``defects``, ``restricted_open`` (a restricted-only node whose stored ``tlp`` is open),
    ``fields`` (the properties that differ, each once per node) and up to 5 ``examples`` (uuids)."""
    return (
        f"MATCH (n:{label}) WHERE {judged('n')} {_view(label, check=True)}"
        f"WITH n, _nv, {_differs()} + {_not_of_open_records()} "
        f'+ CASE WHEN {_MARK_DIFFERS} THEN ["edgeguard_enriched"] ELSE [] END AS _nv_d '
        "RETURN count(n) AS nodes, sum(CASE WHEN _nv.r THEN 1 ELSE 0 END) AS restricted, "
        "sum(CASE WHEN size(_nv_d) > 0 THEN 1 ELSE 0 END) AS defects, "
        f"sum(CASE WHEN _nv.r AND {level_ord('n.tlp', '_nv_t')} <= {_OPEN} THEN 1 ELSE 0 END) AS restricted_open, "
        "apoc.coll.frequenciesAsMap(apoc.coll.flatten(collect(_nv_d))) AS fields, "
        "[_nv_u IN collect(CASE WHEN size(_nv_d) > 0 THEN n.uuid END) | _nv_u][0..5] AS examples"
    )


def open_links_statement(label: str) -> str:
    """Check 18g's count, not a defect: the open links with a restricted-only node of *label* at one end, which every
    reader leaves out (build spec NV-5). A report's own link and an item edge are no such link."""
    skipped = ", ".join(f'"{t}"' for t in ("SOURCED_FROM", *report_links.REPORT_LINK_TYPES))
    levels = ", ".join(f'"{level}"' for level in sorted(PUBLIC_TLP))
    return (
        f"MATCH (n:{label})-[r]-() WHERE {judged('n')} AND NOT toLower(toString(n.tlp)) IN [{levels}] "
        f'AND NOT type(r) IN [{skipped}] AND coalesce(toLower(toString(r.tlp)), "white") IN [{levels}] '
        "RETURN count(DISTINCT r) AS links"
    )


def view_params(label: str, levels: link_tlp.LinkLevels) -> Dict[str, Any]:
    """The parameters of ``compile_statement`` and ``check_statement``, without ``nv_ids``."""
    return {
        "link_levels": levels.as_param(),
        "link_unforced": levels.unforced_param(),
        "link_bare_feeds": list(levels.feeds_without_nodes),
        "nv_derived": list(derived_properties(label)),
        "nv_gated": list(GATED_PROPERTIES[label]),
        **ENTRY_PARAMS,
    }


@dataclass
class NodeViewResult:
    """One pass of the node compile: per label its ``nodes`` (judged), ``written``, ``restricted`` (restricted-only) and
    ``closed`` counts. ``ok`` is false when a batch or a read failed; its nodes then hold the closed form, or, when that
    write failed too, what they held."""

    counts: Dict[str, Dict[str, int]] = field(default_factory=dict)
    ok: bool = True
    seconds: float = 0.0

    def total(self, key: str) -> int:
        return sum(row[key] for row in self.counts.values())


def _rows(client: Any, statement: str, params: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return list(client.run_strict(statement, dict(params)))


def _count(row: Mapping[str, Any], key: str) -> int:
    value = row.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"no count {key}")
    return value


def _batch(
    client: Any, label: str, ids: Sequence[str], params: Optional[Mapping[str, Any]], row: Dict[str, int]
) -> bool:
    """One batch, retried once; the closed form when it fails twice, or at once without *params* (no levels map)."""
    if params is not None:
        for attempt in (1, 2):
            try:
                (counts,) = _rows(client, compile_statement(label), {**params, "nv_ids": list(ids)})
                got = {key: _count(counts, key) for key in ("nodes", "written", "restricted")}
                for key, value in got.items():
                    row[key] += value
                return True
            except Exception as e:  # noqa: BLE001 - named by its type
                if attempt == 1:
                    logger.warning(
                        "[NODE-VIEW-RETRY] %s: %d nodes, %s; retrying the batch once", label, len(ids), error_for_log(e)
                    )
                else:
                    logger.error("[NODE-VIEW-FAILED] %s stage=batch %d nodes: %s", label, len(ids), error_for_log(e))
    try:
        (closed,) = _rows(client, close_statement(label), {"nv_ids": list(ids)})
        row["closed"] += _count(closed, "closed")
    except Exception as e:  # noqa: BLE001 - named by its type
        logger.error("[NODE-VIEW-FAILED] %s stage=close %d nodes: %s", label, len(ids), error_for_log(e))
    return False


def give_back_statement() -> str:
    """After the clear of EdgeGuard's own nodes (2026-12-27), whose ``Source`` nodes took the records with them: up to
    ``$nv_limit`` nodes another system created that a record gave values and that have none left are marked as not served
    and as one whose last record is gone, for the compile that gives them back (``release``). ``last_imported_from``: one
    given back by a version before 2026-12-27, which left no mark."""
    left = f"(n.{PARTNER_VALUES} IS NOT NULL OR n.last_imported_from IS NOT NULL)"
    done = f"(n.edgeguard_enriched = false AND n.{SOURCED_REMOVED_AT} IS NOT NULL)"
    return (
        f"MATCH (n) WHERE coalesce(n.edgeguard_managed, false) <> true AND {left} AND NOT coalesce({done}, false) "
        f"AND NOT EXISTS {{ MATCH (n)-[_nv_e:SOURCED_FROM]->(:Source) WHERE _nv_e.record_tlps IS NOT NULL }} "
        f"WITH n LIMIT $nv_limit SET n.edgeguard_enriched = false, n.{SOURCED_REMOVED_AT} = datetime() "
        "RETURN count(n) AS nodes"
    )


def to_give_back_statement() -> str:
    """The nodes another system created whose last record is gone, by label of ``$nv_labels`` (``label``, ``ids``): those
    ``give_back_statement`` marked, in this clear or in one that ended before their compile, and those a sync had left."""
    return (
        "MATCH (n) WHERE coalesce(n.edgeguard_managed, false) <> true "
        f"AND {cypher_left_without_source('n', enriched=True)} "
        "UNWIND [_nv_l IN labels(n) WHERE _nv_l IN $nv_labels] AS label RETURN label, collect(elementId(n)) AS ids"
    )


def compile_nodes(
    client: Any,
    levels: Optional[link_tlp.LinkLevels],
    ids: Optional[Mapping[str, Iterable[str]]] = None,
    *,
    release: bool = False,
) -> NodeViewResult:
    """One pass of the node compile. *client*: a ``Neo4jClient`` (``run_strict``). *levels*: the levels map of the pass;
    without one the nodes of *ids* take the closed form. *ids*: the element ids to compile per label; None for every node
    the compile judges (the build). *release*: a node another system created that lost its last record is its creator's
    again; only the settle says so, once its links are compiled. Until then it is closed and keeps the mark that leads the
    next settle to it (``SOURCED_REMOVED_AT``). Never raises for a failure of the graph: the result says it (``ok``)."""
    out = NodeViewResult()
    t0 = time.monotonic()
    if levels is None:
        logger.error("[NODE-VIEW-FAILED] stage=levels no levels map")
        out.ok = False
    for label in NODE_LABELS:
        row = out.counts[label] = dict.fromkeys(("nodes", "written", "restricted", "closed"), 0)
        params = {**view_params(label, levels), "nv_release": release} if levels is not None else None
        if ids is not None:
            batch_ids = sorted({str(x) for x in ids.get(label, ()) if x})
        elif params is None:
            continue
        else:
            try:
                batch_ids = [str(r["id"]) for r in _rows(client, outer_statement(label), {}) if r.get("id")]
            except Exception as e:  # noqa: BLE001 - named by its type
                logger.error("[NODE-VIEW-FAILED] %s stage=read %s", label, error_for_log(e))
                out.ok = False
                continue
        for start in range(0, len(batch_ids), NODE_VIEW_BATCH_SIZE):
            out.ok &= _batch(client, label, batch_ids[start : start + NODE_VIEW_BATCH_SIZE], params, row)
        if batch_ids:
            logger.info(
                "[NODE-VIEW] %s: %d nodes; %d written; %d restricted-only%s",
                label,
                row["nodes"],
                row["written"],
                row["restricted"],
                f"; {row['closed']} closed" if row["closed"] else "",
            )
    out.seconds = time.monotonic() - t0
    return out
