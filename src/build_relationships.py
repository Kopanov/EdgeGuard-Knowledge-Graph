#!/usr/bin/env python3
"""
EdgeGuard - Graph Relationship Builder
Creates edges between nodes in Neo4j

FIXED: Uses exact matching with confidence scoring instead of fuzzy CONTAINS matching
to prevent false positives (e.g., "APT" matching "AP").
"""

import os
import sys
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import logging

from config import VALID_ZONES, otx_technique_removal_max_share
from neo4j_client import APOC_ITERATE_YIELD, Neo4jClient, apoc_iterate_failures
from node_identity import _REJECTED_PLACEHOLDER_NAMES, compute_node_uuid
from query_pause import query_pause


# PR-N10 (7-agent audit): defense-in-depth placeholder filter for Q2/Q9
# MATCH clauses. The merge-time reject in neo4j_client.merge_malware /
# merge_actor blocks the primary vector (feeds emitting "unknown" as a
# default name), but there may be PRE-EXISTING Malware/ThreatActor
# nodes in the graph from before PR-N10 that carry placeholder names.
# Embed the rejected set as a Cypher literal list so Q2/Q9 also filter
# at query time. Sorted for stable generated Cypher across Python runs
# (frozenset iteration order is implementation-defined). Since 2026-11-02 step 2
# (Q2) runs no query, so Q9 is the step that reads the list.
#
# PR-N10 follow-up (cursor-bugbot 2026-04-21, Low): escape ``"`` and
# ``\`` in each entry before embedding into the double-quoted Cypher
# literal. All current entries are safe, but future additions (e.g. a
# feed emitting ``unknown (vendor="n/a")`` as a placeholder) could
# otherwise produce malformed Cypher or, worse, unintended query
# behaviour — and this list is interpolated into security-critical
# WHERE clauses in Q2 + Q9. The escaping rule mirrors Neo4j's string-
# literal grammar: backslash → ``\\``, double quote → ``\"``. We can't
# use query parameters here because the list is part of the Cypher
# template string passed to apoc.periodic.iterate, which evaluates
# parameters per-row, not at template-substitution time.
def _escape_cypher_double_quoted(value: str) -> str:
    """Escape ``\\`` and ``"`` for embedding in a Cypher double-quoted
    string literal. Order matters: escape backslash FIRST, otherwise
    the replacement's ``\\"`` would itself be re-escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


_PLACEHOLDER_NAMES_CYPHER_LIST = (
    "[" + ", ".join(f'"{_escape_cypher_double_quoted(name)}"' for name in sorted(_REJECTED_PLACEHOLDER_NAMES)) + "]"
)


# Canonical cap on the per-edge ``r.misp_event_ids[]`` fan-out, applied symmetrically to every
# forward-write site (through ``relationship_provenance.MAX_EVENT_IDS_PER_EDGE`` and the step 2d
# intersection), so the same logical edge carries the same event list whichever step writes it.
# Referenced via f-string substitution rather than hardcoded, so a change needs one line.
CRITICAL_MAX_EVENT_IDS_PER_EDGE = 200

# Relationship provenance (2026-10): every link built here names the feed(s) whose data it
# was built from (``r.sources``), their record ids (``r.source_refs``) and the MISP events
# that carried them (``r.misp_event_ids``), read from the subject node's per-source
# ``SOURCED_FROM`` edges. Contract and fragments: ``relationship_provenance``. 2026-11-30 (build spec L2): steps 5,
# 5b, 6 and 6b keep the open and the restricted assertions apart (``link_tlp``), and 5b and 6b take their OTX
# provenance from the report links that state each pair (section "technique links and their levels" below).
# Revoked ATT&CK technique ids (2026-10): every step that MATCHes a Technique by an id a feed names
# translates the id to its successor first, ``coalesce($revoked[toString(tid)], tid)`` — OTX pulses
# still cite ids ATT&CK has replaced (``T1086`` → ``T1059.001``). ``toString`` keeps a non-string
# list entry from failing the batch (a map lookup by a number raises). The map is read once per run
# and passed to those steps (and to their orphan counts) as the ``$revoked`` parameter; see
# ``attack_revoked``. Step 1b (sub-technique → parent) is not translated: see its comment. Steps 5b and 6b read
# the report links, which already end at the successor and keep the stated id (``report_links._techniques``).
# Explainability (2026-10): a link reached through a translated id records the id the source cited,
# ``r.cited_ids`` (accumulating, de-duplicated); a link every source made to the technique's own id
# carries none. With ``r.sources`` / ``r.source_refs`` it answers "this pulse cited T1562, which ATT&CK
# revoked into T1685".


import link_tlp  # noqa: E402
from attack_revoked import load_revoked_ids as _load_revoked_ids  # noqa: E402
from attack_revoked import technique_successors as _technique_successors  # noqa: E402
from attack_software_names import CYPHER_FOLDED_FAMILIES_READ as _FOLDED_FAMILIES_READ  # noqa: E402
from attack_software_names import CYPHER_SOFTWARE_ID_SUFFIX as _SOFTWARE_ID_SUFFIX  # noqa: E402
from attack_software_names import cypher_family_name_variants as _family_name_variants  # noqa: E402
from attack_software_names import folded_family_names as _folded_family_names  # noqa: E402
from canonical_threat_actors import (  # noqa: E402
    INDICATOR_MARKED_REPORTS_QUERY,
    OTX_REPORT_REF_PREFIX,
    REPORT_ACTORS_QUERY,
    REPORT_ATTRIBUTION_FEEDS,
    CanonicalReference,
    ReferenceUnavailable,
    attribution_reports_cypher,
    canonical_actor_names,
    load_canonical_reference,
)
from canonical_threat_actors import several_actor_reports as _several_actor_reports  # noqa: E402
from family_resolution import CYPHER_FEED_FAMILIES_READ as _FEED_FAMILIES_READ  # noqa: E402
from family_resolution import CYPHER_MALWARE_NAMES_READ as _MALWARE_NAMES_READ  # noqa: E402
from family_resolution import resolve_feed_families as _resolve_feed_families  # noqa: E402
from relationship_provenance import MITRE_FEEDS as _MITRE_FEEDS  # noqa: E402
from relationship_provenance import OTX_FEEDS as _OTX_FEEDS  # noqa: E402
from relationship_provenance import PROV_VARS as _PROV_VARS  # noqa: E402
from relationship_provenance import SPLIT_VARS as _SPLIT_VARS  # noqa: E402
from relationship_provenance import as_list as _as_list  # noqa: E402
from relationship_provenance import attribute_tlp_set as _attribute_tlp_set  # noqa: E402
from relationship_provenance import capped_event_ids as _capped_event_ids  # noqa: E402
from relationship_provenance import entry_key as _entry_key  # noqa: E402
from relationship_provenance import family_feeds as _family_feeds  # noqa: E402
from relationship_provenance import link_tlp_set as _link_tlp_set  # noqa: E402
from relationship_provenance import node_feeds as _node_feeds  # noqa: E402
from relationship_provenance import open_view_set as _open_view_set  # noqa: E402
from relationship_provenance import per_row as _per_row  # noqa: E402
from relationship_provenance import prov_set as _prov_set  # noqa: E402
from relationship_provenance import prov_with as _prov_with  # noqa: E402
from relationship_provenance import ref_feed as _ref_feed  # noqa: E402
from relationship_provenance import ref_level as _ref_level  # noqa: E402
from relationship_provenance import sorted_set as _sorted_set  # noqa: E402
from relationship_provenance import split_prov_set as _split_prov_set  # noqa: E402
from relationship_provenance import split_with as _split_with  # noqa: E402
from relationship_provenance import zone_prov_with as _zone_prov_with  # noqa: E402
from sector_evidence import cypher_params as _sector_cypher_params  # noqa: E402
from sector_evidence import label_set as _sector_label_set  # noqa: E402
from sector_evidence import label_with as _sector_label_with  # noqa: E402
from source_registry import CURATED_OTHER_LABEL, curated_label_for  # noqa: E402

# ATT&CK software ids in family names (2026-10): OTX pulses name families as the MISP ATT&CK galaxy
# does, "Cobalt Strike - S0154". The collectors and the sync now name the Malware node by the base
# name, but indicators written before carry the suffixed names in ``pulse_malware_families`` /
# ``pulse_malware_actor_pairs``, and a graph built before holds a twin node of that name until the
# enrichment job ``merge_malware_attack_twins`` folds it. Steps 9b and 2d therefore look a family up
# by its name as given and by its name without the id, each through the names that job folded into a
# node (``_family_name_variants``, ``attack_software_names.cypher_family_name_variants``): once
# "agenttesla" is folded into the ATT&CK node "agent tesla", no node of that name exists, and a later
# pulse that names the family is a MISP cross-event duplicate whose indicators would find no node.
# The pattern and the map travel as the ``$software_id_suffix`` / ``$folded_families`` parameters, so
# the statements, wrapped in single quotes for ``apoc.periodic.iterate``, need no escaped backslashes.
_MITRE_SOURCE_ID = "mitre_attck"


# 2026-11-28: ``revoked_ids`` of MITRE's nodes, the ids ATT&CK revoked in favour of each node's id, from the pinned map
# (``attack_revoked.RevokedAttackIds.predecessors``): a step of its own before step 1, not a numbered link step. Per
# label, one statement sets the value on the successor nodes EdgeGuard manages from MITRE's record, one removes it
# where the node's id is no successor any more. Each runs through ``client.run`` and answers one row with ``c``; no
# row is a failed statement (``Neo4jClient.run`` answers ``[]`` on a terminal error).
_REVOKED_IDS_LABELS = (
    ("Technique", "techniques"),
    ("ThreatActor", "groups"),
    ("Malware", "software"),
    ("Tool", "software"),
)
# The most revoked ids a node holds (the map of 2026-10-15 gives at most 6 per successor) and the longest one.
_REVOKED_IDS_MAX_ITEMS = 16
_REVOKED_IDS_MAX_CHARS = 16


def _revoked_ids_set_query(label: str) -> str:
    return (
        f"UNWIND $pairs AS pair MATCH (n:{label}) "
        "WHERE n.mitre_id = pair.successor AND n.edgeguard_managed = true AND $mitre_source IN coalesce(n.source, []) "
        "SET n.revoked_ids = pair.ids "
        "RETURN count(n) AS c"
    )


def _revoked_ids_remove_query(label: str) -> str:
    return (
        f"MATCH (n:{label}) WHERE n.edgeguard_managed = true AND n.revoked_ids IS NOT NULL "
        "AND NOT coalesce(n.mitre_id, '') IN $successors "
        "REMOVE n.revoked_ids "
        "RETURN count(n) AS c"
    )


def _revoked_ids_step(client) -> str:
    """Write ``revoked_ids`` on MITRE's nodes from the pinned revoked-id map (2026-11-28): ``"ok"``, ``"failed"``
    (a statement answered no row or raised; logged at ERROR with its label) or ``"skipped"`` (the map is not
    loaded: nothing is set or removed, logged once). The link steps run whatever it returns."""
    revoked = _load_revoked_ids()
    if not revoked.loaded:
        logger.warning(
            "[ATTACK-REVOKED-IDS] the revoked-id map is not loaded (%s): revoked_ids left as they are", revoked.problem
        )
        return "skipped"
    set_total = removed_total = 0
    failed = False
    for label, section in _REVOKED_IDS_LABELS:
        predecessors = revoked.predecessors(section)
        pairs = []
        for successor, ids in predecessors.items():
            kept = [i for i in ids if len(i) <= _REVOKED_IDS_MAX_CHARS][:_REVOKED_IDS_MAX_ITEMS]
            if len(kept) < len(ids):
                logger.warning(
                    "[ATTACK-REVOKED-IDS] %s %s: %d of %d revoked ids kept (bound)",
                    label,
                    successor,
                    len(kept),
                    len(ids),
                )
            pairs.append({"successor": successor, "ids": kept})
        try:
            rows = client.run(
                _revoked_ids_set_query(label), parameters={"pairs": pairs, "mitre_source": _MITRE_SOURCE_ID}
            )
            if not rows:
                raise RuntimeError("the statement setting revoked_ids answered no row")
            set_total += int(rows[0].get("c") or 0)
            rows = client.run(_revoked_ids_remove_query(label), parameters={"successors": sorted(predecessors)})
            if not rows:
                raise RuntimeError("the statement removing revoked_ids answered no row")
            removed_total += int(rows[0].get("c") or 0)
        except Exception as e:  # noqa: BLE001 - logged with its label; the link steps still run
            logger.error("[ATTACK-REVOKED-IDS] %s: %s: %s", label, type(e).__name__, e)
            failed = True
    logger.info("[ATTACK-REVOKED-IDS] set %d, removed %d (map %s)", set_total, removed_total, revoked.version)
    return "failed" if failed else "ok"


def _software_id_params(client) -> Dict[str, Any]:
    """``$software_id_suffix`` and ``$folded_families`` of steps 9b and 2d (2026-10).

    The map is read once per run from the ``merged_from`` lists of the ``Malware`` nodes
    (``attack_software_names.folded_family_names``). A failed read is an empty map: the steps then
    look families up by name only, as before the twin merge, and the run goes on."""
    try:
        rows = client.run(_FOLDED_FAMILIES_READ, parameters={"mitre_source": _MITRE_SOURCE_ID})
        folded = _folded_family_names(row for row in rows or [] if isinstance(row, dict))
    except Exception as e:
        logger.warning("[LINK] folded Malware names unavailable (%s): steps 9b / 2d look families up by name", e)
        folded = {}
    if folded:
        logger.info("[LINK] %d folded Malware name(s) resolve to the node they were merged into", len(folded))
    return {"software_id_suffix": _SOFTWARE_ID_SUFFIX, "folded_families": folded}


def _family_target_params(client) -> Optional[Dict[str, Any]]:
    """``$family_targets`` of step 9 (2026-11-02): the Malware node names each feed family label names.

    Read once, when the step starts: the distinct ``Indicator.malware_family`` labels and the names and
    aliases of the Malware nodes, resolved by ``family_resolution.resolve_feed_families``. A label whose
    name without separators several nodes carry is linked to the one ATT&CK node among them when every
    other is OTX-only (logged at INFO); any other such label is logged as a warning and linked to none.
    ``None`` when a read raises: the step is not run and counts as failed (an empty map would link
    nothing)."""
    try:
        rows = client.run(_FEED_FAMILIES_READ) or []
        labels = {row.get("family"): row.get("indicators") for row in rows if isinstance(row, dict)}
        nodes = [row for row in client.run(_MALWARE_NAMES_READ) or [] if isinstance(row, dict)]
        resolution = _resolve_feed_families(list(labels), nodes)
    except Exception as e:
        logger.error("[LINK] step 9: feed family labels or Malware names unreadable (%s): step 9 not run", e)
        return None
    logger.info(
        "[LINK] step 9: %d feed family label(s) name a Malware node (%d by the name without separators: %s); "
        "%d name none; %d placeholder label(s)",
        len(resolution.targets),
        len(resolution.separator_free_matches),
        ", ".join(f"{label} -> {node}" for label, node in sorted(resolution.separator_free_matches.items())),
        len(resolution.unresolved),
        len(resolution.placeholders),
    )
    for label, passed_over in sorted(resolution.attack_preferred.items()):
        logger.info(
            "[LINK] step 9: family %r (%s indicators): without separators it is the name of %d Malware nodes; "
            "linked to the ATT&CK node %s, not to the OTX-only %s",
            label,
            labels.get(label),
            len(passed_over) + 1,
            resolution.separator_free_matches.get(label),
            ", ".join(passed_over),
        )
    for label, names in sorted(resolution.ambiguous.items()):
        logger.warning(
            "[LINK] step 9: family %r (%s indicators): without separators it is the name of %d Malware nodes "
            "(%s); linked to none",
            label,
            labels.get(label),
            len(names),
            ", ".join(names),
        )
    return {"family_targets": resolution.targets}


def _cited_set(var: str) -> str:
    """``SET`` fragment: add the cited id (``_cited``) to ``r.cited_ids`` when the map moved it to ``var``
    (explainability, see the note above the imports)."""
    return (
        f", r.cited_ids = CASE WHEN {var} = _cited THEN r.cited_ids "
        "ELSE apoc.coll.toSet(coalesce(r.cited_ids, []) + [toString(_cited)]) END"
    )


# --------------------------------------------------------------------------- technique links and their levels
# 2026-11-30 (build spec L2, feed-link levels ``link_tlp``): the four steps that write ``EMPLOYS_TECHNIQUE`` from a
# ``ThreatActor`` and ``IMPLEMENTS_TECHNIQUE`` from a ``Malware`` keep their open and restricted assertions apart
# (``relationship_provenance.split_with``) and set ``tlp`` (``link_tlp_set``), with the levels map ``$link_levels``
# read once per build (``build_relationships``).
#
# * Steps 5 and 6 (ATT&CK, ``uses_techniques``): one F assertion per ``mitre_attck`` ``SOURCED_FROM`` edge of the node,
#   at the edge's level, else the node's (``prov_with``'s ``_prov_cands``); ``attribute_tlp`` holds the least open one.
#   ``mitre_explicit`` 0.95 and the cited id follow the open-view rule (mode ``explicit``): an open write sets them, and
#   so does a write on a link with no open assertion.
# * Steps 5b and 6b (OTX): a pair (n, t) is linked when one ``alienvault_otx`` ``ThreatReport`` has an EdgeGuard
#   ``REPORTS_ACTOR`` (``REPORTS_MALWARE``) to n and an EdgeGuard ``REPORTS_TECHNIQUE`` to t
#   (``link_tlp.stated_pair_match``). A partner's report edge (no marker) states nothing, and a pair a partner's link
#   of the kind already joins (no marker) is left to the partner: never matched, changed or deleted, and it gets no
#   EdgeGuard link (check 19a counts it apart). The report link already ends at the successor of a revoked id and keeps
#   the stated id in its ``cited_ids``, so these steps read neither ``reported_techniques`` nor ``$revoked``. Each build
#   replaces the link's OTX part with the stating reports, one R assertion per report at its level in the levels map:
#   the stored OTX refs, OTX restricted entries (``alienvault_otx:`` keys; an OTX row without a ref stays) and the
#   events of ``otx_ev(n)`` (the events on n's ``alienvault_otx`` ``SOURCED_FROM`` edges, the events of every report
#   linked to n, and the events of the reports the link cites now) go first; on a link with an ATT&CK part the ATT&CK
#   assertions are added again (``prov_with(n, MITRE_FEEDS)``), so an event both feeds carry stays. Curated claims and
#   tag rows stay as stored. The events of a dropped restricted entry never move to the open list
#   (``split_with``'s ``restricted_events_follow_entries``).
# * The removal (build spec L2-5, after each upsert of 5b and 6b): a link of the kind with an OTX part
#   (``link_tlp.otx_part``) that no report states any more loses that part, on a covered node only
#   (``link_tlp.otx_node_covered``). A link with only OTX report assertions and the ``otx_pulse`` label, no curated
#   claim and no other feed assertion is deleted (B1); every other such link keeps its other parts and loses the OTX
#   part (B2, the upsert's pieces with no stating report), and an ``otx_pulse`` label is replaced from what remains. A
#   link with only OTX provenance and another label, and a link whose strip would change nothing (its OTX part is an
#   OTX row without a ref), are left alone and counted. The removal runs only when the upsert succeeded, and not when
#   it would remove more than ``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` of the kind's OTX links (the step then
#   fails).
_OTX_FEED = "alienvault_otx"
_OTX_PREFIX = OTX_REPORT_REF_PREFIX
# The technique link of each start label (its ``link_tlp.STATING_JOIN`` kind), and the prefix of its step keys: steps
# 5b and 6b count their outer rows under ``<prefix>_reported``.
_TECHNIQUE_KINDS: Dict[str, Tuple[str, str, str]] = link_tlp.OTX_TECHNIQUE_KINDS
_TECHNIQUE_STAT_PREFIX: Dict[str, str] = {
    "ThreatActor": "employs_technique",
    "Malware": "malware_implements_technique",
}
# The outer rows (nodes) of one batch of steps 5b and 6b: one node has at most 1,102 stated rows on the iMac.
REPORTED_TECHNIQUE_BATCH_SIZE = 500


def _mitre_candidates(node_var: str) -> str:
    """Cypher list: the node's ATT&CK assertions for ``split_with``. ``prov_with``'s ``_prov_cands``: one per
    ``mitre_attck`` ``SOURCED_FROM`` edge, at ``coalesce(edge.tlp, node.tlp)``. A node without such an edge asserts as
    ``mitre_attck`` without a ref at the node's level (``prov_with`` named the feed whatever the edges, so the link
    keeps naming ATT&CK)."""
    return (
        "CASE WHEN size(_prov_cands) = 0 THEN "
        f'[{{feed: "{_MITRE_SOURCE_ID}", refs: [], events: [], kind: "F", level: {node_var}.tlp}}] '
        "ELSE _prov_cands END"
    )


def _attack_technique_inner(label: str) -> str:
    """The inner statement of step 5 (``ThreatActor``) or 6 (``Malware``): the node's ``uses_techniques``, a revoked id
    translated to its successor (``$revoked``), one ATT&CK F assertion per ``mitre_attck`` edge
    (``_mitre_candidates``), the open-view rule in mode ``explicit`` for ``mitre_explicit`` 0.95, the cited id and
    ``created_at``, and ``tlp`` from the stored lists. One link may be reached from two ids (a revoked id and its
    successor), so each row writes in its own subquery (``per_row``)."""
    kind = _TECHNIQUE_KINDS[label]
    var = "a" if label == "ThreatActor" else "m"
    cited = "CASE WHEN tid = _cited THEN [] ELSE [toString(_cited)] END"
    body = (
        f"MERGE ({var})-[r:{kind[0]}]->(t) "
        + _split_with(_mitre_candidates(var), "r", f"{var}, t, _cited, tid")
        + "SET "
        + _open_view_set("r", '"mitre_explicit"', "0.95", "explicit", cited=cited, times=("created_at",))
        + ", "
        + _split_prov_set("r")
        + ", "
        + _attribute_tlp_set("r")
        + f", r.updated_at = datetime(), r.edgeguard_managed = true, r.src_uuid = coalesce(r.src_uuid, {var}.uuid), "
        "r.trg_uuid = coalesce(r.trg_uuid, t.uuid) "
        "SET " + _link_tlp_set("r", kind, var, "t")
    )
    return (
        f"WITH ${var} AS {var} "
        + _prov_with(var, _MITRE_FEEDS)
        + f"UNWIND {var}.uses_techniques AS _cited WITH {var}, _cited, coalesce($revoked[toString(_cited)], _cited) "
        "AS tid, "
        + _PROV_VARS
        + " MATCH (t:Technique {mitre_id: tid}) "
        + _per_row(f"{var}, t, _cited, tid, _prov_cands", body)
    )


def _stated_pairs(
    label: str, node: str = "n", report: str = "rp", end_link: str = "rt", start_link: str = "_rs"
) -> str:
    """``<pattern> WHERE <predicates>`` of the ``alienvault_otx`` reports that state a technique link from *node*
    (``link_tlp.stated_pair_match``), the end pinned to ``(:Technique)``."""
    return (
        link_tlp.stated_pair_match(
            _TECHNIQUE_KINDS[label],
            node,
            "t",
            report=report,
            start_link=start_link,
            end_link=end_link,
            ref_prefix=_OTX_PREFIX,
        )
        + " AND t:Technique"
    )


def _has_feed_part(rel_var: str, feed: str) -> str:
    """Cypher: whether the link carries an assertion of *feed*: the feed in ``sources``, a ref of it in
    ``source_refs`` or a ``restricted_refs`` entry whose key is a ref of it or the feed itself."""
    r = rel_var
    return (
        f'("{feed}" IN {_as_list(r + ".sources")} '
        f'OR any(_hp_x IN {_as_list(r + ".source_refs")} WHERE _hp_x STARTS WITH "{feed}:") '
        f'OR any(_hp_e IN {_as_list(r + ".restricted_refs")} WHERE {_ref_feed(_entry_key("_hp_e"))} = "{feed}"))'
    )


def _otx_events(node_var: str, label: str) -> str:
    """Cypher list of strings: ``otx_ev(n)``, the events of n's OTX part as any writer gave it: those on n's
    ``alienvault_otx`` ``SOURCED_FROM`` edges (the build before 2026-11-30, the sync's OTX rows) and the events of every
    EdgeGuard report link to n's reports (the report records' event)."""
    rep = link_tlp.STATING_JOIN[_TECHNIQUE_KINDS[label]][0]
    n = node_var
    return (
        "[_oe IN reduce(_oa = [], _ox IN "
        f'[({n})-[_osf:SOURCED_FROM]->(_osrc:Source) WHERE _osrc.source_id IN ["{_OTX_FEED}"] '
        f"| {_as_list('_osf.misp_event_ids')}] | _oa + _ox) + reduce(_oa = [], _ox IN "
        f"[({n})<-[_orl:{rep}]-(_orp:ThreatReport) WHERE _orl.edgeguard_managed = true "
        f"| {_as_list('_orp.misp_event_ids')}] | _oa + _ox) WHERE _oe IS NOT NULL | toString(_oe)]"
    )


def _cited_report_events(rel_var: str) -> str:
    """Cypher list of strings: the events of the OTX reports the link cites now (its ``alienvault_otx:`` refs and the
    keys of its ``alienvault_otx:`` restricted entries), so a report that no longer names the node takes its event
    off the link too (``otx_ev`` reads the reports that still name the node)."""
    r = rel_var
    cited = (
        f'[_cx IN {_as_list(r + ".source_refs")} WHERE _cx STARTS WITH "{_OTX_PREFIX}"] + '
        f'[_ce IN {_as_list(r + ".restricted_refs")} WHERE {_entry_key("_ce")} STARTS WITH "{_OTX_PREFIX}" '
        f"| {_entry_key('_ce')}]"
    )
    return (
        f"COLLECT {{ MATCH (_cr:ThreatReport) WHERE _cr.record_ref IN {cited} "
        f"UNWIND {_as_list('_cr.misp_event_ids')} AS _cv WITH _cv WHERE _cv IS NOT NULL RETURN toString(_cv) }}"
    )


def _reported_technique_outer(label: str) -> str:
    """The outer statement of step 5b or 6b: the nodes an EdgeGuard report link of an ``alienvault_otx`` report
    names."""
    rep = link_tlp.STATING_JOIN[_TECHNIQUE_KINDS[label]][0]
    return (
        f"MATCH (n:{label}) WHERE EXISTS {{ MATCH (n)<-[_or:{rep}]-(_orp:ThreatReport) "
        f'WHERE _or.edgeguard_managed = true AND toString(_orp.record_ref) STARTS WITH "{_OTX_PREFIX}" }} RETURN n'
    )


def _only_otx(var: str) -> str:
    """Cypher: whether the new lists (``split_with``'s) hold OTX assertions only: no other source, ref or restricted
    entry, and no curated claim."""
    return (
        f"((_n_claims IS NULL OR size(_n_claims) = 0) "
        f'AND all({var}_s IN _n_sources WHERE {var}_s = "{_OTX_FEED}") '
        f'AND all({var}_x IN _n_refs WHERE {var}_x STARTS WITH "{_OTX_PREFIX}") '
        f'AND all({var}_e IN _n_entries WHERE {_entry_key(var + "_e")} STARTS WITH "{_OTX_PREFIX}"))'
    )


def _reported_cited_set(rel_var: str = "r") -> str:
    """``SET`` item: ``cited_ids`` of steps 5b and 6b (build spec L2-6), under the open-view rule. On a link with only
    OTX assertions: the union of the stating report links' ``cited_ids`` of the open reports, of every stating report
    when no open one states it; null when empty. On a link with other assertions: the stored ids plus the open reports'
    (never removed: ATT&CK's, the curated rows' and the reports' cannot be told apart); the first open assertion on a
    link that had none replaces them. The technique's own id is never one of them (``r.cited_ids`` names the revoked
    ids the sources cited): a report that states a revoked id and its successor carries both in its report link's
    ``cited_ids``."""
    r = rel_var

    def union(stated: str) -> str:
        return f"reduce(_ca = [], _cs IN {stated} | _ca + [_cx IN _cs.cited WHERE _cx <> t.mitre_id])"

    def nullable(values: str) -> str:
        return f"CASE WHEN size({values}) = 0 THEN null ELSE {_sorted_set(values)} END"

    open_cited = union("_open_stated")
    only_otx_cited = f"CASE WHEN size(_open_stated) > 0 THEN {open_cited} ELSE {union('_stated')} END"
    return (
        f"{r}.cited_ids = CASE WHEN _only_otx THEN {nullable(only_otx_cited)} "
        f"WHEN _write_open AND NOT _was_open THEN {nullable(open_cited)} "
        f"WHEN size({open_cited}) > 0 THEN {_sorted_set(f'{_as_list(r + ".cited_ids")} + {open_cited}')} "
        f"ELSE {r}.cited_ids END"
    )


def _reported_technique_inner(label: str) -> str:
    """The inner statement of step 5b (``ThreatActor``) or 6b (``Malware``), one node ``$n`` per row: per technique the
    node's reports state (``_stated_pairs``), the link's OTX part becomes those reports (``split_with`` with
    ``replace_feeds`` and ``drop_events``, see the note above ``_TECHNIQUE_KINDS``); ``otx_pulse`` 0.6 and
    ``created_at`` under the open-view rule (mode ``create``); ``cited_ids`` by ``_reported_cited_set``; ``tlp`` from
    the stored lists (``link_tlp_set``, with the report join). The open lists are always lists, ``[]`` when nothing open
    is left. A pair a partner's link of the kind joins (``_partner_link``) gets no row: its link is the partner's."""
    kind = _TECHNIQUE_KINDS[label]
    stated_r = (
        f'[_c IN _stated | {{feed: "{_OTX_FEED}", refs: [_c.ref], events: _c.events, kind: "R", level: "white"}}]'
    )
    candidates = (
        f"{stated_r} + CASE WHEN {_has_feed_part('r', _MITRE_SOURCE_ID)} THEN {_mitre_candidates('n')} ELSE [] END"
    )
    carry = "n, t, _stated, _otx_ev"
    open_levels = "[" + ", ".join(f'"{lvl}"' for lvl in sorted(link_tlp.PUBLIC_TLP)) + "]"
    body = (
        f"MERGE (n)-[r:{kind[0]}]->(t) "
        f"WITH n, t, _stated, _prov_cands, r, _otx_node_ev + {_cited_report_events('r')} AS _otx_ev "
        + _split_with(
            candidates,
            "r",
            carry,
            replace_feeds=[_OTX_FEED],
            drop_events="_otx_ev",
            restricted_events_follow_entries=True,
        )
        + f"WITH {carry}, r, {', '.join(_SPLIT_VARS)}, {_only_otx('_oo')} AS _only_otx, "
        f"[_c IN _stated WHERE {_ref_level('_c.ref')} IN {open_levels}] AS _open_stated "
        "SET "
        + _open_view_set("r", '"otx_pulse"', "0.6", "create", times=("created_at",))
        + ", "
        + _split_prov_set("r")
        + ", "
        + _attribute_tlp_set("r")
        + ", "
        + _reported_cited_set("r")
        + ", r.updated_at = datetime(), r.edgeguard_managed = true, r.src_uuid = coalesce(r.src_uuid, n.uuid), "
        "r.trg_uuid = coalesce(r.trg_uuid, t.uuid) "
        "SET " + _link_tlp_set("r", kind, "n", "t")
    )
    return (
        "WITH $n AS n "
        + _prov_with("n", _MITRE_FEEDS)
        + f"WITH n, _prov_cands, {_otx_events('n', label)} AS _otx_node_ev "
        + f"MATCH {_stated_pairs(label)} "
        "WITH n, t, _prov_cands, _otx_node_ev, collect(DISTINCT {ref: rp.record_ref, "
        f"events: {_as_list('rp.misp_event_ids')}, cited: {_as_list('rt.cited_ids')}}}) AS _stated "
        f"WHERE NOT {_partner_link(label)} " + _per_row("n, t, _stated, _otx_node_ev, _prov_cands", body)
    )


def _partner_link(label: str, node: str = "n", technique: str = "t") -> str:
    """Cypher predicate: a partner's link of the kind (no ``edgeguard_managed``) joins (*node*, *technique*). Such a
    pair is left to the partner, as a report link's pair is (``report_links``): steps 5b and 6b never match, change or
    delete that link, and the pair gets no EdgeGuard link (check 19a counts it as ``pairs_with_partner_link``)."""
    kind = _TECHNIQUE_KINDS[label]
    return (
        f"EXISTS {{ MATCH ({node})-[_pl:{kind[0]}]->({technique}) "
        "WHERE coalesce(_pl.edgeguard_managed, false) <> true }"
    )


def _reported_technique_skip(label: str) -> str:
    """The ``[SKIP]`` count of step 5b or 6b (informational): the technique ids the node's ``alienvault_otx`` reports
    name that resolve to no ``Technique`` (each report's ``unresolved_techniques``)."""
    rep = link_tlp.STATING_JOIN[_TECHNIQUE_KINDS[label]][0]
    return (
        f"MATCH (:{label})<-[_sr:{rep}]-(rp:ThreatReport) "
        f'WHERE _sr.edgeguard_managed = true AND rp.record_ref STARTS WITH "{_OTX_PREFIX}" '
        "WITH DISTINCT rp RETURN sum(coalesce(rp.unresolved_techniques, 0)) AS c"
    )


def _reported_technique_summary(label: str) -> str:
    """The counts of the ``[OTX-TECHNIQUE-LINKS]`` line of step 5b or 6b: the stated pairs, the reports that state at
    least one, and the links of the type from the label that carry an OTX restricted entry. Counts only."""
    kind = _TECHNIQUE_KINDS[label]
    return (
        f"CALL () {{ MATCH {_stated_pairs(label, node=f'n:{label}')} WITH DISTINCT n, t RETURN count(*) AS pairs }} "
        f"CALL () {{ MATCH {_stated_pairs(label, node=f'n:{label}')} RETURN count(DISTINCT rp) AS reports }} "
        f"CALL () {{ MATCH (:{label})-[r:{kind[0]}]->(:Technique) WHERE r.edgeguard_managed = true "
        f'AND any(_e IN {_as_list("r.restricted_refs")} WHERE {_entry_key("_e")} STARTS WITH "{_OTX_PREFIX}") '
        "RETURN count(r) AS restricted } "
        "RETURN pairs, reports, restricted"
    )


def _log_reported_techniques(client, stats: dict, label: str, params: Dict[str, Any]) -> None:
    """The ``[OTX-TECHNIQUE-LINKS]`` line of step 5b or 6b (build spec L2-10): counts only. A failed count is logged at
    WARNING; the step's verdict does not depend on it."""
    prefix = _TECHNIQUE_STAT_PREFIX[label]
    rel_type = _TECHNIQUE_KINDS[label][0]
    try:
        rows = client.run(_reported_technique_summary(label), params)
        if not rows:
            raise RuntimeError("no row")
        row = rows[0]
    except Exception as e:  # noqa: BLE001 - a log line only
        logger.warning("[OTX-TECHNIQUE-LINKS] %s: counts not readable (%s)", rel_type, type(e).__name__)
        return
    created = getattr(stats, "created", {}).get(f"{prefix}_reported")
    logger.info(
        "[OTX-TECHNIQUE-LINKS] %s: %d pairs from %d reports; %s created; %d with restricted refs; %d removed; "
        "%d stripped; %d nodes held",
        rel_type,
        int(row.get("pairs") or 0),
        int(row.get("reports") or 0),
        "-" if created is None else created,
        int(row.get("restricted") or 0),
        int(stats.get(f"{prefix}_otx_removed", 0) or 0),
        int(stats.get(f"{prefix}_otx_stripped", 0) or 0),
        int(stats.get(f"{prefix}_removal_held_nodes", 0) or 0),
    )


# --------------------------------------------------------------------------- the removal (build spec L2-5)
# A link of the kind with an OTX part (``link_tlp.otx_part``) that no OTX report states any more loses that part, on a
# covered node only. B1 deletes a link with only OTX report assertions, the ``otx_pulse`` label, no curated claim and
# no OTX assertion without a ref (``attribute_tlp`` null, no ``<level>|alienvault_otx`` entry). B2 strips the OTX part
# of every other candidate. Two kinds of candidate are left alone and counted: one with only OTX provenance and another
# label (build spec L2-5), and one whose strip would change nothing (``_strip_changes``: no OTX ref or OTX restricted
# entry is left, and L1's rule keeps ``alienvault_otx`` in ``sources`` for an open OTX row without a ref). The starts
# are pinned to ``(:ThreatActor)`` and ``(:Malware)``: the sync's ``Campaign`` and ``Tool`` links of the same types are
# never touched.
_REMOVAL_LABELS: Dict[str, Tuple[str, str]] = {
    label: (
        f"{label} → Technique (reported): removed, no report states it",
        f"{label} → Technique (reported): OTX part stripped, no report states it",
    )
    for label in ("ThreatActor", "Malware")
}
# The labels a stripped link takes when it carried ``otx_pulse``, and their confidence: an ATT&CK assertion gives what
# steps 5 and 6 write, a curated claim its package's label, any other feed (a tag row) ``misp_attribute_tag``.
_CURATED_LABELS: Dict[str, str] = {source: curated_label_for(source) for source in link_tlp.CURATED_SOURCES}
_CURATED_LIST = "[" + ", ".join(f'"{source}"' for source in link_tlp.CURATED_SOURCES) + "]"
_RELABEL_CONFIDENCE: Dict[str, float] = {"mitre_explicit": 0.95, "misp_attribute_tag": 0.3}
_CURATED_CONFIDENCE = 0.85


def _stored_otx_only(rel_var: str) -> str:
    """Cypher predicate on the stored lists: the link holds OTX assertions only (no source, ref or restricted entry of
    another feed) and no curated claim."""
    r = rel_var
    return (
        f"({r}.claim_tlps IS NULL "
        f'AND all(_so_s IN {_as_list(r + ".sources")} WHERE _so_s = "{_OTX_FEED}") '
        f'AND all(_so_x IN {_as_list(r + ".source_refs")} WHERE toString(_so_x) STARTS WITH "{_OTX_PREFIX}") '
        f'AND all(_so_e IN {_as_list(r + ".restricted_refs")} WHERE {_ref_feed(_entry_key("_so_e"))} = "{_OTX_FEED}"))'
    )


def _otx_report_entries_only(rel_var: str) -> str:
    """Cypher predicate: every restricted entry of the link is keyed by an OTX report ref (``alienvault_otx:``); an
    entry keyed by the feed alone is an OTX row without a ref, a record the build cannot recompute."""
    r = rel_var
    return f'all(_sr_e IN {_as_list(r + ".restricted_refs")} WHERE {_entry_key("_sr_e")} STARTS WITH "{_OTX_PREFIX}")'


def _removal_b1(rel_var: str) -> str:
    """Cypher predicate: B1, a candidate that is deleted (build spec L2-5 and O-20): only OTX report assertions, the
    ``otx_pulse`` label, no curated claim and no OTX assertion without a ref (``attribute_tlp``, a bare entry)."""
    r = rel_var
    return (
        f"{_stored_otx_only(r)} AND {_otx_report_entries_only(r)} "
        f'AND coalesce({r}.match_type, "") = "otx_pulse" AND {r}.claim_tlps IS NULL AND {r}.attribute_tlp IS NULL'
    )


def _strip_changes(rel_var: str) -> str:
    """Cypher predicate: the strip would remove something of the link's OTX part: an OTX ref, an OTX restricted entry
    (``alienvault_otx:`` keys), or ``alienvault_otx`` in ``sources`` that L1's bare-feed rule would not keep (it keeps
    the feed for an open OTX row without a ref, ``attribute_tlp``, when every other source is a curated one;
    ``relationship_provenance._bare_report_feeds_kept``)."""
    r = rel_var
    sources = _as_list(r + ".sources")
    bare_kept = (
        f"({r}.attribute_tlp IS NOT NULL "
        f'AND all(_sc_s IN {sources} WHERE _sc_s = "{_OTX_FEED}" OR _sc_s IN {_CURATED_LIST}))'
    )
    return (
        f'(any(_sc_x IN {_as_list(r + ".source_refs")} WHERE toString(_sc_x) STARTS WITH "{_OTX_PREFIX}") '
        f'OR any(_sc_e IN {_as_list(r + ".restricted_refs")} WHERE {_entry_key("_sc_e")} STARTS WITH "{_OTX_PREFIX}") '
        f'OR ("{_OTX_FEED}" IN {sources} AND NOT {bare_kept}))'
    )


def _removal_left(rel_var: str) -> str:
    """Cypher predicate: a candidate B1 does not delete that is left alone (counted): one with only OTX provenance and
    another label than ``otx_pulse`` (build spec L2-5), or one whose strip would change nothing (``_strip_changes``;
    it would be stripped again at every build)."""
    r = rel_var
    return (
        f"NOT ({_removal_b1(r)}) AND (NOT {_strip_changes(r)} "
        f'OR ({_stored_otx_only(r)} AND coalesce({r}.match_type, "") <> "otx_pulse"))'
    )


def _removal_b2(rel_var: str) -> str:
    """Cypher predicate: B2, every other candidate (its OTX part is stripped)."""
    return f"NOT ({_removal_b1(rel_var)}) AND NOT ({_removal_left(rel_var)})"


def _stated_techniques(label: str, node: str = "n") -> str:
    """Cypher list: the element ids of the techniques the ``alienvault_otx`` reports state for *node*, read once per
    node (one expansion from the node over its report links: on the iMac graph at most 1,102 rows for one node). A
    link whose technique is not in it is stated by no report. A per-link ``EXISTS`` read the same reports once per link
    (and could be planned from the reports' index, 396 s for step 6b's count on the iMac graph)."""
    kind = _TECHNIQUE_KINDS[label]
    pattern = link_tlp.stated_pair_match(
        kind, node, "_ur_t:Technique", report="_ur_rp", start_link="_ur_rs", end_link="_ur_rt", ref_prefix=_OTX_PREFIX
    )
    return f"apoc.coll.toSet([{pattern} | elementId(_ur_t)])"


def _candidate_links(label: str) -> str:
    """Cypher: ``MATCH`` and ``WITH`` clauses binding, per node of *label*, ``_links`` (its EdgeGuard links of the kind
    with an OTX part, ``link_tlp.otx_part``, as ``[link, technique]``) and ``_sts`` (``_stated_techniques``)."""
    kind = _TECHNIQUE_KINDS[label]
    return (
        f"MATCH (n:{label})-[r:{kind[0]}]->(t:Technique) WHERE r.edgeguard_managed = true "
        f"AND {link_tlp.otx_part('r')} "
        f"WITH n, collect([r, t]) AS _links WITH n, _links, {_stated_techniques(label)} AS _sts "
    )


def _removal_count(label: str) -> str:
    """The count of the removal of step 5b or 6b: the kind's links with an OTX part (``otx_links``), and of the
    candidates on covered nodes those B1 deletes (``b1``), B2 strips (``b2``) and the removal leaves alone
    (``left_alone``); the held nodes (uncovered nodes with a candidate, ``held_nodes``), their candidates
    (``held_links``) and up to 5 of their uuids. Counts and uuids only."""
    return (
        _candidate_links(label)
        + "WITH n, size(_links) AS _n_links, [_l IN _links WHERE NOT elementId(_l[1]) IN _sts | _l[0]] AS _cands "
        f"WITH n, _n_links, _cands, CASE WHEN size(_cands) = 0 THEN true ELSE {link_tlp.otx_node_covered('n')} END "
        "AS _covered "
        "RETURN sum(_n_links) AS otx_links, "
        f"sum(CASE WHEN _covered THEN size([_c IN _cands WHERE {_removal_b1('_c')}]) ELSE 0 END) AS b1, "
        f"sum(CASE WHEN _covered THEN size([_c IN _cands WHERE {_removal_b2('_c')}]) ELSE 0 END) AS b2, "
        f"sum(CASE WHEN _covered THEN size([_c IN _cands WHERE {_removal_left('_c')}]) ELSE 0 END) AS left_alone, "
        "sum(CASE WHEN _covered THEN 0 ELSE 1 END) AS held_nodes, "
        "sum(CASE WHEN _covered THEN 0 ELSE size(_cands) END) AS held_links, "
        "collect(CASE WHEN NOT _covered THEN n.uuid END)[..5] AS held_examples"
    )


_REMOVAL_COUNT_KEYS: Tuple[str, ...] = ("otx_links", "b1", "b2", "left_alone", "held_nodes", "held_links")


def _removal_outer(label: str, part: str) -> str:
    """The outer statement of B1 (*part* ``"b1"``) or B2 (``"b2"``) of step 5b or 6b: the candidates of that part on
    covered nodes, one link per row."""
    which = _removal_b1("r") if part == "b1" else _removal_b2("r")
    return (
        _candidate_links(label) + "UNWIND _links AS _l WITH n, _sts, _l[0] AS r, _l[1] AS t "
        f"WHERE NOT elementId(t) IN _sts AND {which} "
        f"WITH n, collect(r) AS _rl WHERE {link_tlp.otx_node_covered('n')} UNWIND _rl AS r RETURN r"
    )


_REMOVAL_DELETE_INNER = "WITH $r AS r DELETE r"


# The labels the sync gives a curated claim (``curated_label_for(<package source>)``, one per curated source), and the
# read of the label of each curated package's MISP event: the links of the two kinds that curated claims alone assert
# (every source, ref and restricted entry a curated one) carry the label the sync gave the claims of their event. The
# link keeps each claim's own source, not its package's: a ``misp_galaxy`` claim names ``misp_galaxy`` whatever package
# it came in, and only its package's event tells which label the sync gave it. Events, labels and counts only.
_PACKAGE_LABELS: Tuple[str, ...] = tuple(sorted(set(_CURATED_LABELS.values())))


def _package_labels_query() -> str:
    """The read of ``_PACKAGE_LABELS``' events (one statement over both kinds): per event and label, the links."""
    labels = "[" + ", ".join(f'"{lbl}"' for lbl in _PACKAGE_LABELS) + "]"
    parts = []
    for label, kind in sorted(_TECHNIQUE_KINDS.items()):
        parts.append(
            f"MATCH (:{label})-[r:{kind[0]}]->(:Technique) WHERE r.edgeguard_managed = true "
            f"AND r.match_type IN {labels} "
            f"AND all(_pl_s IN {_as_list('r.sources')} WHERE _pl_s IN {_CURATED_LIST}) "
            f"AND all(_pl_x IN {_as_list('r.source_refs')} WHERE {_ref_feed('toString(_pl_x)')} IN {_CURATED_LIST}) "
            f"AND all(_pl_e IN {_as_list('r.restricted_refs')} WHERE {_ref_feed(_entry_key('_pl_e'))} IN {_CURATED_LIST}) "
            f"UNWIND {_as_list('r.misp_event_ids')} + {_as_list('r.restricted_event_ids')} AS _pl_v "
            "WITH toString(_pl_v) AS event, r.match_type AS label WHERE event IS NOT NULL "
            "RETURN event, label"
        )
    return "CALL () { " + " UNION ALL ".join(parts) + " } RETURN event, label, count(*) AS links"


def _package_labels(client, rel_type: str, params: Dict[str, Any]) -> Dict[str, str]:
    """The curated label of each package event (``_package_labels_query``): per event the label of the most links (a
    tie: the first in sorted order). A failed read gives none: a stripped link's curated claim then takes the label of
    its own source (logged at WARNING)."""
    try:
        rows = client.run(_package_labels_query(), params) or []
    except Exception as e:  # noqa: BLE001 - the labels only; the strip still runs
        logger.warning(
            "[OTX-TECHNIQUE-LINKS] %s: package labels not readable (%s): a curated claim the strip leaves takes its "
            "own source's label",
            rel_type,
            type(e).__name__,
        )
        return {}
    best: Dict[str, Tuple[int, str]] = {}
    for row in rows:
        event, label, links = row.get("event"), row.get("label"), row.get("links")
        if not isinstance(event, str) or label not in _PACKAGE_LABELS or not isinstance(links, int):
            continue
        current = best.get(event)
        if current is None or links > current[0] or (links == current[0] and str(label) < current[1]):
            best[event] = (links, str(label))
    return {event: label for event, (_n, label) in sorted(best.items())}


def _relabel_label(evidence: str, package_label: str = "null") -> str:
    """Cypher: the label a stripped link takes from the feeds that remain (*evidence*): ``mitre_explicit`` for an
    ATT&CK assertion (what steps 5 and 6 write); for a curated claim the label of its package (*package_label*, the
    label the sync gave its package's event, ``_package_labels``), else the label of the claim's own source (the first
    curated source in sorted order); ``misp_attribute_tag`` for any other feed; null when only OTX remains."""
    curated = f"head(apoc.coll.sort([_rl_x IN {evidence} WHERE _rl_x IN {_CURATED_LIST}]))"
    whens = " ".join(f'WHEN "{source}" THEN "{label}"' for source, label in sorted(_CURATED_LABELS.items()))
    return (
        f'CASE WHEN "{_MITRE_SOURCE_ID}" IN {evidence} THEN "mitre_explicit" '
        f"WHEN {curated} IS NOT NULL THEN coalesce({package_label}, "
        f'CASE {curated} {whens} ELSE "{CURATED_OTHER_LABEL}" END) '
        f'WHEN any(_rl_y IN {evidence} WHERE _rl_y <> "{_OTX_FEED}") THEN "misp_attribute_tag" ELSE null END'
    )


def _strip_inner(label: str) -> str:
    """The inner statement of B2 of step 5b or 6b, one link ``$r`` per row: the OTX part goes as in the upsert with no
    stating report (``split_with`` with ``replace_feeds`` and ``drop_events``, the ATT&CK part recomputed on a link
    that has one), ``attribute_tlp`` and ``tlp`` follow; an ``otx_pulse`` label is replaced from the open feeds that
    remain, else from the feeds of the restricted entries and claims (``_relabel_label``; a curated claim takes the
    label of its package's event, ``$package_labels``). ``cited_ids`` and the times stay (build spec L2-6: a mixed
    link's cited ids are never removed)."""
    kind = _TECHNIQUE_KINDS[label]
    candidates = f"CASE WHEN {_has_feed_part('r', _MITRE_SOURCE_ID)} THEN {_mitre_candidates('n')} ELSE [] END"
    carry = "n, t, _otx_ev"
    split = ", ".join(_SPLIT_VARS)
    evidence = (
        "CASE WHEN size(_n_sources) > 0 THEN _n_sources ELSE "
        f"[_rl_e IN _n_entries | {_ref_feed(_entry_key('_rl_e'))}] + "
        f"[_rl_c IN coalesce(_n_claims, []) | {_ref_feed(_entry_key('_rl_c'))}] END"
    )
    # The label of the package whose event the link holds ($package_labels, read before B2).
    package = (
        "head(apoc.coll.sort([_rl_v IN [_rl_w IN _n_events + coalesce(_n_revents, []) | toString(_rl_w)] "
        "WHERE $package_labels[_rl_v] IS NOT NULL | $package_labels[_rl_v]]))"
    )
    relabel = '(_old_match_type = "otx_pulse" AND _rl_label IS NOT NULL)'
    confidence = (
        "CASE _rl_label "
        + " ".join(f'WHEN "{lbl}" THEN {conf}' for lbl, conf in sorted(_RELABEL_CONFIDENCE.items()))
        + f" ELSE {_CURATED_CONFIDENCE} END"
    )
    return (
        "WITH $r AS r WITH r, startNode(r) AS n, endNode(r) AS t "
        + _prov_with("n", _MITRE_FEEDS, carry="r, t")
        + f"WITH n, r, t, _prov_cands, {_otx_events('n', label)} + {_cited_report_events('r')} AS _otx_ev "
        + _split_with(
            candidates,
            "r",
            carry,
            replace_feeds=[_OTX_FEED],
            drop_events="_otx_ev",
            restricted_events_follow_entries=True,
        )
        + f"WITH {carry}, r, {split}, {evidence} AS _rl_ev, {package} AS _rl_pkg "
        + f"WITH {carry}, r, {split}, {_relabel_label('_rl_ev', '_rl_pkg')} AS _rl_label "
        "SET "
        + _split_prov_set("r")
        + ", "
        + _attribute_tlp_set("r")
        + f", r.match_type = CASE WHEN {relabel} THEN _rl_label ELSE _old_match_type END, "
        f"r.confidence_score = CASE WHEN {relabel} THEN {confidence} ELSE _old_confidence END, "
        "r.updated_at = datetime() "
        "SET " + _link_tlp_set("r", kind, "n", "t")
    )


def _removal_count_row(client, label: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """The removal count of step 5b or 6b (``_removal_count``). Raises when it cannot be read: no row (``client.run``
    answers a terminal error with no rows) or a count that is not a whole number."""
    rows = client.run(_removal_count(label), params)
    if not rows:
        raise RuntimeError("no row")
    row = dict(rows[0])
    for key in _REMOVAL_COUNT_KEYS:
        value = row.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"no count {key}")
    return row


def _remove_unstated_technique_links(client, stats: dict, label: str, params: Dict[str, Any]) -> bool:
    """The removal of step 5b (``ThreatActor``) or 6b (``Malware``), after its upsert succeeded (build spec L2-5):
    count, then B1, then B2. Guard 1 is in the statements (covered nodes only). Guard 2: when B1 + B2 exceed
    ``EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE`` x the kind's links with an OTX part, neither runs, ERROR
    ``[OTX-TECHNIQUE-LINKS] <type>: <n> of <m> links lost every report statement (above <share>); removal skipped``,
    the metric ``edgeguard_otx_technique_link_removal_refused_total`` counts it and the step fails; a share of 0 turns
    the removal off (INFO, no failure). A count that cannot be read removes nothing and fails the step. Sets the stats
    ``<prefix>_otx_removed``, ``_otx_stripped``, ``_removal_held_nodes`` and ``_removal_refused``. Returns whether
    the removal succeeded (or was off)."""
    prefix = _TECHNIQUE_STAT_PREFIX[label]
    rel_type = _TECHNIQUE_KINDS[label][0]
    removed_key, stripped_key = f"{prefix}_otx_removed", f"{prefix}_otx_stripped"
    held_key, refused_key = f"{prefix}_removal_held_nodes", f"{prefix}_removal_refused"
    for key in (removed_key, stripped_key, held_key, refused_key):
        stats[key] = 0
    share = otx_technique_removal_max_share()
    try:
        row = _removal_count_row(client, label, params)
    except Exception as e:  # noqa: BLE001 - nothing is removed; the step fails
        logger.error(
            "[OTX-TECHNIQUE-LINKS] %s: removal not judged (%s): no link is removed", rel_type, type(e).__name__
        )
        return False
    b1, b2, otx_links = int(row["b1"]), int(row["b2"]), int(row["otx_links"])
    stats[held_key] = int(row["held_nodes"])
    if row["held_nodes"]:
        logger.warning(
            "[OTX-TECHNIQUE-LINKS] %s: %d node(s) held (a pulse on its OTX edge has no report node, its report's links "
            "are pending, or its report does not link the node): their %d link(s) without a stating report stay; "
            "e.g. %s",
            rel_type,
            int(row["held_nodes"]),
            int(row["held_links"]),
            ", ".join(str(x) for x in (row.get("held_examples") or [])[:5]) or "none listed",
        )
    if row["left_alone"]:
        logger.warning(
            "[OTX-TECHNIQUE-LINKS] %s: %d link(s) whose OTX part no report states are left alone (only OTX "
            "provenance and another label than otx_pulse, or an OTX part that is an OTX row without a ref)",
            rel_type,
            int(row["left_alone"]),
        )
    lost = b1 + b2
    if share <= 0:
        if lost:
            logger.info(
                "[OTX-TECHNIQUE-LINKS] %s: removal is off (EDGEGUARD_OTX_TECHNIQUE_REMOVAL_MAX_SHARE=0); %d link(s) "
                "without a stating report stay",
                rel_type,
                lost,
            )
        return True
    if lost > share * otx_links:
        logger.error(
            "[OTX-TECHNIQUE-LINKS] %s: %d of %d links lost every report statement (above %s); removal skipped",
            rel_type,
            lost,
            otx_links,
            f"{share:g}",
        )
        stats[refused_key] = 1
        if _METRICS_AVAILABLE:
            try:
                from metrics_server import record_otx_technique_link_removal_refused

                record_otx_technique_link_removal_refused(rel_type)
            except Exception:
                logger.debug("OTX technique removal counter failed", exc_info=True)
        return False
    deleted_label, stripped_label = _REMOVAL_LABELS[label]
    if b1 and not _safe_run_batched(
        client, deleted_label, _removal_outer(label, "b1"), _REMOVAL_DELETE_INNER, stats, removed_key, params=params
    ):
        return False
    if b2 and not _safe_run_batched(
        client,
        stripped_label,
        _removal_outer(label, "b2"),
        _strip_inner(label),
        stats,
        stripped_key,
        batch_size=REPORTED_TECHNIQUE_BATCH_SIZE,
        params={**params, "package_labels": _package_labels(client, rel_type, params)},
    ):
        return False
    return True


def _reported_technique_step(
    client, stats: dict, label: str, outer: str, inner: str, skip: str, params: Dict[str, Any]
) -> bool:
    """Step 5b (``ThreatActor``) or 6b (``Malware``), in the order of build spec L2-5: the upsert, then the removal
    (count, B1, B2) only when the upsert succeeded (a pair in a failed batch may still be stated), then the
    ``[OTX-TECHNIQUE-LINKS]`` line. Returns whether the step succeeded; a refused or failed removal fails it."""
    rel_type = _TECHNIQUE_KINDS[label][0]
    prefix = _TECHNIQUE_STAT_PREFIX[label]
    ok = _safe_run_batched(
        client,
        f"{label} → Technique (reported)",
        outer,
        inner,
        stats,
        f"{prefix}_reported",
        batch_size=REPORTED_TECHNIQUE_BATCH_SIZE,
        skip_query=skip,
        params=params,
    )
    if ok:
        ok = _remove_unstated_technique_links(client, stats, label, params)
    else:
        logger.warning("[OTX-TECHNIQUE-LINKS] %s: the upsert failed; no link is removed in this run", rel_type)
    _log_reported_techniques(client, stats, label, params)
    return ok


def _read_link_levels(client) -> Optional[link_tlp.LinkLevels]:
    """The levels map of the build (build spec L2-1), read once before step 1 with the client's strict read
    (``Neo4jClient.read_link_levels``); None when it cannot be read (logged at ERROR with the error type): the run then
    fails before any link step."""
    try:
        levels = client.read_link_levels()
    except Exception as e:  # noqa: BLE001 - the caller fails the run
        logger.error("[LINK-TLP] levels not readable (%s): no link step runs", type(e).__name__)
        return None
    logger.info(
        "[LINK-TLP] levels map: %d report ref(s) above white; %d ref(s) without a report node; "
        "feeds without report nodes: %s",
        len(levels.levels),
        sum(len(refs) for refs in levels.missing.values()),
        ", ".join(levels.feeds_without_nodes) or "none",
    )
    return levels


# --------------------------------------------------------------------------- the OTX node lists (build spec L4)
# Step 1c (2026-11-30, build spec L4-1): a Malware's or ThreatActor's ``pulse_ids`` and ``reported_techniques`` come
# from the report links, and the build is their only writer (the sync no longer writes them). ``pulse_ids`` are the
# sorted distinct ids of the open ``alienvault_otx`` reports with an EdgeGuard ``REPORTS_MALWARE`` or ``REPORTS_ACTOR``
# to the node; ``reported_techniques`` the sorted distinct ids those reports state (per EdgeGuard ``REPORTS_TECHNIQUE``
# its ``cited_ids``, else its technique's id; plus each report's ``technique_ids`` no such link reaches), tactic and
# invalid ids left out. At most 512 each, null when there is none. A report is open by the levels map, as every link
# step reads it (``link_tlp.otx_node_open_reports``): a report that is not open adds nothing, so a node never names a
# restricted pulse or the techniques it states. One statement per label, on every node it judges. The nodes the report
# layer does not cover (``link_tlp.otx_node_covered``, the guard of steps 5b and 6b: a pulse on the node's OTX edge
# without a written report that links it, a deleted record a technique link cites) are counted, and their lists follow
# the report links too (2026-11-30 review): a stored list could name a deleted (amber) or re-tagged pulse, and steps 5b
# and 6b of the same build can change the coverage. While the OTX feed has no report node
# (``link_tlp.OTX_NODE_LISTS_JUDGED``, build spec 0.1 and O-7: its refs keep their write level), the step writes no list:
# every node keeps the lists it has, and a WARNING counts them with up to 5 uuids (fix review, 2026-11-30). Only a node
# whose lists change is written, with ``last_updated`` (the cloud delta reads it). It runs before step 2d, whose
# ``_shared`` reads ``pulse_ids``. Counts and node uuids only in the log.
_NODE_LIST_LABELS: Tuple[str, ...] = link_tlp.OTX_NODE_LIST_LABELS
_NODE_LIST_STEP: Dict[str, str] = {
    label: f"{label} node lists (pulse_ids, reported_techniques from the report links)" for label in _NODE_LIST_LABELS
}
_NODE_LIST_COUNT_KEYS: Tuple[str, ...] = ("nodes", "held", "kept", "stale")
# The nodes of one batch of step 1c: a node reads each of its reports (one node has at most 1,102 report pairs on the
# iMac).
NODE_LIST_BATCH_SIZE = 500


def _node_list_values(carry: str) -> str:
    """Cypher ``WITH`` clauses on the node ``n`` (and *carry*): its recomputed lists ``_nl_pids`` and ``_nl_tids``,
    and ``_nl_same``, whether the stored lists equal them (``link_tlp.otx_node_list_values``, which check 19c reads
    too)."""
    return link_tlp.otx_node_list_values("n", carry)


def _node_list_count_query(label: str) -> str:
    """The counts of step 1c for *label*: the nodes it judges (``link_tlp.otx_node_list_candidate``), the ones the
    report layer does not cover (``held``), the ones whose lists it keeps because the OTX feed has no report node
    (``kept``) and the ones whose lists change (``stale``). It is check 19c's statement
    (``link_tlp.otx_node_lists_query``), so the check and the write judge the same nodes with the same lists. Reads
    ``$link_levels``."""
    return link_tlp.otx_node_lists_query(label)


def _node_list_outer(label: str) -> str:
    """The outer statement of step 1c: every node of *label* it judges, covered or not; none while the OTX feed has no
    report node (``link_tlp.OTX_NODE_LISTS_JUDGED``)."""
    return (
        f"MATCH (n:{label}) WHERE {link_tlp.OTX_NODE_LISTS_JUDGED} AND {link_tlp.otx_node_list_candidate('n')} RETURN n"
    )


def _node_list_inner() -> str:
    """The inner statement of step 1c, one node ``$n`` per row: the recomputed lists, written only when they change."""
    return (
        "WITH $n AS n " + _node_list_values("") + "WITH n, _nl_pids, _nl_tids WHERE NOT _nl_same "
        "SET n.pulse_ids = _nl_pids, n.reported_techniques = _nl_tids, n.last_updated = datetime()"
    )


def _node_list_counts(client, label: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """The counts of step 1c for *label* (``_node_list_count_query``); raises when a count is missing."""
    rows = client.run(_node_list_count_query(label), params)
    if not rows:
        raise RuntimeError("no row")
    row = rows[0]
    for key in _NODE_LIST_COUNT_KEYS:
        value = row.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"no count {key}")
    return row


def _otx_node_lists_step(client, params: Dict[str, Any]) -> str:
    """Step 1c (see the note above ``_NODE_LIST_LABELS``): ``"ok"``, or ``"failed"`` when a count could not be read
    (the lists of that label are not written) or a write failed. The link steps run whatever it returns; the run then
    fails."""
    logger.info(
        "[OTX-NODE-LISTS] 1c ThreatActor / Malware pulse_ids and reported_techniques (from the report links)..."
    )
    failed = False
    for label in _NODE_LIST_LABELS:
        try:
            row = _node_list_counts(client, label, params)
        except Exception as e:  # noqa: BLE001 - the stored lists stay; the run fails
            logger.error("[OTX-NODE-LISTS] %s: lists not judged (%s): the stored lists stay", label, type(e).__name__)
            failed = True
            continue
        held, kept, stale = int(row["held"]), int(row["kept"]), int(row["stale"])
        if kept:
            logger.warning(
                "[OTX-NODE-LISTS] %s: %d node(s) keep their lists: the OTX feed has no report node: %s",
                label,
                kept,
                ", ".join(str(u) for u in (row.get("kept_examples") or [])[:5]) or "-",
            )
        else:
            logger.info(
                "[OTX-NODE-LISTS] %s: %d node(s) judged; %d take new lists from the report links; %d held (written too)",
                label,
                int(row["nodes"]),
                stale,
                held,
            )
        if stale and not _safe_run_batched(
            client,
            _NODE_LIST_STEP[label],
            _node_list_outer(label),
            _node_list_inner(),
            {},
            f"{label.lower()}_node_lists",
            batch_size=NODE_LIST_BATCH_SIZE,
            params=params,
        ):
            failed = True
    return "failed" if failed else "ok"


try:
    from metrics_server import record_neo4j_relationships

    _METRICS_AVAILABLE = True
except ImportError:
    _METRICS_AVAILABLE = False

# PR #40 (Performance Auditor Tier S S10): the previous hardcoded
# ``_INTER_QUERY_PAUSE = 3`` × 12 sites burned 36 seconds of pure idle
# time per build_relationships run, scheduler-blocking with no Neo4j
# work happening. Now env-gated to 0 by default via ``query_pause()``;
# operators on memory-constrained Neo4j who genuinely need pacing can
# set ``EDGEGUARD_QUERY_PAUSE_SECONDS=1`` (or whatever) without a code
# change. See ``src/query_pause.py`` for the rationale.

# Pre-computed Sector node uuids for the known zones — used in the TARGETS
# (7a) and AFFECTS (7b) queries below to stamp ``sec.uuid`` on Sector nodes
# auto-CREATEd by those MERGEs. Bugbot caught (PR #33 round 4) that without
# this stamp ``sec.uuid`` was NULL and downstream ``r.trg_uuid = sec.uuid``
# inherited NULL. APOC's apoc.create.uuid is random (v4) — no use for our
# deterministic UUIDv5 — so we precompute in Python and embed as a Cypher
# CASE expression literal in the query string.
#
# IMPORTANT (PR #33 round 6, bugbot HIGH): the CASE expression uses DOUBLE
# quotes for both the WHEN labels and the THEN literals. The 7a/7b queries
# are run via ``_safe_run_batched`` which wraps the inner query in SINGLE
# quotes inside ``apoc.periodic.iterate('outer', 'inner', ...)``. Single
# quotes inside the CASE would terminate the inner string early and break
# the rendered Cypher. Cypher accepts both ' and " as string delimiters.
#
# PR #34 round 24 (bugbot MED): derive the zone set from ``VALID_ZONES`` in
# ``config.py`` — the single source of truth for what counts as a valid
# EdgeGuard zone. Previously the tuple was hardcoded here; adding a 5th
# zone to ``VALID_ZONES`` without updating this file would silently drop
# the new zone from both the CASE expression (Sector uuid stamping) and
# the IN filter (zone-membership check in 7a/7b), producing Sector nodes
# with NULL uuid. ``sorted(VALID_ZONES)`` fixes the iteration order so
# the generated Cypher is stable across Python runs (frozenset iteration
# order is implementation-defined).
_SECTOR_UUIDS: dict = {z: compute_node_uuid("Sector", {"name": z}) for z in sorted(VALID_ZONES)}
_SECTOR_UUID_CASE = (
    "CASE zone_name " + " ".join(f'WHEN "{name}" THEN "{u}"' for name, u in _SECTOR_UUIDS.items()) + " END"
)
# PR #33 round 12: derive the zone IN list from _SECTOR_UUIDS keys so adding
# a 5th zone only requires updating VALID_ZONES (single source of truth).
# Same double-quote convention as the CASE expression.
_SECTOR_IN_LIST = "[" + ", ".join(f'"{name}"' for name in _SECTOR_UUIDS) + "]"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class _SectorLinkStatements(NamedTuple):
    """The statements of one step that links nodes to the Sector nodes (7a-7d)."""

    outer: str
    inner: str
    skip: str
    params: Dict[str, Any]


# What a step's [SKIP] count means (``_safe_run_batched``): by default input rows whose target node is
# missing; for the sector steps 7a-7d (2026-10-16) node sectors that no feed gave, which are not linked.
_DEFAULT_SKIP_REASON = "input rows had no matching target node (likely missing prerequisite ingestion)"
_SECTOR_SKIP_REASON = "(node, sector) pairs: a sector of the node's zone that no feed's SOURCED_FROM zones give"
# Steps 5b and 6b (2026-11-30): the technique ids their stating reports name that resolve to no Technique node.
_REPORTED_SKIP_REASON = (
    "technique id(s) the OTX reports of these nodes name that resolve to no Technique node "
    "(the reports' unresolved_techniques; informational)"
)
_SKIP_REASONS: Dict[str, str] = {
    **{
        key: _SECTOR_SKIP_REASON
        for key in ("indicator_targets_sector", "vuln_affects_sector", "actor_targets_sector", "malware_targets_sector")
    },
    "employs_technique_reported": _REPORTED_SKIP_REASON,
    "malware_implements_technique_reported": _REPORTED_SKIP_REASON,
}


class _StepStats(dict):
    """What the steps of one run reported, for the summary line and the gauge.

    The dict holds, per step key, APOC's ``total``: the outer rows the step processed (the values of
    the gauge ``edgeguard_neo4j_relationships``). ``created`` holds, per step key, the relationships
    the step's statement created (APOC's ``updateStatistics.relationshipsCreated``); ``partial`` the
    step keys whose ``created`` count includes rolled-back batches (``[PARTIAL]``). A plain dict passed
    to ``_safe_run_batched`` (a test) records only the rows."""

    def __init__(self) -> None:
        super().__init__()
        self.created: Dict[str, int] = {}
        self.partial: Set[str] = set()


def _record_created(stats: dict, stat_key: str, created: Any, partial: bool) -> None:
    """Record a step's created-relationship count on a ``_StepStats`` (see there); a count APOC did not
    report (``None``, an older APOC) is left out."""
    if not isinstance(stats, _StepStats):
        return
    if isinstance(created, int) and not isinstance(created, bool):
        stats.created[stat_key] = created
    if partial:
        stats.partial.add(stat_key)


# Step 2d's removals and trims change existing links; their outer rows are not counted in ``outer_rows``.
# 2026-11-30 (build spec L2-5): so are the removals and strips of steps 5b and 6b, and their held and refused counts.
_NOT_LINK_STEPS = frozenset(
    {"attributed_to_several_actor_pulses_removed", "attributed_to_several_actor_pulses_trimmed"}
    | {
        f"{prefix}_{key}"
        for prefix in ("employs_technique", "malware_implements_technique")
        for key in ("otx_removed", "otx_stripped", "removal_held_nodes", "removal_refused")
    }
)


def _summary_counts(stats: dict) -> Tuple[int, int, str]:
    """``(relationships_created, outer_rows, per_query)`` of the ``[BUILD_RELATIONSHIPS SUMMARY]`` line.

    ``relationships_created`` adds up the relationships the steps' statements created; ``outer_rows``
    the outer rows of the link steps (the removals and trims of step 2d are not links and are left
    out, as before). ``per_query`` names each step as ``key=<outer rows>/<created>``, ``-`` for a
    created count APOC did not report, and ``[PARTIAL]`` after a step whose created count includes
    rolled-back batches."""
    created: Dict[str, int] = getattr(stats, "created", {})
    partial: Set[str] = getattr(stats, "partial", set())
    outer_rows = sum(v for k, v in stats.items() if k not in _NOT_LINK_STEPS)
    relationships_created = sum(created.values())
    per_query = ", ".join(
        f"{k}={v}/{created.get(k, '-')}{'[PARTIAL]' if k in partial else ''}" for k, v in sorted(stats.items())
    )
    return relationships_created, outer_rows, per_query


def _sector_link_statements(node_var: str, outer_match: str, rel_type: str) -> _SectorLinkStatements:
    """Steps 7a-7d (2026-10-16): link each node matched by ``outer_match`` (bound to ``node_var``) to the
    Sector of each of its zones by ``rel_type``.

    Per sector, only the feeds that gave it (``relationship_provenance.zone_prov_with``: the node's
    ``SOURCED_FROM`` edges whose ``zones`` contain it, plus the legacy cases) go into ``r.sources``,
    ``r.source_refs`` and ``r.misp_event_ids``, which accumulate (``prov_set``). Before 2026-10-16 every
    link took every feed of the node: 2,639 of the 6,506 AFFECTS links of the 2026-10-16 graph named a
    feed that never gave their sector. The label is the strongest statement label among the feeds that
    stated the sector, else ``zone_classification``; a stored stronger label and a label outside the
    table are kept, and the confidence is the table's value of the label kept (``sector_evidence``).
    The unconditional ``r.confidence_score = 0.5`` of before is gone: it reset a stated link to 0.5 on
    every run. ``global`` (the "no sector" marker) is never linked. A node sector no feed gave is not
    linked; ``skip`` counts those pairs. Double quotes only: the statements run inside
    ``apoc.periodic.iterate('outer', 'inner', ...)``.
    """
    n = node_var
    inner = (
        f"WITH ${n} AS {n} "
        + _zone_prov_with(n, _SECTOR_IN_LIST)
        + _sector_label_with(n)
        + "MERGE (sec:Sector {name: zone_name}) "
        # PR #37: ``edgeguard_managed`` on auto-created Sector nodes, or the STIX export (which reads
        # Sector nodes with ``s.edgeguard_managed = true`` only) drops the Sector SDO and the link.
        # 2026-10 shared-database contract: stamped on CREATE only; a Sector a partner created first
        # gets ``edgeguard_enriched`` on the MATCH path. The uuid is the deterministic UUIDv5 embedded
        # as a CASE literal (``_SECTOR_UUID_CASE``), so ``r.trg_uuid`` never inherits a NULL.
        f"  ON CREATE SET sec.uuid = {_SECTOR_UUID_CASE}, sec.edgeguard_managed = true, sec.first_imported_at = datetime() "
        "  ON MATCH SET sec.edgeguard_enriched = CASE WHEN sec.edgeguard_managed = true THEN sec.edgeguard_enriched ELSE true END "
        f"  SET sec.uuid = coalesce(sec.uuid, {_SECTOR_UUID_CASE}), "
        "      sec.last_updated = datetime() "
        f"MERGE ({n})-[r:{rel_type}]->(sec) "
        "ON CREATE SET r.created_at = datetime() "
        + _sector_label_set(f"{n}, sec, r, _feeds, _prov_refs, _prov_events")
        + ", r.updated_at = datetime(), r.edgeguard_managed = true, "
        + _prov_set()
        + f", r.src_uuid = coalesce(r.src_uuid, {n}.uuid), r.trg_uuid = coalesce(r.trg_uuid, sec.uuid)"
    )
    skip = f"{outer_match} " + _zone_prov_with(n, _SECTOR_IN_LIST, feeds_filter="= 0") + "RETURN count(*) AS c"
    return _SectorLinkStatements(
        outer=f"{outer_match} RETURN {n}", inner=inner, skip=skip, params=_sector_cypher_params(rel_type)
    )


_Q7A_STATEMENTS = _sector_link_statements("i", "MATCH (i:Indicator) WHERE size(coalesce(i.zone, [])) > 0", "TARGETS")
_Q7B_STATEMENTS = _sector_link_statements(
    "v", "MATCH (v) WHERE (v:Vulnerability OR v:CVE) AND size(coalesce(v.zone, [])) > 0", "AFFECTS"
)
# 7c / 7d (2026-10 sector-focus build): the sector was only a property of actors and malware, so
# "which actors target energy" had no path in the graph.
_Q7C_STATEMENTS = _sector_link_statements("a", "MATCH (a:ThreatActor) WHERE size(coalesce(a.zone, [])) > 0", "TARGETS")
_Q7D_STATEMENTS = _sector_link_statements("m", "MATCH (m:Malware) WHERE size(coalesce(m.zone, [])) > 0", "TARGETS")


def _assert_no_unsafe_empty_string_literal_in_outer_queries() -> None:
    """PR-N7 (2026-04-21 on-call from Bravo Vanko): module-load regression
    guard against the ``<> ''`` quote-escape bug.

    History: the ``_safe_run_batched`` helper wraps both outer_query and
    inner_query in SINGLE quotes for apoc.periodic.iterate:

        CALL apoc.periodic.iterate('<outer>', '<inner>', {...})

    If ``<outer>`` contains a Cypher single-quoted empty-string literal
    ``''`` (e.g. ``WHERE i.cve_id <> ''``), the literal's closing quote
    prematurely terminates the apoc wrapper's string → rendered Cypher
    becomes a syntax error (``Invalid input '' RETURN i'``) → the
    step fails silently in ``_safe_run_batched``'s try/except → zero
    edges created.

    Pre-fix 4 outer queries (steps 2, 3a, 3b, 9) had this pattern and
    were producing ZERO edges on every baseline run — discovered by
    Bravo Vanko's on-call investigation of a 2026-04-21 deadlocked
    pipeline. The fix replaces ``x <> ''`` with ``size(x) > 0`` (same
    semantics for strings, no quotes needed).

    This guard scans the module's own source at import time for
    ``<> ''`` inside a string literal and raises ``RuntimeError``.
    If a future maintainer re-introduces the pattern, the import
    fails loudly at CI startup instead of silently at production
    baseline time.

    The check uses AST walking so docstring comments that legitimately
    describe the old pattern (like this one, for breadcrumb purposes)
    don't false-match.
    """
    import ast
    import pathlib

    this_file = pathlib.Path(__file__).resolve()
    try:
        source = this_file.read_text()
        tree = ast.parse(source)
    except Exception:
        # Can't scan; log a soft warning and continue rather than hard-fail
        # (defensive — don't break the module on a filesystem edge case).
        logger.debug("PR-N7 regression guard: could not parse own source for <> '' scan")
        return

    findings: list = []
    for node in ast.walk(tree):
        # Only look inside string Constants that are assigned to a
        # variable whose name contains "outer" or "inner" (the two
        # args we wrap in apoc.periodic.iterate single quotes).
        if isinstance(node, ast.Assign):
            target_names = [
                t.id
                for t in node.targets
                if isinstance(t, ast.Name) and ("outer" in t.id.lower() or "inner" in t.id.lower())
            ]
            if not target_names:
                continue
            # Inspect the assigned value — handles both a direct string
            # Constant and the tuple-of-strings idiom used by some
            # multi-line inner-query assignments in this module.
            for const_node in ast.walk(node.value):
                if isinstance(const_node, ast.Constant) and isinstance(const_node.value, str):
                    if "<> ''" in const_node.value:
                        findings.append((target_names[0], node.lineno))

    if findings:
        raise RuntimeError(
            "PR-N7 regression guard triggered: outer/inner query variables "
            f"{findings!r} contain the dangerous `<> ''` pattern. This "
            "breaks apoc.periodic.iterate's single-quote wrapper and causes "
            "silent zero-edge failures. Replace with `size(x) > 0` (same "
            "semantics for strings, no quote conflict). See the "
            "_assert_no_unsafe_empty_string_literal_in_outer_queries "
            "docstring for the history."
        )


# Load-time check: if someone re-introduces the bug, module import fails
# in CI before the code ever ships. Cheap to run (one AST parse at import).
_assert_no_unsafe_empty_string_literal_in_outer_queries()


def _safe_run(client, label: str, query: str, stats: dict, stat_key: str) -> bool:
    """Run a single relationship query with fault tolerance.

    Returns True on success, False on failure (logged, not raised).
    """
    try:
        result = client.run(query)
        stats[stat_key] = result[0].get("count", 0) if result else 0
        logger.info(f"  [OK] {label}: {stats[stat_key]}")
        return True
    except Exception as e:
        logger.error(f"  [FAIL] {label}: {type(e).__name__}: {e}", exc_info=True)
        stats[stat_key] = 0
        return False


# Kept under the old name: callers and tests reference it here.
_apoc_iterate_failures = apoc_iterate_failures


def _safe_run_batched(
    client,
    label,
    outer_query,
    inner_query,
    stats,
    stat_key,
    batch_size=5000,
    skip_query=None,
    params=None,
):
    """Run a relationship query in batches using apoc.periodic.iterate.

    Splits the work into mini-transactions of batch_size to prevent OOM.
    Returns True on success, False on partial or full failure. Any APOC
    failure signal counts (see ``_apoc_iterate_failures``), not only
    ``errorMessages`` (PR #33 round 13 added errorMessages; the rest were added
    after a heap OOM on the 800-day local baseline was logged ``[OK]``).

    ``params`` (optional dict) is passed to ``apoc.periodic.iterate`` as its
    ``params`` config, so both the outer and inner query can read ``$<key>``.
    The pre-count and ``skip_query`` receive the same parameters (2026-10: the
    technique steps' orphan counts read ``$revoked`` like their inner queries).

    If ``skip_query`` is provided (a Cypher string returning a single
    column ``c``), it is run BEFORE the apoc batch and is expected to
    count input rows whose inner-MATCH target does NOT exist (the orphan
    rows that the inner action will silently drop). When > 0, an INFO
    ``[SKIP]`` log is emitted so the operator can see how many edges
    were silently lost. What the count means is ``_SKIP_REASONS[stat_key]`` (2026-10-16: the sector
    steps 7a-7d count the node sectors no feed gave), else a missing target node.

    PR #34 round 20: replaces the broken ``expected_query`` semantics from
    round 13 — that compared APOC ``total`` (count of outer-query rows
    that ran the inner action, regardless of inner success) against
    "rows where target exists" (a subset of outer rows). The comparison
    ``expected > count`` was always false (subset ≤ superset), so the
    skip-count log NEVER fired. The new ``skip_query`` semantics counts
    orphans directly, no comparison needed.
    """
    skip_count = None
    if skip_query is not None:
        try:
            skip_result = client.run(skip_query, params) if params is not None else client.run(skip_query)
            if skip_result:
                skip_count = skip_result[0].get("c", 0)
        except Exception as exp_err:
            # 2026-11-02: WARNING (it was DEBUG), so a [SKIP] line that is missing because its count
            # failed is visible.
            logger.warning(
                "  [SKIP] %s: the count of input rows without a target failed (%s: %s); no [SKIP] line for this step",
                label,
                type(exp_err).__name__,
                exp_err,
            )

    # PR-N7 (2026-04-21 on-call report): pre-log the outer
    # row count BEFORE starting apoc.periodic.iterate so operators
    # can see the scale of work. Pre-fix the pipeline sat silent for
    # 5+ hours during step 4 (144K-indicator co-occurrence); the
    # subprocess was found dead with no log breadcrumb explaining the
    # scale. ``apoc.periodic.iterate`` doesn't emit mid-flight
    # progress, but pre+post logs + elapsed time give operators a
    # "size-of-work" signal to compare against wall-clock.
    outer_count = None
    try:
        outer_count_query = f"CALL {{ {outer_query} }} RETURN count(*) AS c"
        count_result = client.run(outer_count_query, params) if params is not None else client.run(outer_count_query)
        if count_result:
            outer_count = count_result[0].get("c", 0)
            logger.info(
                "[LINK] %s: %s outer rows × batch_size %d = ~%d apoc batches expected",
                label,
                f"{outer_count:,}",
                batch_size,
                max(1, (outer_count + batch_size - 1) // batch_size),
            )
    except Exception as _count_err:
        # Count-preamble is best-effort; don't block the actual work
        # on a failed COUNT query (would be weird but possible on a
        # malformed outer).
        logger.debug("pre-count failed for %s: %s", label, _count_err)

    params_config = ", params: $iterate_params" if params is not None else ""
    query = f"""
    CALL apoc.periodic.iterate(
        '{outer_query}',
        '{inner_query}',
        {{batchSize: {batch_size}, parallel: false{params_config}}}
    )
    YIELD {APOC_ITERATE_YIELD}
    RETURN total AS count, batches, errorMessages, failedBatches, failedOperations, wasTerminated,
           batch, operations, updateStatistics
    """
    # Timing measurement + explicit start log so operators see the
    # apoc call boundary in logs (distinguishes "APOC running" from
    # "APOC never started" during multi-hour stalls).
    import time as _time

    _start = _time.time()
    logger.info("[LINK] %s: starting apoc.periodic.iterate (batch_size=%d)...", label, batch_size)
    try:
        result = client.run(query, {"iterate_params": params}) if params is not None else client.run(query)
        _elapsed = _time.time() - _start
        if result:
            row = result[0]
            count = row.get("count", 0)
            batches_n = row.get("batches", 0)
            errors = _apoc_iterate_failures(row)
            created = (row.get("updateStatistics") or {}).get("relationshipsCreated")
            stats[stat_key] = count
            _record_created(stats, stat_key, created, partial=bool(errors))
            if errors:
                logger.warning(
                    # updateStatistics also counts work done in failed (rolled-back)
                    # batches, so on failure it is not the number of edges kept.
                    f"  [PARTIAL] {label}: outer rows {count} in {batches_n} batches, "
                    f"relationships reported {created} (may include rolled-back batches), "
                    f"elapsed {_elapsed:.1f}s, failures: {errors[:3]}"
                    f"{' (+more)' if len(errors) > 3 else ''}"
                )
                # PR-N21 (operations follow-up): fire the partial-batch counter so the
                # ``EdgeGuardApocBatchPartial`` P2 alert can catch mid-run
                # Neo4j OOM / MemoryLimitExceededException inside the APOC
                # transaction (which the streaming helper from PR-K3
                # CANNOT protect against — it only bounds Python-side
                # subprocess buffering, not Neo4j-side TX memory). Any
                # occurrence = partial data loss for this step → operator
                # should re-run the specific step before downstream
                # analysis runs.
                if _METRICS_AVAILABLE:
                    try:
                        from metrics_server import record_apoc_batch_partial

                        record_apoc_batch_partial(step=stat_key)
                    except Exception:
                        logger.debug("APOC partial counter failed", exc_info=True)
            else:
                logger.info(
                    f"  [OK] {label}: outer rows {count} in {batches_n} batches, "
                    f"relationships created {created}, elapsed {_elapsed:.1f}s"
                )
            # PR #34 round 20: orphan-count log when skip_query was provided.
            # No comparison needed — skip_count IS the count of input rows
            # whose target doesn't exist.
            if skip_count is not None and skip_count > 0:
                logger.info("  [SKIP] %s: %d %s", label, skip_count, _SKIP_REASONS.get(stat_key, _DEFAULT_SKIP_REASON))
            # PR #33 round 13: errorMessages now flips return value to False so
            # the caller's failures counter reflects partial APOC errors.
            return not errors
        else:
            # apoc.periodic.iterate always returns one row, even for an
            # empty outer query (total=0). No row means Neo4jClient.run returned []
            # after a swallowed syntax or terminal database error, or with no driver.
            stats[stat_key] = 0
            logger.error(
                f"  [FAIL] {label}: apoc.periodic.iterate returned no result row "
                f"(query error logged by neo4j_client), elapsed {_elapsed:.1f}s"
            )
            return False
    except Exception as e:
        _elapsed = _time.time() - _start
        # PR-N8 HIGH (audit Bug Hunter H3, 2026-04-21): narrow the
        # exception catch. Pre-fix, a blanket ``except Exception``
        # swallowed Neo4j transient failures
        # (``ServiceUnavailable``, ``SessionExpired``,
        # ``TransientError``) and counted them as the step "failing"
        # once, then the pipeline moved on. A 30-second Neo4j restart
        # mid-pipeline silently zeroed a step's edge count instead of
        # retrying. Operator sees "11/12 succeeded" in the SUMMARY and
        # misses the real failure.
        #
        # Post-fix: re-raise transient classes so the outer layer
        # (Airflow retry policy, or a future @retry_with_backoff
        # wrapper) can decide to retry the whole step. Keep the
        # catch-and-continue behaviour ONLY for non-transient Cypher
        # errors (syntax errors, constraint violations, write
        # conflicts) where retrying the SAME query won't help.
        try:
            from neo4j import exceptions as _neo4j_exc

            _transient_classes: tuple = (
                _neo4j_exc.ServiceUnavailable,
                _neo4j_exc.SessionExpired,
                _neo4j_exc.TransientError,
            )
        except ImportError:
            # If neo4j package isn't available (test shell, dry-run),
            # fall back to the old catch-everything behaviour — this
            # branch doesn't matter in production where neo4j is
            # always installed.
            _transient_classes = ()
        if _transient_classes and isinstance(e, _transient_classes):
            logger.error(
                "  [FAIL-TRANSIENT] %s after %.1fs: %s: %s — re-raising so caller can retry",
                label,
                _elapsed,
                type(e).__name__,
                e,
                exc_info=True,
            )
            raise
        logger.error(
            "  [FAIL] %s after %.1fs: %s: %s",
            label,
            _elapsed,
            type(e).__name__,
            e,
            exc_info=True,
        )
        stats[stat_key] = 0
        return False


# 2026-10: an OTX pulse that names several actors does not say which of its malware families is whose,
# so no malware is attributed to an actor from it (the sync applies the same rule,
# ``run_misp_to_neo4j._build_cross_item_relationships``). Which pulses those are, and the pulses a link
# rests on: ``canonical_threat_actors`` (the aliases of one actor count as one actor).


def _load_actor_reference() -> Optional[CanonicalReference]:
    """The canonical threat-actor reference, or ``None`` (one warning) when it is unavailable."""
    try:
        reference = load_canonical_reference()
    except ReferenceUnavailable as exc:
        logger.warning(
            "[ATTRIBUTION] canonical reference unavailable (%s): a pulse's actors are told apart by name, "
            "and no attribution is removed",
            exc,
        )
        return None
    return reference


def _reports_naming_several_actors(client, reference: Optional[CanonicalReference]) -> List[str]:
    """The OTX pulse ids that name several actors (sorted): those whose actor nodes are several actors
    after resolution (2026-11-30, build spec L4-3: the actors a report links with ``REPORTS_ACTOR`` at every level,
    and the pulses on the actors' OTX ``SOURCED_FROM`` edges; ``REPORT_ACTORS_QUERY``), and (2026-10) those the OTX collector
    marked on indicators (``canonical_threat_actors.several_actor_reports``). Only counts are logged. Raises when either
    read fails
    (``Neo4jClient.run`` answers ``[]`` on a terminal error, and each query always answers one row):
    step 2d then neither links nor removes anything."""
    rows = client.run(REPORT_ACTORS_QUERY)
    if not rows:
        raise RuntimeError("the actors' pulses could not be read")
    marked = client.run(INDICATOR_MARKED_REPORTS_QUERY)
    if not marked:
        raise RuntimeError("the pulses marked on indicators could not be read")
    marked_pulses = marked[0].get("pulses") or []
    several = _several_actor_reports(rows[0].get("reports") or [], marked_pulses, reference)
    logger.info(
        "  [ATTRIBUTION] %d pulse(s) name several actors (%d marked on %d indicator(s) by the OTX collector)",
        len(several),
        len(marked_pulses),
        marked[0].get("indicators") or 0,
    )
    return several


def _attribution_params(several_actor_reports: List[str], reference: Optional[CanonicalReference]) -> dict:
    """The parameters of the step 2d statements: the pulses naming several actors (as pulse ids and as
    ``source_refs`` entries), the OTX ``source_refs`` prefix, the feeds whose same-pulse attributions
    step 2d may remove, and the reference's synonyms (name key -> canonical key)."""
    return {
        "several_actor_reports": list(several_actor_reports),
        "several_actor_refs": [OTX_REPORT_REF_PREFIX + pid for pid in several_actor_reports],
        "otx_ref_prefix": OTX_REPORT_REF_PREFIX,
        "report_feeds": list(REPORT_ATTRIBUTION_FEEDS),
        "canonical_actor_names": canonical_actor_names(reference),
    }


# Step 2d, second part (2026-10): the same-pulse attributions resting only on pulses that name several
# actors are removed (a graph built before the rule holds them), unless another feed asserts the link
# too; such pulses are then dropped from the provenance of the links that remain. A link's pulses are
# its OTX ``source_refs`` (``canonical_threat_actors.attribution_reports_cypher``); 2026-11-02: the
# dropped ``report_ids`` property is no longer read or written.
_q2d_remove_outer = (
    "MATCH (:Malware)-[r:ATTRIBUTED_TO]->(:ThreatActor) "
    'WHERE r.match_type = "otx_pulse" AND r.edgeguard_managed = true '
    "WITH r, " + attribution_reports_cypher("r") + " AS reports "
    "WHERE size(reports) > 0 AND all(p IN reports WHERE p IN $several_actor_reports) "
    "AND all(s IN " + _as_list("r.sources") + " WHERE s IN $report_feeds) "
    "RETURN r"
)
_q2d_remove_inner = "WITH $r AS r DELETE r"
_q2d_trim_outer = (
    "MATCH (:Malware)-[r:ATTRIBUTED_TO]->(:ThreatActor) "
    'WHERE r.match_type = "otx_pulse" AND r.edgeguard_managed = true '
    "AND any(x IN " + _as_list("r.source_refs") + " WHERE x IN $several_actor_refs) "
    "RETURN r"
)
# A list stored as a plain string (the actor alias merge's APOC ``combine`` before its normalising
# statement) is trimmed as a one-entry list and written back as a list.
_q2d_trim_inner = (
    "WITH $r AS r "
    "SET r.source_refs = CASE WHEN r.source_refs IS NULL THEN null "
    "ELSE [x IN " + _as_list("r.source_refs") + " WHERE NOT x IN $several_actor_refs] END"
)


def _remove_several_actor_attributions(client, stats: dict, params: dict) -> bool:
    """Remove, then trim (step 2d). The trim runs only after a complete removal: trimmed first, or
    after a partly failed removal, a link resting only on such pulses would keep no pulse to be judged
    by and could never be removed. Returns False when a statement failed; the next run repeats both
    (each is idempotent)."""
    if not _safe_run_batched(
        client,
        "Malware → ThreatActor (same pulse): removed, resting on pulses naming several actors",
        _q2d_remove_outer,
        _q2d_remove_inner,
        stats,
        "attributed_to_several_actor_pulses_removed",
        params=params,
    ):
        return False
    return _safe_run_batched(
        client,
        "Malware → ThreatActor (same pulse): pulses naming several actors dropped from provenance",
        _q2d_trim_outer,
        _q2d_trim_inner,
        stats,
        "attributed_to_several_actor_pulses_trimmed",
        params=params,
    )


def build_relationships():
    """Build relationships between nodes using exact matching with confidence scoring."""
    client = Neo4jClient()

    if not client.connect():
        logger.error("Failed to connect to Neo4j")
        return False

    stats = _StepStats()
    failures = 0
    # 2026-11-30 (build spec L2-1): the levels map of feed links (``link_tlp.load_link_levels``), read once before
    # step 1 and passed to every step as ``$link_levels``. Without it no link step runs: a link written without the
    # map would read every report record as white.
    link_levels = _read_link_levels(client)
    if link_levels is None:
        client.close()
        return False
    link_params = {"link_levels": link_levels.as_param()}
    # 2026-10: ``$revoked`` for the steps that MATCH a Technique by id (5, 6, 8, 10).
    # A missing or invalid map is an empty map: ids are matched as given, the run goes on.
    revoked_params = {**link_params, "revoked": _technique_successors()}
    # 2026-10: ``$software_id_suffix`` / ``$folded_families`` for the steps that look a Malware node up
    # by a pulse's family name (2d, 9b).
    software_id_params = {**link_params, **_software_id_params(client)}
    # 2026-11-28: MITRE's nodes name the ids ATT&CK revoked in favour of theirs (``revoked_ids``), from the same map.
    try:
        revoked_ids_status = _revoked_ids_step(client)
    except Exception as e:  # noqa: BLE001 - the link steps still run; the run is not a success
        logger.error("[ATTACK-REVOKED-IDS] failed: %s: %s", type(e).__name__, e)
        revoked_ids_status = "failed"

    try:
        # 1. Technique → Tactic (IN_TACTIC) — kill-chain phase match
        # 2026-10: matched within the same ATT&CK domain — 9 of the 12 ICS tactic
        # short names equal Enterprise ones, so a domain-blind match would link
        # ICS techniques (T08xx) to Enterprise tactic nodes.
        logger.info("[LINK] 1/20 Technique → Tactic (kill-chain phase match)...")
        _outer = "MATCH (t:Technique) WHERE size(coalesce(t.tactic_phases, [])) > 0 RETURN t"
        _inner = (
            "WITH $t AS t "
            + _prov_with("t", _MITRE_FEEDS)
            + 'MATCH (tc:Tactic) WHERE tc.shortname IS NOT NULL AND coalesce(tc.attack_domain, "enterprise") = coalesce(t.attack_domain, "enterprise") AND any(phase IN [p IN coalesce(t.tactic_phases, []) WHERE p IS NOT NULL] WHERE toLower(phase) = toLower(tc.shortname)) MERGE (t)-[r:IN_TACTIC]->(tc) ON CREATE SET r.confidence_score = 1.0, r.match_type = "kill_chain_phase", r.created_at = datetime() SET r.updated_at = datetime(), r.edgeguard_managed = true, '
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, t.uuid), r.trg_uuid = coalesce(r.trg_uuid, tc.uuid)"
        )
        if not _safe_run_batched(client, "Technique → Tactic", _outer, _inner, stats, "in_tactic", params=link_params):
            failures += 1
        query_pause()

        # 1b. Technique → Technique (SUBTECHNIQUE_OF) — 2026-10 R6 build.
        # MITRE encodes the sub-technique hierarchy in the id itself (T1021.006 is a
        # sub-technique of T1021), which is the same claim as its STIX ``subtechnique-of``
        # relationship, so the edge carries ``mitre_explicit`` at 1.0. 493 sub-techniques
        # on the September graph, every parent present, zero edges until now — "the
        # sub-techniques of lateral movement over remote services" had no path.
        # Domain guard: ids never collide across Enterprise (T1xxx) and ICS (T0xxx), but
        # the guard keeps a future dotted ICS id from reaching an Enterprise parent.
        # 2026-10: the parent id is NOT translated through the revoked-id map. A live sub-technique's
        # id holds its parent's id, and ATT&CK never revokes the parent of a live sub-technique; only
        # a revoked sub-technique has a revoked parent, and that parent's successor is not its parent
        # (T1562.004 under T1562 would become a sub-technique of T1685, T1562's successor).
        logger.info("[LINK] 1b/20 Technique → Technique (SUBTECHNIQUE_OF)...")
        _q1b_outer = 'MATCH (s:Technique) WHERE s.mitre_id CONTAINS "." RETURN s'
        _q1b_inner = (
            "WITH $s AS s "
            + _prov_with("s", _MITRE_FEEDS)
            + "WITH s, "
            + _PROV_VARS
            + ', split(s.mitre_id, ".")[0] AS parent_id '
            "MATCH (p:Technique {mitre_id: parent_id}) "
            'WHERE coalesce(p.attack_domain, "enterprise") = coalesce(s.attack_domain, "enterprise") '
            "MERGE (s)-[r:SUBTECHNIQUE_OF]->(p) "
            "ON CREATE SET r.created_at = datetime() "
            'SET r.confidence_score = 1.0, r.match_type = "mitre_explicit", r.updated_at = datetime(), '
            "    r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, s.uuid), r.trg_uuid = coalesce(r.trg_uuid, p.uuid)"
        )
        if not _safe_run_batched(
            client,
            "Technique → Technique (SUBTECHNIQUE_OF)",
            _q1b_outer,
            _q1b_inner,
            stats,
            "subtechnique_of",
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 1c. The OTX node lists (2026-11-30, build spec L4-1): ``pulse_ids`` and ``reported_techniques`` of every
        # Malware and ThreatActor node it judges (held ones too) from the report links, before step 2d reads
        # ``pulse_ids``; none while the OTX feed has no report node (O-7: every node keeps its lists). Not a numbered
        # link step (it writes node lists, not links): a failure fails the run, the link steps run.
        node_lists_status = _otx_node_lists_step(client, link_params)
        query_pause()

        # 2. Malware → ThreatActor (ATTRIBUTED_TO) by the malware's own ``attributed_to`` claim, matched
        # exactly to an actor's name or alias (``match_type = "exact"``, 1.0). 2026-11-02: no query runs.
        # No collector, sync path or merge writes ``Malware.attributed_to``: ``merge_malware`` keeps no
        # such property, the sync sets ``attributed_to`` only on indicator items (OTX_META / TF_META),
        # and no collector fills it there. On the 730-day baseline of 2026-11-01 the database had no
        # such property key; the step matched 0 rows and Neo4j logged 3 UnknownPropertyKeyWarnings on
        # every run. The slot keeps its number so the other steps and the /20 count stay as they are;
        # the attributions EdgeGuard writes come from the sync (same OTX pulse, attribute tags) and
        # step 2d. Branch 3 of the former statement (an actor's name among the malware's aliases) was
        # removed in 2026-06 (Red-Team BLOCK #19) as an attribution-forgery vector once aliases
        # round-trip from MISP; a statement for this step must not bring it back.
        logger.info(
            "[LINK] 2/20 Malware → ThreatActor (exact name match): [SKIP] no writer produces "
            "Malware.attributed_to; no query runs"
        )

        # 2b / 2c. ThreatActor → Malware (USES_MALWARE), ThreatActor → Tool (USES_TOOL) — 2026-10 R6.
        # MITRE's explicit STIX ``uses`` relationships from a group to software, carried on the
        # actor node as ``uses_malware`` (names) / ``uses_tools`` (ATT&CK S-ids). The precise
        # replacement for the legacy CLI inference "actor uses malware ⇒ malware ATTRIBUTED_TO
        # actor" (``mitre_derived``): the claim MITRE makes is *uses*, so that is the edge.
        logger.info("[LINK] 2b/20 ThreatActor → Malware (USES_MALWARE, MITRE explicit)...")
        _q2b_outer = "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_malware, [])) > 0 RETURN a"
        _q2b_inner = (
            "WITH $a AS a "
            + _prov_with("a", _MITRE_FEEDS)
            + "UNWIND a.uses_malware AS mname WITH a, mname, "
            + _PROV_VARS
            + " "
            # Name only, canonical lower-case (PR #37 keys Malware on the canonicalised name) —
            # never m.aliases: they are rehydrated from untrusted MISP alias tags, and alias
            # matching under a mitre_explicit label is exactly the forgery vector Q2 branch 3
            # was removed for (PR-N14).
            "MATCH (m:Malware {name: toLower(trim(mname))}) "
            "MERGE (a)-[r:USES_MALWARE]->(m) "
            "ON CREATE SET r.created_at = datetime() "
            'SET r.confidence_score = 0.95, r.match_type = "mitre_explicit", r.updated_at = datetime(), '
            "    r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, a.uuid), r.trg_uuid = coalesce(r.trg_uuid, m.uuid)"
        )
        _q2b_skip = (
            "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_malware, [])) > 0 "
            "UNWIND a.uses_malware AS mname WITH mname "
            "WHERE NOT EXISTS { MATCH (m:Malware {name: toLower(trim(mname))}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "ThreatActor → Malware (USES_MALWARE)",
            _q2b_outer,
            _q2b_inner,
            stats,
            "uses_malware",
            skip_query=_q2b_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 2c/20 ThreatActor → Tool (USES_TOOL, MITRE explicit)...")
        _q2c_outer = "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_tools, [])) > 0 RETURN a"
        _q2c_inner = (
            "WITH $a AS a "
            + _prov_with("a", _MITRE_FEEDS)
            + "UNWIND a.uses_tools AS tid WITH a, tid, "
            + _PROV_VARS
            + " "
            "MATCH (t:Tool {mitre_id: tid}) "
            "MERGE (a)-[r:USES_TOOL]->(t) "
            "ON CREATE SET r.created_at = datetime() "
            'SET r.confidence_score = 0.95, r.match_type = "mitre_explicit", r.updated_at = datetime(), '
            "    r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, a.uuid), r.trg_uuid = coalesce(r.trg_uuid, t.uuid)"
        )
        _q2c_skip = (
            "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_tools, [])) > 0 "
            "UNWIND a.uses_tools AS tid WITH tid "
            "WHERE NOT EXISTS { MATCH (t:Tool {mitre_id: tid}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "ThreatActor → Tool (USES_TOOL)",
            _q2c_outer,
            _q2c_inner,
            stats,
            "uses_tool",
            skip_query=_q2c_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 2d. Malware → ThreatActor (ATTRIBUTED_TO) — pairs named by the SAME OTX pulse, carried on the
        # pulse's indicators as "family::adversary" strings (see 9b for why the indicator carries them).
        # 2026-10: a pulse that names several actors attributes nothing (``canonical_threat_actors``).
        # The OTX collector writes pairs only for a pulse whose adversaries are one actor, as
        # "family::adversary::pulse"; the pulse is the link's provenance. A pair written before carries
        # no pulse: it is linked only when a pulse naming both ends names one actor, or when no such
        # pulse is recorded on the nodes, and such pulses are left out of its provenance. The adversary
        # also finds its canonical actor (a name the actor alias merge folded away). Links an earlier
        # run made from pulses naming several actors are removed, and such pulses are dropped from the
        # provenance of links that a pulse naming one actor supports
        # (``_remove_several_actor_attributions``). The pulses naming several actors are those whose
        # actor nodes are several actors and (2026-10) those the OTX collector marked on indicators
        # (``Indicator.several_actor_pulses``, judged with the canonical reference): MISP does not push
        # an actor it already holds again, so the nodes miss a pulse edited to name several actors after
        # its pairs were written. Nor an IOC: the mark of such a pulse reaches the graph through its new
        # IOCs only; MISPWriter adds no mark to a stored copy (MISP keeps what the sources said), so a
        # pulse whose IOCs MISP all holds stays unmarked (a known limit).
        # Bugbot on PR #145: two flat lists unioned across pulses on a shared IOC would cross-link a
        # family from pulse A with an actor from pulse B — the exact cross-report attribution this work
        # replaces; the pair encoding keeps the same-pulse guarantee. Report-scoped evidence:
        # ``otx_pulse`` 0.6, ON CREATE only — an ``exact`` (Q2) or ``mitre_explicit`` attribution is never
        # downgraded. Actor and malware names are canonical lower-case merge keys (indexed lookups).
        logger.info("[LINK] 2d/20 Malware → ThreatActor (named in the same OTX pulse)...")
        actor_reference = _load_actor_reference()
        try:
            several_actor_reports = _reports_naming_several_actors(client, actor_reference)
        except Exception as e:
            several_actor_reports = None
            logger.error(
                "  [FAIL] Malware → ThreatActor (same pulse): pulses naming several actors not readable "
                "(%s: %s); step skipped",
                type(e).__name__,
                e,
            )
        attribution_params = {**link_params, **_attribution_params(several_actor_reports or [], actor_reference)}
        _q2d_outer = (
            "MATCH (i:Indicator) WHERE size(coalesce(i.pulse_malware_actor_pairs, [])) > 0 "
            "UNWIND i.pulse_malware_actor_pairs AS pair RETURN DISTINCT pair"
        )
        # 2026-10: the family by its name as given and without an ATT&CK software id, each through
        # the names the twin merge folded (see ``_family_name_variants``): pairs written before name
        # "Cobalt Strike - S0154".
        _q2d_inner = (
            # 2026-10: a pair is "family::adversary::pulse" (the OTX collector writes pairs only for a
            # pulse whose adversaries are one actor) or, written before, "family::adversary".
            'WITH $pair AS pair WITH split(pair, "::") AS parts WHERE size(parts) IN [2, 3] '
            "WITH toLower(trim(parts[0])) AS family, toLower(trim(parts[1])) AS aname, "
            '     CASE WHEN size(parts) = 3 AND trim(parts[2]) <> "" THEN trim(parts[2]) END AS pid '
            "UNWIND " + _family_name_variants("family") + " AS fname WITH fname, aname, pid "
            f'WHERE fname <> "" AND aname <> "" AND NOT fname IN {_PLACEHOLDER_NAMES_CYPHER_LIST} '
            f"AND NOT aname IN {_PLACEHOLDER_NAMES_CYPHER_LIST} "
            "AND (pid IS NULL OR NOT pid IN $several_actor_reports) "
            # The adversary as named or, when the alias merge has folded that name away, its
            # canonical actor: one node, so a pair is judged by the pulses of the node it links.
            "MATCH (m:Malware {name: fname}) "
            "OPTIONAL MATCH (_named:ThreatActor {name: aname}) "
            "OPTIONAL MATCH (_canonical:ThreatActor {name: coalesce($canonical_actor_names[aname], aname)}) "
            "WITH m, pid, coalesce(_named, _canonical) AS a WHERE a IS NOT NULL "
            # A pair without a pulse: the pulses naming both ends; not only pulses naming several actors.
            # 2026-11-30 (build spec L4-4): the nodes' ``pulse_ids``, which step 1c sets from the open reports that
            # name each node.
            "WITH m, a, pid, [p IN "
            + _as_list("m.pulse_ids")
            + " WHERE p IN "
            + _as_list("a.pulse_ids")
            + "] AS _shared "
            "WHERE pid IS NOT NULL OR size(_shared) = 0 OR any(p IN _shared WHERE NOT p IN $several_actor_reports) "
            # Provenance: the pair's pulse; for a pair without one, the OTX pulses (and MISP events) that
            # listed BOTH ends — the intersection of the two nodes' OTX ``SOURCED_FROM`` records, empty
            # when a later pulse's malware / actor attributes were de-duplicated away (the link still
            # names the feed).
            'WITH m, a, pid, [(m)-[_msf:SOURCED_FROM]->(:Source {source_id: "alienvault_otx"}) | _msf] AS _msfs, '
            '     [(a)-[_asf:SOURCED_FROM]->(:Source {source_id: "alienvault_otx"}) | _asf] AS _asfs '
            "WITH m, a, pid, "
            "     reduce(_acc = [], _x IN _msfs | _acc + coalesce(_x.source_refs, [])) AS _mrefs, "
            "     reduce(_acc = [], _x IN _asfs | _acc + coalesce(_x.source_refs, [])) AS _arefs, "
            "     reduce(_acc = [], _x IN _msfs | _acc + coalesce(_x.misp_event_ids, [])) AS _mevents, "
            "     reduce(_acc = [], _x IN _asfs | _acc + coalesce(_x.misp_event_ids, [])) AS _aevents "
            "WITH m, a, " + _OTX_FEEDS + " AS _feeds, "
            "     CASE WHEN pid IS NOT NULL THEN [$otx_ref_prefix + pid] "
            "     ELSE [_x IN _mrefs WHERE _x IN _arefs AND NOT _x IN $several_actor_refs] END AS _prov_refs, "
            # 2026-12-19 (S1b, build spec S1-6): the fixed cap rule of every other event list, not arrival order.
            "     "
            + _capped_event_ids("[_x IN _mevents WHERE _x IN _aevents]", CRITICAL_MAX_EVENT_IDS_PER_EDGE)
            + " AS _prov_events "
            "MERGE (m)-[r:ATTRIBUTED_TO]->(a) "
            'ON CREATE SET r.confidence_score = 0.6, r.match_type = "otx_pulse", r.created_at = datetime() '
            "SET r.updated_at = datetime(), r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, m.uuid), r.trg_uuid = coalesce(r.trg_uuid, a.uuid)"
        )
        # Step 2d counts once in ``failures``, whichever of its parts failed (the pulses not readable,
        # the link, the removal of the attributions a pulse naming several actors gave).
        step_2d_ok = several_actor_reports is not None
        if several_actor_reports is not None:
            step_2d_ok = _safe_run_batched(
                client,
                "Malware → ThreatActor (same pulse)",
                _q2d_outer,
                _q2d_inner,
                stats,
                "attributed_to_pulse",
                params={**attribution_params, **software_id_params},
            )
            # Never without the reference: it must not remove a link because the aliases of one actor
            # count as several. Never after a failed link statement either: a pair in a failed batch
            # could have given the link a pulse naming one actor (the next run repeats both).
            if step_2d_ok and several_actor_reports and actor_reference is not None:
                step_2d_ok = _remove_several_actor_attributions(client, stats, attribution_params)
            query_pause()
        if not step_2d_ok:
            failures += 1

        # 3a. Indicator → Vulnerability (EXPLOITS) — exact CVE match (indexed)
        logger.info("[LINK] 3a/20 Indicator → Vulnerability (exact CVE match)...")
        _q3a_outer = "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 RETURN i"
        # Provenance accumulates (``_prov_set``): a later step that MERGEs the same edge adds its
        # feeds, record ids and MISP events and never replaces those already recorded.
        _q3a_inner = (
            "WITH $i AS i "
            + _prov_with("i", _node_feeds("i"))
            + "MATCH (v:Vulnerability {cve_id: i.cve_id}) MERGE (i)-[r:EXPLOITS]->(v) "
            'ON CREATE SET r.confidence_score = 1.0, r.match_type = "cve_tag", r.created_at = datetime() '
            "SET r.updated_at = datetime(), "
            "    r.edgeguard_managed = true, "
            # PR-N26 (cloud-Neo4j audit 2026-04-23): propagate the originating
            # MISP event ids from the indicator onto the EXPLOITS edge so
            # backwards-traceability ("which MISP event(s) led EdgeGuard to
            # assert this indicator exploits this CVE?") works for edges
            # produced by build_relationships, not just edges produced by
            # ``Neo4jClient.create_misp_relationships_batch``. Pre-N26 cloud
            # showed 0% misp_event_ids coverage on 26,730 EXPLOITS edges
            # (all from this Q3a/Q3b path) despite the cve_tag itself being
            # MISP-derived. Propagating the indicator's full event list is a
            # SUPERSET of the true provenance (the edge will carry every
            # MISP event the indicator was seen in, not just the one that
            # contributed the cve_tag) — acceptable for traceability and
            # consistent with how Path A's _set_clause helper handles
            # multi-event indicators.
            # PR-N30 Cross-Checker H-2 + M-1 (2026-04-24): filter nulls/
            # empty strings (matches Path A's require_nonempty_string guard
            # in neo4j_client.create_misp_relationships_batch) AND cap
            # fan-out via CRITICAL_MAX_EVENT_IDS_PER_EDGE for symmetric
            # semantics across the forward-write sites.
             + _prov_set() + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, v.uuid)"
        )
        # PR #34 round 20: count Indicator orphans (cve_id set but no
        # matching Vulnerability) — directly the skip count, no comparison.
        _q3a_skip = (
            "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 "
            "AND NOT EXISTS { MATCH (v:Vulnerability {cve_id: i.cve_id}) } "
            "RETURN count(i) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → Vulnerability (EXPLOITS)",
            _q3a_outer,
            _q3a_inner,
            stats,
            "exploits_vuln",
            skip_query=_q3a_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 3b. Indicator → CVE (EXPLOITS) — exact CVE match (indexed)
        logger.info("[LINK] 3b/20 Indicator → CVE (exact CVE match)...")
        _q3b_outer = "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 RETURN i"
        # PR-M3c: see Q3a above for rationale — same accumulate-source_ids
        # pattern applied uniformly to every site that sets ``r.source_id``.
        _q3b_inner = (
            "WITH $i AS i "
            + _prov_with("i", _node_feeds("i"))
            + "MATCH (c:CVE {cve_id: i.cve_id}) MERGE (i)-[r:EXPLOITS]->(c) "
            'ON CREATE SET r.confidence_score = 1.0, r.match_type = "cve_tag", r.created_at = datetime() '
            "SET r.updated_at = datetime(), "
            "    r.edgeguard_managed = true, "
            # PR-N26 (cloud-Neo4j audit 2026-04-23): see Q3a above — same fix
            # for the CVE-typed EXPLOITS edge variant. Q3a/Q3b share semantics
            # (Indicator's cve_tag → either Vulnerability or CVE node), so the
            # SET clause shape stays uniform.
            # PR-N30 Cross-Checker H-2 + M-1 (2026-04-24): filter nulls/
            # empty strings (matches Path A's require_nonempty_string guard
            # in neo4j_client.create_misp_relationships_batch) AND cap
            # fan-out via CRITICAL_MAX_EVENT_IDS_PER_EDGE for symmetric
            # semantics across the forward-write sites.
             + _prov_set() + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, c.uuid)"
        )
        _q3b_skip = (
            "MATCH (i:Indicator) WHERE i.cve_id IS NOT NULL AND size(i.cve_id) > 0 "
            "AND NOT EXISTS { MATCH (c:CVE {cve_id: i.cve_id}) } "
            "RETURN count(i) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → CVE (EXPLOITS)",
            _q3b_outer,
            _q3b_inner,
            stats,
            "exploits_cve",
            skip_query=_q3b_skip,
            params=link_params,
        ):
            failures += 1
        query_pause()

        # 4. (removed 2026-10, fresh-baseline PR — ResilMesh conformance finding F1)
        # Indicator → Malware "co-occurrence" by shared ``misp_event_ids`` is gone.
        # EdgeGuard MISP events are per-source, per-day buckets, so sharing an
        # event id never meant the source asserted a link: it produced 158,823
        # INDICATES edges at confidence 0.5 (96% of all INDICATES) with some
        # indicators "indicating" 700+ malware. Report-scoped INDICATES edges
        # (same OTX pulse, ``match_type = "otx_pulse"``) are now written by the
        # MISP→Neo4j sync (``run_misp_to_neo4j._build_cross_item_relationships``);
        # source-asserted family matches stay in Q9 below. Do not re-add an
        # event-level pairing here.

        # 5. ThreatActor → Technique (EMPLOYS_TECHNIQUE) — explicit ATT&CK
        # uses_techniques list. Attribution semantics: "who uses this TTP".
        # PR #34 round 20: skip_query counts (actor, technique-id) ORPHAN
        # pairs — pairs whose Technique node does NOT exist. Each orphan
        # pair is an edge that the inner action silently fails to create.
        # Direct skip count, no comparison with APOC total needed.
        # 2026-10 (Bugbot on PR #136): MITRE's explicit ``uses`` is the strongest evidence for a
        # technique edge, so Q5 / Q6 / Q10 stamp ``mitre_explicit`` / 0.95 on every write, not only on
        # create — a pair first written as ``otx_pulse`` 0.6 (Q5b / Q6b, or the sync's
        # ``misp_attribute_tag`` rows) is upgraded when ``uses_techniques`` later asserts it (common
        # after the alias merge folds an OTX actor into its MITRE node). Q5b / Q6b set their label only
        # on a link without one, so they can never downgrade a MITRE-asserted edge. 2026-11-30 (L2-2):
        # Q5 and Q6 keep the ATT&CK assertion apart by its level and stamp ``mitre_explicit`` under the
        # open-view rule (``_attack_technique_inner``).
        logger.info("[LINK] 5/20 ThreatActor → Technique (ATT&CK explicit)...")
        _outer = "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_techniques, [])) > 0 RETURN a"
        _inner = _attack_technique_inner("ThreatActor")
        _q5_skip = (
            "MATCH (a:ThreatActor) WHERE size(coalesce(a.uses_techniques, [])) > 0 "
            "UNWIND a.uses_techniques AS _cited "
            "WITH coalesce($revoked[toString(_cited)], _cited) AS tid WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tid}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "ThreatActor → Technique (ATT&CK explicit)",
            _outer,
            _inner,
            stats,
            "employs_technique_explicit",
            skip_query=_q5_skip,
            params=revoked_params,
        ):
            failures += 1
        query_pause()

        # 5b. ThreatActor → Technique (EMPLOYS_TECHNIQUE) — stated by a source report (2026-10,
        # fresh-baseline PR, conformance finding F4: OTX ids are not ``mitre_explicit``). 2026-11-30 (build
        # spec L2-3, L2-4): the pairs and the OTX provenance come from the report links, not from
        # ``reported_techniques``: a pair is linked when one OTX report names the actor and the technique,
        # and the link's OTX part becomes exactly those reports, split by their levels
        # (``_reported_technique_inner``). Q5 runs first, so a pair MITRE also asserts keeps its label.
        logger.info("[LINK] 5b/20 ThreatActor → Technique (reported by source report)...")
        _q5b_outer = _reported_technique_outer("ThreatActor")
        _q5b_inner = _reported_technique_inner("ThreatActor")
        _q5b_skip = _reported_technique_skip("ThreatActor")
        if not _reported_technique_step(client, stats, "ThreatActor", _q5b_outer, _q5b_inner, _q5b_skip, link_params):
            failures += 1
        query_pause()

        # 6. Malware → Technique (IMPLEMENTS_TECHNIQUE) — MITRE STIX uses
        # relationships. Capability semantics: "what the code can do".
        # PR #34 round 20: skip_query counts orphan (malware, technique-id)
        # pairs whose Technique node does NOT exist — direct skip count.
        logger.info("[LINK] 6/20 Malware → Technique (MITRE explicit)...")
        _outer = "MATCH (m:Malware) WHERE size(coalesce(m.uses_techniques, [])) > 0 RETURN m"
        _inner = _attack_technique_inner("Malware")
        _q6_skip = (
            "MATCH (m:Malware) WHERE size(coalesce(m.uses_techniques, [])) > 0 "
            "UNWIND m.uses_techniques AS _cited "
            "WITH coalesce($revoked[toString(_cited)], _cited) AS tid WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tid}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "Malware → Technique (MITRE explicit)",
            _outer,
            _inner,
            stats,
            "malware_implements_technique",
            skip_query=_q6_skip,
            params=revoked_params,
        ):
            failures += 1
        query_pause()

        # 6b. Malware → Technique (IMPLEMENTS_TECHNIQUE) — stated by a source report (see 5b). 46,024
        # OTX-derived edges carried ``mitre_explicit`` before this split.
        logger.info("[LINK] 6b/20 Malware → Technique (reported by source report)...")
        _q6b_outer = _reported_technique_outer("Malware")
        _q6b_inner = _reported_technique_inner("Malware")
        _q6b_skip = _reported_technique_skip("Malware")
        if not _reported_technique_step(client, stats, "Malware", _q6b_outer, _q6b_inner, _q6b_skip, link_params):
            failures += 1
        query_pause()

        # 7a-7d. Links to the Sector nodes from each node's zones: Indicator, ThreatActor and Malware
        # TARGETS (7a, 7c, 7d), Vulnerability / CVE AFFECTS (7b). 2026-10-16: one builder,
        # ``_sector_link_statements``. Each link names only the feeds that gave its sector, carries the
        # strongest evidence label among them and the confidence the label table gives it
        # (``sector_evidence``); a sector no feed gave is counted ([SKIP]), not linked.
        logger.info("[LINK] 7a/20 Indicator → Sector (TARGETS)...")
        _q7a_outer = _Q7A_STATEMENTS.outer
        _q7a_inner = _Q7A_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Indicator -> Sector (TARGETS)",
            _q7a_outer,
            _q7a_inner,
            stats,
            "indicator_targets_sector",
            skip_query=_Q7A_STATEMENTS.skip,
            params={**link_params, **_Q7A_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7b/20 Vulnerability/CVE → Sector (AFFECTS)...")
        _q7b_outer = _Q7B_STATEMENTS.outer
        _q7b_inner = _Q7B_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Vulnerability/CVE -> Sector (AFFECTS)",
            _q7b_outer,
            _q7b_inner,
            stats,
            "vuln_affects_sector",
            skip_query=_Q7B_STATEMENTS.skip,
            params={**link_params, **_Q7B_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7c/20 ThreatActor → Sector (TARGETS)...")
        _q7c_outer = _Q7C_STATEMENTS.outer
        _q7c_inner = _Q7C_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "ThreatActor -> Sector (TARGETS)",
            _q7c_outer,
            _q7c_inner,
            stats,
            "actor_targets_sector",
            skip_query=_Q7C_STATEMENTS.skip,
            params={**link_params, **_Q7C_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        logger.info("[LINK] 7d/20 Malware → Sector (TARGETS)...")
        _q7d_outer = _Q7D_STATEMENTS.outer
        _q7d_inner = _Q7D_STATEMENTS.inner
        if not _safe_run_batched(
            client,
            "Malware -> Sector (TARGETS)",
            _q7d_outer,
            _q7d_inner,
            stats,
            "malware_targets_sector",
            skip_query=_Q7D_STATEMENTS.skip,
            params={**link_params, **_Q7D_STATEMENTS.params},
        ):
            failures += 1
        query_pause()

        # 8. Indicator → Technique (USES_TECHNIQUE) — OTX attack_ids
        # The ids are the pulse's, inherited by each of its indicators: a report-level association,
        # created at 0.6 as every other link from them (5b / 6b, ``otx_pulse``), with its own
        # evidence label ``otx_attack_ids``. ON CREATE only, like the other report-scoped links.
        # PR #34 round 20: skip_query counts orphan (indicator, attack_id)
        # pairs whose Technique node does NOT exist — direct skip count.
        logger.info("[LINK] 8/20 Indicator → Technique (OTX attack_ids)...")
        _q8_outer = "MATCH (i:Indicator) WHERE size(coalesce(i.attack_ids, [])) > 0 RETURN i"
        _q8_inner = (
            "WITH $i AS i "
            + _prov_with("i", _OTX_FEEDS)
            + "UNWIND i.attack_ids AS _cited WITH i, _cited, coalesce($revoked[toString(_cited)], _cited) AS tech_id, "
            + _PROV_VARS
            + ' MATCH (t:Technique {mitre_id: tech_id}) MERGE (i)-[r:USES_TECHNIQUE]->(t) ON CREATE SET r.confidence_score = 0.6, r.match_type = "otx_attack_ids", r.created_at = datetime() SET r.updated_at = datetime(), r.edgeguard_managed = true, '
            + _prov_set()
            + _cited_set("tech_id")
            + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, t.uuid)"
        )
        _q8_skip = (
            "MATCH (i:Indicator) WHERE size(coalesce(i.attack_ids, [])) > 0 "
            "UNWIND i.attack_ids AS _cited "
            "WITH coalesce($revoked[toString(_cited)], _cited) AS tech_id "
            "WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tech_id}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → Technique (attack_ids)",
            _q8_outer,
            _q8_inner,
            stats,
            "indicator_uses_technique",
            skip_query=_q8_skip,
            params=revoked_params,
        ):
            failures += 1
        query_pause()

        # 9. Indicator → Malware (INDICATES) — the family a feed labelled the indicator with
        # (``i.malware_family``: ThreatFox, MalwareBazaar, Feodo Tracker). 2026-11-02: the Malware nodes a
        # label names are decided once per run in Python (``family_resolution.resolve_feed_families``: the
        # name or an alias, stripped and lower-cased; only when that finds none, the name without
        # whitespace, hyphens, underscores and dots, and only when exactly one node has it, or, 2026-11-08,
        # when one of the nodes that have it carries an ATT&CK id and every other is OTX-only) and passed as
        # ``$family_targets``, keyed by the label as stored, so the statement compares nothing itself and
        # finds each node by its indexed name. Before, every indicator compared its label with every
        # Malware node (about 5 minutes on the 730-day graph), and "SalatStealer" never reached the node
        # "salat stealer". The outer statement leaves out blank and placeholder labels; the skip statement
        # counts the indicators whose label names no node.
        logger.info("[LINK] 9/20 Indicator → Malware (malware_family match)...")
        # PR-N8 R1 Bugbot LOW: outer now uses ``size(trim(...)) > 0``
        # so whitespace-only values (e.g. ``"   "``) are rejected.
        # PR-N10 defense-in-depth: drop Indicators whose malware_family
        # canonicalizes to a placeholder (e.g. "unknown", "Unknown
        # malware", "N/A"). See node_identity._REJECTED_PLACEHOLDER_NAMES
        # for the full list. The merge-time reject in neo4j_client.
        # merge_malware blocks the primary vector at ingest; this
        # defense catches legacy indicators already in the graph AND
        # placeholder values on Indicator.malware_family that come from
        # collector default fallbacks (vt_collector.py:425,
        # global_feed_collector.py:322, misp_collector.py:403). The resolver
        # never maps a placeholder label, nor to a node whose name is one.
        _q9_outer = (
            "MATCH (i:Indicator) "
            "WHERE i.malware_family IS NOT NULL "
            "AND size(trim(i.malware_family)) > 0 "
            f"AND NOT toLower(trim(i.malware_family)) IN {_PLACEHOLDER_NAMES_CYPHER_LIST} "
            "RETURN i"
        )
        # Q9 MERGEs an INDICATES edge another step may have written (the sync's same-pulse
        # ``otx_pulse`` link): its provenance accumulates (``_prov_set``), and the confidence keeps
        # the maximum, so the 0.8 family match raises a weaker link and never lowers a stronger one.
        _q9_inner = (
            "WITH $i AS i "
            + _prov_with("i", _family_feeds("i"))
            + "UNWIND coalesce($family_targets[i.malware_family], []) AS mname "
            "MATCH (m:Malware {name: mname}) "
            "MERGE (i)-[r:INDICATES]->(m) "
            "ON CREATE SET r.created_at = datetime() "
            "SET r.confidence_score = CASE "
            "       WHEN r.confidence_score IS NULL OR 0.8 > r.confidence_score THEN 0.8 "
            "       ELSE r.confidence_score "
            "    END, "
            '    r.match_type = "malware_family", '
            "    r.updated_at = datetime(), "
            "    r.edgeguard_managed = true, "
            # PR-N26 (cloud-Neo4j audit 2026-04-23): same fix shape as Q4 but
            # for the malware-family-match path. The malware_family field on
            # Indicator originates from MISP attribute parsing, so the
            # resulting INDICATES edge IS MISP-derived. We propagate the
            # indicator's full event list (superset of true provenance) — see
            # Q3a comment for the rationale on why superset is acceptable.
            # PR-N30 Cross-Checker H-2 + M-1 (2026-04-24): filter nulls/
            # empty strings (matches Path A's require_nonempty_string guard
            # in neo4j_client.create_misp_relationships_batch) AND cap
            # fan-out via CRITICAL_MAX_EVENT_IDS_PER_EDGE for symmetric
            # semantics across the forward-write sites.
             + _prov_set() + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), "
            "    r.trg_uuid = coalesce(r.trg_uuid, m.uuid)"
        )
        # The outer statement's indicators whose label has no entry in ``$family_targets``: a label that
        # names no node, or whose name without separators several nodes carry with no ATT&CK node to prefer.
        _q9_skip = (
            "MATCH (i:Indicator) WHERE i.malware_family IS NOT NULL "
            "AND size(trim(i.malware_family)) > 0 "
            f"AND NOT toLower(trim(i.malware_family)) IN {_PLACEHOLDER_NAMES_CYPHER_LIST} "
            "AND size(coalesce($family_targets[i.malware_family], [])) = 0 "
            "RETURN count(i) AS c"
        )
        family_params = _family_target_params(client)
        if family_params is None:
            failures += 1
        elif not _safe_run_batched(
            client,
            "Indicator → Malware (family match)",
            _q9_outer,
            _q9_inner,
            stats,
            "indicates_family",
            skip_query=_q9_skip,
            params={**link_params, **family_params},
        ):
            failures += 1
        query_pause()

        # 9b. Indicator → Malware (INDICATES) — families named by the OTX pulse(s) that listed the IOC.
        # 2026-10 (regular-update linking, audit follow-up): the sync pairs an IOC with the malware
        # named in the same pulse only when both are in the same run. After the baseline a known
        # family is a cross-event duplicate in MISP (never re-pushed), so a later pulse's IOCs had no
        # family in their event and got no edge. The names now travel on the indicator
        # (OTX_META.mf → i.pulse_malware_families) and this step links them to the existing Malware
        # node. Report-scoped evidence: ``otx_pulse`` 0.6, ON CREATE only, so the IOC-level
        # ``malware_family`` claim (Q9, 0.8) is never downgraded. Canonical lower-case name only —
        # never ``m.aliases`` (untrusted, PR-N14). 2026-10: by the name as given and without an
        # ATT&CK software id, each through the names the twin merge folded (``_family_name_variants``;
        # ``merged_from`` is written only by the merge jobs), so an indicator written before, which
        # names "Cobalt Strike - S0154", links the ATT&CK node "cobalt strike", and one that names
        # "AgentTesla" after "agenttesla" was folded links "agent tesla".
        logger.info("[LINK] 9b/20 Indicator → Malware (named in the same OTX pulse)...")
        _q9b_outer = "MATCH (i:Indicator) WHERE size(coalesce(i.pulse_malware_families, [])) > 0 RETURN i"
        _q9b_inner = (
            "WITH $i AS i "
            + _prov_with("i", _OTX_FEEDS)
            + "UNWIND i.pulse_malware_families AS fam WITH i, "
            + _PROV_VARS
            + ", toLower(trim(fam)) AS family "
            + "UNWIND "
            + _family_name_variants("family")
            + " AS fname WITH i, "
            + _PROV_VARS
            + ", fname "
            f'WHERE fname <> "" AND NOT fname IN {_PLACEHOLDER_NAMES_CYPHER_LIST} '
            "MATCH (m:Malware {name: fname}) "
            "MERGE (i)-[r:INDICATES]->(m) "
            'ON CREATE SET r.confidence_score = 0.6, r.match_type = "otx_pulse", r.created_at = datetime() '
            "SET r.updated_at = datetime(), r.edgeguard_managed = true, "
            + _prov_set()
            + ", r.src_uuid = coalesce(r.src_uuid, i.uuid), r.trg_uuid = coalesce(r.trg_uuid, m.uuid)"
        )
        _q9b_skip = (
            "MATCH (i:Indicator) WHERE size(coalesce(i.pulse_malware_families, [])) > 0 "
            "UNWIND i.pulse_malware_families AS fam WITH toLower(trim(fam)) AS family "
            "WHERE NOT EXISTS { MATCH (m:Malware) WHERE m.name IN " + _family_name_variants("family") + " } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "Indicator → Malware (same pulse)",
            _q9b_outer,
            _q9b_inner,
            stats,
            "indicates_pulse",
            skip_query=_q9b_skip,
            params=software_id_params,
        ):
            failures += 1
        query_pause()

        # 10. Tool → Technique (IMPLEMENTS_TECHNIQUE) — MITRE uses_techniques.
        # Same capability semantics as Malware above; both are "code/tool can
        # execute this TTP". PR #34 round 20: skip_query counts orphan
        # (tool, technique-id) pairs whose Technique node does NOT exist.
        logger.info("[LINK] 10/20 Tool → Technique (MITRE explicit)...")
        _outer = "MATCH (tool:Tool) WHERE size(coalesce(tool.uses_techniques, [])) > 0 RETURN tool"
        _inner = (
            "WITH $tool AS tool "
            + _prov_with("tool", _MITRE_FEEDS)
            + "UNWIND tool.uses_techniques AS _cited WITH tool, _cited, coalesce($revoked[toString(_cited)], _cited) AS tid, "
            + _PROV_VARS
            + ' MATCH (t:Technique {mitre_id: tid}) MERGE (tool)-[r:IMPLEMENTS_TECHNIQUE]->(t) ON CREATE SET r.created_at = datetime() SET r.confidence_score = 0.95, r.match_type = "mitre_explicit", r.updated_at = datetime(), r.edgeguard_managed = true, '
            + _prov_set()
            + _cited_set("tid")
            + ", r.src_uuid = coalesce(r.src_uuid, tool.uuid), r.trg_uuid = coalesce(r.trg_uuid, t.uuid)"
        )
        _q10_skip = (
            "MATCH (tool:Tool) WHERE size(coalesce(tool.uses_techniques, [])) > 0 "
            "UNWIND tool.uses_techniques AS _cited "
            "WITH coalesce($revoked[toString(_cited)], _cited) AS tid WHERE NOT EXISTS { MATCH (t:Technique {mitre_id: tid}) } "
            "RETURN count(*) AS c"
        )
        if not _safe_run_batched(
            client,
            "Tool → Technique (MITRE explicit)",
            _outer,
            _inner,
            stats,
            "tool_implements_technique",
            skip_query=_q10_skip,
            params=revoked_params,
        ):
            failures += 1
        query_pause()

        # Cross-source dedup is handled at ingest time via single-key MERGE
        # (name for Malware/ThreatActor, cve_id for CVE/Vulnerability, mitre_id
        # for Technique/Tactic/Tool). Source provenance tracked via `source`/`tags` arrays.

        # Get final stats
        try:
            logger.info("\n[STATS] Final Graph Statistics:")
            result = client.run("""
                MATCH (a)-[r]->(b)
                RETURN type(r) as relationship, count(*) as count,
                       avg(r.confidence_score) as avg_confidence
                ORDER BY count DESC
            """)
            for row in result:
                avg_conf = row.get("avg_confidence")
                if avg_conf is not None:
                    avg_conf = f"{float(avg_conf):.2f}"
                else:
                    avg_conf = "N/A"
                logger.info(f"   {row['relationship']}: {row['count']} (avg confidence: {avg_conf})")
        except Exception as e:
            logger.error(f"Failed to fetch final stats: {e}")

        # PR #33 round 13: explicit summary line that an operator can grep.
        # Always emitted (even on full success) so absence in logs is a clear
        # "build_relationships didn't reach the end" signal rather than just
        # "no failures, must have worked."
        # 2026-11-02: ``relationships_created`` is what the steps' statements created (APOC's
        # updateStatistics); ``outer_rows`` the input rows the link steps processed (logged as
        # ``total_edges`` until then, which a step like 8, 130,419 rows and 1,565,094 links on the
        # 730-day baseline, does not measure). A step marked [PARTIAL] counts rolled-back batches too.
        relationships_created, outer_rows, per_query = _summary_counts(stats)
        logger.info(
            "[BUILD_RELATIONSHIPS SUMMARY] relationships_created=%d outer_rows=%d failures=%d/20 "
            "per_query=[%s] (per step: outer rows/relationships created) node_lists=%s revoked_ids=%s",
            relationships_created,
            outer_rows,
            failures,
            per_query,
            node_lists_status,
            revoked_ids_status,
        )
        if stats.partial:
            logger.warning(
                "relationships_created includes rolled-back batches of the [PARTIAL] step(s): %s",
                ", ".join(sorted(stats.partial)),
            )
        if failures:
            logger.warning("Relationship types failed: %d/20 — partial success", failures)

        if _METRICS_AVAILABLE:
            try:
                record_neo4j_relationships(stats)
            except Exception:
                logger.debug("Metrics recording failed", exc_info=True)
            # PR-N21 (operations follow-up): fire the completion counter so the Prometheus
            # ``EdgeGuardBuildRelationshipsSilentDeath`` alert can detect a
            # silent subprocess death (exit 137 OOM, SIGKILL). The counter is
            # incremented ONLY if we reach this line — i.e. the summary log
            # line was emitted AND the stats query succeeded. Absence of this
            # counter for 6h+ after baseline_start = silent failure.
            try:
                from metrics_server import record_build_relationships_completion

                record_build_relationships_completion()
            except Exception:
                logger.debug("Completion counter failed", exc_info=True)

        return failures == 0 and revoked_ids_status != "failed" and node_lists_status != "failed"

    except Exception as e:
        logger.error(f"Error building relationships: {e}")
        import traceback

        traceback.print_exc()
        return False

    finally:
        client.close()


if __name__ == "__main__":
    # 2026-11-02: the line format the parent reads each record's level from (``subprocess_streaming``),
    # set here whatever an imported module configured first (``metrics_server`` sets the same format at
    # import; without it the default ``LEVEL:name:message`` format applied).
    from subprocess_streaming import CHILD_LOG_FORMAT

    logging.basicConfig(level=logging.INFO, format=CHILD_LOG_FORMAT, force=True)
    print("=" * 50)
    print("EdgeGuard - Building Graph Relationships")
    print("=" * 50)
    print("\nUsing EXACT matching with confidence scoring...")
    print()

    if build_relationships():
        print("\n✅ Relationships built successfully!")
    else:
        print("\n❌ Failed to build relationships")
        sys.exit(1)
