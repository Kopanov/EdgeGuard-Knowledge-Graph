"""Canonical threat-actor reference: load, validate, resolve (2026-10).

``src/reference/canonical_threat_actors.json`` names the canonical actor for each threat-actor name
EdgeGuard may write. It is built by ``scripts/build_canonical_threat_actors.py`` from the MITRE
ATT&CK groups, the public MISP galaxies (CC0) and reviewed decisions, and versioned by date. The
actor alias merge (``enrichment_jobs.merge_alias_duplicate_actors``) uses it to fold duplicate
``ThreatActor`` nodes into their canonical node.

Every name in the file has one place: the key of one actor, a synonym of one actor, an entry of
``ambiguous`` (a name that points to more than one actor, or was marked never_merge), or an entry of
``not_actors`` (2026-11-05: a reviewed name that is no threat actor, such as a technique, malware, a
kit, a hosting network, a forum, a company or a campaign that a report gave as its adversary; the OTX
collector drops it from a pulse's adversary field, the MISP→Neo4j sync skips a threat-actor attribute
of that name, and ``actor_identities`` counts it as no actor). A reference without ``not_actors``
lists no such name. A name is looked up by the key EdgeGuard writes for it
(``node_identity.canonicalize_merge_key``).

``EDGEGUARD_CANONICAL_THREAT_ACTORS`` overrides the path. A file that is missing, unreadable,
larger than ``MAX_REFERENCE_BYTES``, of another ``schema_version`` or inconsistent raises
``ReferenceUnavailable``; the merge then runs on ATT&CK aliases alone, and the link compiler's attribution
kind (below) fails every pass, a settle, a build or a compile after a merge, writing and removing nothing, until the
reference is back.

The reference is the reviewed authority on the names it lists: an ATT&CK-alias pair whose duplicate
it marks ambiguous or never_merge, or gives to another actor (or to itself), is not merged.

It also tells how many actors a source report names (``actor_identities``, 2026-10): malware is
attributed to an actor from an OTX pulse only when the actors the pulse names are one actor. The link
compiler's attribution kind (``link_kinds`` K5, compiled by the sync's settle and the build) reads that set, and
the acceptance check ``attribution_from_single_actor_reports`` (``scripts/verify_fresh_baseline.py``) judges it.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from link_records import (
    LINK_FACTS,
    RECORD_TLPS,
    cypher_entries_of_form,
    cypher_folded_names,
    cypher_left_without_source,
    cypher_skipped_entries,
    cypher_skipped_of,
)
from link_tlp import OTX_FEED, cited_refs
from node_identity import canonicalize_merge_key, is_placeholder_name
from relationship_provenance import as_list, entry_key, ref_feed

REFERENCE_PATH_ENV = "EDGEGUARD_CANONICAL_THREAT_ACTORS"
DEFAULT_REFERENCE_PATH = Path(__file__).resolve().parent / "reference" / "canonical_threat_actors.json"
MITRE_SOURCE = "mitre_attck"  # SOURCE_TAGS["mitre"]: ATT&CK-sourced nodes are never duplicates
SCHEMA_VERSION = 1  # the file layout this module reads
MAX_REFERENCE_BYTES = 16 * 1024 * 1024  # the shipped file is about 0.7 MB

_VERSION_RE = re.compile(r"([0-9]{4})\.([0-9]{2})\.([0-9]{2})")  # used with fullmatch: ASCII digits only


class ReferenceUnavailable(Exception):
    """The reference cannot be used; the message says why."""


def name_key(name: Any) -> str:
    """The ``ThreatActor`` key EdgeGuard writes for ``name`` (NFC, trimmed, lower-case); ``""`` for
    a non-string."""
    if not isinstance(name, str):
        return ""
    value = canonicalize_merge_key("ThreatActor", {"name": name}).get("name")
    return value if isinstance(value, str) else ""


@dataclass(frozen=True)
class CanonicalReference:
    version: str
    path: str
    actor_count: int
    owners: Mapping[str, str]  # name key -> canonical key (an actor key maps to itself)
    blocked: FrozenSet[str]  # ambiguous or never_merge: never resolved
    attack_actors: FrozenSet[str] = field(default_factory=frozenset)
    not_actors: FrozenSet[str] = field(default_factory=frozenset)  # reviewed names that are no actors

    def canonical_for(self, name: Any) -> Optional[str]:
        """The canonical key of ``name``, or ``None`` when it is unknown, ambiguous or never_merge."""
        key = name_key(name)
        if not key or key in self.blocked:
            return None
        return self.owners.get(key)

    def is_not_actor(self, name: Any) -> bool:
        """Whether the reference lists ``name`` as no actor (``not_actors``, 2026-11-05), by its key."""
        key = name_key(name)
        return bool(key) and key in self.not_actors


def actor_identities(names: Iterable[Any], reference: Optional[CanonicalReference]) -> FrozenSet[str]:
    """The distinct actors ``names`` stand for (2026-10, attribution from a source report).

    A name counts as its canonical actor in the reference, so the aliases of one actor are one actor
    (``Storm-2697`` and ``The Gentlemen``). A name the reference does not resolve (unknown,
    ambiguous or never_merge) counts as itself, by the ``ThreatActor`` key EdgeGuard writes for it;
    without a reference every distinct key is an actor of its own. Names without a key (empty, not
    a string) are left out, and so (2026-11-05) are names the reference lists as no actors
    (``not_actors``): the OTX collector drops them from a pulse's adversaries before it judges the
    pulse, and a ``ThreatActor`` node of such a name that the graph still holds (written before the
    name was listed) does not make its pulse name several actors in ``build_relationships`` step 2d
    or the acceptance check either.
    """
    actors: Set[str] = set()
    for name in names:
        key = name_key(name)
        if not key or (reference is not None and reference.is_not_actor(name)):
            continue
        canonical = reference.canonical_for(name) if reference is not None else None
        actors.add(canonical or key)
    return frozenset(actors)


# The ``r.source_refs`` entry of an OTX pulse (``source_registry.format_source_ref``).
OTX_REPORT_REF_PREFIX = "alienvault_otx:"

# 2026-10: the OTX pulses whose actors are several actors, as the graph records them (``build_relationships`` step 2d,
# the acceptance check). This finds the pulses a baseline wrote; on regular updates MISP drops an actor it already
# holds, so the OTX collector decides it per pulse instead (``several_actor_pulses``). One row always: ``reports`` (the
# pulses naming two or more nodes, or one left without a source, with the names), ``pulses`` (how many pulses name an actor) and ``actors`` (below),
# so an empty answer is a failed read, not "no such pulse".
# 2026-11-30 (build spec L4-3): a pulse's actors are the union of two sets of ``{pulse id, actor name}`` rows, then
# grouped per pulse as before: (a) the actors an ``alienvault_otx`` report links with an EdgeGuard ``REPORTS_ACTOR``,
# at every level (the list only removes attributions, so a restricted report counts too; the build and the acceptance
# check log counts only), and (b) the pulses on the actors' ``alienvault_otx`` ``SOURCED_FROM`` edges (``source_refs``,
# the pulse id and the run's other pulses of each actor attribute MISP stored), at every level. (b) supplies a pulse
# the report layer does not link to the actor (its record has no report node, or its report no longer names the
# actor): since step 1c writes ``pulse_ids`` from the open report links only, no node list holds such a pulse. The refs
# are read through ``as_list`` (a scalar from an older writer is one ref). 2026-12-25: an actor whose last record was
# removed stays in the graph, and a report still links it (``cypher_left_without_source``): it is among ``names`` and in
# ``left``, there with the names its report states for it (its own and the link's ``cited_names``; a restricted report's
# link holds none), and ``actors`` lists every other actor with the names folded into it. ``counted_actors`` reads both.
REPORT_ACTORS_QUERY = (
    "CALL () { "
    "MATCH (rp:ThreatReport)-[ra:REPORTS_ACTOR]->(a:ThreatActor) WHERE ra.edgeguard_managed = true "
    f'AND toString(rp.record_ref) STARTS WITH "{OTX_REPORT_REF_PREFIX}" '
    f'RETURN substring(rp.record_ref, size("{OTX_REPORT_REF_PREFIX}")) AS pid, a.name AS name, '
    f"CASE WHEN {cypher_left_without_source('a')} THEN [a.name] + coalesce([] + ra.cited_names, []) END AS stated "
    "UNION "
    f'MATCH (a:ThreatActor)-[sf:SOURCED_FROM]->(s:Source) WHERE s.source_id = "{OTX_FEED}" '
    "UNWIND " + as_list("sf.source_refs") + " AS ref WITH a, toString(ref) AS ref "
    f'WHERE ref STARTS WITH "{OTX_REPORT_REF_PREFIX}" '
    f'RETURN substring(ref, size("{OTX_REPORT_REF_PREFIX}")) AS pid, a.name AS name, null AS stated '
    "} "
    "WITH pid, collect(DISTINCT name) AS names, "
    "collect(CASE WHEN stated IS NOT NULL THEN {name: name, stated: stated} END) AS left "
    "WITH collect(CASE WHEN size(names) > 1 OR size(left) > 0 THEN {pid: pid, names: names, left: left} END) "
    "AS reports, "
    "count(pid) AS pulses "
    f"CALL () {{ MATCH (a:ThreatActor) WHERE NOT {cypher_left_without_source('a')} "
    f"RETURN collect({{name: a.name, merged_from: {cypher_folded_names('a')}}}) AS actors }} "
    "RETURN reports, pulses, actors"
)
# 2026-10: the pulses the OTX collector judged, with this reference, to name several actors, as the
# indicators record them (``Indicator.several_actor_pulses``, accumulated by the sync from
# ``OTX_META.sap``). Before 2026-11-30 REPORT_ACTORS_QUERY learned such a pulse only from the actors'
# ``pulse_ids``, which MISP's cross-event de-duplication left incomplete: MISP does not push an actor again
# that it already holds, so a pulse edited to name several actors after its pairs were written was on no
# actor's ``pulse_ids`` as a pulse of several. It now reads the report links too, which follow the pulse's
# record when it is revised; the marks stay a second source. MISP does not push
# an IOC it holds again either: the mark reaches the indicators through the pulse's new IOCs only. The
# writer adds no mark to a stored copy (2026-10: MISP keeps what the sources said), so a pulse whose IOCs
# MISP all holds is marked on no indicator, a known limit to be closed by a per-pulse MISP record. A mark
# judged by name without the reference (``OTX_META.sapn``) is not stored. One row always: ``pulses`` (the marked pulse
# ids) and ``indicators`` (how many indicators carry a mark), so an empty answer is a failed read.
INDICATOR_MARKED_REPORTS_QUERY = (
    "MATCH (i:Indicator) WHERE i.several_actor_pulses IS NOT NULL "
    'UNWIND i.several_actor_pulses AS pid WITH i, trim(toString(pid)) AS pid WHERE pid <> "" '
    "RETURN collect(DISTINCT pid) AS pulses, count(DISTINCT i) AS indicators"
)


# 2026-12-19 (S2b, build spec S2-3.1, 0.5.5): the same marks read from the records, for the link compiler's K5
# (``link_kinds``): the ``sa`` of every Indicator OTX record entry (``SOURCED_FROM.record_tlps``), at any level (a mark
# only removes an attribution). No node list is read. Check 13b reads it too (2026-12-19, S2c review): the node list
# that ``INDICATOR_MARKED_REPORTS_QUERY`` reads holds the marks of open records only. One row always: ``pulses``, ``indicators`` and ``doubtful``.
# 2026-12-19 (S2c, owner decision): an Indicator OTX edge holding a corrupt ``record_tlps`` or ``link_facts`` entry may
# hide a mark. 2026-12-21: the pulses of its ``source_refs`` are ``doubtful``, a list of their own and no mark: the link
# compiler gives a doubtful pulse no attribution of its own, and one that another pulse states reads its ref red
# (``link_kinds.read_k5_params``; a mark would drop its statement, a red one too, and so open the link). An entry is
# corrupt exactly when it is not of the entry form of its list (``link_records.has_entry_form``; 2026-12-19, S2c),
# whether or not APOC could parse it, in the edge's ``link_facts`` too (a fact carries no ``sa``).
def indicator_marked_records_query() -> str:
    """``INDICATOR_MARKED_RECORDS_QUERY`` (2026-12-19, S2c): the marks of the record entries of the entry form only
    (``link_records.cypher_entries_of_form``) and, as ``doubtful`` (owner decision), the OTX pulses of every Indicator
    OTX edge that holds an entry of another form, in either list. Both readers (the compiler's K5 and check 13b, which
    judges by the marks) read this one statement. 2026-12-21: one scan of the edges, each list matched once, with one
    more column: ``malformed``, the entries of another form it skipped."""
    marks = (
        'reduce(_cm = [], t IN [t IN coalesce(kept, []) WHERE t CONTAINS "sa"] '
        "| _cm + coalesce(apoc.convert.fromJsonMap(t).sa, []))"
    )
    listed = as_list("sf.source_refs")
    refs = (
        f'[ref IN {listed} WHERE toString(ref) STARTS WITH "{OTX_REPORT_REF_PREFIX}" '
        f'| substring(toString(ref), size("{OTX_REPORT_REF_PREFIX}"))]'
    )
    return (
        f'MATCH (i:Indicator)-[sf:SOURCED_FROM]->(:Source {{source_id: "{OTX_FEED}"}}) '
        f"WITH i, sf, {cypher_entries_of_form('sf.record_tlps', '_ck', RECORD_TLPS)} AS kept "
        f"WITH i, sf, kept, {cypher_skipped_of('sf.record_tlps', 'kept')} + "
        f"{cypher_skipped_entries('sf', '_ce', (LINK_FACTS,))} AS bad "
        f"WITH i, bad, {marks} AS pids, CASE WHEN bad > 0 THEN {refs} ELSE [] END AS maybe "
        "WITH sum(bad) AS malformed, collect(CASE WHEN size(pids) + size(maybe) > 0 "
        "THEN {i: elementId(i), pids: pids, maybe: maybe} END) AS edges "
        "CALL (edges) { UNWIND edges AS edge UNWIND edge.pids AS pid "
        'WITH edge.i AS i, trim(pid) AS pid WHERE pid <> "" '
        "RETURN collect(DISTINCT pid) AS pulses, count(DISTINCT i) AS indicators } "
        "CALL (edges) { UNWIND edges AS edge UNWIND edge.maybe AS pid "
        'WITH trim(pid) AS pid WHERE pid <> "" RETURN collect(DISTINCT pid) AS doubtful } '
        "RETURN pulses, indicators, doubtful, malformed"
    )


INDICATOR_MARKED_RECORDS_QUERY = indicator_marked_records_query()
# What ``r.sources`` holds on a same-pulse attribution: the feed, or on graphs built before 2026-10-14
# the evidence name the link carried there.
REPORT_ATTRIBUTION_FEEDS = ("alienvault_otx", "otx_pulse")


def reports_naming_several_actors(
    rows: Iterable[Mapping[str, Any]], reference: Optional[CanonicalReference]
) -> List[str]:
    """The pulse ids of ``{pid, names}`` entries (``REPORT_ACTORS_QUERY``'s ``reports``) whose names are
    several actors (sorted)."""
    return sorted(
        {
            str(row["pid"])
            for row in rows
            if row.get("pid") and len(actor_identities(row.get("names") or [], reference)) > 1
        }
    )


def resolve_actor_name(
    name: Any, reference: Optional[CanonicalReference], actor_nodes: Collection[str], merged_into: Mapping[str, str]
) -> Tuple[Optional[str], Optional[str]]:
    """``LinkContext.resolve_actor`` over the actor names *actor_nodes* and the folded names *merged_into*
    (``merged_actor_names``)."""
    key = name_key(name)
    if not key:
        return None, None
    if key in actor_nodes:
        return key, "name"
    canonical = reference.canonical_for(name) if reference is not None else None
    if canonical and canonical in actor_nodes:
        return canonical, "canonical"
    merged = merged_into.get(key)
    if merged:
        return merged, "merged_from"
    return None, None


def counted_actors(row: Mapping[str, Any], reference: Optional[CanonicalReference]) -> List[Dict[str, Any]]:
    """The ``reports`` of the ``REPORT_ACTORS_QUERY`` row *row* with the actors that count (2026-12-25): what the pulse
    names once the actors left without a source are gone, as in a graph built from the records of today. Such an actor
    (``left``) counts as every node that a name its report states for it leads to without it (``resolve_actor_name`` over
    ``actors``), and not at all when none does. A folded name counts although its record may be gone too, and one that
    several nodes hold counts as itself: a pulse then names one actor more, never one fewer. A restricted report states
    no name on its links, so only the actor's own name is read there; its attributions stay at the report's level."""
    reports = [dict(r) for r in row.get("reports") or []]
    if not any(r.get("left") for r in reports):
        return reports
    actors = row.get("actors") or []
    nodes, merged_into, _several = merged_actor_names(actors)
    folded = {name_key(name) for actor in actors for name in actor.get("merged_from") or []}
    for report in reports:
        left = {str(actor["name"]): actor["stated"] for actor in report.get("left") or []}
        names = {name for name in report["names"] if name not in left}
        for name in {name for stated in left.values() for name in stated}:
            node = resolve_actor_name(name, reference, nodes, merged_into)[0]
            if node or name_key(name) in folded:
                names.add(node or name)
        report["names"] = sorted(names)
    return reports


def merged_actor_names(actor_rows: Iterable[Mapping[str, Any]]) -> Tuple[Set[str], Dict[str, str], int]:
    """From the ``ThreatActor`` rows (``CYPHER_LINK_ACTORS_READ``: ``name``, ``merged_from``): the node names, each name
    the actor alias merge folded (by its key) to the one node that holds it, and how many folded names two nodes hold
    (left out)."""
    actor_nodes: Set[str] = set()
    holders: Dict[str, Set[str]] = {}
    for row in actor_rows:
        if not isinstance(row, Mapping):
            continue
        node = row.get("name")
        if not isinstance(node, str) or not node:
            continue
        actor_nodes.add(node)
        held = row.get("merged_from")
        for entry in held if isinstance(held, (list, tuple)) else [held]:
            key = name_key(entry)
            if key and key != node:
                holders.setdefault(key, set()).add(node)
    merged_into = {key: next(iter(nodes)) for key, nodes in holders.items() if len(nodes) == 1}
    return actor_nodes, merged_into, sum(1 for nodes in holders.values() if len(nodes) > 1)


def several_actor_reports(
    report_rows: Iterable[Mapping[str, Any]],
    marked_pulses: Iterable[Any],
    reference: Optional[CanonicalReference],
) -> List[str]:
    """The OTX pulse ids that name several actors (2026-10, sorted): the union of the pulses the graph's
    actors name (``REPORT_ACTORS_QUERY``'s ``reports``, judged with *reference*:
    ``reports_naming_several_actors``) and the pulses marked on indicators
    (``INDICATOR_MARKED_REPORTS_QUERY``'s ``pulses``). A mark is the OTX collector's own judgement of the
    pulse's whole adversary list, made with the canonical reference (2026-10: a judgement by name without
    it is never stored on a node), and is taken as it is. ``build_relationships`` step 2d and the
    acceptance check ``attribution_from_single_actor_reports`` read this set."""
    marked = {p.strip() for p in marked_pulses or [] if isinstance(p, str) and p.strip()}
    return sorted(set(reports_naming_several_actors(report_rows, reference)) | marked)


def canonical_actor_names(reference: Optional[CanonicalReference]) -> Dict[str, str]:
    """Name key -> canonical key for every name the reference gives to another actor (its synonyms),
    so a name the actor alias merge folded into its canonical node still finds that node. Empty without
    a reference."""
    if reference is None:
        return {}
    return {name: key for name, key in reference.owners.items() if name != key and name not in reference.blocked}


def attribution_reports_cypher(rel: str) -> str:
    """Cypher list of the OTX pulse ids a same-pulse attribution ``rel`` rests on: its OTX entries of
    ``source_refs`` and (2026-12-19, S2c, build spec S2-11, as L3-2 drafted it) the OTX keys of its
    ``restricted_refs`` (a pulse that is not open is cited there only; ``link_tlp.cited_refs``), read with
    ``$otx_ref_prefix``. A list stored as a plain string is read as one entry. No single quotes, so it fits a statement
    ``apoc.periodic.iterate`` wraps in them.

    2026-11-02: ``report_ids`` is not read. It is a property dropped from relationships in 2026-10
    (the acceptance check ``no_legacy_relationship_properties`` fails an edge that carries it), and
    reading a property key the database does not hold makes Neo4j return a notice that the task log
    shows as a WARNING."""
    return (
        f"[x IN {cited_refs(rel)} WHERE toString(x) STARTS WITH $otx_ref_prefix "
        "| substring(toString(x), size($otx_ref_prefix))]"
    )


def attribution_feeds_only_cypher(rel: str, feeds: str) -> str:
    """Cypher predicate: no feed but those of a same-pulse attribution (the parameter *feeds*, e.g. ``$feeds``) asserts
    ``rel``: every source in ``sources`` and (2026-12-19, S2c, build spec S2-11) the feed of every ``restricted_refs``
    entry (a record of another feed that is not open is there only). Check 13b counts such links. No single quotes."""
    return (
        f"all(s IN {as_list(rel + '.sources')} WHERE s IN {feeds}) "
        f"AND all(e IN {as_list(rel + '.restricted_refs')} WHERE {ref_feed(entry_key('toString(e)'))} IN {feeds})"
    )


# 2026-10: the acceptance check ``attribution_from_single_actor_reports`` (scripts/verify_fresh_baseline.py;
# run on a real Neo4j by tests/test_attribution_single_actor_reports_neo4j.py). Of EdgeGuard's attributions: how many
# rest only on pulses naming several actors (``$several``) with no other feed (``$feeds`` are the OTX feed names), how
# many name such a pulse in their provenance, and how many name no pulse. Reads ``$otx_ref_prefix``
# (``attribution_reports_cypher``). 2026-12-19 (S2c, build spec S2-11): every EdgeGuard ``ATTRIBUTED_TO`` link is
# judged (the link compiler writes them; the gate on ``match_type`` the old writer set is gone), and both lists are
# read: a pulse that is not open is in ``restricted_refs``, and a record of another feed there asserts the link too
# (``attribution_feeds_only_cypher``).
ATTRIBUTION_CHECK_QUERY = (
    "MATCH (:Malware)-[r:ATTRIBUTED_TO]->(:ThreatActor) "
    "WHERE r.edgeguard_managed = true "
    "WITH r, " + attribution_reports_cypher("r") + " AS reports "
    "RETURN count(r) AS links, "
    "sum(CASE WHEN size(reports) > 0 AND all(p IN reports WHERE p IN $several) "
    "AND " + attribution_feeds_only_cypher("r", "$feeds") + " THEN 1 ELSE 0 END) AS resting_on_several_actor_reports, "
    "sum(CASE WHEN any(p IN reports WHERE p IN $several) THEN 1 ELSE 0 END) AS naming_several_actor_reports, "
    "sum(CASE WHEN size(reports) = 0 THEN 1 ELSE 0 END) AS without_reports"
)


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ReferenceUnavailable(reason)


def _normalised(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and value == name_key(value) and not is_placeholder_name(value)


def validate_reference(doc: Any, path: str = "") -> CanonicalReference:
    """Check the reference's structure and that every name has exactly one place."""
    _require(isinstance(doc, Mapping), "not a JSON object")
    schema = doc.get("schema_version")
    _require(
        type(schema) is int and schema == SCHEMA_VERSION,
        f"schema_version {schema!r} is not {SCHEMA_VERSION}",
    )
    version = doc.get("version")
    match = _VERSION_RE.fullmatch(version) if isinstance(version, str) else None
    _require(match is not None, f"version {version!r} is not CalVer YYYY.MM.DD")
    assert match is not None
    try:
        _dt.date(int(match[1]), int(match[2]), int(match[3]))
    except ValueError:
        raise ReferenceUnavailable(f"version {version!r} is not a date") from None
    actors = doc.get("actors")
    _require(isinstance(actors, list) and bool(actors), "no actors")
    owners: Dict[str, str] = {}
    attack: Set[str] = set()
    keys: Set[str] = set()
    for actor in actors:
        _require(isinstance(actor, Mapping), "an actor entry is not an object")
        key = actor.get("key")
        _require(_normalised(key), f"actor key {key!r} is not normalised")
        _require(key not in keys, f"actor key {key!r} appears twice")
        keys.add(key)
        if actor.get("mitre_attack") or "mitre_loaded" in (actor.get("origins") or []):
            attack.add(key)
    for actor in actors:
        key = actor["key"]
        synonyms = actor.get("synonyms")
        _require(isinstance(synonyms, list), f"actor {key!r} has no synonym list")
        for synonym in synonyms:
            _require(_normalised(synonym), f"synonym {synonym!r} of {key!r} is not normalised")
            _require(synonym not in keys, f"synonym {synonym!r} of {key!r} is the key of an actor")
            _require(synonym not in owners, f"synonym {synonym!r} belongs to {owners.get(synonym)!r} and {key!r}")
            owners[synonym] = key
    owners.update({k: k for k in keys})
    blocked: Set[str] = set()
    ambiguous = doc.get("ambiguous")
    _require(isinstance(ambiguous, list), "no ambiguous list")
    for entry in ambiguous:
        _require(isinstance(entry, Mapping), "an ambiguous entry is not an object")
        key = entry.get("key")
        _require(_normalised(key), f"ambiguous name {key!r} is not normalised")
        _require(key not in owners, f"ambiguous name {key!r} belongs to actor {owners.get(key)!r}")
        _require(key not in blocked, f"ambiguous name {key!r} appears twice")
        blocked.add(key)
    not_actors: Set[str] = set()
    listed = doc.get("not_actors", [])  # absent from a reference built before 2026-11-05
    _require(isinstance(listed, list), "not_actors is not a list")
    for entry in listed:
        _require(isinstance(entry, Mapping), "a not_actors entry is not an object")
        key = entry.get("key")
        _require(_normalised(key), f"not-actor name {key!r} is not normalised")
        _require(key not in owners, f"not-actor name {key!r} belongs to actor {owners.get(key)!r}")
        _require(key not in blocked, f"not-actor name {key!r} is ambiguous")
        _require(key not in not_actors, f"not-actor name {key!r} appears twice")
        not_actors.add(key)
    return CanonicalReference(
        version=str(version),
        path=path,
        actor_count=len(keys),
        owners=owners,
        blocked=frozenset(blocked),
        attack_actors=frozenset(attack),
        not_actors=frozenset(not_actors),
    )


def load_canonical_reference(path: Union[str, Path, None] = None) -> CanonicalReference:
    """Load and validate the reference (``path``, else ``EDGEGUARD_CANONICAL_THREAT_ACTORS``, else
    the file shipped in ``src/reference/``). Raises ``ReferenceUnavailable``."""
    chosen = Path(path or os.getenv(REFERENCE_PATH_ENV) or DEFAULT_REFERENCE_PATH)
    try:
        if not chosen.is_file():
            if chosen.exists():
                raise ReferenceUnavailable(f"{chosen} is not a regular file")
            raise FileNotFoundError(chosen)
        size = chosen.stat().st_size
        if size > MAX_REFERENCE_BYTES:
            raise ReferenceUnavailable(f"{chosen} has {size} bytes, more than {MAX_REFERENCE_BYTES}")
        with chosen.open(encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise ReferenceUnavailable(f"{chosen} not found") from None
    except (OSError, ValueError) as exc:
        raise ReferenceUnavailable(f"cannot read {chosen}: {exc}") from None
    try:
        return validate_reference(doc, str(chosen))
    except ReferenceUnavailable as exc:
        raise ReferenceUnavailable(f"{chosen}: {exc}") from None


def _sources(value: Any) -> List[str]:
    """A node's ``source`` as a list of strings: a scalar string is one source; any other value
    (an APOC merge can leave odd types) holds none."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [s for s in value if isinstance(s, str)]
    return []


def reference_merge_candidates(
    reference: CanonicalReference,
    graph_actors: Iterable[Mapping[str, Any]],
    mitre_source: str = MITRE_SOURCE,
) -> List[Tuple[str, str]]:
    """``(duplicate name, canonical key)`` pairs the reference gives the alias merge.

    ``graph_actors`` are the graph's ``ThreatActor`` nodes (``name``, ``source``). A node is a
    duplicate when it is not ATT&CK-sourced and its name resolves, unambiguously and not
    never_merge, to a canonical key other than its own, and a node with that key exists. Each pair
    carries the duplicate's name as stored, which the merge matches on."""
    rows = [r for r in graph_actors if isinstance(r.get("name"), str)]
    on_graph = {r["name"] for r in rows}
    pairs: Set[Tuple[str, str]] = set()
    for row in rows:
        if mitre_source in _sources(row.get("source")):
            continue
        name = row["name"]
        if is_placeholder_name(name):
            continue
        canonical = reference.canonical_for(name)
        if canonical is None or canonical == name_key(name) or canonical not in on_graph:
            continue
        pairs.add((name, canonical))
    return sorted(pairs)


@dataclass
class MergePlan:
    """What the alias merge does in one run."""

    pairs: List[Tuple[str, str]]  # (canonical, duplicate), sorted
    reference_canonicals: List[str]  # canonicals that only the reference may name (passed to APPLY)
    reference_pairs: List[Tuple[str, str]] = field(default_factory=list)  # (duplicate, canonical) kept
    from_attack: int = 0
    from_reference: int = 0
    ambiguous: List[Tuple[str, List[str]]] = field(default_factory=list)  # (duplicate, canonicals)
    conflicts: List[Tuple[str, List[str]]] = field(default_factory=list)  # (duplicate, canonicals)
    chains: List[Tuple[str, str]] = field(default_factory=list)  # (duplicate, canonical) skipped
    blocked: List[Tuple[str, str]] = field(default_factory=list)  # (duplicate, ATT&CK canonical) skipped

    @property
    def candidates(self) -> int:
        return len(self.pairs) + len(self.ambiguous) + len(self.conflicts) + len(self.chains) + len(self.blocked)


def plan_alias_merges(
    attack_rows: Iterable[Mapping[str, Any]],
    reference_pairs: Sequence[Tuple[str, str]],
    reference: Optional[CanonicalReference] = None,
) -> MergePlan:
    """Combine the two rules' candidates into the pairs to merge.

    ``attack_rows`` are the ATT&CK-alias candidates (``duplicate_name``, ``canonical_names``); a
    duplicate that is an alias of more than one ATT&CK node is ambiguous. ``reference_pairs`` come
    from ``reference_merge_candidates``. A duplicate the two rules give different canonicals is a
    conflict, and a node that would be both a canonical and a duplicate in this run is not merged
    as a duplicate (no chains, no cycles). Skipped pairs are listed, never merged.

    With ``reference``, the reviewed reference also checks the ATT&CK-alias pairs. A canonical's
    ``aliases`` hold ATT&CK's aliases and every name merged into it, so the ATT&CK rule alone
    would keep folding a name a reviewer has since marked never_merge. A pair whose duplicate the
    reference marks ambiguous or never_merge is ``blocked``. A pair whose duplicate it gives to
    another actor, or keeps as an actor of its own, is a conflict. A name the reference does not
    list is left to the ATT&CK rule."""
    proposals: Dict[str, Dict[str, Set[str]]] = {}  # duplicate -> canonical -> rules
    ambiguous: List[Tuple[str, List[str]]] = []
    blocked: List[Tuple[str, str]] = []
    for row in attack_rows:
        duplicate = row.get("duplicate_name")
        canonicals = sorted({c for c in (row.get("canonical_names") or []) if c})
        if not duplicate or not canonicals:
            continue
        if len(canonicals) > 1:
            ambiguous.append((duplicate, canonicals))
            continue
        canonical = canonicals[0]
        if reference is not None:
            duplicate_key = name_key(duplicate)
            if duplicate_key in reference.blocked:
                blocked.append((duplicate, canonical))
                continue
            owner = reference.owners.get(duplicate_key)
            if owner is not None and owner != name_key(canonical):
                # The reference's own answer competes with the ATT&CK rule's: a conflict below.
                proposals.setdefault(duplicate, {}).setdefault(owner, set()).add("reference")
        proposals.setdefault(duplicate, {}).setdefault(canonical, set()).add("attack")
    ambiguous_names = {d for d, _ in ambiguous}
    for duplicate, canonical in reference_pairs:
        if duplicate in ambiguous_names:
            # ATT&CK lists the name under several groups: the reference does not settle it.
            ambiguous = [(d, sorted(set(c) | {canonical})) if d == duplicate else (d, c) for d, c in ambiguous]
            continue
        proposals.setdefault(duplicate, {}).setdefault(canonical, set()).add("reference")

    conflicts = sorted((d, sorted(c)) for d, c in proposals.items() if len(c) > 1)
    single = {d: next(iter(c.items())) for d, c in proposals.items() if len(c) == 1}
    canonical_names = {canonical for canonical, _ in single.values()}
    chains = sorted((d, c) for d, (c, _) in single.items() if d in canonical_names)
    chained = {d for d, _ in chains}
    kept = {d: (c, rules) for d, (c, rules) in single.items() if d not in chained}
    reference_kept = sorted((d, c) for d, (c, rules) in kept.items() if "reference" in rules)
    return MergePlan(
        pairs=sorted((c, d) for d, (c, _) in kept.items()),
        reference_canonicals=sorted({c for _, c in reference_kept}),
        reference_pairs=reference_kept,
        from_attack=sum(1 for _, rules in kept.values() if "attack" in rules),
        from_reference=len(reference_kept),
        ambiguous=sorted(ambiguous),
        conflicts=conflicts,
        chains=chains,
        blocked=sorted(blocked),
    )


__all__ = [
    "DEFAULT_REFERENCE_PATH",
    "MAX_REFERENCE_BYTES",
    "MITRE_SOURCE",
    "REFERENCE_PATH_ENV",
    "SCHEMA_VERSION",
    "CanonicalReference",
    "MergePlan",
    "ReferenceUnavailable",
    "load_canonical_reference",
    "name_key",
    "plan_alias_merges",
    "reference_merge_candidates",
    "validate_reference",
]
