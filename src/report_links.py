"""Report links: what a report record links to in the graph (2026-11-28).

A report node (``report_nodes``) states its members: an OTX pulse (``ThreatReport``) lists indicators, CVEs, malware
families, adversaries, ATT&CK ids and industries. The MISP -> Neo4j sync links the node to the graph's nodes of
those members, one link type each, after every attribute of the run is written (the targets are then in the graph).
This module is the pure part of that: from a record and a link context it plans the links (``plan_links``); the
link writer (``Neo4jClient.write_report_links``) MATCHes the targets (a link never creates a node) and replaces a
record's links of a type exactly.

``ThreatReport`` link types and their members, in order:

* ``REPORTS_INDICATOR`` -> ``Indicator {indicator_type, value}``: the record's ``indicators`` pairs that are no
  ``vulnerability``, each keyed by ``graph_member_keys.record_pair_key`` (MISP's rules on save, then the sync's own
  key); distinct keys, the first pair of a key wins. A pair the sync makes no Indicator of counts as unkeyable.
* ``REPORTS_CVE`` -> ``CVE {cve_id}``: the record's ``cve_ids`` (``graph_member_keys.record_cve_key``), never the
  ``vulnerability`` pairs (a capped list can leave a CVE out; ``cve_ids`` keeps every one).
* ``REPORTS_MALWARE`` -> ``Malware {name}``: each family name by the rule of ``build_relationships`` step 9b (the
  rule the pulse's indicators are linked to their families by): ``family = lower(trim(name))``; the variants
  ``family`` and ``family`` without its ATT&CK software id (``attack_software_names.CYPHER_SOFTWARE_ID_SUFFIX``),
  each replaced by the node the twin merge folded it into (``folded_family_names``); blank and placeholder names
  dropped; every variant that is a ``Malware`` node is a target. Never the nodes' ``aliases`` (untrusted, every source
  writes them) and never ``family_resolution``'s alias rule: ``QBot`` links ``qbot``, never ``qakbot``.
* ``REPORTS_ACTOR`` -> ``ThreatActor {name}``: the adversary names ``report_actor_names`` keeps (the OTX collector's
  chain), each resolved in order to (1) the node named by its key (``canonical_threat_actors.name_key``), (2) the
  node named by the canonical threat-actor reference (``reference.canonical_for``), (3) the one node whose
  ``merged_from`` holds its key (the actor alias merge folded a node of that name into it). No alias step. The names
  the chain drops (reviewed as no actors, named as the pulse's malware, country or state names) are counted apart.
* ``REPORTS_TECHNIQUE`` -> ``Technique {mitre_id}``: each ``attack_ids`` value trimmed and upper case; a tactic id
  (``TA`` and four digits) is kept on the node (``cited_tactic_ids``, at most 50) and not linked; a technique id
  (``T`` and four digits, optionally ``.`` and three) is translated to its successor when ATT&CK revoked it
  (``attack_revoked``) and linked; anything else is an invalid id (``invalid_attack_ids``). One link per technique;
  its ``cited_ids`` are the stated ids that name it, sorted, when one of them is not its own id.
* ``STATES_TARGETED_SECTOR`` -> ``Sector {name}``: the zones the record's ``industries`` state
  (``config.otx_industry_zones``, ``global`` left out), each with the industries that map to it
  (``cited_industries``, at most 20, in the record's order).

Every link carries ``source_report`` at confidence 1.0, the record's ref, source and MISP events, the report's TLP and
the type's ``link_version``: a digest of the type's rule version (``LinkContext.rule_versions``), its members as the
record states them (after the rules above, before any graph lookup), the report's TLP and its MISP events. A record
is relinked for a type when the stored version differs (a rule, TLP or event changed). A restricted report (not
white, clear or green) keeps its links, but its links and node hold no stated text: no ``cited_names`` or
``cited_industries``, and the node's ``malware_names``, ``actor_names`` and ``invalid_attack_ids`` are None
(``report_nodes.LINK_PHASE_STATED_LISTS``); ``cited_ids`` stay (ids). Its versions also digest the record's digest,
so a version cannot confirm a guessed name.

A ``VulnerabilityAdvisory`` record plans no link here.

The link context (``build_link_context``, ``load_link_context``) is built once per link pass: the canonical
threat-actor reference, the revoked ATT&CK id map, the folded malware names (``CYPHER_FOLDED_FAMILIES_READ``) and the
``ThreatActor`` names with their ``merged_from`` lists (``CYPHER_LINK_ACTORS_READ``), read in one go by
``Neo4jClient.report_link_context_rows``.

Pure apart from ``load_link_context`` (one read through the client) and the lazy ``config`` import of the sector rule;
logs counts only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Set, Tuple

import report_nodes
import report_records
from attack_revoked import RevokedAttackIds, load_revoked_ids
from attack_software_names import CYPHER_FOLDED_FAMILIES_READ, CYPHER_SOFTWARE_ID_SUFFIX, folded_family_names
from canonical_threat_actors import MITRE_SOURCE, CanonicalReference, name_key
from graph_member_keys import record_cve_key, record_pair_key
from node_identity import _REJECTED_PLACEHOLDER_NAMES
from report_actor_names import report_actor_names

logger = logging.getLogger(__name__)

THREAT_REPORT = report_nodes.THREAT_REPORT
VULNERABILITY_ADVISORY = report_nodes.VULNERABILITY_ADVISORY

REPORTS_INDICATOR = "REPORTS_INDICATOR"
REPORTS_CVE = "REPORTS_CVE"
REPORTS_MALWARE = "REPORTS_MALWARE"
REPORTS_ACTOR = "REPORTS_ACTOR"
REPORTS_TECHNIQUE = "REPORTS_TECHNIQUE"
STATES_TARGETED_SECTOR = "STATES_TARGETED_SECTOR"

# The link types of each report label, in the order a record's links are planned and written.
THREAT_REPORT_LINK_TYPES: Tuple[str, ...] = (
    REPORTS_INDICATOR,
    REPORTS_CVE,
    REPORTS_MALWARE,
    REPORTS_ACTOR,
    REPORTS_TECHNIQUE,
    STATES_TARGETED_SECTOR,
)
LINK_TYPES: Dict[str, Tuple[str, ...]] = {THREAT_REPORT: THREAT_REPORT_LINK_TYPES, VULNERABILITY_ADVISORY: ()}
REPORT_LINK_TYPES: Tuple[str, ...] = tuple(t for types in LINK_TYPES.values() for t in types)


class LinkTarget(NamedTuple):
    """The node a link type ends at: its label and its key, as ``(node property, row field)`` pairs."""

    label: str
    keys: Tuple[Tuple[str, str], ...]


LINK_TARGETS: Dict[str, LinkTarget] = {
    REPORTS_INDICATOR: LinkTarget("Indicator", (("indicator_type", "indicator_type"), ("value", "value"))),
    REPORTS_CVE: LinkTarget("CVE", (("cve_id", "cve_id"),)),
    REPORTS_MALWARE: LinkTarget("Malware", (("name", "name"),)),
    REPORTS_ACTOR: LinkTarget("ThreatActor", (("name", "name"),)),
    REPORTS_TECHNIQUE: LinkTarget("Technique", (("mitre_id", "mitre_id"),)),
    STATES_TARGETED_SECTOR: LinkTarget("Sector", (("name", "sector"),)),
}
# The list a link type carries beside its provenance (build spec §3.5); the stated-text ones are None on the rows of a
# restricted report.
CITED_LISTS: Dict[str, str] = {
    REPORTS_MALWARE: "cited_names",
    REPORTS_ACTOR: "cited_names",
    REPORTS_TECHNIQUE: "cited_ids",
    STATES_TARGETED_SECTOR: "cited_industries",
}
STATED_TEXT_LISTS: FrozenSet[str] = frozenset({"cited_names", "cited_industries"})
# The member kind of each type: the ``<kind>_linked`` / ``unresolved_<kind>`` node counters and the sync's
# ``report_members_unresolved`` stats (``run_misp_to_neo4j.REPORT_MEMBER_KINDS``).
MEMBER_KINDS: Dict[str, str] = {
    REPORTS_INDICATOR: "indicators",
    REPORTS_CVE: "cves",
    REPORTS_MALWARE: "malware",
    REPORTS_ACTOR: "actors",
    REPORTS_TECHNIQUE: "techniques",
    STATES_TARGETED_SECTOR: "sectors",
}

# Evidence labels (build spec §3.5, B1, B2): every planned link states its record; the capped join's links (members
# beyond a capped record's list, joined through the items' ``source_refs``) are ``otx_pulse_attribute``.
MATCH_TYPE = "source_report"
CONFIDENCE = 1.0
BEYOND_LIST_MATCH_TYPE = "otx_pulse_attribute"
BEYOND_LIST_CONFIDENCE = 0.9

# The rule of each type; ``rule_versions`` adds the version of the tables a rule reads. Bump a base when its rule
# changes in a way its members do not show (its members are in the type's ``link_version`` anyway).
RULE_VERSION_BASES: Dict[str, str] = {
    REPORTS_INDICATOR: "keys-v1",
    REPORTS_CVE: "cve-v1",
    REPORTS_MALWARE: "mal-v1",
    REPORTS_ACTOR: "act-v1",
    REPORTS_TECHNIQUE: "tech-v1",
    STATES_TARGETED_SECTOR: "sec-v1",
}

# The ThreatReport node keys each type's rebuild writes (``report_nodes.LINK_PHASE_NODE_PROPS``, pinned by a test):
# ``indicators_beyond_list``, ``indicators_beyond_cap_unlinked`` and ``links_write_id_indicators`` come from the
# capped join; the rest of ``NODE_LINK_STATE`` belongs to the node, not to a type.
TYPE_NODE_COUNTERS: Dict[str, Tuple[str, ...]] = {
    REPORTS_INDICATOR: (
        "indicator_keys",
        "indicators_unkeyable",
        "indicators_linked",
        "unresolved_indicators",
        "indicators_beyond_list",
        "indicators_beyond_cap_unlinked",
        "links_write_id_indicators",
    ),
    REPORTS_CVE: ("cves_linked", "unresolved_cves"),
    REPORTS_MALWARE: ("malware_names", "malware_linked", "unresolved_malware"),
    REPORTS_ACTOR: ("actor_names", "actor_names_dropped", "actors_linked", "unresolved_actors"),
    REPORTS_TECHNIQUE: (
        "technique_ids",
        "techniques_linked",
        "unresolved_techniques",
        "revoked_ids_translated",
        "invalid_attack_ids",
        "cited_tactic_ids",
    ),
    STATES_TARGETED_SECTOR: ("sectors_linked", "unresolved_sectors"),
}
NODE_LINK_STATE: Tuple[str, ...] = (
    "unresolved_total",
    "link_versions",
    "link_rules",
    "links_pending",
    "links_retry_count",
    "links_retry_after",
    "links_updated_at",
)

CITED_TACTIC_IDS_MAX = 50
CITED_INDUSTRIES_MAX = 20
# A stated name longer than this stays a member (it is resolved and linked) but is left out whole of the node's name
# lists and of ``cited_names`` (build spec §3.6: names over their cap are left out whole; the record's own name cap).
STATED_NAME_MAX_CHARS = report_records.NAME_MAX_CHARS

_TECHNIQUE_ID_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_TACTIC_ID_RE = re.compile(r"TA[0-9]{4}")
# Step 9b removes the id with ``apoc.text.replace`` and this Java pattern; ASCII ``\s`` / ``\S``, as Java's.
_SOFTWARE_ID_SUFFIX_RE = re.compile(CYPHER_SOFTWARE_ID_SUFFIX, re.ASCII)

# The ``ThreatActor`` names and the names the actor alias merge folded into each (``merged_from``), for step 3 of the
# actor resolution. One row per node.
CYPHER_LINK_ACTORS_READ = "MATCH (a:ThreatActor) RETURN a.name AS name, a.merged_from AS merged_from"


def _digest(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _sha12(value: Any) -> str:
    return _digest(value)[:12]


def _sha16(value: Any) -> str:
    return _digest(value)[:16]


def _as_list(value: Any) -> List[Any]:
    """A stored list property as a list: a scalar (the actor merge's APOC ``combine`` can store a one-element list
    as its element) is one item, None is none."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


# --------------------------------------------------------------------------- #
# The link context
# --------------------------------------------------------------------------- #


def reference_version(reference: Optional[CanonicalReference]) -> str:
    """``sha12`` of what the canonical threat-actor reference decides for report links: which names are actors and
    of which canonical actor, which are ambiguous and which are no actors (``owners``, ``blocked``, ``not_actors``);
    ``none`` without a reference. A new reference file whose decisions are the same keeps the version."""
    if reference is None:
        return "none"
    return _sha12(
        {
            "owners": sorted(reference.owners.items()),
            "blocked": sorted(reference.blocked),
            "not_actors": sorted(reference.not_actors),
        }
    )


def rule_versions(
    reference: Optional[CanonicalReference],
    revoked: RevokedAttackIds,
    industry_aliases: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """The rule version of each ThreatReport link type (build spec PR5-4 item 7): the rule's base
    (``RULE_VERSION_BASES``) and the version of each table it reads: the actor reference
    (``act-v1+ref:<reference_version>``), the revoked ATT&CK id map (``tech-v1+rev:<map version>``, ``none`` when the
    map is not loaded) and the OTX industry table (``sec-v1+ind:<sha12 of config.OTX_INDUSTRY_ZONE_ALIASES>``)."""
    if industry_aliases is None:
        import config

        industry_aliases = config.OTX_INDUSTRY_ZONE_ALIASES
    revoked_version = revoked.version if revoked.loaded and revoked.version else "none"
    return {
        REPORTS_INDICATOR: RULE_VERSION_BASES[REPORTS_INDICATOR],
        REPORTS_CVE: RULE_VERSION_BASES[REPORTS_CVE],
        REPORTS_MALWARE: RULE_VERSION_BASES[REPORTS_MALWARE],
        REPORTS_ACTOR: f"{RULE_VERSION_BASES[REPORTS_ACTOR]}+ref:{reference_version(reference)}",
        REPORTS_TECHNIQUE: f"{RULE_VERSION_BASES[REPORTS_TECHNIQUE]}+rev:{revoked_version}",
        STATES_TARGETED_SECTOR: f"{RULE_VERSION_BASES[STATES_TARGETED_SECTOR]}+ind:{_sha12(dict(industry_aliases))}",
    }


def link_rules_string(versions: Mapping[str, str], label: str) -> str:
    """The canonical string of the rule versions of *label*'s link types (``"TYPE=version;..."``, sorted by type):
    a report node's ``link_rules``. Empty for a label without link types."""
    return ";".join(f"{rel_type}={versions[rel_type]}" for rel_type in sorted(LINK_TYPES[label]))


def parse_link_versions(value: Any) -> Dict[str, str]:
    """A node's stored ``link_versions`` (``["TYPE:version", ...]``) as ``{type: version}``; an entry that is not
    ``TYPE:version`` is ignored (the type is then due)."""
    out: Dict[str, str] = {}
    for entry in _as_list(value):
        if isinstance(entry, str) and ":" in entry:
            rel_type, _sep, version = entry.partition(":")
            if rel_type and version:
                out[rel_type] = version
    return out


@dataclass(frozen=True)
class LinkContext:
    """What the plan of every record of one link pass reads beyond the record (``build_link_context``).

    ``actor_nodes``: the ``ThreatActor`` names; ``actor_merged_into``: a name the actor alias merge folded (a
    ``merged_from`` entry, by its key) -> the one node that holds it (a key held by two nodes is left out and counted
    in ``actor_merged_ambiguous``); ``folded_families``: a folded ``Malware`` name -> the node it was folded into
    (``attack_software_names.folded_family_names``); ``rule_versions``: ``rule_versions(...)``; ``max_value_bytes``:
    the sync's attribute value cap (``graph_member_keys``' default when None)."""

    reference: Optional[CanonicalReference]
    revoked: RevokedAttackIds
    folded_families: Mapping[str, str] = field(default_factory=dict)
    actor_nodes: FrozenSet[str] = frozenset()
    actor_merged_into: Mapping[str, str] = field(default_factory=dict)
    actor_merged_ambiguous: int = 0
    rule_versions: Mapping[str, str] = field(default_factory=dict)
    max_value_bytes: Optional[int] = None

    def link_rules(self, label: str) -> str:
        """*label*'s ``link_rules`` (``link_rules_string``)."""
        return link_rules_string(self.rule_versions, label)

    def resolve_actor(self, name: str) -> Tuple[Optional[str], Optional[str]]:
        """``(node name, step)`` of the ``ThreatActor`` a kept adversary name links to, step ``name`` (the node of its
        key), ``canonical`` (the node of its canonical actor) or ``merged_from`` (the node it was folded into); or
        ``(None, None)``."""
        key = name_key(name)
        if not key:
            return None, None
        if key in self.actor_nodes:
            return key, "name"
        canonical = self.reference.canonical_for(name) if self.reference is not None else None
        if canonical and canonical in self.actor_nodes:
            return canonical, "canonical"
        merged = self.actor_merged_into.get(key)
        if merged:
            return merged, "merged_from"
        return None, None


def build_link_context(
    *,
    reference: Optional[CanonicalReference],
    revoked: RevokedAttackIds,
    malware_rows: Iterable[Mapping[str, Any]] = (),
    actor_rows: Iterable[Mapping[str, Any]] = (),
    max_value_bytes: Optional[int] = None,
    industry_aliases: Optional[Mapping[str, str]] = None,
) -> LinkContext:
    """The link context of one link pass from what the pass read: *malware_rows* (``CYPHER_FOLDED_FAMILIES_READ``:
    ``name``, ``merged_from``, ``mitre``) and *actor_rows* (``CYPHER_LINK_ACTORS_READ``: ``name``, ``merged_from``),
    with the canonical threat-actor *reference* (None when unavailable) and the revoked ATT&CK id map *revoked*."""
    actor_nodes: Set[str] = set()
    holders: Dict[str, Set[str]] = {}
    for row in actor_rows:
        if not isinstance(row, Mapping):
            continue
        node = row.get("name")
        if not isinstance(node, str) or not node:
            continue
        actor_nodes.add(node)
        for entry in _as_list(row.get("merged_from")):
            key = name_key(entry)
            if key and key != node:
                holders.setdefault(key, set()).add(node)
    merged_into = {key: next(iter(nodes)) for key, nodes in holders.items() if len(nodes) == 1}
    ambiguous = sum(1 for nodes in holders.values() if len(nodes) > 1)
    folded = folded_family_names(row for row in malware_rows if isinstance(row, Mapping))
    return LinkContext(
        reference=reference,
        revoked=revoked,
        folded_families=folded,
        actor_nodes=frozenset(actor_nodes),
        actor_merged_into=merged_into,
        actor_merged_ambiguous=ambiguous,
        rule_versions=rule_versions(reference, revoked, industry_aliases),
        max_value_bytes=max_value_bytes,
    )


def load_link_context(
    client: Any,
    *,
    reference: Optional[CanonicalReference],
    revoked: Optional[RevokedAttackIds] = None,
    max_value_bytes: Optional[int] = None,
) -> Optional[LinkContext]:
    """The link context of a pass, read through *client* (``Neo4jClient.report_link_context_rows``: one read of the
    folded malware names and the actor names); None when the read failed (the client logged it): the pass then links
    nothing. *revoked* defaults to ``attack_revoked.load_revoked_ids()``. Logs one INFO line of counts."""
    rows = client.report_link_context_rows()
    if rows is None:
        return None
    malware_rows, actor_rows = rows
    ctx = build_link_context(
        reference=reference,
        revoked=revoked if revoked is not None else load_revoked_ids(),
        malware_rows=malware_rows,
        actor_rows=actor_rows,
        max_value_bytes=max_value_bytes,
    )
    logger.info(
        "[REPORT-LINK] context: %d ThreatActor nodes, %d folded actor names (%d held by several nodes, not used), "
        "%d folded Malware names; actor reference %s, revoked ATT&CK map %s",
        len(ctx.actor_nodes),
        len(ctx.actor_merged_into),
        ctx.actor_merged_ambiguous,
        len(ctx.folded_families),
        "loaded" if reference is not None else "unavailable",
        ctx.revoked.version if ctx.revoked.loaded else "not loaded",
    )
    return ctx


# --------------------------------------------------------------------------- #
# The plan
# --------------------------------------------------------------------------- #


class TypeLinks(NamedTuple):
    """One link type of one record's plan.

    ``rows``: one per target, the parameters of the type's template (the target's key fields, the type's cited list,
    the provenance, ``link_version``) and ``members``, the indices of the record's members the target stands for;
    ``members``: how many members the record states for the type (distinct keys, ids, families, names, zones), the
    base of its unresolved count; ``unresolvable``: those with no candidate target at all (a placeholder family, an
    actor name no node has), which no row names; ``counters``: the node counters the plan decides
    (``TYPE_NODE_COUNTERS``); ``inputs``: the canonical members the ``link_version`` digests; ``notes``: counts for the
    logs (no node property)."""

    rel_type: str
    rows: Tuple[Dict[str, Any], ...]
    members: int
    unresolvable: int
    counters: Dict[str, Any]
    inputs: Any
    link_version: str
    notes: Dict[str, int]


@dataclass(frozen=True)
class ReportLinkPlan:
    """The links of one report record (``plan_links``): per link type of its label, in ``LINK_TYPES`` order."""

    record_ref: str
    label: str
    source: str
    tlp: str
    restricted: bool
    misp_event_ids: Tuple[str, ...]
    indicator_count: int
    indicators_listed: int
    types: Dict[str, TypeLinks]
    link_rules: str

    @property
    def capped(self) -> bool:
        """Whether the record lists fewer indicators than the pulse holds (the capped join links the others)."""
        return self.indicator_count > self.indicators_listed

    @property
    def link_versions(self) -> List[str]:
        """The node's ``link_versions``: ``"TYPE:version"`` per type, in ``LINK_TYPES`` order."""
        return [f"{rel_type}:{links.link_version}" for rel_type, links in self.types.items()]

    def version_of(self, rel_type: str) -> str:
        return self.types[rel_type].link_version


class _Draft(NamedTuple):
    targets: List[Dict[str, Any]]  # key fields, the cited list (when the type has one) and ``members``
    members: int
    unresolvable: int
    counters: Dict[str, Any]
    inputs: Any
    notes: Dict[str, int]


def _stated_names(names: Iterable[str]) -> Optional[List[str]]:
    """A node's or edge's list of stated names: each at most ``STATED_NAME_MAX_CHARS`` characters (a longer one left
    out whole), de-duplicated in order; None for none."""
    out: List[str] = []
    for name in names:
        if isinstance(name, str) and name and len(name) <= STATED_NAME_MAX_CHARS and name not in out:
            out.append(name)
    return out or None


def _indicators(record: Mapping[str, Any], ctx: LinkContext) -> _Draft:
    keys: Dict[Tuple[str, str], int] = {}
    unkeyable = 0
    for pair in record.get("indicators") or []:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            unkeyable += 1
            continue
        misp_type, value = pair
        if misp_type == "vulnerability":
            continue  # a CVE: ``REPORTS_CVE`` links ``cve_ids``
        key = record_pair_key(misp_type, value, max_value_bytes=ctx.max_value_bytes)
        if key is None:
            unkeyable += 1
        elif key not in keys:
            keys[key] = len(keys)
    targets = [{"indicator_type": t, "value": v, "members": [i]} for (t, v), i in keys.items()]
    listed = len(record.get("indicators") or [])
    capped = int(record.get("indicator_count") or 0) > listed
    return _Draft(
        targets,
        len(keys),
        0,
        {"indicator_keys": len(keys), "indicators_unkeyable": unkeyable},
        {"keys": sorted([t, v] for t, v in keys), "unkeyable": unkeyable, "capped": capped},
        {},
    )


def _cves(record: Mapping[str, Any]) -> _Draft:
    cves: Dict[str, int] = {}
    for value in record.get("cve_ids") or []:
        key = record_cve_key(value)
        if key and key not in cves:
            cves[key] = len(cves)
    targets = [{"cve_id": cve, "members": [i]} for cve, i in cves.items()]
    return _Draft(targets, len(cves), 0, {}, {"cves": sorted(cves)}, {})


def family_variants(family: str, folded_families: Mapping[str, str]) -> List[str]:
    """The ``Malware`` names step 9b looks the canonical family name *family* (``lower(trim(name))``) up by
    (``attack_software_names.cypher_family_name_variants``, then its ``WHERE``): *family* and *family* without its
    ATT&CK software id, each replaced by the node the twin merge folded it into, de-duplicated in that order, blank and
    placeholder names (``node_identity._REJECTED_PLACEHOLDER_NAMES``, as the step's list) left out."""
    variants: List[str] = []
    for name in (family, _SOFTWARE_ID_SUFFIX_RE.sub("", family).strip()):
        name = folded_families.get(name, name)
        if name not in variants:
            variants.append(name)
    return [name for name in variants if name and name not in _REJECTED_PLACEHOLDER_NAMES]


def _malware(record: Mapping[str, Any], ctx: LinkContext, restricted: bool) -> _Draft:
    names = [n for n in record.get("malware_families") or [] if isinstance(n, str) and n.strip()]
    families: Dict[str, List[str]] = {}
    for raw in names:
        families.setdefault(raw.strip().lower(), []).append(raw)
    rows: Dict[str, Dict[str, Any]] = {}
    unresolvable = 0
    for index, (family, raws) in enumerate(families.items()):
        variants = family_variants(family, ctx.folded_families)
        if not variants:
            unresolvable += 1
            continue
        for variant in variants:
            row = rows.setdefault(variant, {"name": variant, "cited": [], "members": []})
            row["members"].append(index)
            if family != variant:
                row["cited"].extend(raws)
    targets = [
        {
            "name": row["name"],
            "cited_names": None if restricted else _stated_names(sorted(set(row["cited"]))),
            "members": row["members"],
        }
        for row in rows.values()
    ]
    return _Draft(
        targets,
        len(families),
        unresolvable,
        {"malware_names": _stated_names(names)},
        {"names": sorted(set(names))},
        {"placeholder_families": unresolvable},
    )


def _actors(record: Mapping[str, Any], ctx: LinkContext, restricted: bool) -> _Draft:
    chain = report_actor_names(record.get("adversary"), record.get("malware_families"), ctx.reference)
    members: Dict[str, List[str]] = {}
    for name in chain.kept:
        key = name_key(name)
        if key:
            members.setdefault(key, []).append(name)
    rows: Dict[str, Dict[str, Any]] = {}
    unresolvable = 0
    steps = {"name": 0, "canonical": 0, "merged_from": 0}
    for index, (key, raws) in enumerate(members.items()):
        target, step = ctx.resolve_actor(raws[0])
        if target is None or step is None:
            unresolvable += 1
            continue
        steps[step] += 1
        row = rows.setdefault(target, {"name": target, "cited": [], "members": []})
        row["members"].append(index)
        if key != target:
            row["cited"].extend(raws)
    dropped = len(chain.not_actors) + len(chain.named_as_family) + len(chain.geopolitical)
    targets = [
        {
            "name": row["name"],
            "cited_names": None if restricted else _stated_names(sorted(set(row["cited"]))),
            "members": row["members"],
        }
        for row in rows.values()
    ]
    notes = {f"resolved_by_{step}": n for step, n in steps.items()}
    return _Draft(
        targets,
        len(members),
        unresolvable,
        {"actor_names": _stated_names(chain.kept), "actor_names_dropped": dropped},
        {"names": sorted(set(chain.kept)), "dropped": dropped},
        notes,
    )


def _techniques(record: Mapping[str, Any], ctx: LinkContext) -> _Draft:
    stated: Dict[str, Set[str]] = {}
    tactics: Set[str] = set()
    invalid: List[str] = []
    for raw in record.get("attack_ids") or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        value = raw.strip()
        upper = value.upper()
        if _TACTIC_ID_RE.fullmatch(upper):
            tactics.add(upper)
        elif _TECHNIQUE_ID_RE.fullmatch(upper):
            target = ctx.revoked.translate_technique(upper)
            stated.setdefault(str(target), set()).add(upper)
        elif value not in invalid:
            invalid.append(value)
    targets: List[Dict[str, Any]] = []
    translated = 0
    for index, (mitre_id, ids) in enumerate(stated.items()):
        translated += sum(1 for stated_id in ids if stated_id != mitre_id)
        cited = sorted(ids) if any(stated_id != mitre_id for stated_id in ids) else None
        targets.append({"mitre_id": mitre_id, "cited_ids": cited, "members": [index]})
    counters = {
        "technique_ids": sorted(stated) or None,
        "revoked_ids_translated": translated,
        "invalid_attack_ids": sorted(invalid) or None,
        "cited_tactic_ids": sorted(tactics)[:CITED_TACTIC_IDS_MAX] or None,
    }
    inputs = {
        "techniques": sorted([t["mitre_id"], t["cited_ids"] or []] for t in targets),
        "tactics": sorted(tactics),
        "invalid": sorted(invalid),
    }
    return _Draft(targets, len(stated), 0, counters, inputs, {"tactic_ids": len(tactics), "invalid_ids": len(invalid)})


def _sectors(record: Mapping[str, Any], restricted: bool) -> _Draft:
    import config

    industries = [i for i in record.get("industries") or [] if isinstance(i, str) and i.strip()]
    zones = [zone for zone in config.otx_industry_zones(industries) if zone != "global"]
    targets: List[Dict[str, Any]] = []
    inputs: List[List[Any]] = []
    for index, zone in enumerate(zones):
        cited = [i for i in industries if zone in config.otx_industry_zones([i])][:CITED_INDUSTRIES_MAX]
        targets.append(
            {"sector": zone, "cited_industries": None if restricted else (cited or None), "members": [index]}
        )
        inputs.append([zone, cited])
    return _Draft(targets, len(zones), 0, {}, {"sectors": sorted(inputs)}, {})


def _threat_report_drafts(record: Mapping[str, Any], ctx: LinkContext, restricted: bool) -> Dict[str, _Draft]:
    return {
        REPORTS_INDICATOR: _indicators(record, ctx),
        REPORTS_CVE: _cves(record),
        REPORTS_MALWARE: _malware(record, ctx, restricted),
        REPORTS_ACTOR: _actors(record, ctx, restricted),
        REPORTS_TECHNIQUE: _techniques(record, ctx),
        STATES_TARGETED_SECTOR: _sectors(record, restricted),
    }


def link_version(
    rel_type: str,
    rule_version: str,
    inputs: Any,
    tlp: str,
    misp_event_ids: Iterable[str],
    record_digest: Optional[str] = None,
) -> str:
    """``sha16`` of the canonical JSON of the type, its rule version, its canonical *inputs*, the gating *tlp* and the
    sorted MISP event ids (the links carry the events), and, for a restricted record, its *record_digest*."""
    payload: List[Any] = [rel_type, rule_version, inputs, tlp, sorted(set(misp_event_ids))]
    if record_digest is not None:
        payload.append(record_digest)
    return _sha16(payload)


def plan_links(
    record: Mapping[str, Any],
    ctx: LinkContext,
    *,
    tlp: Optional[str] = None,
    misp_event_ids: Optional[Iterable[Any]] = None,
) -> ReportLinkPlan:
    """The links of the report *record* (a normalised record, ``report_records.build_record``) under the link context
    *ctx* (build spec PR5-4).

    *tlp*: the gating TLP of the report's node (``report_records.sync_gating_tlp``; a level it does not name counts
    as amber); without it the record's own (``report_records.gating_tlp``). *misp_event_ids*: the node's MISP events,
    which every link carries. ``ValueError`` for a record of no report source. A ``VulnerabilityAdvisory`` record
    plans no link type here."""
    source = record.get("source")
    label = report_records.report_label(source if isinstance(source, str) else "")
    if tlp is None:
        gating = report_records.gating_tlp(record)
    else:
        gating = report_records.tlp_level(tlp) or report_records.UNKNOWN_TLP_GATES_AS
    restricted = gating not in report_records.PUBLIC_TLP
    event_ids = tuple(dict.fromkeys(str(e) for e in (misp_event_ids or ()) if e is not None and str(e)))
    record_ref = str(record["record_ref"])
    drafts = _threat_report_drafts(record, ctx, restricted) if label == THREAT_REPORT else {}
    stated_lists = report_nodes.LINK_PHASE_STATED_LISTS[label]
    types: Dict[str, TypeLinks] = {}
    for rel_type in LINK_TYPES[label]:
        draft = drafts[rel_type]
        version = link_version(
            rel_type,
            ctx.rule_versions[rel_type],
            draft.inputs,
            gating,
            event_ids,
            str(record.get("digest") or "") if restricted else None,
        )
        rows = tuple(
            {
                **target,
                "record_ref": record_ref,
                "source": source,
                "misp_event_ids": list(event_ids),
                "match_type": MATCH_TYPE,
                "confidence": CONFIDENCE,
                "tlp": gating,
                "link_version": version,
            }
            for target in draft.targets
        )
        counters = {k: (None if restricted and k in stated_lists else v) for k, v in draft.counters.items()}
        types[rel_type] = TypeLinks(
            rel_type, rows, draft.members, draft.unresolvable, counters, draft.inputs, version, dict(draft.notes)
        )
    listed = len(record.get("indicators") or []) if label == THREAT_REPORT else 0
    count = int(record.get("indicator_count") or 0) if label == THREAT_REPORT else 0
    return ReportLinkPlan(
        record_ref=record_ref,
        label=label,
        source=str(source),
        tlp=gating,
        restricted=restricted,
        misp_event_ids=event_ids,
        indicator_count=count,
        indicators_listed=listed,
        types=types,
        link_rules=ctx.link_rules(label),
    )


def linked_counters(links: TypeLinks, linked_members: Iterable[Any], linked_edges: int) -> Dict[str, int]:
    """The ``<kind>_linked`` and ``unresolved_<kind>`` node counters of a type after its rows were written:
    *linked_edges* links written (the rows whose target exists), *linked_members* the ``members`` of those rows (the
    writer returns them); a member counts as resolved when one of its targets was linked."""
    kind = MEMBER_KINDS[links.rel_type]
    resolved: Set[int] = set()
    for value in linked_members:
        for member in _as_list(value):
            if isinstance(member, int) and not isinstance(member, bool) and 0 <= member < links.members:
                resolved.add(member)
    return {f"{kind}_linked": int(linked_edges), f"unresolved_{kind}": links.members - len(resolved)}


__all__ = [
    "BEYOND_LIST_CONFIDENCE",
    "BEYOND_LIST_MATCH_TYPE",
    "CITED_LISTS",
    "CONFIDENCE",
    "CYPHER_FOLDED_FAMILIES_READ",
    "CYPHER_LINK_ACTORS_READ",
    "LINK_TARGETS",
    "LINK_TYPES",
    "LinkContext",
    "LinkTarget",
    "MATCH_TYPE",
    "MEMBER_KINDS",
    "MITRE_SOURCE",
    "NODE_LINK_STATE",
    "REPORT_LINK_TYPES",
    "RULE_VERSION_BASES",
    "ReportLinkPlan",
    "STATED_TEXT_LISTS",
    "THREAT_REPORT_LINK_TYPES",
    "TYPE_NODE_COUNTERS",
    "TypeLinks",
    "build_link_context",
    "family_variants",
    "link_rules_string",
    "link_version",
    "linked_counters",
    "load_link_context",
    "parse_link_versions",
    "plan_links",
    "reference_version",
    "rule_versions",
]
