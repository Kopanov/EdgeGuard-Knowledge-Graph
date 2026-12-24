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
(``report_nodes.LINK_PHASE_STATED_LISTS``); ``cited_ids`` stay (ids). Its versions digest the record's digest in
place of its members: every value a restricted version is made of is on the node already (``record_digest``,
``tlp``, ``misp_event_ids``, ``link_rules``), so a version confirms no guessed name, and the record digest changes
with every fact of the record.

``VulnerabilityAdvisory`` link types (a CISA ICS advisory, ``plan_advisory_links``):

* ``ADVISES_ON_CVE`` -> ``CVE {cve_id}``: one link per CVE of the record's ``cve_ids`` (``record_cve_key``; at most
  5,000), never one per entry (the record keeps at most 1,000 ``vulnerabilities`` entries). The entries of a CVE are
  read together: the ``summary`` of its first entry (``text_caps.cap_text``, 500 characters, markup stripped;
  ``summary_truncated``), the sorted distinct remediation categories of all of them (each matching
  ``^[a-z_]{1,64}$``; a value outside CSAF's list is stored and counted, a value that does not match is counted and
  left out) and their affected products in record order, each once (``affected_product_names``: the first 10, a name
  over 300 characters left out whole; ``affected_product_count`` exact; ``affected_products_truncated``). A CVE the
  record lists without an entry gets a link with provenance only (counted ``cves_without_entry``); a CVE with several
  entries is counted (``cves_with_several_entries``); an entry whose CVE is not one of ``cve_ids`` gives no link and is
  counted (the note ``entries_outside_cve_ids``; the collector builds ``cve_ids`` from the entries, so none is
  expected).
* ``STATES_DEPLOYMENT_SECTOR`` -> ``Sector {name}``: the zones of the advisory's canonical deployment sectors
  (``ics_sectors.normalise_sectors`` then ``deployment_zones``: the sectors where the product is deployed, never
  targeted; ``global`` never), each with the canonical CISA sector names that map to it (``cited_sectors``).

A restricted advisory keeps its links without stated text: no ``cited_sectors``, and its ``ADVISES_ON_CVE`` links hold
no ``summary``, ``summary_truncated``, ``remediation_categories``, ``affected_product_names`` or
``affected_products_truncated`` (``RESTRICTED_EDGE_TEXT``); ``affected_product_count`` stays (a count).

The enrichment merges (the actor alias merge, the Malware twin merge) move a folded node's report links to the node it
was folded into; before they do, they set the links' ``cited_names`` to what the plan gives after the merge
(``merged_cited_names``): on a rebuilt graph the link pass runs before the merges.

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
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Set, Tuple

import ics_sectors
import report_nodes
import report_records
import text_caps
from attack_revoked import RevokedAttackIds, load_revoked_ids
from attack_software_names import CYPHER_FOLDED_FAMILIES_READ, CYPHER_SOFTWARE_ID_SUFFIX, folded_family_names
from canonical_threat_actors import MITRE_SOURCE, CanonicalReference, name_key
from graph_member_keys import record_cve_key, record_pair_key
from link_records import REPORT_LINK_REMOVED_AT, cypher_folded_names
from node_identity import _REJECTED_PLACEHOLDER_NAMES
from relationship_provenance import capped_event_ids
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
ADVISES_ON_CVE = "ADVISES_ON_CVE"
STATES_DEPLOYMENT_SECTOR = "STATES_DEPLOYMENT_SECTOR"

# The link types of each report label, in the order a record's links are planned and written.
THREAT_REPORT_LINK_TYPES: Tuple[str, ...] = (
    REPORTS_INDICATOR,
    REPORTS_CVE,
    REPORTS_MALWARE,
    REPORTS_ACTOR,
    REPORTS_TECHNIQUE,
    STATES_TARGETED_SECTOR,
)
VULNERABILITY_ADVISORY_LINK_TYPES: Tuple[str, ...] = (ADVISES_ON_CVE, STATES_DEPLOYMENT_SECTOR)
LINK_TYPES: Dict[str, Tuple[str, ...]] = {
    THREAT_REPORT: THREAT_REPORT_LINK_TYPES,
    VULNERABILITY_ADVISORY: VULNERABILITY_ADVISORY_LINK_TYPES,
}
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
    ADVISES_ON_CVE: LinkTarget("CVE", (("cve_id", "cve_id"),)),
    STATES_DEPLOYMENT_SECTOR: LinkTarget("Sector", (("name", "sector"),)),
}
# The list a link type carries beside its provenance (build spec §3.5); the stated-text ones are None on the rows of a
# restricted report.
CITED_LISTS: Dict[str, str] = {
    REPORTS_MALWARE: "cited_names",
    REPORTS_ACTOR: "cited_names",
    REPORTS_TECHNIQUE: "cited_ids",
    STATES_TARGETED_SECTOR: "cited_industries",
    STATES_DEPLOYMENT_SECTOR: "cited_sectors",
}
STATED_TEXT_LISTS: FrozenSet[str] = frozenset({"cited_names", "cited_industries", "cited_sectors"})
# What an ``ADVISES_ON_CVE`` link states of its CVE beside its provenance (build spec PR6b-4, §3.5): the advisory's
# entry text, remediation categories and affected products. Every row sets each of them (None removes it).
ADVISORY_PAIR_PROPS: Tuple[str, ...] = (
    "summary",
    "summary_truncated",
    "remediation_categories",
    "affected_product_names",
    "affected_product_count",
    "affected_products_truncated",
)
# The properties of each type's links that state what the record says in its own words: None on every row of a
# restricted report (build spec §3.2). ``cited_ids`` (ids) and ``affected_product_count`` (a count) are no text.
RESTRICTED_EDGE_TEXT: Dict[str, FrozenSet[str]] = {
    rel_type: frozenset({CITED_LISTS[rel_type]} & STATED_TEXT_LISTS) if rel_type in CITED_LISTS else frozenset()
    for rel_type in REPORT_LINK_TYPES
}
RESTRICTED_EDGE_TEXT[ADVISES_ON_CVE] = frozenset(ADVISORY_PAIR_PROPS) - {"affected_product_count"}
# The member kind of each type: the ``<kind>_linked`` / ``unresolved_<kind>`` node counters and the sync's
# ``report_members_unresolved`` stats (``run_misp_to_neo4j.REPORT_MEMBER_KINDS``).
MEMBER_KINDS: Dict[str, str] = {
    REPORTS_INDICATOR: "indicators",
    REPORTS_CVE: "cves",
    REPORTS_MALWARE: "malware",
    REPORTS_ACTOR: "actors",
    REPORTS_TECHNIQUE: "techniques",
    STATES_TARGETED_SECTOR: "sectors",
    ADVISES_ON_CVE: "cves",
    STATES_DEPLOYMENT_SECTOR: "sectors",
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
    ADVISES_ON_CVE: "adv-v1",
    STATES_DEPLOYMENT_SECTOR: "dep-v1",
}

# The report node keys each type's rebuild writes (``report_nodes.LINK_PHASE_NODE_PROPS`` of the type's label, pinned
# by a test): ``indicators_beyond_list``, ``indicators_beyond_cap_unlinked`` and ``links_write_id_indicators`` come from
# the capped join; the rest of ``NODE_LINK_STATE`` belongs to the node, not to a type.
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
    ADVISES_ON_CVE: ("cves_linked", "unresolved_cves", "cves_without_entry", "cves_with_several_entries"),
    STATES_DEPLOYMENT_SECTOR: ("sectors_linked", "unresolved_sectors"),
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
# ``ADVISES_ON_CVE`` (build spec PR6b-4, §3.6, B23, B24): the entry summary's cap, the affected product names a link
# lists (the first in record order) and a name's length (a longer one is left out whole, never cut), the form of a
# stored remediation category, and CSAF's categories (2.0: mitigation, no_fix_planned, none_available, vendor_fix,
# workaround; 2.1 adds fix_planned and optional_patch): a category of the form outside the list is stored and counted.
ADVISORY_SUMMARY_CAP = text_caps.SUMMARY_CAP
AFFECTED_PRODUCT_NAMES_MAX = 10
AFFECTED_PRODUCT_NAME_MAX_CHARS = 300
REMEDIATION_CATEGORY_RE = re.compile(r"[a-z_]{1,64}")
CSAF_REMEDIATION_CATEGORIES: FrozenSet[str] = frozenset(
    {"fix_planned", "mitigation", "no_fix_planned", "none_available", "optional_patch", "vendor_fix", "workaround"}
)
# A stated name longer than this stays a member (it is resolved and linked) but is left out whole of the node's name
# lists and of ``cited_names`` (build spec §3.6: names over their cap are left out whole; the record's own name cap).
STATED_NAME_MAX_CHARS = report_records.NAME_MAX_CHARS

_TECHNIQUE_ID_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_TACTIC_ID_RE = re.compile(r"TA[0-9]{4}")
# Step 9b removes the id with ``apoc.text.replace`` and this Java pattern; ASCII ``\s`` / ``\S``, as Java's.
_SOFTWARE_ID_SUFFIX_RE = re.compile(CYPHER_SOFTWARE_ID_SUFFIX, re.ASCII)

# The ``ThreatActor`` names and the names the actor alias merge folded into each (``cypher_folded_names``), for step 3 of the
# actor resolution. One row per node.
CYPHER_LINK_ACTORS_READ = f"MATCH (a:ThreatActor) RETURN a.name AS name, {cypher_folded_names('a')} AS merged_from"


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
    """The rule version of each report link type (build spec PR5-4 item 7, PR6b-4 item 3): the rule's base
    (``RULE_VERSION_BASES``) and the version of each table it reads: the actor reference
    (``act-v1+ref:<reference_version>``), the revoked ATT&CK id map (``tech-v1+rev:<map version>``, ``none`` when the
    map is not loaded), the OTX industry table (``sec-v1+ind:<sha12 of config.OTX_INDUSTRY_ZONE_ALIASES>``), the text
    caps (``adv-v1+caps:<text_caps.TEXT_CAPS_VERSION>``) and the ICS sector tables
    (``dep-v1+<ics_sectors.ICS_SECTOR_TABLE_VERSION>``)."""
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
        ADVISES_ON_CVE: f"{RULE_VERSION_BASES[ADVISES_ON_CVE]}+caps:{text_caps.TEXT_CAPS_VERSION}",
        STATES_DEPLOYMENT_SECTOR: f"{RULE_VERSION_BASES[STATES_DEPLOYMENT_SECTOR]}+{ics_sectors.ICS_SECTOR_TABLE_VERSION}",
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


# --------------------------------------------------------------------------- #
# Which links are due (build spec PR5-7)
# --------------------------------------------------------------------------- #


def unresolved_key(rel_type: str) -> str:
    """The node counter of *rel_type*'s members without a target (``unresolved_<kind>``)."""
    return f"unresolved_{MEMBER_KINDS[rel_type]}"


def _whole(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def retry_due(state: Mapping[str, Any], now: datetime) -> bool:
    """Whether a report node's unresolved members are due for another try: ``unresolved_total`` above 0 and
    ``links_retry_after`` reached (*now*, timezone-aware). A node with unresolved members and no readable retry time
    is due (it was linked before the retry state existed, or the time is not a datetime)."""
    if _whole(state.get("unresolved_total")) <= 0:
        return False
    after = state.get("links_retry_after")
    if not isinstance(after, datetime):
        return True
    if after.tzinfo is None:
        after = after.replace(tzinfo=timezone.utc)
    return after <= now


def link_rebuild(
    plan: "ReportLinkPlan",
    state: Optional[Mapping[str, Any]],
    *,
    full: bool,
    pending: bool,
    now: datetime,
) -> Optional[Tuple[str, ...]]:
    """The link types of *plan* to rebuild this run (build spec PR5-7 item 1), in ``LINK_TYPES`` order, or None when
    nothing of the record is due.

    Every type of the record when the run is a full sync (*full*: repair semantics, B10), its node is new (*state*
    None: no stored node before this run) or its links are pending (*pending*: the node write found its content
    changed, or an earlier link write did not finish). Otherwise the types whose stored ``link_versions`` entry differs
    from the plan's, and the types with unresolved members (``unresolved_<kind>``) once the node's retry time is reached
    (``retry_due``). A record whose stored ``link_rules`` differ from the plan's while every version is the plan's (a
    node whose link state is not the one the writer leaves) rebuilds every type; a record due with no type of its own
    (a label without link types: ``()``) still gets its link state written."""
    types = tuple(plan.types)
    if full or state is None or pending:
        return types
    stored = parse_link_versions(state.get("link_versions"))
    retry = retry_due(state, now)
    due = tuple(
        t for t in types if stored.get(t) != plan.version_of(t) or (retry and _whole(state.get(unresolved_key(t))) > 0)
    )
    if due:
        return due
    if state.get("link_rules") != plan.link_rules:
        # ``()`` names a record the writer leaves out, so a label with link types rebuilds them all (2026-11-28).
        return types
    return None


def relink_due(state: Mapping[str, Any], link_rules: Mapping[str, str], now: datetime) -> bool:
    """Whether a report node whose record the run did not read is due for re-linking (build spec PR5-7 item 2): its
    links are pending, its stored ``link_rules`` are not the current ones of its label (*link_rules*: label -> the
    string ``link_rules_string`` gives; a node never linked has none), or its unresolved members are due for another
    try (``retry_due``). Never a node held out of the pass (``report_nodes.RELINK_HELD_AT`` set, 2026-11-28): its row
    did not bind when last read, so it waits until its event is listed again or a full sync writes it (the node write
    removes the hold)."""
    if state.get(report_nodes.RELINK_HELD_AT) is not None:
        return False
    if state.get("links_pending") is True:
        return True
    label = state.get("label")
    if isinstance(label, str) and label in link_rules and state.get("link_rules") != link_rules[label]:
        return True
    return retry_due(state, now)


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
        for entry in _as_list(row.get("merged_from")):
            key = name_key(entry)
            if key and key != node:
                holders.setdefault(key, set()).add(node)
    merged_into = {key: next(iter(nodes)) for key, nodes in holders.items() if len(nodes) == 1}
    return actor_nodes, merged_into, sum(1 for nodes in holders.values() if len(nodes) > 1)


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
    actor_nodes, merged_into, ambiguous = merged_actor_names(actor_rows)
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


def _capped_names(values: Iterable[Any], max_items: int, max_chars: int) -> Tuple[Optional[List[str]], bool]:
    """``(names, truncated)``: the string items of *values* of at most *max_chars* characters, the first *max_items*
    in order (None for none); *truncated* when an item was left out or the list was cut (``report_nodes``' list rule:
    an item over its cap is left out whole, never cut)."""
    kept: List[str] = []
    dropped = False
    for value in values:
        if not isinstance(value, str) or not value:
            continue
        if len(value) > max_chars:
            dropped = True
            continue
        kept.append(value)
    return (kept[:max_items] or None), dropped or len(kept) > max_items


def advisory_pair(entries: Iterable[Mapping[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """What the ``ADVISES_ON_CVE`` link of one CVE states (``ADVISORY_PAIR_PROPS``) from the advisory's entries of that
    CVE (build spec PR6b-4 item 1), and the notes ``remediation_categories_unknown`` (stored categories outside CSAF's
    list) and ``remediation_categories_dropped`` (categories not of the form ``^[a-z_]{1,64}$``, left out).

    ``summary``: ``text_caps.cap_text`` of the first entry's summary (500 characters, markup stripped), None when
    empty; ``summary_truncated``: whether it was cut. ``remediation_categories``: the sorted distinct categories of
    every entry, None for none. ``affected_product_names``: the products of every entry in record order, each once,
    the first 10 (a name over 300 characters left out whole), None for none; ``affected_product_count``: how many
    distinct products (exact); ``affected_products_truncated``: whether names were left out. No entry (a CVE the
    record lists without one): every value None (a link with provenance only)."""
    entries = [e for e in entries if isinstance(e, Mapping)]
    if not entries:
        return dict.fromkeys(ADVISORY_PAIR_PROPS), {
            "remediation_categories_unknown": 0,
            "remediation_categories_dropped": 0,
        }
    summary, summary_cut, _length = text_caps.cap_text(
        entries[0].get("summary") or "", ADVISORY_SUMMARY_CAP, older_cut=False, emphasis=True
    )
    categories: Set[str] = set()
    for entry in entries:
        for remediation in entry.get("remediations") or []:
            if isinstance(remediation, Mapping) and isinstance(remediation.get("category"), str):
                categories.add(remediation["category"])
    stored = sorted(c for c in categories if REMEDIATION_CATEGORY_RE.fullmatch(c))
    products: List[str] = []
    seen: Set[str] = set()
    for entry in entries:
        for product in entry.get("affected_products") or []:
            if isinstance(product, str) and product and product not in seen:
                seen.add(product)
                products.append(product)
    names, names_cut = _capped_names(products, AFFECTED_PRODUCT_NAMES_MAX, AFFECTED_PRODUCT_NAME_MAX_CHARS)
    pair = {
        "summary": summary or None,
        "summary_truncated": bool(summary_cut),
        "remediation_categories": stored or None,
        "affected_product_names": names,
        "affected_product_count": len(products),
        "affected_products_truncated": names_cut,
    }
    notes = {
        "remediation_categories_unknown": sum(1 for c in stored if c not in CSAF_REMEDIATION_CATEGORIES),
        "remediation_categories_dropped": len(categories) - len(stored),
    }
    return pair, notes


def _advisory_cves(record: Mapping[str, Any], restricted: bool) -> _Draft:
    entries: Dict[str, List[Mapping[str, Any]]] = {}
    for entry in record.get("vulnerabilities") or []:
        if isinstance(entry, Mapping):
            key = record_cve_key(entry.get("cve_id"))
            if key:
                entries.setdefault(key, []).append(entry)
    cves: Dict[str, int] = {}
    for value in record.get("cve_ids") or []:
        key = record_cve_key(value)
        if key and key not in cves:
            cves[key] = len(cves)
    targets: List[Dict[str, Any]] = []
    inputs: List[List[Any]] = []
    # an entry naming no CVE of ``cve_ids`` (or no valid CVE id) gives no link: counted, never dropped silently
    outside = sum(1 for e in record.get("vulnerabilities") or [] if isinstance(e, Mapping)) - sum(
        len(group) for key, group in entries.items() if key in cves
    )
    notes = {
        "remediation_categories_unknown": 0,
        "remediation_categories_dropped": 0,
        "entries_outside_cve_ids": outside,
    }
    without = several = 0
    for cve, index in cves.items():
        group = entries.get(cve) or []
        if not group:
            without += 1
        elif len(group) > 1:
            several += 1
        pair, pair_notes = advisory_pair(group)
        for key, n in pair_notes.items():
            notes[key] += n
        inputs.append([cve, [pair[key] for key in ADVISORY_PAIR_PROPS]])
        if restricted:
            pair = {
                key: (None if key in RESTRICTED_EDGE_TEXT[ADVISES_ON_CVE] else value) for key, value in pair.items()
            }
        targets.append({"cve_id": cve, **pair, "members": [index]})
    counters = {"cves_without_entry": without, "cves_with_several_entries": several}
    notes.update(counters)
    return _Draft(targets, len(cves), 0, counters, {"cves": sorted(inputs, key=lambda item: item[0])}, notes)


def _deployment_sectors(record: Mapping[str, Any], restricted: bool) -> _Draft:
    canonical, _unknown = ics_sectors.normalise_sectors(record.get("deployment_sectors") or [])
    targets: List[Dict[str, Any]] = []
    inputs: List[List[Any]] = []
    for index, zone in enumerate(ics_sectors.deployment_zones(canonical)):
        cited = [name for name in canonical if ics_sectors.deployment_zones([name]) == [zone]]
        targets.append({"sector": zone, "cited_sectors": None if restricted else (cited or None), "members": [index]})
        inputs.append([zone, cited])
    return _Draft(targets, len(targets), 0, {}, {"sectors": inputs}, {})


def _advisory_drafts(record: Mapping[str, Any], restricted: bool) -> Dict[str, _Draft]:
    return {
        ADVISES_ON_CVE: _advisory_cves(record, restricted),
        STATES_DEPLOYMENT_SECTOR: _deployment_sectors(record, restricted),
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
    sorted MISP event ids (the links carry the events), and, for a restricted record, its *record_digest* (with
    *inputs* None: ``plan_links`` never digests a restricted record's stated members)."""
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
    which every link carries. ``ValueError`` for a record of no report source. A ``ThreatReport`` record plans the
    ``THREAT_REPORT_LINK_TYPES``, a ``VulnerabilityAdvisory`` record the ``VULNERABILITY_ADVISORY_LINK_TYPES``
    (``plan_advisory_links``)."""
    source = record.get("source")
    label = report_records.report_label(source if isinstance(source, str) else "")
    if tlp is None:
        gating = report_records.gating_tlp(record)
    else:
        gating = report_records.tlp_level(tlp) or report_records.UNKNOWN_TLP_GATES_AS
    restricted = gating not in report_records.PUBLIC_TLP
    event_ids = tuple(dict.fromkeys(str(e) for e in (misp_event_ids or ()) if e is not None and str(e)))
    record_ref = str(record["record_ref"])
    if label == THREAT_REPORT:
        drafts = _threat_report_drafts(record, ctx, restricted)
    else:
        drafts = _advisory_drafts(record, restricted)
    stated_lists = report_nodes.LINK_PHASE_STATED_LISTS[label]
    types: Dict[str, TypeLinks] = {}
    for rel_type in LINK_TYPES[label]:
        draft = drafts[rel_type]
        # A restricted record's version digests its record digest in place of its stated members (2026-11-28): the
        # digest, TLP, events and rule versions are all on the node, so a version made of the stated names next to
        # them would let a graph reader confirm a guessed name the node withholds.
        version = link_version(
            rel_type,
            ctx.rule_versions[rel_type],
            None if restricted else draft.inputs,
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


def plan_advisory_links(
    record: Mapping[str, Any],
    ctx: LinkContext,
    *,
    tlp: Optional[str] = None,
    misp_event_ids: Optional[Iterable[Any]] = None,
) -> ReportLinkPlan:
    """The links of the CISA ICS advisory *record* (build spec PR6b-4): ``plan_links`` of a ``VulnerabilityAdvisory``.
    ``ADVISES_ON_CVE`` has one row per CVE of ``cve_ids`` (``advisory_pair``; a CVE without an entry gets a row with
    provenance only), ``STATES_DEPLOYMENT_SECTOR`` one row per zone of the canonical deployment sectors with the CISA
    names that map to it (``cited_sectors``). The node counters ``cves_without_entry`` and ``cves_with_several_entries``
    and the notes ``remediation_categories_unknown`` / ``remediation_categories_dropped`` are on the
    ``ADVISES_ON_CVE`` part. ``ValueError`` for a record of another source."""
    if record.get("source") != report_records.SOURCE_CISA_ICS:
        raise ValueError("not a CISA ICS advisory record")
    return plan_links(record, ctx, tlp=tlp, misp_event_ids=misp_event_ids)


def linked_counters(links: TypeLinks, linked_members: Iterable[Any], linked_edges: int) -> Dict[str, int]:
    """The ``<kind>_linked`` and ``unresolved_<kind>`` node counters of a type after its rows were written:
    *linked_edges* links written (the rows whose target exists), *linked_members* the ``members`` of those rows (the
    writer returns them); a member counts as resolved when one of its targets was linked. For REPORTS_TECHNIQUE also
    ``revoked_ids_translated``: the stated ids that differ from their technique, of the techniques linked only (a
    revoked id whose successor has no node has no link to cite it, 17i)."""
    kind = MEMBER_KINDS[links.rel_type]
    resolved: Set[int] = set()
    for value in linked_members:
        for member in _as_list(value):
            if isinstance(member, int) and not isinstance(member, bool) and 0 <= member < links.members:
                resolved.add(member)
    out = {f"{kind}_linked": int(linked_edges), f"unresolved_{kind}": links.members - len(resolved)}
    if links.rel_type == REPORTS_TECHNIQUE:
        out["revoked_ids_translated"] = sum(
            len([c for c in _as_list(row.get("cited_ids")) if c != row.get("mitre_id")])
            for row in links.rows
            if resolved & set(_as_list(row.get("members")))
        )
    return out


# --------------------------------------------------------------------------- #
# Report links through the enrichment merges
# --------------------------------------------------------------------------- #

# 2026-11-28: the enrichment merges (``enrichment_jobs``: the actor alias merge and the Malware twin merge) fold a node
# into another and move its edges, report links among them. On a rebuilt graph the link pass runs before the merges,
# so a stated name resolved to its own node (no citation); after the merge it resolves to the node the duplicate was
# folded into, which ``plan_links`` cites. The merge sets the moved links' ``cited_names`` to that list
# (``merged_cited_names``) before it moves them: the link version holds no graph state, so no later sync would.
# The link type each merged label is the target of, and the report node list of the names each type cites
# (``report_nodes.LINK_PHASE_STATED_LISTS``: None on a restricted report).
MERGED_CITED_TYPES: Dict[str, str] = {"ThreatActor": REPORTS_ACTOR, "Malware": REPORTS_MALWARE}
STATED_NAME_LISTS: Dict[str, str] = {REPORTS_ACTOR: "actor_names", REPORTS_MALWARE: "malware_names"}


def holds_stated_text(*tlps: Any) -> bool:
    """Whether a report link may hold stated text: every one of *tlps* (the report's, its links') is white, clear or
    green (§3.2; a missing or unknown level gates as amber)."""
    return all(report_records.tlp_level(level) in report_records.PUBLIC_TLP for level in tlps)


def stated_name_key(rel_type: str, name: Any) -> str:
    """The node name a name a report states resolves by first: for REPORTS_ACTOR its key
    (``canonical_threat_actors.name_key``, ``_actors``), for REPORTS_MALWARE its family (``lower(trim(name))``,
    ``_malware``); ``""`` for a blank or no string. ``ValueError`` for any other type."""
    if rel_type not in STATED_NAME_LISTS:
        raise ValueError(f"{rel_type!r} cites no stated names")
    if not isinstance(name, str) or not name.strip():
        return ""
    return name_key(name) if rel_type == REPORTS_ACTOR else name.strip().lower()


def merged_link_holds_stated_text(report_tlp: Any, edges: Iterable[Mapping[str, Any]], group_tlp: Any = None) -> bool:
    """Whether the link a report keeps to a node after an enrichment merge may hold stated text (§3.2): the report's
    *report_tlp*, the ``tlp`` of each of its EdgeGuard *edges* of the type to the group and *group_tlp*, the level the
    merge statement gives every link of the type between the report and the group before it collapses them
    (``enrichment_jobs._strongest_on_parallel_edges``: the most restrictive of them all, a partner's link among them),
    are white, clear or green. A *group_tlp* of None (no link of the group carries a level the merge ranks: each keeps
    its own, which the gate judges already) adds nothing."""
    levels = [report_tlp, *(edge.get("tlp") for edge in edges)]
    if group_tlp is not None:
        levels.append(group_tlp)
    return holds_stated_text(*levels)


def merged_cited_names(
    rel_type: str,
    *,
    report_tlp: Any,
    stated: Any,
    duplicates: Iterable[Any],
    edges: Iterable[Mapping[str, Any]],
    canonical: str,
    group_tlp: Any = None,
) -> Optional[List[str]]:
    """The ``cited_names`` of the one *rel_type* link a report keeps to the node *canonical* once an enrichment merge
    has folded *duplicates* (the names of every node the merge folds into it) into it, as ``plan_links`` gives it with
    the link context after the merge.

    *edges*: the report's EdgeGuard links of the type to that node and to the duplicates (each a mapping with ``tlp``
    and ``cited_names``), which the merge collapses into one. The list holds every name those links cite already (a
    name that resolved to a node through a citation resolves to the merged node now) and every name of *stated* (the
    report node's ``actor_names`` / ``malware_names``) that resolves to *canonical* only through a folded name:

    * REPORTS_ACTOR: its ``stated_name_key`` is a duplicate's name (it resolved by its own node, which is gone; after
      the merge the node's ``merged_from`` holds it, ``LinkContext.resolve_actor``);
    * REPORTS_MALWARE: as ``_malware`` decides with the folded names of the merge (``folded_family_names`` of the node
      and *duplicates*: a duplicate named with an ATT&CK software id also stands for its base name), its family is not
      *canonical* and *canonical* is one of its ``family_variants``. A base name that is also the name of another
      ATT&CK node, or that another node's ``merged_from`` holds as well, still counts here (the link context leaves
      such a name out; the merge reads no other node).

    Sorted, de-duplicated, each at most ``STATED_NAME_MAX_CHARS`` characters (``_stated_names``). None when no name is
    cited, and when the link may hold no stated text (``merged_link_holds_stated_text`` of *report_tlp*, the links'
    ``tlp`` and *group_tlp*; §3.2: a restricted report's links hold no stated text; its node holds no stated list
    either)."""
    if rel_type not in STATED_NAME_LISTS:
        raise ValueError(f"{rel_type!r} cites no stated names")
    if not isinstance(canonical, str) or not canonical:
        raise ValueError("the node the duplicates are folded into has no name")
    edges = list(edges)
    if not merged_link_holds_stated_text(report_tlp, edges, group_tlp):
        return None
    folded = {d for d in duplicates if isinstance(d, str) and d}
    names: List[Any] = [name for edge in edges for name in _as_list(edge.get("cited_names"))]
    if rel_type == REPORTS_ACTOR:
        names.extend(name for name in _as_list(stated) if stated_name_key(rel_type, name) in folded)
    else:
        folded_families = folded_family_names([{"name": canonical, "merged_from": sorted(folded), "mitre": False}])
        for name in _as_list(stated):
            family = stated_name_key(rel_type, name)
            if family and family != canonical and canonical in family_variants(family, folded_families):
                names.append(name)
    return _stated_names(sorted({name for name in names if isinstance(name, str)}))


# --------------------------------------------------------------------------- #
# The link writer's statements (build spec PR5-5, PR5-6)
# --------------------------------------------------------------------------- #

# The report label each link type starts at.
START_LABELS: Dict[str, str] = {rel_type: label for label, types in LINK_TYPES.items() for rel_type in types}

# The template of each link type (``Neo4jClient.write_report_links``), one literal per type. A row is one target of one
# record (``TypeLinks.rows``). MATCH-only: a missing report node or target writes nothing (the row then counts as
# unresolved), and a link never creates a node. A pair a partner's edge of the type already joins (one without
# ``edgeguard_managed``) is left to the partner: never matched, changed or deleted. Every property is SET, so an edge
# says exactly what this record states (``sources`` and ``source_refs`` name the record alone; a list that is now
# empty is removed), and ``links_write_id`` carries the write's token: after the template, the token delete removes
# the record's EdgeGuard links of the type this write did not stamp. Each returns, per record, the links written and
# the members their rows stand for (``linked_counters``).
_REPORT_LINK_CYPHER: Dict[str, str] = {
    REPORTS_INDICATOR: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:Indicator {indicator_type: row.indicator_type, value: row.value})
WHERE NOT EXISTS { MATCH (r)-[p:REPORTS_INDICATOR]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:REPORTS_INDICATOR]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    REPORTS_CVE: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:CVE {cve_id: row.cve_id})
WHERE NOT EXISTS { MATCH (r)-[p:REPORTS_CVE]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:REPORTS_CVE]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    REPORTS_MALWARE: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:Malware {name: row.name})
WHERE NOT EXISTS { MATCH (r)-[p:REPORTS_MALWARE]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:REPORTS_MALWARE]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.cited_names = row.cited_names
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    REPORTS_ACTOR: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:ThreatActor {name: row.name})
WHERE NOT EXISTS { MATCH (r)-[p:REPORTS_ACTOR]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:REPORTS_ACTOR]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.cited_names = row.cited_names
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    REPORTS_TECHNIQUE: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:Technique {mitre_id: row.mitre_id})
WHERE NOT EXISTS { MATCH (r)-[p:REPORTS_TECHNIQUE]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:REPORTS_TECHNIQUE]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.cited_ids = row.cited_ids
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    STATES_TARGETED_SECTOR: """
UNWIND $rows AS row
MATCH (r:ThreatReport {record_ref: row.record_ref})
MATCH (t:Sector {name: row.sector})
WHERE NOT EXISTS { MATCH (r)-[p:STATES_TARGETED_SECTOR]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:STATES_TARGETED_SECTOR]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.cited_industries = row.cited_industries
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    ADVISES_ON_CVE: """
UNWIND $rows AS row
MATCH (r:VulnerabilityAdvisory {record_ref: row.record_ref})
MATCH (t:CVE {cve_id: row.cve_id})
WHERE NOT EXISTS { MATCH (r)-[p:ADVISES_ON_CVE]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:ADVISES_ON_CVE]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.summary = row.summary, e.summary_truncated = row.summary_truncated,
    e.remediation_categories = row.remediation_categories, e.affected_product_names = row.affected_product_names,
    e.affected_product_count = row.affected_product_count,
    e.affected_products_truncated = row.affected_products_truncated
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
    STATES_DEPLOYMENT_SECTOR: """
UNWIND $rows AS row
MATCH (r:VulnerabilityAdvisory {record_ref: row.record_ref})
MATCH (t:Sector {name: row.sector})
WHERE NOT EXISTS { MATCH (r)-[p:STATES_DEPLOYMENT_SECTOR]->(t) WHERE coalesce(p.edgeguard_managed, false) <> true }
MERGE (r)-[e:STATES_DEPLOYMENT_SECTOR]->(t)
SET e.sources = [row.source], e.source_refs = [row.record_ref], e.misp_event_ids = row.misp_event_ids,
    e.match_type = row.match_type, e.confidence_score = row.confidence, e.tlp = row.tlp,
    e.link_version = row.link_version, e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(),
    e.src_uuid = r.uuid, e.trg_uuid = t.uuid, e.cited_sectors = row.cited_sectors
RETURN row.record_ref AS record_ref, count(e) AS linked, collect(row.members) AS members
""",
}
assert set(_REPORT_LINK_CYPHER) == set(REPORT_LINK_TYPES), "a report link type without its template"
for _rel_type, _statement in _REPORT_LINK_CYPHER.items():
    _target = LINK_TARGETS[_rel_type]
    assert f"MERGE (r)-[e:{_rel_type}]->(t)" in _statement, _rel_type
    assert f"MATCH (r:{START_LABELS[_rel_type]} {{record_ref: row.record_ref}})" in _statement, _rel_type
    _key = ", ".join(f"{prop}: row.{fld}" for prop, fld in _target.keys)
    assert f"MATCH (t:{_target.label} {{{_key}}})" in _statement, _rel_type
    _cited = {f"e.{name} = row.{name}" for name in set(CITED_LISTS.values()) if f"e.{name} = row." in _statement}
    assert _cited == (
        {f"e.{CITED_LISTS[_rel_type]} = row.{CITED_LISTS[_rel_type]}"} if _rel_type in CITED_LISTS else set()
    )
    _pairs = {f"e.{name} = row.{name}" for name in ADVISORY_PAIR_PROPS if f"e.{name} = row." in _statement}
    assert _pairs == ({f"e.{n} = row.{n}" for n in ADVISORY_PAIR_PROPS} if _rel_type == ADVISES_ON_CVE else set())


def report_link_query(rel_type: str) -> str:
    """The template of the report link type *rel_type* (``_REPORT_LINK_CYPHER``). ``ValueError`` for any other
    type, so a writer validates every type before it opens a session."""
    try:
        return _REPORT_LINK_CYPHER[rel_type]
    except (KeyError, TypeError):
        raise ValueError(f"{rel_type!r} is no report link type") from None


def _delete_statement(rel_type: str) -> str:
    # 2026-12-24 (S5): an indicator's ``attack_ids`` follow the reports that list it, so the settle visits it.
    stamp = f"SET _end.{REPORT_LINK_REMOVED_AT} = datetime()\n" if rel_type == "REPORTS_INDICATOR" else ""
    return (
        "UNWIND $reports AS rep\n"
        f"MATCH (r:{START_LABELS[rel_type]} {{record_ref: rep.record_ref}})-[e:{rel_type}]->(_end)\n"
        "WHERE e.edgeguard_managed = true AND coalesce(e.links_write_id, '') <> $write_id\n"
        "DELETE e\n"
        f"{stamp}"
        "RETURN rep.record_ref AS record_ref, count(*) AS deleted"
    )


# The token delete of each type: a rebuilt record's EdgeGuard links of the type that this write did not stamp (a
# member the record no longer states, a target the rules now resolve elsewhere). A partner's edge (no
# ``edgeguard_managed``) is never deleted.
_REPORT_LINK_DELETE_CYPHER: Dict[str, str] = {rel_type: _delete_statement(rel_type) for rel_type in REPORT_LINK_TYPES}


def report_link_delete_query(rel_type: str) -> str:
    """The token delete of *rel_type* (``ValueError`` for any other type)."""
    report_link_query(rel_type)
    return _REPORT_LINK_DELETE_CYPHER[rel_type]


def _counters_statement(rel_type: str) -> str:
    sets = ",\n    ".join(f"r.{key} = n.{key}" for key in TYPE_NODE_COUNTERS[rel_type])
    return (
        "UNWIND $nodes AS n\n"
        f"MATCH (r:{START_LABELS[rel_type]} {{record_ref: n.record_ref}})\n"
        f"SET {sets}\n"
        "RETURN count(r) AS nodes"
    )


# The node counters of each type after its rebuild (``TYPE_NODE_COUNTERS``; a None value removes the property).
_REPORT_LINK_COUNTERS_CYPHER: Dict[str, str] = {
    rel_type: _counters_statement(rel_type) for rel_type in REPORT_LINK_TYPES
}


def report_link_counters_query(rel_type: str) -> str:
    """The node counters statement of *rel_type* (``ValueError`` for any other type)."""
    report_link_query(rel_type)
    return _REPORT_LINK_COUNTERS_CYPHER[rel_type]


# The days a report with unresolved members waits before its unresolved types are rebuilt again: ``2 ** count`` days
# after its ``count``-th rebuild in a row that left members unresolved, at most this many.
LINKS_RETRY_MAX_DAYS = 30


def _state_statement(label: str) -> str:
    unresolved = sorted(
        key
        for key in report_nodes.LINK_PHASE_NODE_PROPS[label]
        if key.startswith("unresolved_") and key != "unresolved_total"
    )
    total = " + ".join(f"coalesce(r.{key}, 0)" for key in unresolved) or "0"
    # ``2 ** count`` days, capped: the smallest count whose power reaches the cap gives the cap.
    cap_count = next(n for n in range(64) if 2**n >= LINKS_RETRY_MAX_DAYS)
    return (
        "UNWIND $nodes AS n\n"
        f"MATCH (r:{label} {{record_ref: n.record_ref}})\n"
        "WITH r, n, coalesce(r.links_pending, false) = true\n"
        "     OR coalesce(r.link_versions, []) <> coalesce(n.link_versions, []) AS reset\n"
        f"SET r.unresolved_total = {total},\n"
        "    r.link_versions = n.link_versions, r.link_rules = n.link_rules, r.links_pending = false,\n"
        "    r.links_updated_at = datetime()\n"
        "WITH r, reset\n"
        "SET r.links_retry_count = CASE WHEN r.unresolved_total > 0\n"
        "    THEN CASE WHEN reset THEN 1 ELSE coalesce(r.links_retry_count, 0) + 1 END ELSE 0 END\n"
        "WITH r\n"
        "SET r.links_retry_after = CASE WHEN r.unresolved_total > 0\n"
        f"    THEN datetime() + duration({{days: CASE WHEN r.links_retry_count >= {cap_count} "
        f"THEN {LINKS_RETRY_MAX_DAYS} ELSE toInteger(2 ^ r.links_retry_count) END}})\n"
        "    ELSE null END\n"
        "RETURN r.record_ref AS record_ref, r.unresolved_total AS unresolved_total"
    )


# The link state of each rebuilt report (build spec PR5-5 item 2, PR5-7 item 3), after its types' counters:
# ``unresolved_total`` (the sum of the node's ``unresolved_<kind>``, those of types not rebuilt included), the
# ``link_versions`` and ``link_rules`` of the plan, ``links_pending`` cleared, ``links_updated_at``, and the retry state:
# with members unresolved, ``links_retry_count`` + 1 (from 0 again when the node was pending or its versions changed)
# and ``links_retry_after`` = now + min(2 ** count, 30) days; without, 0 and null. It returns the ``record_ref`` of
# every node it found, so a record whose node is missing is told apart.
_REPORT_LINK_STATE_CYPHER: Dict[str, str] = {label: _state_statement(label) for label in LINK_TYPES}


def report_link_state_query(label: str) -> str:
    """The link state statement of the report label *label* (``ValueError`` for any other label)."""
    try:
        return _REPORT_LINK_STATE_CYPHER[label]
    except (KeyError, TypeError):
        raise ValueError(f"{label!r} is not a report label") from None


# The capped join (build spec PR5-6, B2): a capped record (``indicator_count > indicators_listed``) lists only the first
# of its pulse's indicators; the others are the ``Indicator`` nodes whose ``alienvault_otx`` ``SOURCED_FROM`` names the
# record in its ``source_refs``. They are linked ``otx_pulse_attribute`` at 0.9, the record's links of its list stay
# ``source_report``. Only ``Indicator`` members (the record's CVEs come from ``cve_ids``).
_CAPPED_JOIN_SOURCE = report_records.SOURCE_OTX
_CAPPED_EVENT_IDS = capped_event_ids("[] + coalesce(r.misp_event_ids, []) + coalesce(sf.misp_event_ids, [])")
_INDICATOR_VERSION_PREFIX = f"{REPORTS_INDICATOR}:"

# Mode (i), inside a capped record's rebuild transaction, after the template and before the token delete: every
# member beyond the list that this write did not link from the list, stamped with the write's token and the
# record's REPORTS_INDICATOR ``link_version`` (``$versions``). A member moving between the list and beyond it keeps
# its edge and changes its label. ``$capped``: ``{record_ref: true}`` of the capped records being rebuilt. Safe to run
# again with the same token (a transaction retried after a commit whose answer was lost): only the template's own
# links of this write are skipped, so the join's links of this write are matched again and counted. Each link counts
# once (``count(DISTINCT e)``), however many rows name the pair.
CAPPED_JOIN_REBUILD_CYPHER = f"""
MATCH (:Source {{source_id: '{_CAPPED_JOIN_SOURCE}'}})<-[sf:SOURCED_FROM]-(i:Indicator)
WHERE any(ref IN [] + coalesce(sf.source_refs, []) WHERE $capped[toString(ref)] IS NOT NULL)
UNWIND [ref IN [] + coalesce(sf.source_refs, []) WHERE $capped[toString(ref)] IS NOT NULL] AS ref
MATCH (r:ThreatReport {{record_ref: ref}})
WHERE NOT EXISTS {{ MATCH (r)-[x:REPORTS_INDICATOR]->(i) WHERE x.links_write_id = $write_id
    AND coalesce(x.match_type, '') <> '{BEYOND_LIST_MATCH_TYPE}' }}
  AND NOT EXISTS {{ MATCH (r)-[p:REPORTS_INDICATOR]->(i) WHERE coalesce(p.edgeguard_managed, false) <> true }}
MERGE (r)-[e:REPORTS_INDICATOR]->(i)
SET e.match_type = '{BEYOND_LIST_MATCH_TYPE}', e.confidence_score = {BEYOND_LIST_CONFIDENCE},
    e.sources = ['{_CAPPED_JOIN_SOURCE}'], e.source_refs = [ref], e.misp_event_ids = {_CAPPED_EVENT_IDS},
    e.tlp = r.tlp, e.link_version = $versions[toString(ref)], e.links_write_id = $write_id, e.edgeguard_managed = true,
    e.imported_at = coalesce(e.imported_at, datetime()), e.updated_at = datetime(), e.src_uuid = r.uuid,
    e.trg_uuid = i.uuid
RETURN ref AS record_ref, count(DISTINCT e) AS beyond
"""

# Mode (ii), once per sync, for the capped reports this run did not rebuild (``$rebuilt``: the refs it rebuilt
# REPORTS_INDICATOR of) and that were linked before (``links_write_id_indicators``): the members beyond the list that
# have no REPORTS_INDICATOR from the report at all yet (an indicator synced after the report's rebuild), each created
# with the token and REPORTS_INDICATOR version of the report's last rebuild; nothing is deleted or changed. A report
# with a new member gets its ``indicators_beyond_list`` and ``indicators_beyond_cap_unlinked`` again and
# ``links_updated_at``; an unchanged capped report costs a read of the join. Only reports whose listed members are all
# linked (``unresolved_indicators`` 0): the node does not hold its list, so a listed member synced late would be
# joined as one beyond the list; such a report waits for its unresolved retry, whose rebuild links listed members
# from the list and joins the others (mode i).
CAPPED_JOIN_UPDATE_CYPHER = f"""
MATCH (c:ThreatReport)
WHERE c.edgeguard_managed = true AND c.indicator_count > coalesce(c.indicators_listed, 0)
  AND c.links_write_id_indicators IS NOT NULL AND coalesce(c.unresolved_indicators, 0) = 0
  AND NOT c.record_ref IN $rebuilt
WITH collect(c.record_ref) AS capped
WHERE size(capped) > 0
MATCH (:Source {{source_id: '{_CAPPED_JOIN_SOURCE}'}})<-[sf:SOURCED_FROM]-(i:Indicator)
WHERE any(ref IN [] + coalesce(sf.source_refs, []) WHERE ref IN capped)
UNWIND [ref IN [] + coalesce(sf.source_refs, []) WHERE ref IN capped] AS ref
MATCH (r:ThreatReport {{record_ref: ref}})
WHERE NOT EXISTS {{ MATCH (r)-[:REPORTS_INDICATOR]->(i) }}
MERGE (r)-[e:REPORTS_INDICATOR]->(i)
ON CREATE SET e.match_type = '{BEYOND_LIST_MATCH_TYPE}', e.confidence_score = {BEYOND_LIST_CONFIDENCE},
    e.sources = ['{_CAPPED_JOIN_SOURCE}'], e.source_refs = [ref], e.misp_event_ids = {_CAPPED_EVENT_IDS},
    e.tlp = r.tlp,
    e.link_version = head([v IN [] + coalesce(r.link_versions, []) WHERE v STARTS WITH '{_INDICATOR_VERSION_PREFIX}'
        | substring(v, {len(_INDICATOR_VERSION_PREFIX)})]),
    e.links_write_id = r.links_write_id_indicators, e.edgeguard_managed = true, e.imported_at = datetime(),
    e.updated_at = datetime(), e.src_uuid = r.uuid, e.trg_uuid = i.uuid
WITH r, count(DISTINCT e) AS created
SET r.indicators_beyond_list = coalesce(r.indicators_beyond_list, 0) + created, r.links_updated_at = datetime()
WITH r, created, r.indicator_count - coalesce(r.indicators_listed, 0) - r.indicators_beyond_list AS unlinked
SET r.indicators_beyond_cap_unlinked = CASE WHEN unlinked > 0 THEN unlinked ELSE 0 END
RETURN r.record_ref AS record_ref, created
"""

# Every statement the link writer sends, by name (the writer pin of ``tests/test_report_nodes_write.py`` judges what
# each sets on a report node).
REPORT_LINK_STATEMENTS: Dict[str, str] = {
    **{f"template {t}": s for t, s in _REPORT_LINK_CYPHER.items()},
    **{f"delete {t}": s for t, s in _REPORT_LINK_DELETE_CYPHER.items()},
    **{f"counters {t}": s for t, s in _REPORT_LINK_COUNTERS_CYPHER.items()},
    **{f"state {label}": s for label, s in _REPORT_LINK_STATE_CYPHER.items()},
    "capped join rebuild": CAPPED_JOIN_REBUILD_CYPHER,
    "capped join update": CAPPED_JOIN_UPDATE_CYPHER,
}


def indicators_beyond_cap_unlinked(indicator_count: int, indicators_listed: int, beyond_list: int) -> int:
    """The members of a pulse neither listed nor linked by the capped join (informational, build spec PR5-6):
    ``max(0, indicator_count - indicators_listed - indicators_beyond_list)``."""
    return max(0, int(indicator_count) - int(indicators_listed) - int(beyond_list))


__all__ = [
    "ADVISES_ON_CVE",
    "ADVISORY_PAIR_PROPS",
    "ADVISORY_SUMMARY_CAP",
    "AFFECTED_PRODUCT_NAMES_MAX",
    "AFFECTED_PRODUCT_NAME_MAX_CHARS",
    "BEYOND_LIST_CONFIDENCE",
    "CSAF_REMEDIATION_CATEGORIES",
    "REMEDIATION_CATEGORY_RE",
    "RESTRICTED_EDGE_TEXT",
    "STATES_DEPLOYMENT_SECTOR",
    "VULNERABILITY_ADVISORY_LINK_TYPES",
    "advisory_pair",
    "plan_advisory_links",
    "CAPPED_JOIN_REBUILD_CYPHER",
    "CAPPED_JOIN_UPDATE_CYPHER",
    "LINKS_RETRY_MAX_DAYS",
    "REPORT_LINK_STATEMENTS",
    "START_LABELS",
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
    "MERGED_CITED_TYPES",
    "MITRE_SOURCE",
    "NODE_LINK_STATE",
    "REPORT_LINK_TYPES",
    "RULE_VERSION_BASES",
    "ReportLinkPlan",
    "STATED_NAME_LISTS",
    "STATED_TEXT_LISTS",
    "THREAT_REPORT_LINK_TYPES",
    "TYPE_NODE_COUNTERS",
    "TypeLinks",
    "build_link_context",
    "family_variants",
    "holds_stated_text",
    "indicators_beyond_cap_unlinked",
    "link_rebuild",
    "link_rules_string",
    "link_version",
    "linked_counters",
    "load_link_context",
    "merged_cited_names",
    "merged_link_holds_stated_text",
    "parse_link_versions",
    "plan_links",
    "reference_version",
    "relink_due",
    "report_link_counters_query",
    "report_link_delete_query",
    "report_link_query",
    "report_link_state_query",
    "retry_due",
    "rule_versions",
    "stated_name_key",
    "unresolved_key",
]
