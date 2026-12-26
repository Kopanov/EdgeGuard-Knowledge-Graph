"""Completeness of the graph's shape: the links the baseline writers must build from what the nodes claim.

``build_relationships`` derives links from properties the collectors store on the nodes: a technique's
kill-chain phases (``tactic_phases``, ``IN_TACTIC``, the link compiler), the techniques MITRE says a group or a piece of
software uses (``uses_techniques``, the link compiler, ``EMPLOYS_TECHNIQUE`` / ``IMPLEMENTS_TECHNIQUE`` with
``match_type = 'mitre_explicit'``), the ATT&CK ids of an OTX report on its indicators (``attack_ids``; the link compiler
builds ``USES_TECHNIQUE`` from the report itself, so such a claim is judged by the reports), the sectors a node's sources gave it (``SOURCED_FROM.zones``, the link compiler, ``TARGETS`` / ``AFFECTS`` to a ``Sector``) and the
family label a feed gave an indicator (``malware_family``, step 9 ``INDICATES`` labelled ``malware_family``, to the
nodes ``family_resolution.resolve_feed_families`` finds for the label).
A step that matches nothing still reports success, so a graph that lost a whole family of links looks like
a complete one until somebody counts. Each statement here judges a family against the claims stored on the
nodes, as the writer reads them:

* a claim whose target node exists and has no link is a defect (``edge_missing``);
* a claim whose target node does not exist is counted apart (``target_missing``): a limited collection or a
  revoked id the map does not translate leaves such claims, and the writer skips them too. The others
  (``claims_with_target``) are the claims judged: without one, nothing is judged;
* the nodes that must carry the claims are counted (``mitre_nodes``): MITRE actors or software without a
  single claim mean the claims were lost between the collector and the node.

The CVE score coverage (``CVE_CVSS_COVERAGE_QUERY``) is the share of NVD's non-rejected CVEs that have a
CVSS sub-node (``HAS_CVSS_*``): a run whose CVSS writes failed scores no CVE, and every consistency check of
the scores still passes on it.

``TOOL_NAMES_READ`` and ``MALWARE_INDICATES_COUNTS_QUERY`` count, for information, the indicators of the non-MITRE
``Malware`` nodes named after an ATT&CK ``Tool`` (``family_resolution.tool_named_malware``): those indicators link
to the ``Malware`` node only, as no writer links an indicator to a ``Tool``.

The per-source delivery (``SOURCE_SOURCED_FROM_QUERY``) is the number of ``SOURCED_FROM`` edges each
``Source`` node holds, those of the source's items apart from those of its report nodes (``ThreatReport``,
``VulnerabilityAdvisory``): a collector's items that the MISP push or the sync lost leave their source short, and
the report nodes' edges must not make up for them.

The acceptance script (``scripts/verify_fresh_baseline.py``) runs these statements and reports their
verdicts; the postcheck of the baseline DAG (``assert_baseline_postconditions``, invariants INV-4 to INV-6)
runs the same statements over Bolt and fails the run. Standard library and the stdlib-only
``relationship_provenance`` at import, like the other modules that script reads. The statements take no
parameter but ``$revoked`` (the revoked-id map, the same the writers read:
``attack_revoked.technique_successors``), ``$sector_zones`` (``SECTOR_ZONES``), ``$family_targets`` (the map
step 9 runs with, ``family_resolution.resolve_feed_families``) and ``$names`` (Malware node names).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from attack_software_names import cypher_family_name_variants
from link_records import (
    ENTRY_PARAMS,
    RECORD_TLPS,
    cypher_closed_from,
    cypher_entries_of_form,
    cypher_fed_by,
    cypher_feeds,
)
from link_tlp import COMPILED_KINDS, OTX_FEED, STATING_REPORT_LABEL
from relationship_provenance import as_list

# The relationship types of a CVE's CVSS sub-nodes (``cvss_selection.CVSS_VERSIONS``; pinned by a test).
CVSS_REL_TYPES: Tuple[str, ...] = ("HAS_CVSS_v2", "HAS_CVSS_v30", "HAS_CVSS_v31", "HAS_CVSS_v40")
# The CVE score coverage is judged on at least this many non-rejected NVD CVEs and passes from this share.
CVE_CVSS_COVERAGE_MIN_CVES = 100
CVE_CVSS_COVERAGE_MIN_SHARE = 0.5

# The sector zones a node can be linked by (``config.VALID_ZONES`` without ``global``; pinned by a test).
SECTOR_ZONES: Tuple[str, ...] = ("energy", "finance", "healthcare")
# The relationship type from each label that links to a Sector (pinned against the link compiler's kinds).
SECTOR_LINK_TYPES: Dict[str, str] = {
    "Indicator": "TARGETS",
    "CVE": "AFFECTS",
    "Vulnerability": "AFFECTS",
    "ThreatActor": "TARGETS",
    "Malware": "TARGETS",
}

# (node label, claims property, relationship type to the Technique, the match_type of a link that ATT&CK's list states, or
# ``None`` for an indicator, whose claims are its OTX reports'). The link compiler writes all four; it gives an actor's
# or a malware's link that another input states that input's label.
TECHNIQUE_CLAIM_LINKS: Tuple[Tuple[str, str, str, Optional[str]], ...] = (
    ("ThreatActor", "uses_techniques", "EMPLOYS_TECHNIQUE", "mitre_explicit"),
    ("Malware", "uses_techniques", "IMPLEMENTS_TECHNIQUE", "mitre_explicit"),
    ("Tool", "uses_techniques", "IMPLEMENTS_TECHNIQUE", "mitre_explicit"),
    ("Indicator", "attack_ids", "USES_TECHNIQUE", None),
)
# The column naming the nodes that carry claims, one per statement (distinct, so a reader can tell the rows apart).
_CLAIMANTS = {
    "ThreatActor": "claiming_actors",
    "Malware": "claiming_malware",
    "Tool": "claiming_tools",
    "Indicator": "claiming_indicators",
}


def partner_link(rel_var: str) -> str:
    """Cypher: *rel_var* is a partner's link (no ``edgeguard_managed``). The link compiler leaves a pair a partner's
    link of the type joins to the partner and writes no link of its own there, so a completeness check of a compiled
    kind counts that pair as linked, and counts it apart."""
    return f"coalesce({rel_var}.edgeguard_managed, false) <> true"


# The link compiler's kinds from ATT&CK's records (2026-12-23: IN_TACTIC, SUBTECHNIQUE_OF and the technique links of
# actors, malware and tools) state a link for a node with a ``mitre_attck`` item edge only. A node without one that still
# has ATT&CK's lists (a node of a partner, which keeps its own values; ``node_view`` takes them off the others) has no
# link, by rule: its claims are not judged, and ``without_attack_record`` counts them.
_FROM_ATTACK = "EXISTS { (%s)-[:SOURCED_FROM]->(:Source {source_id: 'mitre_attck'}) }"


def _closed_attack(node: str) -> str:
    """Cypher: no ATT&CK record of *node* is open (2026-12-26). Its facts are off the node (``node_view``): a phase, a
    claim, the domain or the ``shortname`` it lacks is no defect."""
    return cypher_closed_from(node, "'mitre_attck'")


# IN_TACTIC: every kill-chain phase of a technique ATT&CK delivered whose Tactic exists in the technique's ATT&CK domain
# (by ``shortname``, case-insensitive) has its IN_TACTIC. ``tactic_missing`` counts the techniques with phases
# and no such Tactic at all (the tactics are lost: a limited collection keeps every tactic).
# ``without_attack_record``: the techniques with phases and no ATT&CK record, not judged.
# A closed Tactic shows no ``shortname``, so its phase finds no Tactic (2026-12-26). ``missing_phases``: the different
# phases, ``"<domain>|<phase>"``, of the techniques of ``tactic_missing``; ``closed_tactics``: the closed tactics in the
# same form, by what stays on the node: the short name its ``name`` gives (``Credential Access``: ``credential-access``)
# and the domain its id gives (``ICS_TACTIC_IDS``). ``lost_phases`` tells a closed tactic from a lost one by them.
# ``closed_techniques``: the techniques whose phases are off for the same reason, ``attack_techniques``: those with an
# ATT&CK record, open or closed (no other source gives a technique phases).
# The first and last tactic id of ATT&CK for ICS (v19.2; the next id, ``TA0112``, is an Enterprise tactic). An ICS tactic
# of a later version outside them reads as Enterprise: closed, it accounts for no ICS phase, and the check fails.
ICS_TACTIC_IDS: Tuple[str, str] = ("TA0100", "TA0111")
IN_TACTIC_COMPLETE_QUERY = (
    "MATCH (t:Technique) "
    f"WITH t, [p IN {as_list('t.tactic_phases')} WHERE p IS NOT NULL | toLower(p)] AS stored, "
    + _FROM_ATTACK
    % "t"
    + " AS from_attack "
    "WITH t, stored, from_attack, CASE WHEN from_attack THEN stored ELSE [] END AS phases "
    "OPTIONAL MATCH (tc:Tactic) WHERE tc.shortname IS NOT NULL AND toLower(tc.shortname) IN phases "
    "AND coalesce(tc.attack_domain, 'enterprise') = coalesce(t.attack_domain, 'enterprise') "
    "WITH t, stored, from_attack, phases, tc, tc IS NOT NULL AND NOT EXISTS { (t)-[:IN_TACTIC]->(tc) } AS unlinked "
    "WITH t, stored, from_attack, phases, count(tc) AS tactics, "
    "sum(CASE WHEN unlinked THEN 1 ELSE 0 END) AS unlinked_tactics "
    "WITH count(t) AS techniques, sum(CASE WHEN size(stored) > 0 THEN 1 ELSE 0 END) AS with_phases, "
    "sum(CASE WHEN size(stored) > 0 AND NOT from_attack THEN 1 ELSE 0 END) AS without_attack_record, "
    "sum(tactics) AS claims_with_target, sum(unlinked_tactics) AS edge_missing, "
    "sum(CASE WHEN size(phases) > 0 AND tactics = 0 THEN 1 ELSE 0 END) AS tactic_missing, "
    "collect(CASE WHEN unlinked_tactics > 0 OR (size(phases) > 0 AND tactics = 0) THEN t.mitre_id END)[..10] "
    "AS examples, "
    "collect(CASE WHEN tactics = 0 THEN [p IN phases | coalesce(t.attack_domain, 'enterprise') + '|' + p] END) AS found "
    "RETURN techniques, with_phases, without_attack_record, claims_with_target, edge_missing, tactic_missing, "
    "reduce(seen = [], p IN reduce(every = [], l IN found | every + l) | "
    "CASE WHEN p IN seen THEN seen ELSE seen + [p] END) AS missing_phases, "
    f"COLLECT {{ MATCH (c:Tactic) WHERE c.shortname IS NULL AND {_closed_attack('c')} "
    f"RETURN CASE WHEN '{ICS_TACTIC_IDS[0]}' <= c.mitre_id <= '{ICS_TACTIC_IDS[1]}' THEN 'ics' ELSE 'enterprise' END "
    "+ '|' + replace(toLower(trim(coalesce(c.name, ''))), ' ', '-') } AS closed_tactics, "
    f"COUNT {{ MATCH (c:Technique) WHERE {_closed_attack('c')} }} AS closed_techniques, "
    "COUNT { MATCH (c:Technique) WHERE " + _FROM_ATTACK % "c" + " } AS attack_techniques, examples"
)


# SUBTECHNIQUE_OF (2026-12-23, moved here from the acceptance script): every sub-technique (a dotted id) ATT&CK delivered
# whose parent exists links to it. The link rests on the technique's own ATT&CK record, so a sub-technique only another
# source named has none; ``without_attack_record`` counts those. The link joins ends of one ATT&CK domain, an end without
# one counting as Enterprise (``link_kinds``). A closed end shows no domain, so beside an open ICS end it has no link by
# rule: ``closed_end`` counts those pairs, no defect (2026-12-26). Every other pair keeps its link, closed ends or not.
SUBTECHNIQUE_OF_COMPLETE_QUERY = (
    "MATCH (s:Technique) WHERE s.mitre_id CONTAINS '.' "
    "WITH s, " + _FROM_ATTACK % "s" + " AS from_attack "
    "OPTIONAL MATCH (p:Technique {mitre_id: split(s.mitre_id, '.')[0]}) "
    "WITH s, p, from_attack, "
    "p IS NOT NULL AND from_attack AND NOT EXISTS { (s)-[:SUBTECHNIQUE_OF]->(p) } AS unlinked "
    "WITH s, p, from_attack, unlinked, unlinked "
    "AND coalesce(s.attack_domain, 'enterprise') <> coalesce(p.attack_domain, 'enterprise') "
    f"AND ({_closed_attack('s')} OR {_closed_attack('p')}) AS closed_end "
    "RETURN count(s) AS subs, sum(CASE WHEN p IS NULL THEN 1 ELSE 0 END) AS parent_missing, "
    "sum(CASE WHEN unlinked AND NOT closed_end THEN 1 ELSE 0 END) AS edge_missing, "
    "sum(CASE WHEN closed_end THEN 1 ELSE 0 END) AS closed_end, "
    "sum(CASE WHEN from_attack THEN 0 ELSE 1 END) AS without_attack_record"
)


def _technique_claims_query(label: str, claims: str, rel_type: str, match_type: Optional[str]) -> str:
    """Cypher: the claims ``claims`` of the ``label`` nodes, each translated through ``$revoked`` as the writer
    translates it, how many reach an existing Technique (``claims_with_target``) and how many of those lack
    their ``rel_type`` link (of ``match_type``, when given). With a ``match_type`` the statement also counts the
    MITRE nodes of the label (``mitre_nodes``), which must carry the claims (a closed one holds none and is not
    counted, 2026-12-26). 2026-12-23: a kind the link compiler
    writes (``link_tlp.COMPILED_KINDS``) leaves a partner's pair to the partner, so a partner's link counts as linked
    (``partner_link``) and the statement counts those claims apart (``with_partner_link``); it judges the claims of the
    nodes with an ATT&CK record only (``_FROM_ATTACK``) and counts the others in ``without_attack_record``."""
    compiled = (rel_type, label, "Technique") in COMPILED_KINDS
    wanted = [f"r.match_type = '{match_type}'"] if match_type else []
    if compiled:
        wanted.append(partner_link("r"))
    edge = f"(n)-[r:{rel_type}]->(t)" + (f" WHERE {' OR '.join(wanted)}" if wanted else "")
    # The parts only a compiled kind's statement has.
    judge = f"WITH n, {_FROM_ATTACK % 'n'} AS judged " if compiled else ""
    row = "n, judged, " if compiled else "n, "
    of_judged = "judged AND " if compiled else ""
    counts = (
        f"sum(CASE WHEN judged AND t IS NOT NULL AND EXISTS {{ (n)-[r:{rel_type}]->(t) WHERE {partner_link('r')} }} "
        "THEN 1 ELSE 0 END) AS with_partner_link, sum(CASE WHEN judged THEN 0 ELSE 1 END) AS without_attack_record, "
        if compiled
        else ""
    )
    columns = ", with_partner_link, without_attack_record" if compiled else ""
    not_judged = " - without_attack_record" if compiled else ""
    mitre_nodes = (
        f", COUNT {{ MATCH (x:{label}) WHERE {cypher_fed_by('x', "'mitre_attck'")} AND NOT {_closed_attack('x')} }} "
        "AS mitre_nodes"
        if match_type
        else ""
    )
    return (
        f"MATCH (n:{label}) WHERE size(coalesce(n.{claims}, [])) > 0 "
        f"{judge}UNWIND {as_list('n.' + claims)} AS cited "
        f"WITH {row}coalesce($revoked[toString(cited)], cited) AS tid "
        "OPTIONAL MATCH (t:Technique {mitre_id: tid}) "
        f"WITH {row}tid, t, {of_judged}t IS NOT NULL AND NOT EXISTS {{ {edge} }} AS unlinked "
        f"WITH count(*) AS claims, count(DISTINCT n) AS {_CLAIMANTS[label]}, "
        f"sum(CASE WHEN {of_judged}t IS NULL THEN 1 ELSE 0 END) AS target_missing, "
        "sum(CASE WHEN unlinked THEN 1 ELSE 0 END) AS edge_missing, "
        + counts
        + "collect(CASE WHEN unlinked THEN toString(coalesce(n.name, n.value, '?')) + ' -> ' + toString(tid) END)"
        "[..10] AS examples "
        f"RETURN claims, {_CLAIMANTS[label]}, target_missing, claims - target_missing{not_judged} AS claims_with_target, "
        "edge_missing, examples" + columns + mitre_nodes
    )


def _indicator_technique_claims_query() -> str:
    """Cypher: the claims ``attack_ids`` of the indicators, as ``_technique_claims_query`` counts them (2026-12-23). The
    links come from the OTX reports, exact per report, and so does the list (2026-12-24, ``node_view``: the ids the
    indicator's open reports state), which is compiled in the same step; it keeps an id of a report whose links still
    wait for a technique that came later, and any id while the feed has no report node. So a claim without a link is
    judged by the reports the indicator's own OTX record cites: ``edge_missing`` when one of them links the technique,
    ``not_stated_by_a_report`` (not judged) when none does. A partner's link counts as linked (``partner_link``)."""
    label, claims, rel_type = "Indicator", "attack_ids", "USES_TECHNIQUE"
    stated = (
        f"EXISTS {{ MATCH (n)-[sf:SOURCED_FROM]->(:Source {{source_id: '{OTX_FEED}'}}) "
        f"UNWIND {as_list('sf.source_refs')} AS ref MATCH (rp:{STATING_REPORT_LABEL} {{record_ref: toString(ref)}}) "
        "WHERE rp.edgeguard_managed = true "
        "MATCH (rp)-[named:REPORTS_TECHNIQUE]->(t) WHERE named.edgeguard_managed = true }"
    )
    return (
        f"MATCH (n:{label}) WHERE size(coalesce(n.{claims}, [])) > 0 "
        f"UNWIND {as_list('n.' + claims)} AS cited WITH n, coalesce($revoked[toString(cited)], cited) AS tid "
        "OPTIONAL MATCH (t:Technique {mitre_id: tid}) "
        f"WITH n, tid, t, t IS NOT NULL AND NOT EXISTS {{ (n)-[:{rel_type}]->(t) }} AS unlinked "
        f"WITH n, tid, t, unlinked, CASE WHEN unlinked THEN {stated} ELSE false END AS lost "
        f"WITH count(*) AS claims, count(DISTINCT n) AS {_CLAIMANTS[label]}, "
        "sum(CASE WHEN t IS NULL THEN 1 ELSE 0 END) AS target_missing, "
        "sum(CASE WHEN lost THEN 1 ELSE 0 END) AS edge_missing, "
        "sum(CASE WHEN unlinked AND NOT lost THEN 1 ELSE 0 END) AS not_stated_by_a_report, "
        f"sum(CASE WHEN t IS NOT NULL AND EXISTS {{ (n)-[r:{rel_type}]->(t) WHERE {partner_link('r')} }} "
        "THEN 1 ELSE 0 END) AS with_partner_link, "
        "collect(CASE WHEN lost THEN toString(coalesce(n.name, n.value, '?')) + ' -> ' + toString(tid) END)[..10] "
        "AS examples "
        f"RETURN claims, {_CLAIMANTS[label]}, target_missing, "
        "claims - target_missing - not_stated_by_a_report AS claims_with_target, edge_missing, examples, "
        "with_partner_link, not_stated_by_a_report"
    )


# One statement per label: one over Malware and Tool together took 54 s on the 730-day graph, these 0.3 s.
TECHNIQUE_CLAIMS_QUERIES: Dict[Tuple[str, str], str] = {
    (label, rel_type): (
        _technique_claims_query(label, claims, rel_type, match_type)
        if match_type
        else _indicator_technique_claims_query()
    )
    for label, claims, rel_type, match_type in TECHNIQUE_CLAIM_LINKS
}
EMPLOYS_TECHNIQUE_COMPLETE_QUERY = TECHNIQUE_CLAIMS_QUERIES[("ThreatActor", "EMPLOYS_TECHNIQUE")]
IMPLEMENTS_TECHNIQUE_COMPLETE_QUERIES: Dict[str, str] = {
    label: TECHNIQUE_CLAIMS_QUERIES[(label, "IMPLEMENTS_TECHNIQUE")] for label in ("Malware", "Tool")
}
USES_TECHNIQUE_COMPLETE_QUERY = TECHNIQUE_CLAIMS_QUERIES[("Indicator", "USES_TECHNIQUE")]

# Explainability (2026-12-23, moved here from the acceptance script): an indicator's link to a technique an OTX report
# named by an id ATT&CK has since revoked names that id (``r.cited_ids``), once per (report, indicator, id); a report that
# gave the current id beside it lists both, and a link names only the replaced one. ``linked``: the
# rows whose link cites the report openly: a restricted report's ids stay off a link an open one states.
TRANSLATED_INDICATOR_LINKS_QUERY = (
    f"MATCH (rp:{STATING_REPORT_LABEL})-[named:REPORTS_TECHNIQUE]->(t:Technique) "
    "WHERE rp.edgeguard_managed = true AND named.edgeguard_managed = true AND size(coalesce(named.cited_ids, [])) > 0 "
    "MATCH (rp)-[lists:REPORTS_INDICATOR]->(i:Indicator) WHERE lists.edgeguard_managed = true "
    "UNWIND named.cited_ids AS cited WITH rp, t, i, cited WHERE cited <> t.mitre_id "
    "OPTIONAL MATCH (i)-[r:USES_TECHNIQUE]->(t) WHERE r.edgeguard_managed = true "
    "AND rp.record_ref IN coalesce(r.source_refs, []) "
    "RETURN count(*) AS cited_revoked_ids, count(r) AS linked, "
    "sum(CASE WHEN r IS NOT NULL AND cited IN coalesce(r.cited_ids, []) THEN 1 ELSE 0 END) AS recorded"
)

_SECTOR_LINKED = " OR ".join(f"n:{label}" for label in SECTOR_LINK_TYPES)
_SECTOR_LINK_TYPE = "CASE " + " ".join(f"WHEN n:{label} THEN '{t}'" for label, t in SECTOR_LINK_TYPES.items()) + " END"
_SECTOR_LINKED_LABEL = "head([l IN labels(n) WHERE l IN [" + ", ".join(f"'{x}'" for x in SECTOR_LINK_TYPES) + "]])"


def sector_owner(node_var: str, carry: str = "") -> str:
    """Clauses binding ``o``, the node whose ``SOURCED_FROM`` edges give *node_var* its sectors (2026-12-23): the node
    itself, or the CVE of a ``Vulnerability``, which has no record of its own (null when the CVE is not in the graph).
    *carry*: the other variables to keep."""
    n, more = node_var, f", {carry}" if carry else ""
    return (
        f"OPTIONAL MATCH (_oc:CVE) WHERE {n}:Vulnerability AND _oc.cve_id = {n}.cve_id "
        f"WITH {n}{more}, CASE WHEN {n}:Vulnerability THEN _oc ELSE {n} END AS o "
    )


# Cypher boolean of the ``SOURCED_FROM`` edge ``sf``: the link compiler reads every one of its record entries. An edge that
# holds one it skips keeps the skipped entry's sectors, which no record states, so the sector checks (10f, 10m, 10o) do
# not judge it; check 18f reports the entry. Takes ``link_records.ENTRY_PARAMS``.
ALL_ENTRIES_READ = (
    f"size({cypher_entries_of_form(f'coalesce(sf.{RECORD_TLPS}, [])', '_sz', RECORD_TLPS)}) "
    f"= size(coalesce(sf.{RECORD_TLPS}, []))"
)

# Every sector a source's records gave a node (``SOURCED_FROM.zones``; a finding has its CVE's) has its link to the
# Sector: TARGETS from an Indicator, ThreatActor or Malware, AFFECTS from a CVE or a Vulnerability. ``global`` is never
# linked. An edge with an entry the link compiler skips is not judged (``ALL_ENTRIES_READ``).
SECTOR_LINKS_COMPLETE_QUERY = (
    f"MATCH (n) WHERE ({_SECTOR_LINKED}) "
    + sector_owner("n")
    + f"MATCH (o)-[sf:SOURCED_FROM]->(:Source) WHERE sf.zones IS NOT NULL AND {ALL_ENTRIES_READ} "
    f"UNWIND [_z IN {as_list('sf.zones')} WHERE _z IN $sector_zones] AS zone_name "
    f"WITH DISTINCT n, zone_name, {_SECTOR_LINK_TYPE} AS link_type "
    "WITH n, zone_name, EXISTS { MATCH (n)-[r]->(:Sector {name: zone_name}) WHERE type(r) = link_type } AS linked "
    "RETURN count(DISTINCT n) AS zoned_nodes, count(*) AS node_sectors, "
    "sum(CASE WHEN linked THEN 0 ELSE 1 END) AS sector_link_missing, "
    f"collect(CASE WHEN NOT linked THEN {_SECTOR_LINKED_LABEL} + ' ' "
    "+ toString(coalesce(n.name, n.value, n.cve_id, '?')) + ' -> ' + zone_name END)[..10] AS examples"
)

# The pulse families of an indicator (2026-12-23, moved here from the acceptance script): every family an OTX pulse named
# on it (``pulse_malware_families``) whose Malware node exists has its INDICATES. A family is looked up as the link
# compiler looks it up: by its name as given and without an ATT&CK software id suffix ("Cobalt Strike - S0154"), each
# through the names the twin merge folded into a node. The compiler takes the malware from the reports themselves, and
# from a record's own family list only for a ref of that record that has no report node. A record keeps its list until its
# attribute is written again, and a report waits for its next relink for a malware that came later, so a claim without a
# link is a defect (``edge_missing``) when a report the indicator's OTX records cite links the malware, or when one of
# those records lists the family and cites no report or one without a node. Any other is counted in
# ``not_stated_by_a_report`` (not judged). Takes ``pulse_params``.
PULSE_INDICATES_COMPLETE_QUERY = (
    "MATCH (i:Indicator) WHERE size(coalesce(i.pulse_malware_families, [])) > 0 "
    f"UNWIND {as_list('i.pulse_malware_families')} AS fam WITH i, toLower(trim(fam)) AS f "
    "OPTIONAL MATCH (m:Malware) WHERE m.name IN " + cypher_family_name_variants("f") + " "
    "WITH i, f, collect(m) AS ms "
    "WITH i, f, ms, size(ms) > 0 AND none(m IN ms WHERE EXISTS { (i)-[:INDICATES]->(m) }) AS unlinked "
    "WITH i, f, ms, unlinked, CASE WHEN unlinked THEN "
    f"EXISTS {{ MATCH (i)-[sf:SOURCED_FROM]->(:Source {{source_id: '{OTX_FEED}'}}) "
    f"UNWIND {as_list('sf.source_refs')} AS ref "
    f"MATCH (rp:{STATING_REPORT_LABEL} {{record_ref: toString(ref)}})-[named:REPORTS_MALWARE]->(x:Malware) "
    "WHERE rp.edgeguard_managed = true AND named.edgeguard_managed = true AND x IN ms RETURN 1 } "
    f"OR EXISTS {{ MATCH (i)-[sf:SOURCED_FROM]->(:Source {{source_id: '{OTX_FEED}'}}) "
    f"WHERE sf.{RECORD_TLPS} IS NOT NULL "
    f"UNWIND {cypher_entries_of_form('sf.' + RECORD_TLPS, '_pf', RECORD_TLPS)} AS entry "
    "WITH apoc.convert.fromJsonMap(entry) AS rec "
    "WHERE any(x IN coalesce(rec.pf, []) WHERE toLower(trim(x)) = f) AND (size(coalesce(rec.r, [])) = 0 "
    f"OR any(ref IN rec.r WHERE NOT EXISTS {{ (rp:{STATING_REPORT_LABEL} {{record_ref: ref}}) "
    "WHERE rp.edgeguard_managed = true })) RETURN 1 } "
    "ELSE false END AS lost "
    "RETURN count(*) AS claims, sum(CASE WHEN size(ms) = 0 THEN 1 ELSE 0 END) AS target_missing, "
    "sum(CASE WHEN lost THEN 1 ELSE 0 END) AS edge_missing, "
    "sum(CASE WHEN unlinked AND NOT lost THEN 1 ELSE 0 END) AS not_stated_by_a_report, "
    "sum(CASE WHEN size(ms) > 0 AND NOT unlinked THEN 1 ELSE 0 END) AS linked, "
    "collect(CASE WHEN lost THEN toString(coalesce(i.value, '?')) + ' -> ' + f END)[..10] AS examples"
)


def pulse_params(software_id_suffix: str, folded_families: Mapping[str, str]) -> Dict[str, Any]:
    """The parameters of ``PULSE_INDICATES_COMPLETE_QUERY``: those of the family lookup, and the entry forms."""
    return {"software_id_suffix": software_id_suffix, "folded_families": dict(folded_families), **ENTRY_PARAMS}


def pulse_indicates_verdict(row: Dict[str, Any]) -> Optional[bool]:
    """The verdict of ``PULSE_INDICATES_COMPLETE_QUERY``: None while no indicator carries a pulse family that has a
    node; False when a claim lost its link, or when claims exist and none is linked (the reports lost their links to
    the malware, and the compiler took the indicators' links with them)."""
    if row.get("edge_missing"):
        return False
    if not row.get("linked"):
        return False if row.get("not_stated_by_a_report") else None
    return True


# Step 9: every indicator whose family label names Malware nodes (``$family_targets``: label as stored → node
# names, ``family_resolution.resolve_feed_families``, the map step 9 runs with) has its INDICATES to each of them
# labelled ``malware_family``. Grouped by label: the nodes of a label are looked up once by their indexed name,
# then each indicator's link (3 s on the 730-day graph; matching every indicator against every node took 243 s).
FAMILY_INDICATES_COMPLETE_QUERY = (
    "MATCH (i:Indicator) WHERE i.malware_family IN keys($family_targets) "
    "WITH i.malware_family AS family, collect(i) AS indicators "
    "UNWIND $family_targets[family] AS name "
    "MATCH (m:Malware {name: name}) "
    "UNWIND indicators AS i "
    "WITH family, i, m, EXISTS { (i)-[r:INDICATES]->(m) WHERE r.match_type = 'malware_family' } AS linked "
    "RETURN count(DISTINCT family) AS mapped_families, count(DISTINCT i) AS mapped_indicators, "
    "count(*) AS claims_with_target, sum(CASE WHEN linked THEN 0 ELSE 1 END) AS edge_missing, "
    "collect(CASE WHEN NOT linked THEN toString(coalesce(i.value, '?')) + ' -> ' + m.name END)[..10] AS examples"
)

# The ATT&CK Tool nodes (``family_resolution.tool_named_malware`` keeps those from MITRE) and the number of
# indicators that INDICATE each named Malware node (``$names``).
TOOL_NAMES_READ = (
    "MATCH (t:Tool) WHERE t.name IS NOT NULL "
    f"RETURN t.name AS name, t.mitre_id AS mitre_id, {cypher_feeds('t')} AS source"
)
MALWARE_INDICATES_COUNTS_QUERY = (
    "UNWIND $names AS name MATCH (m:Malware {name: name}) "
    "RETURN m.name AS name, COUNT { (:Indicator)-[:INDICATES]->(m) } AS indicates"
)

# The share of the EdgeGuard CVEs NVD delivered, not REJECTED, that have a CVSS sub-node. ``status`` and
# ``source`` are lists (a scalar reads as a one-entry list); CVEs only another feed delivered (CISA KEV, CISA
# ICS, OTX) are left out, and so are REJECTED records, which carry no score, and CVEs whose NVD record is closed, whose
# scores are off the graph (2026-12-26).
CVE_CVSS_COVERAGE_QUERY = (
    f"MATCH (c:CVE) WHERE c.edgeguard_managed = true AND {cypher_fed_by('c', "'nvd'")} "
    f"AND NOT {cypher_closed_from('c', "'nvd'")} "
    f"AND NOT 'rejected' IN [x IN {as_list('c.status')} | toLower(toString(x))] "
    "RETURN count(c) AS nvd_cves_not_rejected, "
    "sum(CASE WHEN EXISTS { (c)-[:" + "|".join(CVSS_REL_TYPES) + "]->() } THEN 1 ELSE 0 END) AS nvd_cves_with_cvss"
)

# The SOURCED_FROM edges of every Source node, by its key (``source_id``, the canonical id of
# ``source_registry``; one row per node, an alias or unregistered node included): all of them (``sourced_from``),
# those of the source's items (``item_sourced_from``) and those of its report nodes (``report_sourced_from``,
# 2026-11-28: one per OTX pulse or CISA ICS advisory record). Delivery is judged on the item edges: the 1,030
# advisory edges of a CISA ICS baseline would otherwise hide the loss of about a third of its 4,574 CVE edges.
SOURCE_SOURCED_FROM_QUERY = (
    "MATCH (s:Source) RETURN s.source_id AS source_id, COUNT { (s)<-[:SOURCED_FROM]-() } AS sourced_from, "
    "COUNT { (s)<-[:SOURCED_FROM]-(n) WHERE NOT n:ThreatReport AND NOT n:VulnerabilityAdvisory } "
    "AS item_sourced_from, "
    "COUNT { (s)<-[:SOURCED_FROM]-(n) WHERE n:ThreatReport OR n:VulnerabilityAdvisory } AS report_sourced_from "
    "ORDER BY source_id"
)
# A collector that delivered N items in a baseline run leaves at least this share of N SOURCED_FROM edges at
# its Source node (the baseline postcheck, INV-6). Below it, items were lost between the collector and the
# graph: in the MISP push or in the sync.
SOURCE_DELIVERY_MIN_SHARE = 0.9


def technique_params(successors: Mapping[str, str]) -> Dict[str, Any]:
    """The parameters of the technique statements: the revoked-id map (``{}`` when it cannot be read, so a
    revoked id counts as a missing target, never as a missing link)."""
    return {"revoked": dict(successors)}


def sector_params() -> Dict[str, Any]:
    """The parameters of ``SECTOR_LINKS_COMPLETE_QUERY``."""
    return {"sector_zones": list(SECTOR_ZONES), **ENTRY_PARAMS}


def lost_phases(row: Mapping[str, Any]) -> Optional[List[str]]:
    """The phases of ``IN_TACTIC_COMPLETE_QUERY``'s *row* whose Tactic is lost: those that are no closed tactic's. None
    when the row cannot tell (no count, or techniques without a Tactic and no phase named)."""
    if row.get("tactic_missing") == 0:
        return []
    missing = row.get("missing_phases")
    if not missing:
        return None
    return sorted(set(missing) - set(row.get("closed_tactics") or ()))


def in_tactic_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """Informational without a Technique, or when every one with an ATT&CK record is closed (its phases are off). Else passes when no phase
    whose Tactic exists lacks its link, no phase of a technique that reaches no Tactic lost it (``lost_phases``), and some
    phase reaches one (techniques without any phase fail; informational when every Tactic they name is closed)."""
    if not row.get("techniques"):
        return None
    if row.get("closed_techniques") and row.get("closed_techniques") == row.get("attack_techniques"):
        return None
    if row.get("edge_missing") != 0 or lost_phases(row) != []:
        return False
    if row.get("claims_with_target"):
        return True
    return None if row.get("missing_phases") else False


def technique_claims_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """Without a claim: fails when MITRE nodes of the label exist (``mitre_nodes``: their claims were lost),
    else informational. With claims of which none reaches an existing Technique (``claims_with_target`` 0: a
    limited collection, or no Technique node, which ``mangled_attack_entries_present`` fails): informational,
    no link is judged; but fails when no report states any of them (``not_stated_by_a_report``: the reports' links to
    their techniques were lost). Claims of a compiled kind that all sit on nodes without an ATT&CK record
    (``without_attack_record``) count as no claim: fails when MITRE nodes of the label exist. Else passes when no claim
    whose Technique exists lacks its link (a missing count fails)."""
    if not (row.get("claims") or 0) - (row.get("without_attack_record") or 0):
        return False if row.get("mitre_nodes") else None
    if row.get("claims_with_target") == 0:
        return False if row.get("not_stated_by_a_report") else None
    return row.get("edge_missing") == 0 and (row.get("claims_with_target") or 0) > 0


def subtechnique_of_verdict(row: Mapping[str, Any]) -> bool:
    """Passes when ATT&CK delivered a sub-technique and none it delivered lacks the link to its existing parent (the
    others, ``without_attack_record``, are not judged)."""
    judged = (row.get("subs") or 0) - (row.get("without_attack_record") or 0)
    return judged > 0 and row.get("edge_missing") == 0


def combined_verdict(verdicts: Tuple[Optional[bool], ...]) -> Optional[bool]:
    """One verdict of several statements: fails when one fails, informational when none judged."""
    if any(v is False for v in verdicts):
        return False
    return True if any(v is True for v in verdicts) else None


def sector_links_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """Informational without a node sector a feed gave; else passes when every one has its link."""
    if not row.get("node_sectors"):
        return None
    return row.get("sector_link_missing") == 0


def family_indicates_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """Fails when an indicator lacks the link to a node its family label names (whatever else); informational
    when no label names a node (``claims_with_target`` 0: no feed family, or none that names a node); else
    passes when no link is missing (a missing count fails)."""
    if row.get("edge_missing"):
        return False
    if not row.get("claims_with_target"):
        return None
    return row.get("edge_missing") == 0


def cvss_coverage_verdict(row: Mapping[str, Any]) -> Optional[bool]:
    """Informational under ``CVE_CVSS_COVERAGE_MIN_CVES`` non-rejected NVD CVEs; else passes when at least
    ``CVE_CVSS_COVERAGE_MIN_SHARE`` of them have a CVSS sub-node."""
    judged = row.get("nvd_cves_not_rejected") or 0
    if judged < CVE_CVSS_COVERAGE_MIN_CVES:
        return None
    return (row.get("nvd_cves_with_cvss") or 0) / judged >= CVE_CVSS_COVERAGE_MIN_SHARE


def source_delivery_verdict(delivered: int, sourced_from: int) -> Optional[bool]:
    """Informational when the collector delivered nothing; else passes when the Source node holds at least
    ``SOURCE_DELIVERY_MIN_SHARE`` of the delivered count in SOURCED_FROM edges."""
    if delivered <= 0:
        return None
    return sourced_from >= SOURCE_DELIVERY_MIN_SHARE * delivered
