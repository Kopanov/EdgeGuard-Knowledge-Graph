"""
EdgeGuard GraphQL Schema
========================
Strawberry type definitions for all EdgeGuard node types, structured to align
with the ResilMesh / ISIM GraphQL conventions:

  - CVE, Vulnerability, CVSSv2, CVSSv30, CVSSv31, CVSSv40  →  overlap with ISIM schema
  - Indicator, ThreatActor, Malware, Technique, Tactic, Tool, Campaign
      →  EdgeGuard-owned; planned for ISIM schema extension (see RESILMESH_INTEROPERABILITY.md §8.4)
  - ThreatReport (an AlienVault OTX pulse), VulnerabilityAdvisory (a CISA ICS advisory) and AdvisoryCveLink
      →  EdgeGuard-owned report records (2026-11-28)

Field names are snake_case here (Python convention); Strawberry auto-converts
to camelCase in the GraphQL SDL, matching the ISIM GraphQL style.

2026-10: every type that maps an EdgeGuard node carries ``tlp`` — the node's TLP level as
stored (``n.tlp``: clear / white / green / amber / amber+strict / red; the most restrictive
level any source gave), null when the node has none (the STIX export then applies
``EDGEGUARD_DEFAULT_TLP``). The CVSS sub-types are parts of a CVE and carry no level of their
own; the CVE's ``tlp`` applies; an AdvisoryCveLink is part of its advisory, whose ``tlp`` applies.

2026-11-28: a report's ``tlp`` (ThreatReport, VulnerabilityAdvisory) is its current gating level,
the one its record holds now, not "the most restrictive level any source gave". Below green
(amber, amber+strict, red, or a missing or unknown level) its text fields (title, summary, the
stated lists) and its link lists are null and ``textWithheld`` is true; ids, dates and counts
stay. Every report field is read through ``report_nodes.api_projection``.

Port: 4001  (mirrors ISIM's GraphQL port for consistency in ResilMesh deployments)
"""

from __future__ import annotations

from typing import List, Optional

import strawberry

# 2026-11-28: the deprecation reason of the fields no source fills (build spec B58: null for one schema release, then
# removed).
_NO_SOURCE_GIVES_IT = "No source gives it (2026-11-28): always null; removed in the next schema release."

# ─────────────────────────────────────────────────────────────────────────────
# CVSS sub-types
# ─────────────────────────────────────────────────────────────────────────────


@strawberry.type(description="CVSSv2 scoring node — bidirectional with CVE via HAS_CVSS_v2")
class CVSSv2:
    vector_string: str
    access_vector: Optional[str] = None
    access_complexity: Optional[str] = None
    authentication: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    impact_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    obtain_all_privilege: Optional[bool] = None
    obtain_user_privilege: Optional[bool] = None
    obtain_other_privilege: Optional[bool] = None
    user_interaction_required: Optional[bool] = None
    ac_insuf_info: Optional[bool] = None
    # 2026-11-28: who scored the metric (NVD's ``source`` of it, e.g. "nvd@nist.gov" or a CNA's address) and how
    # NVD lists it ("Primary" / "Secondary"); null when the source names none.
    scored_by: Optional[str] = None
    score_type: Optional[str] = None


@strawberry.type(description="CVSSv3.0 scoring node — bidirectional with CVE via HAS_CVSS_v30")
class CVSSv30:
    vector_string: str
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    scope: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    impact_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    scored_by: Optional[str] = None  # 2026-11-28: as on CVSSv2
    score_type: Optional[str] = None


@strawberry.type(description="CVSSv3.1 scoring node — bidirectional with CVE via HAS_CVSS_v31")
class CVSSv31:
    vector_string: str
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    scope: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    impact_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    scored_by: Optional[str] = None  # 2026-11-28: as on CVSSv2
    score_type: Optional[str] = None


@strawberry.type(description="CVSSv4.0 scoring node — bidirectional with CVE via HAS_CVSS_v40")
class CVSSv40:
    vector_string: str
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    scored_by: Optional[str] = None  # 2026-11-28: as on CVSSv2
    score_type: Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────────
# ResilMesh-shared node types
# ─────────────────────────────────────────────────────────────────────────────


@strawberry.type(
    description=(
        "CVE node — shared with ISIM; queryable via ISIM GraphQL today. "
        "Properties align with ResilMesh neo4j_nodes_properties.csv."
    )
)
class CVE:
    cve_id: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    cpe_type: Optional[List[str]] = None
    result_impacts: Optional[List[str]] = None
    ref_tags: Optional[List[str]] = None
    cwe: Optional[List[str]] = None
    # Scoring — base_score / base_severity come from one CVSS version, in the order
    # v3.1 → v3.0 → v2 → v4.0, named by cvss_version; without any CVSS the score and version
    # are null and the severity UNKNOWN (2026-10).
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    cvss_version: Optional[str] = None
    # Provenance — who wrote this node and when
    edgeguard_managed: Optional[bool] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None
    source: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    first_imported_at: Optional[str] = None
    # PR (S5): source-truthful observation times — populated when the
    # source is on the reliable allowlist (see source_truthful_timestamps.py).
    last_updated: Optional[str] = None
    last_imported_from: Optional[str] = None
    # Linked CVSS nodes (resolved lazily by resolvers)
    cvss_v40: Optional[CVSSv40] = strawberry.field(default=None)
    cvss_v31: Optional[CVSSv31] = strawberry.field(default=None)
    cvss_v30: Optional[CVSSv30] = strawberry.field(default=None)
    cvss_v2: Optional[CVSSv2] = strawberry.field(default=None)
    # Enrichment fields
    cisa_cwes: Optional[List[str]] = None
    cisa_notes: Optional[str] = None
    # 2026-11-28: the facts only NVD's record gives: NVD's record status ("Analyzed", "Modified", ...), the URLs of
    # its references by tag (Exploit, Patch, Vendor Advisory; at most 5 each) and all of them (at most 10), each with
    # whether more were left out, and the vendors and products the CNA names.
    nvd_vuln_status: Optional[str] = None
    reference_urls: Optional[List[str]] = None
    reference_urls_truncated: Optional[bool] = None
    exploit_urls: Optional[List[str]] = None
    exploit_urls_truncated: Optional[bool] = None
    patch_urls: Optional[List[str]] = None
    patch_urls_truncated: Optional[bool] = None
    advisory_urls: Optional[List[str]] = None
    advisory_urls_truncated: Optional[bool] = None
    cna_vendors: Optional[List[str]] = None
    cna_products: Optional[List[str]] = None
    # 2026-11-28: the names of the CWE ids in ``cwe`` ("CWE-79: Improper Neutralization ...").
    cwe_names: Optional[List[str]] = None
    # CISA KEV's record: the date the CVE entered the catalogue, the due date and required action, KEV's name of the
    # vulnerability and its known ransomware use ("Known" / "Unknown"); 2026-11-28 also KEV's short description and
    # whether the notes or that description are cut, its forensic-triage flag and its vendor and product.
    cisa_exploit_add: Optional[str] = None
    cisa_action_due: Optional[str] = None
    cisa_required_action: Optional[str] = None
    cisa_vulnerability_name: Optional[str] = None
    known_ransomware_use: Optional[str] = None
    cisa_short_description: Optional[str] = None
    cisa_short_description_truncated: Optional[bool] = None
    cisa_notes_truncated: Optional[bool] = None
    cisa_forensic_triage: Optional[str] = None
    cisa_vendor_project: Optional[str] = None
    cisa_product: Optional[str] = None
    # 2026-11-28: who scored the CVSS metric ``base_score`` comes from (that sub-node's ``scored_by``).
    cvss_scored_by: Optional[str] = None
    # FIRST EPSS: the probability of exploitation in the next 30 days, its percentile, the date of the scores and
    # the model version.
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_score_date: Optional[str] = None
    epss_model_version: Optional[str] = None
    # CISA's SSVC decision points from NVD's record, the SSVC version and the time of CISA's decision.
    ssvc_exploitation: Optional[str] = None
    ssvc_automatable: Optional[str] = None
    ssvc_technical_impact: Optional[str] = None
    ssvc_version: Optional[str] = None
    ssvc_timestamp: Optional[str] = None


@strawberry.type(
    description=(
        "Vulnerability entry returned by the vulnerabilities list — shared with ISIM. "
        "Since 2026-10 the list reads the CVE nodes the MISP to Neo4j sync writes (it read the "
        "Vulnerability label, which the sync does not write, and was always empty). "
        "status is LIST OF STRING per ResilMesh schema (NVD's record status, ['active'] or ['rejected']). "
        "cvss_score and severity come from the CVE's first CVSS (v3.1, v3.0, v2, v4.0), named by "
        "cvss_version; without any CVSS the score and version are null and the severity UNKNOWN. "
        "misp_event_ids[] lists every MISP event that has observed this vulnerability."
    )
)
class Vulnerability:
    cve_id: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    status: Optional[List[str]] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    # 2026-10: which CVSS version cvss_score is ("3.1", "3.0", "2.0" or "4.0"), and NVD's
    # publication date of the CVE.
    cvss_version: Optional[str] = None
    published: Optional[str] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    edgeguard_managed: Optional[bool] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None
    source: Optional[List[str]] = None
    last_updated: Optional[str] = None
    # Provenance — MISP back-references (PR #33 round 10: array-only,
    # legacy scalar misp_event_id removed)
    misp_event_ids: Optional[List[str]] = None
    first_imported_at: Optional[str] = None
    last_imported_from: Optional[str] = None
    # Enrichment fields
    cisa_cwes: Optional[List[str]] = None
    cisa_notes: Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────────
# EdgeGuard-owned node types (planned for ISIM schema extension)
# ─────────────────────────────────────────────────────────────────────────────


@strawberry.type(
    description=(
        "Threat Indicator (IP, domain, hash, URL). "
        "Not yet in ISIM GraphQL schema — EdgeGuard extension. "
        "Ages by one rule for every supplier: confidence_score is source_confidence times the factor "
        "of its aging_tier, counted from last_reported_at (the latest report of any source, dated by "
        "the source's own last-report date capped at the MISP record time; first_imported_at when no "
        "report dated it, aging_basis says which); retired (active false, retired_by 'decay') after "
        "730 days without a report, reactivated by a newer one. "
        "misp_event_ids[] / misp_attribute_ids[] / misp_event_urls[] / misp_attribute_urls[] "
        "let analysts retrieve the full raw MISP context for every event/attribute that "
        "contributed to this indicator (original attributes, comments, attachments). "
        "misp_attribute_urls[] point at the single MISP attribute behind the indicator; "
        "misp_event_urls[] at the whole event, which for a large source holds 100,000+ attributes."
    )
)
class Indicator:
    value: str
    indicator_type: str
    confidence_score: Optional[float] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    active: Optional[bool] = None
    source: Optional[List[str]] = None
    last_updated: Optional[str] = None
    edgeguard_managed: Optional[bool] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None
    # Provenance — MISP back-references (PR #33 round 10: array-only,
    # legacy scalars misp_event_id / misp_attribute_id removed).
    misp_event_ids: Optional[List[str]] = None
    misp_attribute_ids: Optional[List[str]] = None
    # Computed from the MISP base (EDGEGUARD_MISP_PUBLIC_URL when set, else MISP_URL) + each id in
    # misp_event_ids[]; one URL per event.
    misp_event_urls: Optional[List[str]] = None
    # Computed from the same base + each UUID in misp_attribute_ids[]: <base>/attributes/view/<uuid>.
    # A client sending a MISP API key receives exactly that attribute as JSON (value, type, category,
    # comment metadata, tags, first/last seen); a browser needs a MISP login. Null when neither is set.
    misp_attribute_urls: Optional[List[str]] = None
    # Import audit trail
    first_imported_at: Optional[str] = None
    last_imported_from: Optional[str] = None
    # Enrichment fields
    yara_rules: Optional[List[str]] = None
    sigma_rules: Optional[List[str]] = None
    indicator_role: Optional[str] = None
    url_status: Optional[str] = None
    last_online: Optional[str] = None
    threat_label: Optional[str] = None
    threat_category: Optional[str] = None
    # 2026-11-28: the file facts of a hash indicator (MalwareBazaar, VirusTotal): the file's MD5 and SHA-1 and its
    # size in bytes (VirusTotal).
    file_md5: Optional[str] = None
    file_sha1: Optional[str] = None
    file_size: Optional[int] = None
    # 2026-10-16 (indicator aging, ``indicator_aging``): the latest report of any source (its time,
    # source and MISP attribute uuid), the highest confidence a source gave (a node written before
    # 2026-10-16 shows its confidence_score), what the age counts from (source_date,
    # misp_recorded or first_imported), the tier reached (0 below the first tier day), the time the
    # current aging state began, the time at which the node's aging values were last written (a
    # write, or a job run that changed them; a job run that changes nothing leaves it unchanged; an
    # evaluation whose clock is behind it is lifted to it, so the aging never moves backwards), and
    # who retired the node ('decay', or a manual decommission).
    last_reported_at: Optional[str] = None
    last_reported_source: Optional[str] = None
    last_reported_ref: Optional[str] = None
    last_recorded_at: Optional[str] = None
    source_confidence: Optional[float] = None
    aging_basis: Optional[str] = None
    aging_tier: Optional[int] = None
    aging_factor: Optional[float] = None
    aging_since: Optional[str] = None
    aging_evaluated_at: Optional[str] = None
    retired_by: Optional[str] = None
    retired_at: Optional[str] = None


@strawberry.type(description="Threat actor node — EdgeGuard-owned, planned ISIM extension.")
class ThreatActor:
    name: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    # 2026-11-28: deprecated (B58); no source gives them, so they are always null.
    sophistication: Optional[str] = strawberry.field(default=None, deprecation_reason=_NO_SOURCE_GIVES_IT)
    primary_motivation: Optional[str] = strawberry.field(default=None, deprecation_reason=_NO_SOURCE_GIVES_IT)
    resource_level: Optional[str] = strawberry.field(default=None, deprecation_reason=_NO_SOURCE_GIVES_IT)
    # 2026-11-28: ATT&CK's facts of a MITRE group: its domains (enterprise, ics, mobile), its attack.mitre.org page
    # (the node's ``attack_url``) and the revoked ATT&CK ids it replaced.
    attack_domains: Optional[List[str]] = None
    url: Optional[str] = None
    revoked_ids: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    confidence_score: Optional[float] = None
    source: Optional[List[str]] = None
    edgeguard_managed: Optional[bool] = None
    # PR (S5) (bugbot MED): source-truthful and
    # import-wall-clock timestamps, matching Indicator / Vulnerability /
    # Malware. Populated by ``parse_attribute`` via the
    # source_truthful_timestamps helper; MITRE intrusion-set SDOs carry
    # a canonical ``created`` timestamp (actor first documented by
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None


@strawberry.type(description="Malware family node — EdgeGuard-owned, planned ISIM extension.")
class Malware:
    name: str
    malware_types: Optional[List[str]] = None
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    # 2026-11-28: ATT&CK's facts of a MITRE software: its platforms, its domains, its attack.mitre.org page (the
    # node's ``attack_url``) and the revoked ATT&CK ids it replaced.
    platforms: Optional[List[str]] = None
    attack_domains: Optional[List[str]] = None
    url: Optional[str] = None
    revoked_ids: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    confidence_score: Optional[float] = None
    source: Optional[List[str]] = None
    edgeguard_managed: Optional[bool] = None
    # PR (S5) (bugbot MED): source-truthful and
    # import-wall-clock timestamps, matching Indicator / Vulnerability /
    # ThreatActor. Populated by ``parse_attribute`` via the
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None


@strawberry.type(description="MITRE ATT&CK technique — EdgeGuard-owned, planned ISIM extension.")
class Technique:
    technique_id: str
    name: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    # 2026-11-28: ATT&CK's facts of a technique: its platforms, its attack.mitre.org page (the node's
    # ``attack_url``) and the revoked ATT&CK ids it replaced.
    platforms: Optional[List[str]] = None
    url: Optional[str] = None
    revoked_ids: Optional[List[str]] = None
    tactic_refs: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    confidence_score: Optional[float] = None
    edgeguard_managed: Optional[bool] = None
    # PR (S5) (bugbot LOW): source-truthful + import-wall-clock
    # timestamps for API parity with Indicator / Vulnerability /
    # ThreatActor / Malware / Tool. MITRE attack-pattern SDOs carry
    # canonical ``created`` / ``modified`` which the collector maps
    # into item["first_seen"] / item["last_seen"].
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None
    # Enrichment fields. 2026-11-28: ``detection`` is deprecated (B58): ATT&CK publishes no detection text, so it is
    # always null.
    detection: Optional[str] = strawberry.field(default=None, deprecation_reason=_NO_SOURCE_GIVES_IT)
    is_subtechnique: Optional[bool] = None


@strawberry.type(description="MITRE ATT&CK tactic (kill-chain phase) — EdgeGuard-owned.")
class Tactic:
    tactic_id: str
    name: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    # 2026-11-28: the tactic's attack.mitre.org page (the node's ``attack_url``).
    url: Optional[str] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    edgeguard_managed: Optional[bool] = None
    # PR (S5) (bugbot LOW): source-truthful + import-wall-clock
    # timestamps for API parity. x-mitre-tactic SDOs carry canonical
    # ``created`` / ``modified``.
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None


@strawberry.type(description="MITRE ATT&CK Tool (Cobalt Strike, Mimikatz, etc.) — EdgeGuard-owned.")
class Tool:
    mitre_id: str
    name: str
    description: Optional[str] = None
    # 2026-10-16: the source whose text ``description`` is (its canonical id, e.g. "nvd", "cisa_kev",
    # "mitre_attck"; ``description_ranking``); null when the node has none or was written before.
    description_source: Optional[str] = None
    # 2026-11-28: whether ``description`` is cut from a longer source text, and that text's length.
    description_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    # 2026-11-28: the tool's aliases, and ATT&CK's facts of it: its platforms, its domains, its attack.mitre.org page
    # (the node's ``attack_url``) and the revoked ATT&CK ids it replaced.
    aliases: Optional[List[str]] = None
    platforms: Optional[List[str]] = None
    attack_domains: Optional[List[str]] = None
    url: Optional[str] = None
    revoked_ids: Optional[List[str]] = None
    tag: Optional[str] = None
    tool_types: Optional[List[str]] = None
    uses_techniques: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    sources: Optional[List[str]] = None
    confidence_score: Optional[float] = None
    edgeguard_managed: Optional[bool] = None
    # Deterministic per-node UUID — see other types for details.
    uuid: Optional[str] = None
    first_imported_at: Optional[str] = None
    # PR (S5): source-truthful observation times — populated when the
    # source is on the reliable allowlist (see source_truthful_timestamps.py).
    last_updated: Optional[str] = None


# 2026-10-16: the description said a campaign was built when two indicators share an actor and a
# malware within a time window; the enrichment job never did that (``campaign_evidence``).
@strawberry.type(
    description=(
        "Inferred campaign node — EdgeGuard's grouping of one ThreatActor's malware (attributed to "
        "it, ATTRIBUTED_TO, or used by it, USES_MALWARE) and those malware's active indicators, built "
        "by the enrichment job build_campaign_nodes. A link to a malware many actors share counts only "
        "for the indicators of its own records, and an indicator of such a malware joins only through "
        "such a link. Deleted when the actor has no campaign evidence left."
    )
)
class Campaign:
    name: str
    # 2026-11-28: deprecated (B58); a campaign is inferred and has no source text, so it is always null.
    description: Optional[str] = strawberry.field(default=None, deprecation_reason=_NO_SOURCE_GIVES_IT)
    zone: Optional[List[str]] = None
    # 2026-10: the node's TLP level (``n.tlp``); null when the node has none.
    tlp: Optional[str] = None
    confidence_score: Optional[float] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    edgeguard_managed: Optional[bool] = None
    # Deterministic per-node UUID — same value across local + cloud Neo4j
    # for the same logical entity, and equal to the UUID portion of the
    # corresponding STIX 2.1 SDO id. Populated by every node MERGE.
    # Pre-release framework: a fresh baseline rerun stamps every uuid; no
    # backfill script is shipped.
    uuid: Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────────
# Report records (2026-11-28)
# ─────────────────────────────────────────────────────────────────────────────
# A report node leaves GraphQL only through ``report_nodes.api_projection``: the fields below are its ``API_FIELDS``
# (an allowlist), ``text_withheld`` and ``misp_report_url``, plus the link lists and totals. Below green the
# projection withholds the text, so those fields are null; the link lists of such a report are null too (build spec
# B61), its totals stay.

_REPORT_TLP_RULE = (
    "tlp is the report's current gating level (the level its record holds now), not the most restrictive level any "
    "source gave. Below green (amber, amber+strict, red, or a missing or unknown level) the text fields and the link "
    "lists are null and textWithheld is true; ids, dates and counts stay. "
)


@strawberry.type(
    description=(
        "What an advisory states about one CVE it advises on (the ADVISES_ON_CVE link): the advisory's summary of "
        "that CVE, its remediation categories, the names of the affected products and their number. Part of its "
        "advisory, whose tlp applies."
    )
)
class AdvisoryCveLink:
    cve_id: str
    summary: Optional[str] = None
    summary_truncated: Optional[bool] = None
    remediation_categories: Optional[List[str]] = None
    affected_product_names: Optional[List[str]] = None
    affected_product_count: Optional[int] = None
    affected_products_truncated: Optional[bool] = None


@strawberry.type(
    description=(
        "Threat report node: an AlienVault OTX pulse as its report record in MISP gives it — EdgeGuard-owned. "
        + _REPORT_TLP_RULE
        + "malware, actors, cves and techniques name the EdgeGuard nodes the pulse links to (REPORTS_MALWARE, "
        "REPORTS_ACTOR, REPORTS_CVE, REPORTS_TECHNIQUE), sorted, at most 50 each (cves 100), each with its total. "
        "mispReportUrl is the report's MISP page when EDGEGUARD_MISP_PUBLIC_URL is set (a MISP account opens it)."
    )
)
class ThreatReport:
    record_ref: str
    record_id: Optional[str] = None
    uuid: Optional[str] = None
    source: Optional[List[str]] = None
    url: Optional[str] = None
    title: Optional[str] = None
    title_truncated: Optional[bool] = None
    summary: Optional[str] = None
    summary_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    revision: Optional[int] = None
    tlp: Optional[str] = None
    industries: Optional[List[str]] = None
    industries_truncated: Optional[bool] = None
    stated_zones: Optional[List[str]] = None
    inferred_zones: Optional[List[str]] = None
    zone: Optional[List[str]] = None
    targeted_countries: Optional[List[str]] = None
    targeted_countries_truncated: Optional[bool] = None
    targeted_country_codes: Optional[List[str]] = None
    report_tags: Optional[List[str]] = None
    report_tags_truncated: Optional[bool] = None
    reference_urls: Optional[List[str]] = None
    reference_urls_truncated: Optional[bool] = None
    adversary: Optional[str] = None
    adversary_truncated: Optional[bool] = None
    indicator_count: Optional[int] = None
    indicators_listed: Optional[int] = None
    misp_event_ids: Optional[List[str]] = None
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    text_withheld: bool = True
    misp_report_url: Optional[str] = None
    malware: Optional[List[str]] = None
    malware_total: Optional[int] = None
    actors: Optional[List[str]] = None
    actors_total: Optional[int] = None
    cves: Optional[List[str]] = None
    cves_total: Optional[int] = None
    techniques: Optional[List[str]] = None
    techniques_total: Optional[int] = None


@strawberry.type(
    description=(
        "Vulnerability advisory node: a CISA ICS advisory (ICSA, ICSMA) as its report record in MISP gives it — "
        "EdgeGuard-owned. "
        + _REPORT_TLP_RULE
        + "deploymentSectors and deploymentZones say where the advised products are deployed, never who is "
        "targeted. cves lists the CVEs the advisory advises on (ADVISES_ON_CVE) with what it states about each, "
        "sorted by cveId, at most 100, with cvesTotal. mispReportUrl is the report's MISP page when "
        "EDGEGUARD_MISP_PUBLIC_URL is set (a MISP account opens it)."
    )
)
class VulnerabilityAdvisory:
    record_ref: str
    record_id: Optional[str] = None
    uuid: Optional[str] = None
    source: Optional[List[str]] = None
    url: Optional[str] = None
    title: Optional[str] = None
    title_truncated: Optional[bool] = None
    summary: Optional[str] = None
    summary_truncated: Optional[bool] = None
    description_length: Optional[int] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    revision: Optional[int] = None
    tlp: Optional[str] = None
    kind: Optional[str] = None
    csaf_url: Optional[str] = None
    csaf_version: Optional[str] = None
    vendors: Optional[List[str]] = None
    vendors_truncated: Optional[bool] = None
    products: Optional[List[str]] = None
    product_count: Optional[int] = None
    products_truncated: Optional[bool] = None
    deployment_sectors: Optional[List[str]] = None
    deployment_zones: Optional[List[str]] = None
    deployment_countries: Optional[List[str]] = None
    deployment_country_codes: Optional[List[str]] = None
    vendor_headquarters: Optional[str] = None
    vendor_headquarters_codes: Optional[List[str]] = None
    cve_count: Optional[int] = None
    misp_event_ids: Optional[List[str]] = None
    first_imported_at: Optional[str] = None
    last_updated: Optional[str] = None
    text_withheld: bool = True
    misp_report_url: Optional[str] = None
    cves: Optional[List[AdvisoryCveLink]] = None
    cves_total: Optional[int] = None


# ─────────────────────────────────────────────────────────────────────────────
# Input types for filtering
# ─────────────────────────────────────────────────────────────────────────────


@strawberry.input(description="Common filter arguments shared by list queries.")
class NodeFilter:
    zone: Optional[str] = strawberry.UNSET
    limit: int = 100
    offset: int = 0
    edgeguard_managed_only: bool = True


@strawberry.input
class IndicatorFilter:
    zone: Optional[str] = strawberry.UNSET
    indicator_type: Optional[str] = strawberry.UNSET
    active_only: bool = True
    min_confidence: float = 0.0
    limit: int = 100
    offset: int = 0


@strawberry.input
class ToolFilter:
    name: Optional[str] = strawberry.UNSET
    zone: Optional[str] = strawberry.UNSET


@strawberry.input
class VulnerabilityFilter:
    zone: Optional[str] = strawberry.UNSET
    status: Optional[str] = strawberry.UNSET
    min_cvss: float = 0.0
    limit: int = 100
    offset: int = 0


_REPORT_FILTER_LIMIT = "limit: 1 to 100 (a larger value runs as 100), default 20; offset: 0 to 100,000."


@strawberry.input(
    description=(
        "Filter of threatReports, newest published first (a pulse without a date last). zone: a zone the pulse "
        "targets; countryCode: a targeted country (two letters, any case); publishedSince / publishedUntil: ISO 8601 "
        "(at or after / before; without a zone UTC); malware, actor (a name or alias, any case) and cveId: a node the "
        "pulse links to (white, clear or green pulses only); linked: true keeps pulses with a link to an EdgeGuard "
        "node, false those without. " + _REPORT_FILTER_LIMIT
    )
)
class ThreatReportFilter:
    zone: Optional[str] = strawberry.UNSET
    country_code: Optional[str] = strawberry.UNSET
    published_since: Optional[str] = strawberry.UNSET
    published_until: Optional[str] = strawberry.UNSET
    malware: Optional[str] = strawberry.UNSET
    actor: Optional[str] = strawberry.UNSET
    cve_id: Optional[str] = strawberry.UNSET
    linked: Optional[bool] = strawberry.UNSET
    limit: int = 20
    offset: int = 0


@strawberry.input(
    description=(
        "Filter of vulnerabilityAdvisories, newest published first (an advisory without a date last). "
        "deploymentZone: a zone the advised products are deployed in; countryCode: a deployment country (two "
        "letters, any case), with includeWorldwide also an advisory deployed worldwide; vendor: an advisory vendor, "
        "any case; cveId: a CVE the advisory advises on (white, clear or green advisories only); publishedSince / "
        "publishedUntil: ISO 8601 (at or after / before; without a zone UTC); linked: true keeps advisories with a "
        "link to an EdgeGuard node, false those without. " + _REPORT_FILTER_LIMIT
    )
)
class VulnerabilityAdvisoryFilter:
    deployment_zone: Optional[str] = strawberry.UNSET
    country_code: Optional[str] = strawberry.UNSET
    include_worldwide: bool = False
    vendor: Optional[str] = strawberry.UNSET
    cve_id: Optional[str] = strawberry.UNSET
    published_since: Optional[str] = strawberry.UNSET
    published_until: Optional[str] = strawberry.UNSET
    linked: Optional[bool] = strawberry.UNSET
    limit: int = 20
    offset: int = 0
